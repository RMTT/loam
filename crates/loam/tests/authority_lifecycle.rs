use std::sync::Arc;

use loam::{
    AuthorityService, ConsensusKvPutRequest, Fields, Hlc, LoamConfig, LoamDb, LoamError,
    ManualClock, NodeId, collection, params,
};
use tempfile::tempdir;

#[collection("tasks")]
#[derive(Debug, Clone, PartialEq)]
struct Task {
    title: String,
    votes: i64,
}

fn run_rbsr_sync(initiator: &mut LoamDb, responder: &mut LoamDb) {
    let (mut init_sess, first_msg) = initiator.sync().initiate().expect("init hello");
    let mut resp_sess = responder.sync().responder();
    let mut outbound = Some(first_msg);
    while let Some(msg) = outbound {
        let reply = responder
            .sync()
            .step(&mut resp_sess, msg)
            .expect("responder step");
        outbound = match reply {
            Some(r) => initiator.sync().step(&mut init_sess, r).expect("init step"),
            None => None,
        };
    }
    assert!(init_sess.is_complete());
    assert!(resp_sess.is_complete());
}

#[test]
fn offline_p2p_authority_relay_two_stage_horizon_consensus_kv_and_leave() {
    let dir = tempdir().expect("tempdir");
    let clock = Arc::new(ManualClock::new(1_000));
    let node_a = NodeId([0xA1; 32]);
    let node_b = NodeId([0xB2; 32]);

    let mut db_a = LoamDb::open_with_config(
        dir.path().join("a.sqlite"),
        LoamConfig::new(node_a).with_clock(Arc::clone(&clock)),
    )
    .expect("open a");
    let mut db_b = LoamDb::open_with_config(
        dir.path().join("b.sqlite"),
        LoamConfig::new(node_b).with_clock(Arc::clone(&clock)),
    )
    .expect("open b");
    db_a.register::<Task>().expect("reg a");
    db_b.register::<Task>().expect("reg b");

    // 1. Offline P2P tentative reads, writes, and SyncSession convergence without an Authority.
    let id_a = Task::id("t-a");
    let id_b = Task::id("t-b");
    db_a.put(
        &id_a,
        &Task {
            title: "Offline A".to_string(),
            votes: 1,
        },
    )
    .expect("put a");
    clock.advance_ms(50);
    db_b.put(
        &id_b,
        &Task {
            title: "Offline B".to_string(),
            votes: 2,
        },
    )
    .expect("put b");

    run_rbsr_sync(&mut db_a, &mut db_b);
    assert_eq!(db_a.get(&id_b).unwrap().unwrap().title, "Offline B");
    assert_eq!(db_b.get(&id_a).unwrap().unwrap().title, "Offline A");

    // Both replicas report `is_stable == false` and `tasks_meta.is_stable = 0` before Authority.
    assert!(!db_a.meta(&id_a).unwrap().unwrap().is_stable);
    assert!(!db_b.meta(&id_a).unwrap().unwrap().is_stable);
    let view_stable_before: i64 = db_a
        .sql_query_one(
            "SELECT is_stable FROM tasks_meta WHERE _id = 't-a'",
            [],
            |r| r.get(0),
        )
        .unwrap()
        .unwrap();
    assert_eq!(view_stable_before, 0);

    // 2. Discover AuthorityService, pin `authority_id`, and join both replicas.
    let mut auth = AuthorityService::new("auth-cluster-1", Some(10_000), Arc::clone(&clock) as _);
    let status = auth.status();
    db_a.authority()
        .pin_authority_id(&status.authority_id)
        .expect("pin a");
    db_b.authority()
        .pin_authority_id(&status.authority_id)
        .expect("pin b");

    let join_a_req = db_a.authority().prepare_join().expect("prep join a");
    let join_a_resp = auth.join_node(node_a, &join_a_req).expect("join a");
    db_a.authority()
        .apply_join(&join_a_resp)
        .expect("apply join a");

    let join_b_req = db_b.authority().prepare_join().expect("prep join b");
    let join_b_resp = auth.join_node(node_b, &join_b_req).expect("join b");
    db_b.authority()
        .apply_join(&join_b_resp)
        .expect("apply join b");

    // 3. Push/pull opaque EventBlocks via blind relay, then advance two-stage Stability Horizon.
    clock.advance_ms(50);
    db_a.patch(&id_a, Fields::new().set("votes", 10i64))
        .expect("patch a");
    let push_a = db_a.authority().prepare_push().unwrap().expect("push a");
    let push_resp = auth.push_blocks(&push_a).expect("push blocks a");
    assert_eq!(push_resp.accepted_count, 3);

    // B pulls all relayed blocks (updates authority_last_pulled_seq = 3).
    let pull_b = auth
        .pull_blocks(db_b.authority().last_pulled_seq().unwrap(), 64)
        .expect("pull b");
    db_b.authority()
        .apply_relay_blocks(&pull_b)
        .expect("apply pull b");
    assert_eq!(db_b.get(&id_a).unwrap().unwrap().votes, 10);

    // A pulls up to latest_relay_seq as well so both replicas ack pulled_seq = 3.
    let pull_a = auth
        .pull_blocks(db_a.authority().last_pulled_seq().unwrap(), 64)
        .expect("pull a");
    db_a.authority()
        .apply_relay_blocks(&pull_a)
        .expect("apply pull a");

    let ack_a1 = auth
        .ack(&db_a.authority().prepare_ack().unwrap())
        .expect("ack a1");
    assert_eq!(ack_a1.horizon.horizon_hlc.physical_ms, 0);

    let ack_b = auth
        .ack(&db_b.authority().prepare_ack().unwrap())
        .expect("ack b");
    assert_eq!(ack_b.horizon.horizon_hlc, Hlc::new(1_100, 0));
    let agreed_horizon = ack_b.horizon;

    // Applying the agreed horizon promotes both replicas to `is_stable = 1` / `true`.
    db_a.authority()
        .apply_horizon(agreed_horizon)
        .expect("apply horizon a");
    db_b.authority()
        .apply_horizon(agreed_horizon)
        .expect("apply horizon b");

    assert!(db_a.meta(&id_a).unwrap().unwrap().is_stable);
    assert!(db_b.meta(&id_a).unwrap().unwrap().is_stable);
    let view_stable_after: i64 = db_a
        .sql_query_one(
            "SELECT is_stable FROM tasks_meta WHERE _id = 't-a'",
            [],
            |r| r.get(0),
        )
        .unwrap()
        .unwrap();
    assert_eq!(view_stable_after, 1);

    // A subsequent local tentative patch flips row `is_stable` back to false until horizon advances.
    clock.advance_ms(50);
    db_a.patch(&id_a, Fields::new().set("votes", 11i64))
        .expect("tentative patch");
    assert!(!db_a.meta(&id_a).unwrap().unwrap().is_stable);

    // 4. Sync linearizable CAS app KV into write-protected `_loam_authority`.
    let kv1 = auth
        .put_kv(
            "app/settings/ui",
            &ConsensusKvPutRequest {
                expected_version: 0,
                value: r#"{"theme":"dark","retries":3}"#.to_string(),
            },
        )
        .expect("put kv");
    let kv2 = auth
        .put_kv(
            "app/settings/tmp",
            &ConsensusKvPutRequest {
                expected_version: 0,
                value: "true".to_string(),
            },
        )
        .expect("put tmp");
    auth.delete_kv("app/settings/tmp", kv2.version)
        .expect("delete tmp");

    let since = db_a.authority().max_consensus_version().unwrap();
    let kv_list = auth.list_kv(None, Some(since));
    db_a.authority()
        .apply_records(&kv_list.records)
        .expect("apply kv records");

    let reader_a = db_a.open_reader().expect("open reader a");
    assert_eq!(
        reader_a
            .authority()
            .consensus_get("app/settings/ui")
            .unwrap()
            .unwrap()
            .version,
        kv1.version
    );
    let theme: Option<String> = reader_a
        .sql_query_one(
            "SELECT json_extract(value, '$.theme') FROM _loam_authority WHERE key = ?1 AND deleted = 0",
            params!["app/settings/ui"],
            |r| r.get(0),
        )
        .expect("json_extract on _loam_authority");
    assert_eq!(theme.as_deref(), Some("dark"));

    let blocked = db_a.sql_exec(
        "UPDATE _loam_authority SET value = '{\"theme\":\"light\"}' WHERE key = 'app/settings/ui'",
        [],
    );
    assert!(matches!(blocked, Err(LoamError::InvalidQuery(_))));
    drop(reader_a);

    // 5. Leave Authority cleanly while preserving local Present Tables.
    auth.remove_node(node_a).expect("remove node a");
    db_a.authority().leave().expect("leave a");
    assert!(db_a.authority().authority_id().unwrap().is_none());
    assert_eq!(db_a.authority().last_pulled_seq().unwrap(), 0);
    assert!(db_a.authority().consensus_list(None).unwrap().is_empty());
    assert_eq!(db_a.get(&id_a).unwrap().unwrap().votes, 11);
    assert_eq!(db_a.get(&id_b).unwrap().unwrap().title, "Offline B");
}
