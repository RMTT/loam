use std::sync::Arc;

use loam::{
    AuthorityService, ConsensusAckRequest, ConsensusKvPutRequest, Fields, Hlc, LoamConfig, LoamDb,
    LoamError, ManualClock, NodeId, SnapshotUploadRequest, collection, decode_snapshot_block,
    encode_snapshot_block, params,
};
use tempfile::tempdir;

#[collection("tasks")]
#[derive(Debug, Clone, PartialEq)]
struct Task {
    title: String,
    votes: i64,
}

#[collection("local_drafts", replicated = false)]
#[derive(Debug, Clone, PartialEq)]
struct LocalDraft {
    note: String,
}

fn run_rbsr_sync(initiator: &mut LoamDb, responder: &mut LoamDb) {
    let (mut init_sess, first_msg) = initiator.sync().initiate().expect("init hello");
    let mut resp_sess = responder.sync().responder().expect("responder");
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

#[test]
fn snapshot_export_relay_pruning_local_compaction_and_cold_start_onboarding() {
    let dir = tempdir().expect("tempdir");
    let clock_a = Arc::new(ManualClock::new(1_000));
    let clock_b = Arc::new(ManualClock::new(1_000));
    let clock_c = Arc::new(ManualClock::new(1_000));
    let node_a = NodeId([0x11; 32]);
    let node_b = NodeId([0x22; 32]);
    let node_c = NodeId([0x33; 32]);

    let mut db_a = LoamDb::open_with_config(
        dir.path().join("a-snap.sqlite"),
        LoamConfig::new(node_a).with_clock(Arc::clone(&clock_a)),
    )
    .expect("open a");
    let mut db_b = LoamDb::open_with_config(
        dir.path().join("b-snap.sqlite"),
        LoamConfig::new(node_b).with_clock(Arc::clone(&clock_b)),
    )
    .expect("open b");
    let mut db_c = LoamDb::open_with_config(
        dir.path().join("c-snap.sqlite"),
        LoamConfig::new(node_c).with_clock(Arc::clone(&clock_c)),
    )
    .expect("open c");
    for db in [&mut db_a, &mut db_b, &mut db_c] {
        db.register::<Task>().expect("register Task");
    }

    let mut auth = AuthorityService::new("auth-cluster-snap", None, Arc::clone(&clock_a) as _);
    let status = auth.status();
    for db in [&mut db_a, &mut db_b, &mut db_c] {
        db.authority()
            .pin_authority_id(&status.authority_id)
            .expect("pin authority id");
    }

    let join_a = auth
        .join_node(node_a, &db_a.authority().prepare_join().unwrap())
        .expect("join a");
    db_a.authority().apply_join(&join_a).expect("apply join a");
    let join_b = auth
        .join_node(node_b, &db_b.authority().prepare_join().unwrap())
        .expect("join b");
    db_b.authority().apply_join(&join_b).expect("apply join b");

    // Put an app KV entry that cold-starting replica C must also receive via `_loam_authority`.
    auth.put_kv(
        "app/config/mode",
        &ConsensusKvPutRequest {
            expected_version: 0,
            value: "\"production\"".to_string(),
        },
    )
    .expect("put app kv");

    // 1. Seed pre-horizon history on A (at least 30 live tasks until MST spans multiple nodes,
    //    plus 1 deleted task) so MST compaction reclaims nodes and a dormant tombstone exists.
    let mut pre_count = 0usize;
    loop {
        assert!(
            pre_count < 300,
            "MST failed to split past 1 node after {pre_count} inserts"
        );
        clock_a.set_ms(1_000 + pre_count as u64);
        db_a.put(
            &Task::id(format!("t-{pre_count:02}")),
            &Task {
                title: format!("Task {pre_count}"),
                votes: i64::try_from(pre_count).unwrap(),
            },
        )
        .expect("put pre task");
        pre_count += 1;
        if pre_count >= 30 {
            let nodes: i64 = db_a
                .sql_query_one("SELECT COUNT(*) FROM _mst_nodes", [], |r| r.get(0))
                .unwrap()
                .unwrap();
            if nodes > 1 {
                break;
            }
        }
    }
    let pushed_a1 = pre_count + 2;
    let seq_post = (pushed_a1 + 1) as u64;
    let seq_sealed = (pushed_a1 + 2) as u64;
    clock_a.set_ms(1_350);
    db_a.put(
        &Task::id("t-del"),
        &Task {
            title: "WillDelete".to_string(),
            votes: 0,
        },
    )
    .expect("put t-del");
    clock_a.set_ms(1_400);
    db_a.delete(&Task::id("t-del")).expect("delete t-del");

    let push_a1 = db_a.authority().prepare_push().unwrap().expect("push a1");
    let push_a1_resp = auth.push_blocks(&push_a1).expect("push_blocks a1");
    assert_eq!(push_a1_resp.accepted_count, pushed_a1 as u64);

    // B pulls all pre-horizon blocks before writing its post-horizon task rooted in `t-del`.
    let pull_b1 = auth
        .pull_blocks(db_b.authority().last_pulled_seq().unwrap(), 512)
        .expect("pull b1");
    db_b.authority()
        .apply_relay_blocks(&pull_b1)
        .expect("apply pull b1");

    // 2. Out-of-order push: B pushes a POST-horizon task (hlc=1_600 -> seq_post), then A pushes
    //    a PRE-horizon task (hlc=1_450 -> seq_sealed) so `seq_post < sealed_seq`!
    clock_b.set_ms(1_600);
    db_b.put(
        &Task::id("t-post-early"),
        &Task {
            title: "PostEarlySeq".to_string(),
            votes: 77,
        },
    )
    .expect("put post early");
    let push_b = db_b.authority().prepare_push().unwrap().expect("push b");
    let push_b_resp = auth.push_blocks(&push_b).expect("push_blocks b");
    assert_eq!(push_b_resp.accepted_count, 1);
    assert_eq!(push_b_resp.latest_relay_seq, seq_post);

    clock_a.set_ms(1_450);
    db_a.put(
        &Task::id("t-pre-late"),
        &Task {
            title: "PreLateSeq".to_string(),
            votes: 88,
        },
    )
    .expect("put pre late");
    let push_a2 = db_a.authority().prepare_push().unwrap().expect("push a2");
    let push_a2_resp = auth.push_blocks(&push_a2).expect("push_blocks a2");
    assert_eq!(push_a2_resp.accepted_count, 1);
    assert_eq!(push_a2_resp.latest_relay_seq, seq_sealed);

    // Both replicas pull up to seq_sealed so sealed_seq = seq_sealed.
    let pull_a = auth
        .pull_blocks(db_a.authority().last_pulled_seq().unwrap(), 512)
        .expect("pull a");
    db_a.authority()
        .apply_relay_blocks(&pull_a)
        .expect("apply pull a");
    let pull_b2 = auth
        .pull_blocks(db_b.authority().last_pulled_seq().unwrap(), 512)
        .expect("pull b2");
    db_b.authority()
        .apply_relay_blocks(&pull_b2)
        .expect("apply pull b2");
    assert_eq!(db_a.authority().last_pulled_seq().unwrap(), seq_sealed);
    assert_eq!(db_b.authority().last_pulled_seq().unwrap(), seq_sealed);

    // 3. Advance two-stage Stability Horizon to 1_450 -> ack() reports `needs_snapshot_hlc`.
    let horizon_hlc = Hlc::new(1_450, 0);
    let _ = auth
        .ack(&ConsensusAckRequest {
            node_id: node_a,
            pushed_hlc: horizon_hlc,
            pulled_seq: seq_sealed,
        })
        .expect("ack a");
    let ack_b = auth
        .ack(&db_b.authority().prepare_ack().unwrap())
        .expect("ack b");
    assert_eq!(ack_b.horizon.horizon_hlc, horizon_hlc);
    assert_eq!(ack_b.horizon.sealed_seq, seq_sealed);
    assert_eq!(ack_b.needs_snapshot_hlc, Some(horizon_hlc));

    db_a.authority()
        .apply_horizon(ack_b.horizon)
        .expect("apply horizon a");

    // 4. Synced replica A exports canonical SnapshotBlock and uploads it, triggering snapshot-gated
    //    relay pruning (keeping seq_post `hlc=1_600` even though seq_post < sealed_seq).
    let snap_block = db_a.authority().export_snapshot().expect("export snapshot");
    assert_eq!(snap_block.horizon_hlc, horizon_hlc);
    let snap_bytes = encode_snapshot_block(&snap_block).expect("encode snapshot");
    let expected_sha = snap_block.sha256().expect("sha256");

    let uploaded_meta = auth
        .upload_snapshot(
            horizon_hlc,
            &SnapshotUploadRequest {
                snapshot: snap_bytes,
            },
        )
        .expect("upload snapshot");
    assert_eq!(uploaded_meta.horizon_hlc, horizon_hlc);
    assert_eq!(uploaded_meta.snapshot_sha256, expected_sha);
    assert_eq!(auth.status().max_pruned_seq, seq_sealed);

    let ack_after_upload = auth
        .ack(&ConsensusAckRequest {
            node_id: node_a,
            pushed_hlc: horizon_hlc,
            pulled_seq: seq_sealed,
        })
        .expect("ack after upload");
    assert_eq!(ack_after_upload.needs_snapshot_hlc, None);

    // 5. Active replica A performs zero-download local compaction.
    let mst_nodes_before: i64 = db_a
        .sql_query_one("SELECT COUNT(*) FROM _mst_nodes", [], |r| r.get(0))
        .unwrap()
        .unwrap();
    let compaction = db_a.authority().compact_to_horizon().expect("compact a");
    assert_eq!(compaction.horizon_hlc, horizon_hlc);
    assert_eq!(compaction.blocks_removed, pushed_a1 + 1);
    assert_eq!(compaction.dormant_rows_removed, 1);
    assert!(compaction.boundary_anchors_retained >= 1);

    let remaining_hist_a: i64 = db_a
        .sql_query_one("SELECT COUNT(*) FROM _loam_history_log", [], |r| r.get(0))
        .unwrap()
        .unwrap();
    assert_eq!(remaining_hist_a, 1);
    let dormant_a: i64 = db_a
        .sql_query_one("SELECT COUNT(*) FROM _loam_dormant_state", [], |r| r.get(0))
        .unwrap()
        .unwrap();
    assert_eq!(dormant_a, 0);
    let mst_nodes_after: i64 = db_a
        .sql_query_one("SELECT COUNT(*) FROM _mst_nodes", [], |r| r.get(0))
        .unwrap()
        .unwrap();
    assert!(mst_nodes_after < mst_nodes_before);

    // 6. Fresh replica C cold-starts from verified SnapshotBlock, pulls surviving relay deltas
    //    from `after_seq = 0`, syncs `_loam_authority`, joins Authority, and materializes
    //    post-horizon blocks rooted in Compacted Boundary Anchors immediately.
    let downloaded = auth.latest_snapshot().expect("latest snapshot");
    let decoded_snap = decode_snapshot_block(&downloaded.snapshot).expect("decode snapshot");
    assert_eq!(decoded_snap.sha256().unwrap(), downloaded.snapshot_sha256);
    db_c.authority()
        .cold_start_from_snapshot(&decoded_snap, downloaded.snapshot_sha256)
        .expect("cold start c");
    assert!(
        db_c.get(&Task::id("t-post-early")).unwrap().is_none(),
        "post-horizon mutation must not leak into SnapshotBlock"
    );

    let pull_c = auth.pull_blocks(0, 512).expect("pull c from 0");
    assert_eq!(pull_c.blocks.len(), 1);
    assert_eq!(pull_c.blocks[0].relay_seq, Some(seq_post));
    assert_eq!(pull_c.next_seq, seq_sealed);
    db_c.authority()
        .apply_relay_blocks(&pull_c)
        .expect("apply relay c");
    let status_c = db_c.reactor_status();
    assert_eq!(status_c.pending, 0);
    assert_eq!(status_c.ready, 0);
    assert_eq!(db_c.authority().last_pulled_seq().unwrap(), seq_sealed);
    assert_eq!(
        db_a.sync_root_hash().unwrap(),
        db_c.sync_root_hash().unwrap()
    );

    let kv_c = auth.list_kv(None, None);
    db_c.authority()
        .apply_records(&kv_c.records)
        .expect("apply records c");
    let join_c = auth
        .join_node(node_c, &db_c.authority().prepare_join().unwrap())
        .expect("join c");
    db_c.authority().apply_join(&join_c).expect("apply join c");

    // Live state, deleted state, boundary-anchored post-horizon doc, and app KV match on A and C.
    assert_eq!(
        db_c.get(&Task::id("t-post-early")).unwrap().unwrap().title,
        "PostEarlySeq"
    );
    assert_eq!(
        db_c.get(&Task::id("t-pre-late")).unwrap().unwrap().votes,
        88
    );
    assert_eq!(
        db_c.get(&Task::id("t-00")).unwrap().unwrap().title,
        "Task 0"
    );
    assert!(db_c.get(&Task::id("t-del")).unwrap().is_none());
    assert_eq!(
        db_c.authority()
            .consensus_get("app/config/mode")
            .unwrap()
            .unwrap()
            .value
            .as_deref(),
        Some("\"production\"")
    );
}

#[test]
fn stale_branch_quarantine_evicted_node_detection_and_forced_fast_forward_rejoin() {
    let dir = tempdir().expect("tempdir");
    let clock_a = Arc::new(ManualClock::new(1_000));
    let clock_b = Arc::new(ManualClock::new(1_000));
    let clock_c = Arc::new(ManualClock::new(1_000));
    let node_a = NodeId([0xA1; 32]);
    let node_b = NodeId([0xB2; 32]);
    let node_c = NodeId([0xC3; 32]);

    let mut db_a = LoamDb::open_with_config(
        dir.path().join("ff-a.sqlite"),
        LoamConfig::new(node_a).with_clock(Arc::clone(&clock_a)),
    )
    .expect("open a");
    let mut db_b = LoamDb::open_with_config(
        dir.path().join("ff-b.sqlite"),
        LoamConfig::new(node_b).with_clock(Arc::clone(&clock_b)),
    )
    .expect("open b");
    let mut db_c = LoamDb::open_with_config(
        dir.path().join("ff-c.sqlite"),
        LoamConfig::new(node_c).with_clock(Arc::clone(&clock_c)),
    )
    .expect("open c");
    for db in [&mut db_a, &mut db_b, &mut db_c] {
        db.register::<Task>().expect("register Task");
    }
    db_c.register::<LocalDraft>().expect("register LocalDraft");

    let mut auth = AuthorityService::new("auth-cluster-ff", None, Arc::clone(&clock_a) as _);
    let auth_id = auth.status().authority_id;
    for db in [&mut db_a, &mut db_b, &mut db_c] {
        db.authority().pin_authority_id(&auth_id).expect("pin");
    }

    for (node_id, db) in [
        (node_a, &mut db_a),
        (node_b, &mut db_b),
        (node_c, &mut db_c),
    ] {
        let resp = auth
            .join_node(node_id, &db.authority().prepare_join().unwrap())
            .expect("join");
        db.authority().apply_join(&resp).expect("apply join");
    }

    // 1. Sync initial pre-horizon task `t-0` across A, B, and C, then C goes offline.
    db_a.put(
        &Task::id("t-0"),
        &Task {
            title: "SharedBase".to_string(),
            votes: 1,
        },
    )
    .expect("put t-0");
    let base_push = db_a.authority().prepare_push().unwrap().unwrap();
    auth.push_blocks(&base_push).expect("push t-0");
    for db in [&mut db_a, &mut db_b, &mut db_c] {
        let pull = auth
            .pull_blocks(db.authority().last_pulled_seq().unwrap(), 64)
            .expect("pull base");
        db.authority()
            .apply_relay_blocks(&pull)
            .expect("apply base");
    }

    // Offline C produces local tentative replicated branch (`t-offline-c` at 1_200, plus chained
    // `t-offline-c-child` at 1_650) AND local-only `LocalDraft`.
    clock_c.set_ms(1_200);
    db_c.put(
        &Task::id("t-offline-c"),
        &Task {
            title: "OfflineIntent".to_string(),
            votes: 42,
        },
    )
    .expect("put offline c");
    clock_c.set_ms(1_650);
    db_c.put(
        &Task::id("t-offline-c-child"),
        &Task {
            title: "OfflineChild".to_string(),
            votes: 43,
        },
    )
    .expect("put offline c child");
    db_c.put(
        &LocalDraft::id("d-keep"),
        &LocalDraft {
            note: "MustSurviveFastForward".to_string(),
        },
    )
    .expect("put local draft");
    let offline_blocks_c = db_c
        .sync()
        .export_since(&db_a.sync().frontier())
        .expect("export offline c");
    assert_eq!(offline_blocks_c.len(), 2);

    // 2. Evict long-offline C on Authority; A & B advance horizon to 1_450, push a post-horizon
    //    delta `t-post-b` (1_600), export + upload SnapshotBlock (pruning <= 1_450), and A compacts.
    auth.remove_node(node_c).expect("evict c");
    clock_a.set_ms(1_450);
    db_a.put(
        &Task::id("t-pre-a"),
        &Task {
            title: "PreCompacted".to_string(),
            votes: 2,
        },
    )
    .expect("put pre a");
    auth.push_blocks(&db_a.authority().prepare_push().unwrap().unwrap())
        .expect("push pre a");
    let pull_a1 = auth
        .pull_blocks(db_a.authority().last_pulled_seq().unwrap(), 64)
        .unwrap();
    db_a.authority().apply_relay_blocks(&pull_a1).unwrap();
    let pull_b1 = auth
        .pull_blocks(db_b.authority().last_pulled_seq().unwrap(), 64)
        .unwrap();
    db_b.authority().apply_relay_blocks(&pull_b1).unwrap();

    auth.ack(&ConsensusAckRequest {
        node_id: node_a,
        pushed_hlc: Hlc::new(1_450, 0),
        pulled_seq: 2,
    })
    .expect("ack a");
    let ack_b = auth
        .ack(&db_b.authority().prepare_ack().unwrap())
        .expect("ack b");
    let horizon_1450 = Hlc::new(1_450, 0);
    assert_eq!(ack_b.horizon.horizon_hlc, horizon_1450);
    db_a.authority().apply_horizon(ack_b.horizon).unwrap();
    db_b.authority().apply_horizon(ack_b.horizon).unwrap();

    // Create post-horizon block on B (`t-post-b` at 1_600, rooted in pre-horizon frontier anchor)
    // and push it to the Authority before A exports and compacts.
    clock_b.set_ms(1_600);
    db_b.put(
        &Task::id("t-post-b"),
        &Task {
            title: "PostFromB".to_string(),
            votes: 10,
        },
    )
    .expect("put post b");
    auth.push_blocks(&db_b.authority().prepare_push().unwrap().unwrap())
        .expect("push post b");

    let snap_1450 = db_a.authority().export_snapshot().expect("export 1450");
    let snap_bytes = encode_snapshot_block(&snap_1450).expect("encode 1450");
    let snap_meta = auth
        .upload_snapshot(
            horizon_1450,
            &SnapshotUploadRequest {
                snapshot: snap_bytes,
            },
        )
        .expect("upload 1450");
    db_a.authority().compact_to_horizon().expect("compact a");

    // 3. Compacted A receives evicted C's stale branch alongside B's valid anchored post-horizon
    //    block: stale branch quarantines cleanly without entering PendingPool while `t-post-b`
    //    materializes immediately.
    let pull_a2 = auth
        .pull_blocks(db_a.authority().last_pulled_seq().unwrap(), 64)
        .unwrap();
    assert_eq!(pull_a2.blocks.len(), 1);
    let valid_b_block = pull_a2.blocks[0].decode_event_block().unwrap();
    let mut mixed_p2p = offline_blocks_c.clone();
    mixed_p2p.push(valid_b_block);
    let ingest_rep = db_a
        .sync()
        .load_blocks(mixed_p2p)
        .expect("load mixed p2p on compacted a");
    assert_eq!(ingest_rep.applied, 1);
    assert_eq!(ingest_rep.pending, 0);
    assert_eq!(db_a.reactor_status().pending, 0);
    assert_eq!(
        db_a.get(&Task::id("t-post-b")).unwrap().unwrap().title,
        "PostFromB"
    );
    assert!(db_a.get(&Task::id("t-offline-c")).unwrap().is_none());
    assert!(db_a.get(&Task::id("t-offline-c-child")).unwrap().is_none());
    assert_eq!(
        db_a.authority().rejected_blocks().unwrap(),
        offline_blocks_c
    );

    // Sync `authority_last_pulled_seq` on A as well.
    db_a.authority().apply_relay_blocks(&pull_a2).unwrap();

    // 4. Evicted C gets `409 node_evicted` on relay push & consensus ack, downloads latest
    //    SnapshotBlock, verifies sha256, runs `fast_forward_to_snapshot`, inspects evicted blocks,
    //    preserves `LocalDraft`, pulls surviving deltas from `after_seq = 0`, replays user intent at
    //    a fresh HLC (> 1_450), re-joins, and converges with A and B.
    let push_err = auth
        .push_blocks(&db_c.authority().prepare_push().unwrap().unwrap())
        .expect_err("evicted push must fail");
    assert_eq!(push_err.http_status(), 409);
    assert_eq!(push_err.error.code, "node_evicted");

    let ack_err = auth
        .ack(&db_c.authority().prepare_ack().unwrap())
        .expect_err("evicted ack must fail");
    assert_eq!(ack_err.http_status(), 409);
    assert_eq!(ack_err.error.code, "node_evicted");

    let dl = auth.latest_snapshot().expect("dl snapshot");
    assert_eq!(dl.snapshot_sha256, snap_meta.snapshot_sha256);
    let dl_snap = decode_snapshot_block(&dl.snapshot).expect("decode snapshot");
    let ff = db_c
        .authority()
        .fast_forward_to_snapshot(&dl_snap, dl.snapshot_sha256)
        .expect("fast forward c");
    assert_eq!(ff.horizon_hlc, horizon_1450);
    assert_eq!(ff.evicted_blocks.len(), 2);
    assert_eq!(
        db_c.authority().rejected_blocks().unwrap(),
        ff.evicted_blocks
    );
    assert_eq!(db_c.authority().last_pulled_seq().unwrap(), 0);
    assert_eq!(
        db_c.get(&LocalDraft::id("d-keep")).unwrap().unwrap().note,
        "MustSurviveFastForward"
    );

    let pull_c = auth.pull_blocks(0, 64).expect("pull surviving after ff");
    db_c.authority()
        .apply_relay_blocks(&pull_c)
        .expect("apply pull c");
    let kv_c = auth.list_kv(None, None);
    db_c.authority()
        .apply_records(&kv_c.records)
        .expect("apply kv c");

    // Replay evicted intent (`t-offline-c`) at a fresh HLC above `horizon_1450`, then re-join and
    // push so all active replicas converge cleanly.
    clock_c.set_ms(1_700);
    db_c.put(
        &Task::id("t-offline-c"),
        &Task {
            title: "ReplayedOfflineC".to_string(),
            votes: 99,
        },
    )
    .expect("replay offline intent");
    let rejoin_c = auth
        .join_node(node_c, &db_c.authority().prepare_join().unwrap())
        .expect("rejoin c");
    db_c.authority()
        .apply_join(&rejoin_c)
        .expect("apply rejoin c");
    auth.push_blocks(&db_c.authority().prepare_push().unwrap().unwrap())
        .expect("push replayed c");

    for db in [&mut db_a, &mut db_b, &mut db_c] {
        let pull = auth
            .pull_blocks(db.authority().last_pulled_seq().unwrap(), 64)
            .expect("final pull");
        db.authority()
            .apply_relay_blocks(&pull)
            .expect("apply final pull");
    }

    assert_eq!(
        db_a.get(&Task::id("t-offline-c")).unwrap().unwrap().title,
        "ReplayedOfflineC"
    );
    assert_eq!(
        db_c.get(&Task::id("t-post-b")).unwrap().unwrap().title,
        "PostFromB"
    );
    assert_eq!(
        db_c.get(&LocalDraft::id("d-keep")).unwrap().unwrap().note,
        "MustSurviveFastForward"
    );
    assert_eq!(
        db_a.sync_root_hash().unwrap(),
        db_c.sync_root_hash().unwrap()
    );
    assert_eq!(
        db_a.get(&Task::id("t-pre-a")).unwrap().unwrap(),
        db_b.get(&Task::id("t-pre-a")).unwrap().unwrap()
    );
}
