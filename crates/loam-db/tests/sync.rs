use std::collections::BTreeMap;
use std::sync::Arc;

use loam_core::{
    Cid, CoreError, DocOp, EventBlock, FieldType, Fields, Hlc, Id, ManualClock, NodeId, Value,
};
use loam_db::{CollectionSchema, FieldDef, IngestReport, LoamConfig, LoamDb, LoamError};
use tempfile::tempdir;

fn task_schema() -> CollectionSchema {
    CollectionSchema::new("tasks")
        .field(FieldDef::new("title", FieldType::Text, false))
        .field(FieldDef::new("done", FieldType::Bool, false))
        .field(FieldDef::new("notes", FieldType::Text, true))
}

fn open_mem(node: u8, ms: u64) -> (LoamDb, Arc<ManualClock>) {
    let clock = Arc::new(ManualClock::new(ms));
    let mut db = LoamDb::open_in_memory_with_config(
        LoamConfig::new(NodeId([node; 32])).with_clock(Arc::clone(&clock)),
    )
    .expect("open mem");
    db.register_collection(&task_schema()).expect("tasks");
    (db, clock)
}

#[test]
fn sync_frontier_and_export_since_follow_causal_dag_and_order() {
    let (mut a, clock_a) = open_mem(1, 1_000);
    assert!(a.sync().frontier().is_empty());
    assert!(a.sync().export_since(&[]).unwrap().is_empty());

    let id = Id::raw("tasks", "t1");
    a.put(&id, &Fields::new().set("title", "v1").set("done", false))
        .unwrap();
    let f1 = a.sync().frontier();
    assert_eq!(f1.len(), 1);

    clock_a.set_ms(2_000);
    a.patch(&id, Fields::new().set("done", true)).unwrap();
    let f2 = a.sync().frontier();
    assert_eq!(f2.len(), 1);
    assert_ne!(f1, f2);

    // Export from empty frontier returns both blocks in ascending (hlc_ts, cid) order.
    let all = a.sync().export_since(&[]).unwrap();
    assert_eq!(all.len(), 2);
    assert!(all[0].hlc_ts < all[1].hlc_ts);
    assert_eq!(all[0].cid, f1[0]);
    assert_eq!(all[1].cid, f2[0]);

    // Export since f1 excludes b1 and returns only b2.
    let delta = a.sync().export_since(&f1).unwrap();
    assert_eq!(delta, vec![all[1].clone()]);

    // Export since f2 (already converged) returns empty.
    assert!(a.sync().export_since(&f2).unwrap().is_empty());

    // Unknown remote CIDs do not fail and still export missing local blocks.
    let missing_since_unknown = a.sync().export_since(&[Cid([0x99; 32])]).unwrap();
    assert_eq!(missing_since_unknown, all);

    // Concurrent branch with LOWER HLC than remote frontier must still be exported (DAG ancestry,
    // not HLC cutoff).
    let (mut b, _) = open_mem(2, 500);
    b.put(
        &Id::raw("tasks", "b1"),
        &Fields::new()
            .set("title", "early-concurrent")
            .set("done", false),
    )
    .unwrap();
    let b_blocks = b.sync().export_since(&[]).unwrap();
    assert!(b_blocks[0].hlc_ts < all[1].hlc_ts);

    a.sync().load_blocks(b_blocks.clone()).unwrap();
    // Converged frontier on A now has two tips: [f2[0], b_blocks[0].cid] (sorted).
    let mut expected_frontier = vec![f2[0], b_blocks[0].cid];
    expected_frontier.sort();
    assert_eq!(a.sync().frontier(), expected_frontier);

    // Peer holding only f2 still receives the lower-HLC concurrent block b_blocks[0].
    let for_f2_peer = a.sync().export_since(&f2).unwrap();
    assert_eq!(for_f2_peer, b_blocks);
}

#[test]
fn sync_export_cids_deduplicates_skips_unknown_and_sorts_topologically() {
    let (mut a, clock_a) = open_mem(1, 1_000);
    let id = Id::raw("tasks", "t1");
    a.put(&id, &Fields::new().set("title", "1").set("done", false))
        .unwrap();
    clock_a.set_ms(2_000);
    a.patch(&id, Fields::new().set("title", "2")).unwrap();
    clock_a.set_ms(3_000);
    a.patch(&id, Fields::new().set("done", true)).unwrap();

    let all = a.sync().export_since(&[]).unwrap();
    assert_eq!(all.len(), 3);

    assert!(a.sync().export_cids(&[]).unwrap().is_empty());

    let requested = [all[2].cid, Cid([0x77; 32]), all[0].cid, all[2].cid];
    let exported = a.sync().export_cids(&requested).unwrap();
    assert_eq!(exported, vec![all[0].clone(), all[2].clone()]);
}

#[test]
fn sync_load_blocks_materializes_dedups_parks_out_of_order_and_validates() {
    let dir = tempdir().expect("tempdir");
    let path_b = dir.path().join("b.db");

    let (mut a, clock_a) = open_mem(1, 1_000);
    let id = Id::raw("tasks", "t1");
    a.put(&id, &Fields::new().set("title", "init").set("done", false))
        .unwrap();
    clock_a.set_ms(2_000);
    a.patch(&id, Fields::new().set("done", true)).unwrap();
    let chain = a.sync().export_since(&[]).unwrap();

    // Unrelated ready block from peer C.
    let (mut c, _) = open_mem(3, 1_500);
    c.put(
        &Id::raw("tasks", "t2"),
        &Fields::new().set("title", "other").set("done", false),
    )
    .unwrap();
    let other_blocks = c.sync().export_since(&[]).unwrap();

    // Passing [child, parent] together in one call cascades and applies both immediately.
    let (mut mem_peer, _) = open_mem(4, 500);
    assert_eq!(
        mem_peer.sync().load_blocks(Vec::new()).unwrap(),
        IngestReport::default()
    );
    let combined = mem_peer
        .sync()
        .load_blocks([chain[1].clone(), chain[0].clone(), chain[1].clone()])
        .unwrap();
    assert_eq!(
        combined,
        IngestReport {
            applied: 2,
            pending: 0,
            duplicates: 1,
        }
    );
    assert_eq!(
        mem_peer.get(&id).unwrap().unwrap().get("done"),
        Some(&Value::Bool(true))
    );

    // Split delivery across calls and reopen: child parks first, unrelated ready block applies
    // without counting the earlier parked block as pending for the second batch, then parent
    // cascades both.
    let mut b = LoamDb::open(&path_b, NodeId([2u8; 32])).unwrap();
    b.register_collection(&task_schema()).unwrap();

    let mut bad_cid = chain[0].clone();
    bad_cid.cid = Cid([0xEE; 32]);
    assert!(matches!(
        b.sync().load_blocks([bad_cid]),
        Err(LoamError::Core(CoreError::CidMismatch))
    ));

    let bad_clock = EventBlock::new(
        vec![chain[0].cid],
        BTreeMap::from([(id.clone(), DocOp::DeleteDoc)]),
        chain[0].hlc_ts,
        NodeId([1u8; 32]),
    )
    .unwrap();
    assert!(matches!(
        b.sync().load_blocks([chain[0].clone(), bad_clock]),
        Err(LoamError::CausalViolation(_))
    ));

    let rep1 = b
        .sync()
        .load_blocks([chain[1].clone(), chain[1].clone()])
        .unwrap();
    assert_eq!(
        rep1,
        IngestReport {
            applied: 0,
            pending: 1,
            duplicates: 1,
        }
    );

    let rep2 = b.sync().load_blocks(other_blocks).unwrap();
    assert_eq!(
        rep2,
        IngestReport {
            applied: 1,
            pending: 0,
            duplicates: 0,
        }
    );
    drop(b);

    let mut b_reopened = LoamDb::open(&path_b, NodeId([2u8; 32])).unwrap();
    b_reopened.register_collection(&task_schema()).unwrap();
    let rep3 = b_reopened.sync().load_blocks([chain[0].clone()]).unwrap();
    assert_eq!(
        rep3,
        IngestReport {
            applied: 2,
            pending: 0,
            duplicates: 0,
        }
    );
    assert_eq!(
        b_reopened.get(&id).unwrap().unwrap().get("done"),
        Some(&Value::Bool(true))
    );

    // Duplicate reload reports duplicates only; also verify load_blocks stays atomic even when a
    // background reactor worker is active.
    let mut b_worker = LoamDb::open(&path_b, NodeId([2u8; 32])).unwrap();
    b_worker.register_collection(&task_schema()).unwrap();
    b_worker.start_reactor_worker().unwrap();
    let rep4 = b_worker.sync().load_blocks(chain).unwrap();
    assert_eq!(
        rep4,
        IngestReport {
            applied: 0,
            pending: 0,
            duplicates: 2,
        }
    );
    let (mut d, _) = open_mem(5, 1_000);
    d.put(
        &Id::raw("tasks", "w1"),
        &Fields::new().set("title", "worker-test").set("done", false),
    )
    .unwrap();
    let worker_rep = b_worker
        .sync()
        .load_blocks(d.sync().export_since(&[]).unwrap())
        .unwrap();
    assert_eq!(
        worker_rep,
        IngestReport {
            applied: 1,
            pending: 0,
            duplicates: 0,
        }
    );
    b_worker.stop_reactor_worker().unwrap();
}

fn drive_sync(
    initiator_db: &mut LoamDb,
    responder_db: &mut LoamDb,
    config: loam_db::SyncConfig,
) -> (loam_db::SyncStats, loam_db::SyncStats) {
    let (mut init_sess, first_msg) = initiator_db
        .sync()
        .initiate_with_config(config)
        .expect("initiate");
    let mut resp_sess = responder_db.sync().responder_with_config(config);

    let mut last_to_resp: Option<(Hlc, Cid)> = None;
    let mut last_to_init: Option<(Hlc, Cid)> = None;
    let check_ascending = |msg: &loam_core::SyncMessage, last: &mut Option<(Hlc, Cid)>| {
        if let loam_core::SyncMessage::Step { blocks, .. } = msg {
            for b in blocks {
                let cur = (b.hlc_ts, b.cid);
                if let Some(prev) = *last {
                    assert!(
                        prev < cur,
                        "received EventBlock out of ascending (hlc_ts, cid) order: prev={prev:?}, cur={cur:?}"
                    );
                }
                *last = Some(cur);
            }
        }
    };

    let mut to_resp = Some(first_msg);
    while let Some(msg) = to_resp {
        check_ascending(&msg, &mut last_to_resp);
        let reply = responder_db
            .sync()
            .step(&mut resp_sess, msg)
            .expect("responder step");
        to_resp = match reply {
            Some(msg) => {
                check_ascending(&msg, &mut last_to_init);
                initiator_db
                    .sync()
                    .step(&mut init_sess, msg)
                    .expect("initiator step")
            }
            None => None,
        };
    }

    assert!(init_sess.is_complete(), "initiator session must complete");
    assert!(resp_sess.is_complete(), "responder session must complete");
    (init_sess.stats(), resp_sess.stats())
}

#[test]
fn rbsr_sync_idle_converges_in_one_round_trip() {
    // Empty-empty 1-RTT check.
    let (mut a, _) = open_mem(1, 1_000);
    let (mut b, _) = open_mem(2, 1_000);
    let (stats_a, stats_b) = drive_sync(
        &mut a,
        &mut b,
        loam_db::SyncConfig::default().with_chunk_size(32),
    );
    assert_eq!(stats_a.rounds, 1);
    assert_eq!(stats_b.rounds, 1);
    assert_eq!(stats_a.blocks_sent, 0);
    assert_eq!(stats_b.blocks_sent, 0);

    // Populated-populated 1-RTT check.
    for i in 0..40 {
        a.put(
            &Id::raw("tasks", format!("t-{i}")),
            &Fields::new()
                .set("title", format!("Task {i}"))
                .set("done", false),
        )
        .unwrap();
    }
    let seed = a.sync().export_since(&[]).unwrap();
    b.sync().load_blocks(seed).unwrap();

    let (stats_a, stats_b) = drive_sync(
        &mut a,
        &mut b,
        loam_db::SyncConfig::default().with_chunk_size(32),
    );
    assert_eq!(stats_a.rounds, 1);
    assert_eq!(stats_b.rounds, 1);
    assert_eq!(stats_a.blocks_sent, 0);
    assert_eq!(stats_b.blocks_sent, 0);
}

#[test]
fn rbsr_sync_small_divergence_converges_within_two_round_trips() {
    let (mut a, clock_a) = open_mem(1, 1_000);
    let (mut b, clock_b) = open_mem(2, 1_000);

    // Seed shared baseline so the MST has Level-1+ interior structure.
    a.tx(|tx| {
        for i in 0..80 {
            tx.put(
                &Id::raw("tasks", format!("shared-{i:03}")),
                &Fields::new()
                    .set("title", format!("Shared {i}"))
                    .set("done", false),
            )?;
        }
        Ok(())
    })
    .unwrap();
    b.sync()
        .load_blocks(a.sync().export_since(&[]).unwrap())
        .unwrap();

    // Small symmetric divergence (< 30 total blocks, well under 30 per Level-1 subtree).
    clock_a.set_ms(2_000);
    clock_b.set_ms(2_000);
    for i in 0..4 {
        clock_a.advance_ms(10);
        a.put(
            &Id::raw("tasks", format!("only-a-{i}")),
            &Fields::new()
                .set("title", format!("A {i}"))
                .set("done", true),
        )
        .unwrap();
        clock_b.advance_ms(10);
        b.put(
            &Id::raw("tasks", format!("only-b-{i}")),
            &Fields::new()
                .set("title", format!("B {i}"))
                .set("done", false),
        )
        .unwrap();
    }

    let (stats_a, stats_b) = drive_sync(
        &mut a,
        &mut b,
        loam_db::SyncConfig::default().with_chunk_size(32),
    );
    assert!(
        stats_a.rounds <= 2 && stats_b.rounds <= 2,
        "expected <= 2 RTTs, got a={} b={}",
        stats_a.rounds,
        stats_b.rounds
    );
    assert_eq!(a.sync().frontier(), b.sync().frontier());
    assert_eq!(a.sync_root_hash().unwrap(), b.sync_root_hash().unwrap());
    assert_eq!(a.query_raw("tasks").count().unwrap(), 88);
    assert_eq!(b.query_raw("tasks").count().unwrap(), 88);
}

#[test]
fn rbsr_sync_large_divergence_recurses_and_converges_both_directions() {
    let (mut a, clock_a) = open_mem(1, 1_000);
    let (mut b, clock_b) = open_mem(2, 1_000);

    // Shared 100-block base.
    for i in 0..100 {
        clock_a.advance_ms(5);
        a.put(
            &Id::raw("tasks", format!("base-{i:03}")),
            &Fields::new()
                .set("title", format!("Base {i}"))
                .set("done", false),
        )
        .unwrap();
    }
    b.sync()
        .load_blocks(a.sync().export_since(&[]).unwrap())
        .unwrap();

    // Diverge by 220 blocks on A and 180 blocks on B (> 30 per subtree -> forces recursive Split).
    clock_a.set_ms(10_000);
    clock_b.set_ms(10_000);
    for i in 0..220 {
        clock_a.advance_ms(5);
        a.put(
            &Id::raw("tasks", format!("a-{i:03}")),
            &Fields::new()
                .set("title", format!("A {i}"))
                .set("done", i % 2 == 0),
        )
        .unwrap();
    }
    for i in 0..180 {
        clock_b.advance_ms(5);
        b.put(
            &Id::raw("tasks", format!("b-{i:03}")),
            &Fields::new()
                .set("title", format!("B {i}"))
                .set("done", i % 3 == 0),
        )
        .unwrap();
    }
    // Also concurrently edit a shared doc on both sides.
    clock_a.set_ms(50_000);
    clock_b.set_ms(50_000);
    a.patch(
        &Id::raw("tasks", "base-000"),
        Fields::new().set("title", "From A"),
    )
    .unwrap();
    b.patch(
        &Id::raw("tasks", "base-000"),
        Fields::new().set("title", "From B"),
    )
    .unwrap();

    let (stats_a, stats_b) = drive_sync(
        &mut a,
        &mut b,
        loam_db::SyncConfig::default().with_chunk_size(32),
    );
    assert_eq!(stats_a.blocks_applied, 181);
    assert_eq!(stats_b.blocks_applied, 221);
    assert_eq!(a.sync().frontier(), b.sync().frontier());
    assert_eq!(a.sync_root_hash().unwrap(), b.sync_root_hash().unwrap());
    assert_eq!(a.query_raw("tasks").count().unwrap(), 500);
    assert_eq!(b.query_raw("tasks").count().unwrap(), 500);

    // Also verify external Hello omitting root_split still converges cleanly.
    let (mut c, _) = open_mem(3, 1_000);
    c.put(
        &Id::raw("tasks", "ext"),
        &Fields::new().set("title", "Ext").set("done", false),
    )
    .unwrap();
    let (mut init_sess, hello) = c.sync().initiate().unwrap();
    let loam_core::SyncMessage::Hello { root, .. } = hello else {
        panic!("expected Hello");
    };
    let no_prefetch_hello = loam_core::SyncMessage::Hello {
        root,
        root_split: None,
    };
    let mut resp_sess = a.sync().responder();
    let mut to_resp = Some(no_prefetch_hello);
    while let Some(msg) = to_resp {
        let reply = a.sync().step(&mut resp_sess, msg).unwrap();
        to_resp = match reply {
            Some(m) => c.sync().step(&mut init_sess, m).unwrap(),
            None => None,
        };
    }
    assert_eq!(c.sync_root_hash().unwrap(), a.sync_root_hash().unwrap());
    assert_eq!(c.query_raw("tasks").count().unwrap(), 501);
    assert_eq!(
        a.get(&Id::raw("tasks", "base-000"))
            .unwrap()
            .unwrap()
            .get("title"),
        Some(&Value::from("From B"))
    );
    assert_eq!(
        b.get(&Id::raw("tasks", "base-000"))
            .unwrap()
            .unwrap()
            .get("title"),
        Some(&Value::from("From B"))
    );
}

#[test]
fn rbsr_sync_streams_chunks_in_topological_order_with_incremental_materialization() {
    let (mut a, clock_a) = open_mem(1, 1_000);
    let (mut b, _) = open_mem(2, 1_000);

    // 45 causal blocks on A updating a single chain + creating 45 documents sequentially.
    let mut prev_id = Id::raw("tasks", "doc-00");
    a.put(
        &prev_id,
        &Fields::new().set("title", "step-0").set("done", false),
    )
    .unwrap();
    for i in 1..45 {
        clock_a.advance_ms(10);
        let next_id = Id::raw("tasks", format!("doc-{i:02}"));
        a.tx(|tx| {
            tx.patch(&prev_id, Fields::new().set("done", true))?;
            tx.put(
                &next_id,
                &Fields::new()
                    .set("title", format!("step-{i}"))
                    .set("done", false),
            )?;
            Ok(())
        })
        .unwrap();
        prev_id = next_id;
    }

    let cfg = loam_db::SyncConfig::default().with_chunk_size(10);
    let (mut sess_a, first_msg) = a.sync().initiate_with_config(cfg).unwrap();
    let mut sess_b = b.sync().responder_with_config(cfg);

    let mut chunk_deliveries = 0usize;
    let mut observed_intermediate_materialization = false;
    let mut to_b = Some(first_msg);

    while let Some(msg) = to_b {
        let prev_applied = sess_b.stats().blocks_applied;
        let reply_for_a = b.sync().step(&mut sess_b, msg).unwrap();
        let cur_applied = sess_b.stats().blocks_applied;
        if cur_applied > prev_applied {
            chunk_deliveries += 1;
            // Every chunk must materialize incrementally in topological order with zero pending blocks.
            assert_eq!(sess_b.stats().blocks_pending, 0);
            assert_eq!(b.reactor_status().pending, 0);
            let count = b.query_raw("tasks").count().unwrap();
            if count > 0 && count < 45 {
                observed_intermediate_materialization = true;
            }
        }
        to_b = match reply_for_a {
            Some(msg) => a.sync().step(&mut sess_a, msg).unwrap(),
            None => None,
        };
    }

    assert!(
        chunk_deliveries >= 5,
        "expected >= 5 chunks at chunk_size=10 for 45 blocks, got {chunk_deliveries}"
    );
    assert!(
        observed_intermediate_materialization,
        "earlier chunks must materialize in Present Tables before trailing chunks arrive"
    );
    assert_eq!(a.sync_root_hash().unwrap(), b.sync_root_hash().unwrap());
    assert_eq!(b.query_raw("tasks").count().unwrap(), 45);
}

#[test]
fn sync_session_enforces_phase_transitions_and_resource_caps() {
    use loam_core::SyncMessage;

    let (mut a, _) = open_mem(1, 1_000);
    let (mut b, _) = open_mem(2, 1_000);
    a.put(
        &Id::raw("tasks", "t1"),
        &Fields::new().set("title", "hello").set("done", false),
    )
    .unwrap();

    // 1. Responder rejects Step or Done before Hello.
    let mut resp_early = b.sync().responder();
    assert!(matches!(
        b.sync().step(
            &mut resp_early,
            SyncMessage::Step {
                reconcile: vec![],
                want_keys: vec![],
                blocks: vec![],
                has_more_blocks: false,
            }
        ),
        Err(LoamError::InvalidQuery(_))
    ));
    assert!(matches!(
        b.sync().step(&mut resp_early, SyncMessage::Done),
        Err(LoamError::InvalidQuery(_))
    ));

    // 2. Responder rejects duplicate Hello, and completed session rejects further messages.
    let (mut init_idle, hello_idle) = b.sync().initiate().unwrap();
    let mut resp_idle = a.sync().responder();
    let mut resp_active = b.sync().responder();
    let (_, hello_a) = a.sync().initiate().unwrap();
    let _ = b.sync().step(&mut resp_active, hello_a.clone()).unwrap();
    assert!(matches!(
        b.sync().step(&mut resp_active, hello_a),
        Err(LoamError::InvalidQuery(_))
    ));
    let done = a.sync().step(&mut resp_idle, hello_idle).unwrap().unwrap();
    assert!(init_idle.is_complete() || b.sync().step(&mut init_idle, done).unwrap().is_none());
    assert!(matches!(
        b.sync().step(&mut init_idle, SyncMessage::Done),
        Err(LoamError::InvalidQuery(_))
    ));

    // 3. max_empty_more_steps cap rejects infinite empty `has_more_blocks = true` loops.
    let cfg_loop = loam_db::SyncConfig::default().with_max_empty_more_steps(2);
    let (mut sess_loop, _) = b.sync().initiate_with_config(cfg_loop).unwrap();
    let empty_more = SyncMessage::Step {
        reconcile: vec![],
        want_keys: vec![],
        blocks: vec![],
        has_more_blocks: true,
    };
    assert!(b.sync().step(&mut sess_loop, empty_more.clone()).is_ok());
    assert!(b.sync().step(&mut sess_loop, empty_more.clone()).is_ok());
    assert!(matches!(
        b.sync().step(&mut sess_loop, empty_more),
        Err(LoamError::InvalidQuery(_))
    ));

    // 4. max_rounds cap aborts overlong sessions.
    let cfg_rounds = loam_db::SyncConfig::default().with_max_rounds(1);
    let (mut sess_r, _) = b.sync().initiate_with_config(cfg_rounds).unwrap();
    let step_ok = SyncMessage::Step {
        reconcile: vec![],
        want_keys: vec![],
        blocks: vec![],
        has_more_blocks: true,
    };
    let _ = b.sync().step(&mut sess_r, step_ok).unwrap();
    assert!(matches!(
        b.sync().step(&mut sess_r, SyncMessage::Done),
        Err(LoamError::InvalidQuery(_))
    ));
}
