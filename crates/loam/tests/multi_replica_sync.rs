use std::sync::Arc;
use std::time::{Duration, Instant};

use loam::{
    DEFAULT_REACTOR_BATCH_BLOCKS, EventBlock, Fields, Id, IngestReport, LoamConfig, LoamDb,
    LoamMap, ManualClock, NodeId, SyncConfig, SyncStats, collection, decode_event_blocks,
    decode_frontier, decode_sync_message, encode_event_blocks, encode_frontier,
    encode_sync_message,
};
use tempfile::tempdir;

#[collection("tasks")]
#[derive(Debug, Clone, PartialEq)]
struct Task {
    title: String,
    done: bool,
    notes: Option<String>,
}

#[collection("profiles")]
#[derive(Debug, Clone, PartialEq)]
struct Profile {
    name: String,
    prefs: LoamMap<String, LoamMap<String, String>>,
}

fn open_replica(path: &std::path::Path, node: u8, start_ms: u64) -> (LoamDb, Arc<ManualClock>) {
    let clock = Arc::new(ManualClock::new(start_ms));
    let mut db = LoamDb::open_with_config(
        path,
        LoamConfig::new(NodeId([node; 32])).with_clock(Arc::clone(&clock)),
    )
    .expect("open replica");
    db.register::<Task>().expect("Task");
    db.register::<Profile>().expect("Profile");
    (db, clock)
}

fn wait_until(timeout: Duration, mut pred: impl FnMut() -> bool) -> bool {
    let start = Instant::now();
    while start.elapsed() < timeout {
        if pred() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    pred()
}

#[test]
fn two_replicas_concurrent_edits_loam_map_and_mst_convergence() {
    let dir = tempdir().expect("tempdir");
    let (mut a, clock_a) = open_replica(&dir.path().join("a.db"), 1, 1_000);
    let (mut b, clock_b) = open_replica(&dir.path().join("b.db"), 9, 1_000);

    let task_id = Task::id("t1");
    let prof_id = Profile::id("p1");

    // Seed shared baseline on A and sync to B.
    let mut base_prefs: LoamMap<String, LoamMap<String, String>> = LoamMap::new();
    base_prefs
        .entry("ui".into())
        .or_default()
        .insert("theme".into(), "light".into());
    a.tx(|tx| {
        tx.put(
            &task_id,
            &Task {
                title: "Initial".into(),
                done: false,
                notes: None,
            },
        )?;
        tx.put(
            &prof_id,
            &Profile {
                name: "Ada".into(),
                prefs: base_prefs,
            },
        )?;
        Ok(())
    })
    .expect("seed A");

    b.sync()
        .load_blocks(a.sync().export_since(&[]).unwrap())
        .unwrap();

    // Concurrent edits at the EXACT SAME HLC (2_000):
    // - Same column `title`: higher NodeId (B = [9;32] > A = [1;32]) wins.
    // - Disjoint columns `done` (A) vs `notes` (B): both survive.
    // - Disjoint nested LoamMap keys under `prefs["ui"]`: both survive.
    clock_a.set_ms(2_000);
    clock_b.set_ms(2_000);
    a.tx(|tx| {
        tx.patch(
            &task_id,
            Fields::new().set("title", "From A").set("done", true),
        )?;
        tx.update(&prof_id, |p| {
            p.prefs
                .entry("ui".into())
                .or_default()
                .insert("font".into(), "mono".into());
        })?;
        Ok(())
    })
    .expect("edit A");

    b.tx(|tx| {
        tx.patch(
            &task_id,
            Fields::new().set("title", "From B").set("notes", "B note"),
        )?;
        tx.update(&prof_id, |p| {
            p.prefs
                .entry("ui".into())
                .or_default()
                .insert("density".into(), "compact".into());
        })?;
        Ok(())
    })
    .expect("edit B");

    // Concurrent delete on A (t=3_000) vs newer partial edit on B (t=4_000) -> revives with NOT NULL columns intact.
    clock_a.set_ms(3_000);
    a.delete(&task_id).expect("delete A");
    clock_b.set_ms(4_000);
    b.patch(&task_id, Fields::new().set("notes", "Revived by B"))
        .expect("revive B");

    // Exchange blocks in reverse order to exercise causal buffering.
    let mut a_blocks = a.sync().export_since(&[]).unwrap();
    let mut b_blocks = b.sync().export_since(&[]).unwrap();
    a_blocks.reverse();
    b_blocks.reverse();

    a.sync().load_blocks(b_blocks).unwrap();
    b.sync().load_blocks(a_blocks).unwrap();

    // Exact convergence across Documents, nested LoamMap, metadata, and MST sync_root_hash.
    let task_a = a.get(&task_id).unwrap().expect("task A");
    let task_b = b.get(&task_id).unwrap().expect("task B");
    assert_eq!(task_a, task_b);
    assert_eq!(task_a.title, "From B");
    assert!(task_a.done);
    assert_eq!(task_a.notes.as_deref(), Some("Revived by B"));

    let prof_a = a.get(&prof_id).unwrap().expect("prof A");
    let prof_b = b.get(&prof_id).unwrap().expect("prof B");
    assert_eq!(prof_a, prof_b);
    assert_eq!(
        prof_a.prefs["ui"].get("theme").map(String::as_str),
        Some("light")
    );
    assert_eq!(
        prof_a.prefs["ui"].get("font").map(String::as_str),
        Some("mono")
    );
    assert_eq!(
        prof_a.prefs["ui"].get("density").map(String::as_str),
        Some("compact")
    );

    assert_eq!(a.meta(&task_id).unwrap(), b.meta(&task_id).unwrap());
    assert_eq!(a.sync_root_hash().unwrap(), b.sync_root_hash().unwrap());
}

#[test]
fn app_driven_reactor_thread_sync_with_concurrent_reads_and_writes() {
    enum DbCmd {
        Ingest(Vec<EventBlock>),
        CreateTask(String, std::sync::mpsc::Sender<Id<Task>>),
        Shutdown,
    }

    let dir = tempdir().expect("tempdir");
    let (mut peer, clock_peer) = open_replica(&dir.path().join("peer.db"), 1, 1_000);
    let (app, clock_app) = open_replica(&dir.path().join("app.db"), 2, 1_000);

    // Peer creates a 2-block causal chain (parent -> child) and an independent ready block.
    let chain_id = Task::id("chain-task");
    peer.put(
        &chain_id,
        &Task {
            title: "Parent".into(),
            done: false,
            notes: None,
        },
    )
    .unwrap();
    clock_peer.advance_ms(50);
    peer.patch(&chain_id, Fields::new().set("done", true))
        .unwrap();

    let mut peer2 = LoamDb::open_in_memory(NodeId([3u8; 32])).expect("peer2");
    peer2.register::<Task>().unwrap();
    let ready_id = Task::id("ready-task");
    peer2
        .put(
            &ready_id,
            &Task {
                title: "Immediate".into(),
                done: false,
                notes: None,
            },
        )
        .unwrap();

    let peer_chain = peer.sync().export_since(&[]).unwrap();
    let ready_blocks = peer2.sync().export_since(&[]).unwrap();

    // App opens a concurrent WAL reader and runs its own writer/reactor thread.
    let reader = app.open_reader().expect("reader");
    let (tx, rx) = std::sync::mpsc::channel::<DbCmd>();
    let worker = std::thread::spawn(move || {
        let mut db = app;
        loop {
            match rx.recv_timeout(Duration::from_millis(10)) {
                Ok(DbCmd::Ingest(blocks)) => {
                    db.ingest_blocks(blocks).expect("ingest");
                }
                Ok(DbCmd::CreateTask(title, reply)) => {
                    let id = db
                        .create(&Task {
                            title,
                            done: false,
                            notes: None,
                        })
                        .expect("local write");
                    let _ = reply.send(id);
                }
                Ok(DbCmd::Shutdown) | Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                    db.flush_reactor().expect("flush");
                    return db;
                }
                Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
            }
            if db.reactor_status().ready > 0 {
                db.materialize_step(DEFAULT_REACTOR_BATCH_BLOCKS)
                    .expect("materialize step");
            }
        }
    });

    tx.send(DbCmd::Ingest(vec![
        peer_chain[1].clone(),
        ready_blocks[0].clone(),
    ]))
    .unwrap();

    // Ready block becomes visible to WAL reader without waiting on parked chain.
    assert!(wait_until(Duration::from_secs(3), || {
        reader.get(&ready_id).unwrap().is_some()
    }));
    assert!(reader.get(&chain_id).unwrap().is_none());

    // Local app foreground writes proceed concurrently while child is still parked.
    clock_app.advance_ms(100);
    let (reply_tx, reply_rx) = std::sync::mpsc::channel();
    tx.send(DbCmd::CreateTask("Local App Task".into(), reply_tx))
        .unwrap();
    let local_id = reply_rx.recv().expect("local id");
    assert!(reader.get(&local_id).unwrap().is_some());

    // Missing parent arrives -> app reactor loop cascades chain and makes final state visible.
    tx.send(DbCmd::Ingest(vec![peer_chain[0].clone()])).unwrap();
    assert!(wait_until(Duration::from_secs(3), || {
        reader.get(&chain_id).unwrap().is_some_and(|t| t.done)
    }));

    tx.send(DbCmd::Shutdown).unwrap();
    let db = worker.join().expect("join app worker");
    assert_eq!(db.query::<Task>().count().unwrap(), 3);
}

#[test]
fn bidirectional_byoc_sync_over_encoded_byte_buffers_converges_scalars_maps_deletes_and_out_of_order()
 {
    fn frontier_bytes(db: &mut LoamDb) -> Vec<u8> {
        encode_frontier(&db.sync().frontier()).expect("encode frontier")
    }

    fn export_since_bytes(sender: &mut LoamDb, remote_frontier_bytes: &[u8]) -> Vec<u8> {
        let remote = decode_frontier(remote_frontier_bytes).expect("decode frontier");
        let blocks = sender.sync().export_since(&remote).expect("export_since");
        encode_event_blocks(&blocks).expect("encode batch")
    }

    fn export_cids_bytes(sender: &mut LoamDb, cid_list_bytes: &[u8]) -> Vec<u8> {
        let cids = decode_frontier(cid_list_bytes).expect("decode cids");
        let blocks = sender.sync().export_cids(&cids).expect("export_cids");
        encode_event_blocks(&blocks).expect("encode cids batch")
    }

    fn load_bytes(receiver: &mut LoamDb, frame: &[u8]) -> IngestReport {
        let blocks = decode_event_blocks(frame).expect("decode batch");
        receiver.sync().load_blocks(blocks).expect("load_blocks")
    }

    let dir = tempdir().expect("tempdir");
    let (mut a, clock_a) = open_replica(&dir.path().join("byoc_a.db"), 1, 1_000);
    let (mut b, clock_b) = open_replica(&dir.path().join("byoc_b.db"), 2, 1_000);
    let (mut c, clock_c) = open_replica(&dir.path().join("byoc_c.db"), 3, 1_000);

    let task_id = Task::id("t1");
    let prof_id = Profile::id("p1");

    // 1. Seed baseline on A and sync to B and C using only opaque byte buffers.
    let mut prefs: LoamMap<String, LoamMap<String, String>> = LoamMap::new();
    let ui = prefs.entry("ui".into()).or_default();
    ui.insert("theme".into(), "light".into());
    ui.insert("obsolete".into(), "yes".into());

    a.tx(|tx| {
        tx.put(
            &task_id,
            &Task {
                title: "Base".into(),
                done: false,
                notes: None,
            },
        )?;
        tx.put(
            &prof_id,
            &Profile {
                name: "Ada".into(),
                prefs,
            },
        )?;
        Ok(())
    })
    .expect("seed A");

    let b_frontier = frontier_bytes(&mut b);
    let seed_for_b = export_since_bytes(&mut a, &b_frontier);
    assert_eq!(
        load_bytes(&mut b, &seed_for_b),
        IngestReport {
            applied: 1,
            pending: 0,
            duplicates: 0,
        }
    );

    let c_frontier = frontier_bytes(&mut c);
    let seed_for_c = export_since_bytes(&mut b, &c_frontier);
    assert_eq!(
        load_bytes(&mut c, &seed_for_c),
        IngestReport {
            applied: 1,
            pending: 0,
            duplicates: 0,
        }
    );
    let c_shared_frontier = frontier_bytes(&mut c);

    // 2. Concurrent scalar edits, recursive LoamMap edits/removals, and delete vs resurrection.
    clock_a.set_ms(2_000);
    clock_b.set_ms(2_000);
    a.tx(|tx| {
        tx.patch(
            &task_id,
            Fields::new().set("title", "From A").set("done", true),
        )?;
        tx.update(&prof_id, |p| {
            p.prefs
                .entry("ui".into())
                .or_default()
                .insert("font".into(), "mono".into());
        })?;
        Ok(())
    })
    .expect("A t=2000");

    b.tx(|tx| {
        tx.patch(
            &task_id,
            Fields::new().set("title", "From B").set("notes", "B note"),
        )?;
        tx.update(&prof_id, |p| {
            let ui = p.prefs.entry("ui".into()).or_default();
            ui.insert("density".into(), "compact".into());
            ui.insert("obsolete".into(), "kept-at-2000".into());
        })?;
        Ok(())
    })
    .expect("B t=2000");

    clock_a.set_ms(3_000);
    a.delete(&task_id).expect("A delete t=3000");

    clock_c.set_ms(3_000);
    c.update(&prof_id, |p| {
        let ui = p.prefs.entry("ui".into()).or_default();
        ui.insert("lang".into(), "en".into());
        ui.remove("obsolete");
    })
    .expect("C t=3000");

    clock_b.set_ms(4_000);
    b.patch(&task_id, Fields::new().set("notes", "Revived by B"))
        .expect("B revive t=4000");

    // 3. Deliver A's delta to C out of order over separate raw byte frames + duplicate frame.
    let a_delta_frame = export_since_bytes(&mut a, &c_shared_frontier);
    let a_delta_blocks = decode_event_blocks(&a_delta_frame).expect("decode A delta");
    assert_eq!(a_delta_blocks.len(), 2);

    let child_only_frame = encode_event_blocks(&[a_delta_blocks[1].clone()]).unwrap();
    let parent_only_frame = encode_event_blocks(&[a_delta_blocks[0].clone()]).unwrap();

    assert_eq!(
        load_bytes(&mut c, &child_only_frame),
        IngestReport {
            applied: 0,
            pending: 1,
            duplicates: 0,
        }
    );
    assert_eq!(
        load_bytes(&mut c, &child_only_frame),
        IngestReport {
            applied: 0,
            pending: 0,
            duplicates: 1,
        }
    );
    assert_eq!(
        load_bytes(&mut c, &parent_only_frame),
        IngestReport {
            applied: 2,
            pending: 0,
            duplicates: 0,
        }
    );

    // 4. Selective CID pull from B -> A over raw bytes, then full bidirectional gossip across A, B, C.
    let b_frontier_vec = decode_frontier(&frontier_bytes(&mut b)).unwrap();
    let b_latest_frame = export_cids_bytes(&mut b, &encode_frontier(&b_frontier_vec).unwrap());
    assert_eq!(
        load_bytes(&mut a, &b_latest_frame),
        IngestReport {
            applied: 0,
            pending: 1,
            duplicates: 0,
        }
    );

    let f_a = frontier_bytes(&mut a);
    let b_missing_for_a = export_since_bytes(&mut b, &f_a);
    assert_eq!(
        load_bytes(&mut a, &b_missing_for_a),
        IngestReport {
            applied: 2,
            pending: 0,
            duplicates: 2,
        }
    );

    let f_a = frontier_bytes(&mut a);
    let c_missing_for_a = export_since_bytes(&mut c, &f_a);
    load_bytes(&mut a, &c_missing_for_a);

    let f_b = frontier_bytes(&mut b);
    let a_missing_for_b = export_since_bytes(&mut a, &f_b);
    load_bytes(&mut b, &a_missing_for_b);

    let f_c = frontier_bytes(&mut c);
    let a_missing_for_c = export_since_bytes(&mut a, &f_c);
    load_bytes(&mut c, &a_missing_for_c);

    // 5. Verify exact convergence across all three replicas and empty follow-up deltas.
    let expected_task = a.get(&task_id).unwrap().expect("task on A");
    assert_eq!(expected_task.title, "From B");
    assert!(expected_task.done);
    assert_eq!(expected_task.notes.as_deref(), Some("Revived by B"));
    assert_eq!(b.get(&task_id).unwrap().as_ref(), Some(&expected_task));
    assert_eq!(c.get(&task_id).unwrap().as_ref(), Some(&expected_task));

    let expected_prof = a.get(&prof_id).unwrap().expect("profile on A");
    let ui_map = &expected_prof.prefs["ui"];
    assert_eq!(ui_map.get("theme").map(String::as_str), Some("light"));
    assert_eq!(ui_map.get("font").map(String::as_str), Some("mono"));
    assert_eq!(ui_map.get("density").map(String::as_str), Some("compact"));
    assert_eq!(ui_map.get("lang").map(String::as_str), Some("en"));
    assert_eq!(ui_map.get("obsolete"), None);
    assert_eq!(b.get(&prof_id).unwrap().as_ref(), Some(&expected_prof));
    assert_eq!(c.get(&prof_id).unwrap().as_ref(), Some(&expected_prof));

    assert_eq!(a.meta(&task_id).unwrap(), b.meta(&task_id).unwrap());
    assert_eq!(b.meta(&task_id).unwrap(), c.meta(&task_id).unwrap());
    assert_eq!(a.meta(&prof_id).unwrap(), b.meta(&prof_id).unwrap());
    assert_eq!(b.meta(&prof_id).unwrap(), c.meta(&prof_id).unwrap());

    assert_eq!(a.sync().frontier(), b.sync().frontier());
    assert_eq!(b.sync().frontier(), c.sync().frontier());
    assert_eq!(a.sync_root_hash().unwrap(), b.sync_root_hash().unwrap());
    assert_eq!(b.sync_root_hash().unwrap(), c.sync_root_hash().unwrap());

    let f_a_final = a.sync().frontier();
    let f_b_final = b.sync().frontier();
    let f_c_final = c.sync().frontier();
    assert!(a.sync().export_since(&f_b_final).unwrap().is_empty());
    assert!(b.sync().export_since(&f_c_final).unwrap().is_empty());
    assert!(c.sync().export_since(&f_a_final).unwrap().is_empty());
}

#[test]
fn rbsr_sync_session_over_wire_bytes_achieves_bounded_rtts_and_incremental_streaming() {
    fn sync_over_wire(
        init_db: &mut LoamDb,
        resp_db: &mut LoamDb,
        config: SyncConfig,
        mut on_chunk: impl FnMut(&LoamDb, &LoamDb, &SyncStats, &SyncStats),
    ) -> (SyncStats, SyncStats) {
        let (mut init_sess, first_msg) = init_db.sync().initiate_with_config(config).unwrap();
        let mut resp_sess = resp_db.sync().responder_with_config(config).unwrap();

        let mut wire = Some(encode_sync_message(&first_msg).unwrap());
        while let Some(bytes) = wire {
            let decoded = decode_sync_message(&bytes).unwrap();
            let reply = resp_db.sync().step(&mut resp_sess, decoded).unwrap();
            on_chunk(init_db, resp_db, &init_sess.stats(), &resp_sess.stats());

            wire = match reply {
                Some(reply_msg) => {
                    let reply_bytes = encode_sync_message(&reply_msg).unwrap();
                    let decoded_reply = decode_sync_message(&reply_bytes).unwrap();
                    let next = init_db.sync().step(&mut init_sess, decoded_reply).unwrap();
                    on_chunk(init_db, resp_db, &init_sess.stats(), &resp_sess.stats());
                    next.map(|m| encode_sync_message(&m).unwrap())
                }
                None => None,
            };
        }

        assert!(init_sess.is_complete() && resp_sess.is_complete());
        (init_sess.stats(), resp_sess.stats())
    }

    let dir = tempdir().expect("tempdir");
    let (mut a, clock_a) = open_replica(&dir.path().join("rbsr_a.db"), 1, 1_000);
    let (mut b, clock_b) = open_replica(&dir.path().join("rbsr_b.db"), 2, 1_000);
    let reader_a = a.open_reader().expect("reader A");
    let reader_b = b.open_reader().expect("reader B");

    // 1. Seed shared 60-doc baseline + sync over RBSR wire bytes -> verify subsequent 1-RTT idle check.
    a.tx(|tx| {
        for i in 0..60 {
            tx.put(
                &Task::id(format!("base-{i:03}")),
                &Task {
                    title: format!("Base {i}"),
                    done: false,
                    notes: None,
                },
            )?;
        }
        let mut prefs: LoamMap<String, LoamMap<String, String>> = LoamMap::new();
        prefs
            .entry("ui".into())
            .or_default()
            .insert("theme".into(), "light".into());
        tx.put(
            &Profile::id("p1"),
            &Profile {
                name: "Ada".into(),
                prefs,
            },
        )?;
        Ok(())
    })
    .unwrap();

    sync_over_wire(&mut a, &mut b, SyncConfig::default(), |_, _, _, _| {});

    // 2. Small symmetric divergence (< 30 per Level-1 subtree) with scalar conflicts, LoamMap,
    //    and delete/revival converges within <= 2 RTTs.
    clock_a.set_ms(2_000);
    clock_b.set_ms(2_000);
    a.tx(|tx| {
        tx.patch(
            &Task::id("base-000"),
            Fields::new().set("title", "From A").set("done", true),
        )?;
        tx.update(&Profile::id("p1"), |p| {
            p.prefs
                .entry("ui".into())
                .or_default()
                .insert("font".into(), "mono".into());
        })?;
        Ok(())
    })
    .unwrap();
    b.tx(|tx| {
        tx.patch(
            &Task::id("base-000"),
            Fields::new().set("title", "From B").set("notes", "B note"),
        )?;
        tx.update(&Profile::id("p1"), |p| {
            p.prefs
                .entry("ui".into())
                .or_default()
                .insert("density".into(), "compact".into());
        })?;
        Ok(())
    })
    .unwrap();
    clock_a.set_ms(3_000);
    a.delete(&Task::id("base-001")).unwrap();
    clock_b.set_ms(4_000);
    b.patch(&Task::id("base-001"), Fields::new().set("notes", "Revived"))
        .unwrap();

    let (small_a, small_b) = sync_over_wire(&mut a, &mut b, SyncConfig::default(), |_, _, _, _| {});
    assert!(
        small_a.rounds <= 2 && small_b.rounds <= 2,
        "expected <= 2 RTTs for small divergence, got a={} b={}",
        small_a.rounds,
        small_b.rounds
    );
    assert_eq!(a.sync_root_hash().unwrap(), b.sync_root_hash().unwrap());

    // 3. Large bidirectional divergence with small chunk_size: verify concurrent LoamReader
    //    observes incremental topological materialization before trailing chunks arrive.
    clock_a.set_ms(10_000);
    clock_b.set_ms(10_000);
    for i in 0..150 {
        clock_a.advance_ms(5);
        a.put(
            &Task::id(format!("big-a-{i:03}")),
            &Task {
                title: format!("Big A {i}"),
                done: i % 2 == 0,
                notes: None,
            },
        )
        .unwrap();
    }
    for i in 0..140 {
        clock_b.advance_ms(5);
        b.put(
            &Task::id(format!("big-b-{i:03}")),
            &Task {
                title: format!("Big B {i}"),
                done: i % 3 == 0,
                notes: None,
            },
        )
        .unwrap();
    }

    let mut saw_partial_a = false;
    let mut saw_partial_b = false;
    let total_expected_tasks = 60 + 150 + 140;
    let (_big_a, _big_b) = sync_over_wire(
        &mut a,
        &mut b,
        SyncConfig::default().with_chunk_size(25),
        |_db_a, _db_b, st_a, st_b| {
            let count_a = reader_a.query::<Task>().count().unwrap();
            let count_b = reader_b.query::<Task>().count().unwrap();
            if count_a > 60 + 150 && count_a < total_expected_tasks {
                assert_eq!(st_a.blocks_pending, 0);
                saw_partial_a = true;
            }
            if count_b > 60 + 140 && count_b < total_expected_tasks {
                assert_eq!(st_b.blocks_pending, 0);
                saw_partial_b = true;
            }
        },
    );

    assert!(saw_partial_a, "A reader must see incremental chunk growth");
    assert!(saw_partial_b, "B reader must see incremental chunk growth");
    assert_eq!(a.sync().frontier(), b.sync().frontier());
    assert_eq!(a.sync_root_hash().unwrap(), b.sync_root_hash().unwrap());
    assert_eq!(
        reader_a.query::<Task>().count().unwrap(),
        total_expected_tasks
    );
    assert_eq!(
        reader_b.query::<Task>().count().unwrap(),
        total_expected_tasks
    );
    assert_eq!(
        a.get(&Task::id("base-000")).unwrap(),
        b.get(&Task::id("base-000")).unwrap()
    );
    assert_eq!(
        a.get(&Task::id("base-001")).unwrap(),
        b.get(&Task::id("base-001")).unwrap()
    );
    assert_eq!(
        a.get(&Profile::id("p1")).unwrap(),
        b.get(&Profile::id("p1")).unwrap()
    );
    assert_eq!(
        a.meta(&Task::id("base-001")).unwrap(),
        b.meta(&Task::id("base-001")).unwrap()
    );
}
