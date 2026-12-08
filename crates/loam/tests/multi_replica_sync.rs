use std::sync::Arc;
use std::time::{Duration, Instant};

use loam::{Fields, LoamConfig, LoamDb, LoamMap, ManualClock, NodeId, collection};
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

    b.ingest_blocks(a.export_blocks().unwrap()).unwrap();
    b.flush_reactor().unwrap();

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
    let mut a_blocks = a.export_blocks().unwrap();
    let mut b_blocks = b.export_blocks().unwrap();
    a_blocks.reverse();
    b_blocks.reverse();

    a.ingest_blocks(b_blocks).unwrap();
    b.ingest_blocks(a_blocks).unwrap();
    a.flush_reactor().unwrap();
    b.flush_reactor().unwrap();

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
fn background_reactor_worker_sync_with_concurrent_app_reads_and_writes() {
    let dir = tempdir().expect("tempdir");
    let (mut peer, clock_peer) = open_replica(&dir.path().join("peer.db"), 1, 1_000);
    let (mut app, clock_app) = open_replica(&dir.path().join("app.db"), 2, 1_000);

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

    let peer_chain = peer.export_blocks().unwrap();
    let ready_blocks = peer2.export_blocks().unwrap();

    // App starts background worker, opens WAL reader, ingests child (parked) + ready block.
    let reader = app.open_reader().expect("reader");
    app.start_reactor_worker().expect("start worker");
    app.ingest_blocks([peer_chain[1].clone(), ready_blocks[0].clone()])
        .unwrap();

    // Ready block becomes visible to WAL reader without waiting on parked chain.
    assert!(wait_until(Duration::from_secs(3), || {
        reader.get(&ready_id).unwrap().is_some()
    }));
    assert!(reader.get(&chain_id).unwrap().is_none());

    // Local app foreground writes proceed concurrently while child is still parked.
    clock_app.advance_ms(100);
    let local_id = app
        .create(&Task {
            title: "Local App Task".into(),
            done: false,
            notes: None,
        })
        .expect("local write");
    assert!(reader.get(&local_id).unwrap().is_some());

    // Missing parent arrives -> worker cascades chain and makes final state visible.
    app.ingest_blocks([peer_chain[0].clone()]).unwrap();
    assert!(wait_until(Duration::from_secs(3), || {
        reader.get(&chain_id).unwrap().is_some_and(|t| t.done)
    }));

    app.stop_reactor_worker().expect("stop worker");
    assert_eq!(app.query::<Task>().count().unwrap(), 3);
}
