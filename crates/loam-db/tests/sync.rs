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

    // Duplicate reload reports duplicates only.
    let rep4 = b_reopened.sync().load_blocks(chain).unwrap();
    assert_eq!(
        rep4,
        IngestReport {
            applied: 0,
            pending: 0,
            duplicates: 2,
        }
    );

    // Verify Hlc is imported cleanly without unused warning if needed.
    let _ = Hlc::ZERO;
}
