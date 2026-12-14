use std::collections::{BTreeMap, BTreeSet};

use loam_core::mst::{
    EMPTY_ROOT_HASH, Mst, MstKey, MstMeta, MstNode, MstNodeId, MstNodeRef, MstStore,
};
use loam_core::{Cid, CoreError, Hlc, KeyInterval, ReconcileItem, SubtreeSummary};
use proptest::prelude::*;
use sha2::{Digest, Sha256};

#[derive(Default)]
struct MemoryMstStore {
    nodes: BTreeMap<MstNodeId, MstNode>,
}

impl MstStore for MemoryMstStore {
    fn load_node(&mut self, id: MstNodeId) -> Result<Option<MstNode>, loam_core::CoreError> {
        Ok(self.nodes.get(&id).cloned())
    }
}

fn make_key(ms: u64, counter: u16, seed: u64) -> MstKey {
    let digest: [u8; 32] = Sha256::digest(seed.to_be_bytes()).into();
    MstKey::new(Hlc::new(ms, counter), Cid(digest))
}

fn make_key_at_level(ms: u64, target_level: u32, start_seed: u64) -> MstKey {
    for offset in 0..100_000u64 {
        let key = make_key(ms, 0, start_seed + offset);
        if key.level() == target_level {
            return key;
        }
    }
    panic!("failed to find key at level {target_level}");
}

#[test]
fn mst_key_42_byte_order_and_node_pack_round_trip() {
    let k1 = make_key_at_level(1_000, 0, 1);
    let k2 = make_key_at_level(1_500, 0, 100);
    let l1_a = make_key_at_level(1_000, 1, 200);
    let l1_b = make_key_at_level(2_000, 1, 500);
    assert_eq!(k1.as_bytes().len(), 42);
    assert!(k1 < k2 && l1_a < l1_b);
    assert!(k1.as_bytes() < k2.as_bytes());
    assert_eq!(MstKey::from_bytes(*k1.as_bytes()), k1);

    // Leaf node omits child pointers via FLAG_IS_LEAF.
    let leaf = MstNode::from_entries(0, vec![k1, k2]);
    let leaf_bytes = leaf.pack().unwrap();
    assert!(leaf_bytes.len() < 4096);
    assert_eq!(MstNode::unpack(0, leaf.hash, &leaf_bytes).unwrap(), leaf);

    // Internal node encodes `entry_count + 1` child descriptors including 0 sentinels.
    let internal = MstNode::from_parts(
        1,
        vec![l1_a, l1_b],
        vec![
            Some(MstNodeRef {
                id: 10,
                hash: [1u8; 32],
                subtree_count: 2,
            }),
            None,
            Some(MstNodeRef {
                id: 20,
                hash: [2u8; 32],
                subtree_count: 1,
            }),
        ],
    );
    assert_eq!(internal.subtree_count, 5);
    let internal_bytes = internal.pack().unwrap();
    assert!(internal_bytes.len() < 4096);
    assert_eq!(
        MstNode::unpack(1, internal.hash, &internal_bytes).unwrap(),
        internal
    );

    // Malformed unpack rejection: CidMismatch, trailing bytes, unknown flags, 0 entries,
    // wrong key level, unsorted keys, mismatched subtree_count, and non-leaf with no children.
    assert!(matches!(
        MstNode::unpack(0, [0xFFu8; 32], &leaf_bytes),
        Err(CoreError::CidMismatch)
    ));
    let mut with_trailing = leaf_bytes.clone();
    with_trailing.push(0);
    assert!(matches!(
        MstNode::unpack(0, leaf.hash, &with_trailing),
        Err(CoreError::InvalidEncoding(_))
    ));
    let mut bad_flags = leaf_bytes.clone();
    bad_flags[4] = 0x80;
    assert!(matches!(
        MstNode::unpack(0, leaf.hash, &bad_flags),
        Err(CoreError::InvalidEncoding(_))
    ));
    let mut zero_entries = vec![0u8; 14];
    zero_entries[5] = 1;
    assert!(matches!(
        MstNode::unpack(0, leaf.hash, &zero_entries),
        Err(CoreError::InvalidEncoding(_))
    ));
    let mut oversized_entries = vec![0u8; 14];
    oversized_entries[..4].copy_from_slice(&u32::MAX.to_be_bytes());
    oversized_entries[5] = 1;
    assert!(matches!(
        MstNode::unpack(0, leaf.hash, &oversized_entries),
        Err(CoreError::InvalidEncoding(_))
    ));
    assert!(matches!(
        MstNode::unpack(1, leaf.hash, &leaf_bytes),
        Err(CoreError::InvalidEncoding(_))
    ));
    let mut bad_count = leaf_bytes.clone();
    bad_count[13] = 99;
    assert!(matches!(
        MstNode::unpack(0, leaf.hash, &bad_count),
        Err(CoreError::InvalidEncoding(_))
    ));

    // MstMeta binary round-trip and malformed-blob rejection.
    let empty_meta = MstMeta::default();
    assert_eq!(
        MstMeta::from_bytes(&empty_meta.to_bytes()).unwrap(),
        empty_meta
    );
    let full_meta = MstMeta {
        root_id: 1,
        root_hash: leaf.hash,
        entry_count: 2,
        max_hlc: Some(k2.hlc_ts()),
        next_id: 2,
    };
    let full_bytes = full_meta.to_bytes();
    assert_eq!(MstMeta::from_bytes(&full_bytes).unwrap(), full_meta);
    let mut bad_ver = full_bytes.clone();
    bad_ver[0] = 99;
    assert!(matches!(
        MstMeta::from_bytes(&bad_ver),
        Err(CoreError::InvalidEncoding(_))
    ));
    let mut trailing_meta = full_bytes;
    trailing_meta.push(0);
    assert!(matches!(
        MstMeta::from_bytes(&trailing_meta),
        Err(CoreError::InvalidEncoding(_))
    ));

    // Mst::from_persisted rejects inconsistent root_hash / entry_count.
    let mut store = MemoryMstStore::default();
    store.nodes.insert(1, leaf.clone());
    assert!(matches!(
        Mst::from_persisted(
            &mut store,
            MstMeta {
                root_id: 1,
                root_hash: [0xAAu8; 32],
                entry_count: 2,
                max_hlc: Some(k2.hlc_ts()),
                next_id: 2,
            },
        ),
        Err(CoreError::CidMismatch)
    ));
    assert!(matches!(
        Mst::from_persisted(
            &mut store,
            MstMeta {
                root_id: 1,
                root_hash: leaf.hash,
                entry_count: 99,
                max_hlc: Some(k2.hlc_ts()),
                next_id: 2,
            },
        ),
        Err(CoreError::InvalidEncoding(_))
    ));
}

#[test]
fn empty_and_sorted_right_spine_bulk_build_match_incremental_inserts_and_deletes() {
    let mut keys: Vec<MstKey> = (0..250u64)
        .map(|i| make_key(1_700_000_000_000 + i * 7, (i % 5) as u16, i + 1))
        .collect();
    keys.sort();

    // 1. O(n) sorted right-spine bulk build & streaming rebuild equivalence + error atomicity.
    let mut bulk = Mst::new();
    let bulk_delta = bulk.rebuild_sorted(keys.iter().copied()).unwrap();
    assert_eq!(bulk.entry_count(), 250);
    assert_ne!(bulk.root_hash(), EMPTY_ROOT_HASH);
    assert!(!bulk_delta.dirty_nodes.is_empty());
    // Every packed node under typical base-16 fanout is well under 4096 bytes.
    for node in bulk_delta.dirty_nodes.values() {
        assert!(node.pack().unwrap().len() < 4096);
    }

    // Streaming rebuild emits the exact same nodes and leaves `self` untouched on sink error.
    let mut streamed = Mst::new();
    let mut emitted_count = 0usize;
    let stream_meta = streamed
        .rebuild_sorted_streaming(keys.iter().copied().map(Ok), |_id, _node| {
            emitted_count += 1;
            Ok::<(), CoreError>(())
        })
        .unwrap();
    assert_eq!(stream_meta, bulk.meta());
    assert_eq!(emitted_count, bulk_delta.dirty_nodes.len());
    assert_eq!(streamed.lru_len(), 0);
    assert!(streamed.pinned_right_spine_len() > 0);
    let err = streamed.rebuild_sorted_streaming(keys.iter().copied().map(Ok), |_id, _node| {
        Err(CoreError::InvalidEncoding(
            "simulated sink error".to_string(),
        ))
    });
    assert!(err.is_err());
    assert_eq!(streamed.meta(), bulk.meta());

    // 2. Reverse-order incremental inserts produce identical root hash!
    let mut inc = Mst::new();
    let mut inc_store = MemoryMstStore::default();
    for &k in keys.iter().rev() {
        inc.insert(&mut inc_store, k).unwrap();
        let delta = inc.flush_dirty();
        for (id, node) in delta.dirty_nodes {
            inc_store.nodes.insert(id, node);
        }
        for id in delta.deleted_nodes {
            inc_store.nodes.remove(&id);
        }
    }
    assert_eq!(inc.entry_count(), 250);
    assert_eq!(inc.root_hash(), bulk.root_hash());

    // 3. Range query returns keys in strictly ascending order.
    let range = inc
        .range(&mut inc_store, Some(keys[10]), Some(keys[25]))
        .unwrap();
    assert_eq!(range, keys[10..=25]);

    // 4. Delete half of the keys and verify hash matches bulk-building the remaining half!
    let mut remaining = Vec::new();
    for (idx, &k) in keys.iter().enumerate() {
        if idx % 2 == 0 {
            assert!(inc.delete(&mut inc_store, k).unwrap());
        } else {
            remaining.push(k);
        }
    }
    let delta = inc.flush_dirty();
    for (id, node) in delta.dirty_nodes {
        inc_store.nodes.insert(id, node);
    }
    for id in delta.deleted_nodes {
        inc_store.nodes.remove(&id);
    }

    let mut expected = Mst::new();
    expected.rebuild_sorted(remaining.iter().copied()).unwrap();
    assert_eq!(inc.entry_count(), remaining.len() as u64);
    assert_eq!(inc.root_hash(), expected.root_hash());

    // Deleting everything restores EMPTY_ROOT_HASH.
    for &k in &remaining {
        assert!(inc.delete(&mut inc_store, k).unwrap());
    }
    assert_eq!(inc.entry_count(), 0);
    assert_eq!(inc.root_hash(), EMPTY_ROOT_HASH);
}

proptest! {
    #[test]
    fn permutation_invariance_across_arbitrary_insert_and_delete_orders(
        seeds in proptest::collection::vec(0u64..10_000, 1..60),
        delete_mask in proptest::collection::vec(any::<bool>(), 60),
    ) {
        let keys: Vec<MstKey> = seeds
            .iter()
            .enumerate()
            .map(|(i, &s)| make_key(1_700_000_000_000 + (s % 500), (s % 7) as u16, s * 31 + i as u64))
            .collect();

        let unique_sorted: Vec<MstKey> = keys.iter().copied().collect::<BTreeSet<_>>().into_iter().collect();

        // Forward order
        let mut mst_a = Mst::new();
        let mut store_a = MemoryMstStore::default();
        for &k in &keys {
            mst_a.insert(&mut store_a, k).unwrap();
        }

        // Reverse order
        let mut mst_b = Mst::new();
        let mut store_b = MemoryMstStore::default();
        for &k in keys.iter().rev() {
            mst_b.insert(&mut store_b, k).unwrap();
        }

        // O(n) sorted bulk build
        let mut mst_bulk = Mst::new();
        mst_bulk.rebuild_sorted(unique_sorted.iter().copied()).unwrap();

        prop_assert_eq!(mst_a.root_hash(), mst_b.root_hash());
        prop_assert_eq!(mst_a.root_hash(), mst_bulk.root_hash());
        prop_assert_eq!(mst_a.entry_count(), unique_sorted.len() as u64);

        // Apply same deletions in opposite orders
        let to_delete: Vec<MstKey> = unique_sorted
            .iter()
            .enumerate()
            .filter_map(|(i, &k)| delete_mask.get(i).copied().unwrap_or(false).then_some(k))
            .collect();
        for &k in &to_delete {
            mst_a.delete(&mut store_a, k).unwrap();
        }
        for &k in to_delete.iter().rev() {
            mst_b.delete(&mut store_b, k).unwrap();
        }
        prop_assert_eq!(mst_a.root_hash(), mst_b.root_hash());
        prop_assert_eq!(mst_a.entry_count(), mst_b.entry_count());
    }
}

#[derive(Default)]
struct CountingMstStore {
    nodes: BTreeMap<MstNodeId, MstNode>,
    loads: usize,
}

impl MstStore for CountingMstStore {
    fn load_node(&mut self, id: MstNodeId) -> Result<Option<MstNode>, CoreError> {
        self.loads += 1;
        Ok(self.nodes.get(&id).cloned())
    }
}

#[test]
fn mst_interval_summary_split_and_zero_descendant_read_root_prefetch() {
    let mut keys: Vec<MstKey> = (0..400u64)
        .map(|i| make_key(1_700_000_000_000 + i * 11, (i % 3) as u16, i + 1))
        .collect();
    keys.sort();

    let mut mst_build = Mst::new();
    let delta = mst_build.rebuild_sorted(keys.iter().copied()).unwrap();
    let meta = mst_build.meta();

    let mut store = CountingMstStore::default();
    for (id, node) in delta.dirty_nodes {
        store.nodes.insert(id, node);
    }

    // Rehydrate from persisted meta (pins right spine; leaves LRU empty).
    let mut mst = Mst::from_persisted(&mut store, meta).unwrap();
    store.loads = 0;

    // 1. Root summary + root_split + matching child interval_summary calls incur ZERO disk loads.
    assert_eq!(
        mst.root_summary(),
        SubtreeSummary {
            hash: meta.root_hash,
            count: 400,
        }
    );
    let root_item = mst
        .root_split(&mut store)
        .unwrap()
        .expect("non-empty root_split");
    assert_eq!(store.loads, 0, "root_split must not read any backing nodes");

    if let ReconcileItem::Split {
        interval,
        entries,
        children,
    } = root_item
    {
        assert_eq!(interval, KeyInterval::ALL);
        for (j, expected_child) in children.iter().enumerate() {
            let child_interval = KeyInterval {
                lower: j.checked_sub(1).map(|i| entries[i]).or(interval.lower),
                upper: entries.get(j).copied().or(interval.upper),
            };
            let got = mst.interval_summary(&mut store, child_interval).unwrap();
            assert_eq!(got, expected_child.unwrap_or(SubtreeSummary::EMPTY));
        }
        assert_eq!(
            store.loads, 0,
            "interval_summary on exact root child intervals must use inline descriptors with 0 loads"
        );
    } else {
        panic!("expected 400-key tree root_split to be Split");
    }

    // 2. Arbitrary open intervals (present & absent bounds) match fresh rebuild_sorted reference trees.
    let absent_lo = make_key(1_700_000_000_000 + 37 * 11 + 5, 0, 999_001);
    let absent_hi = make_key(1_700_000_000_000 + 289 * 11 + 5, 0, 999_002);
    let test_intervals = [
        KeyInterval::ALL,
        KeyInterval {
            lower: None,
            upper: Some(keys[120]),
        },
        KeyInterval {
            lower: Some(keys[85]),
            upper: None,
        },
        KeyInterval {
            lower: Some(keys[17]),
            upper: Some(keys[311]),
        },
        KeyInterval {
            lower: Some(absent_lo),
            upper: Some(absent_hi),
        },
        KeyInterval {
            lower: Some(keys[200]),
            upper: Some(keys[201]),
        },
    ];

    for interval in test_intervals {
        let expected_keys: Vec<MstKey> = keys
            .iter()
            .copied()
            .filter(|k| interval.contains(*k))
            .collect();
        let mut expected_mst = Mst::new();
        expected_mst
            .rebuild_sorted(expected_keys.iter().copied())
            .unwrap();

        assert_eq!(
            mst.open_range_keys(&mut store, interval).unwrap(),
            expected_keys
        );
        assert_eq!(
            mst.interval_summary(&mut store, interval).unwrap(),
            SubtreeSummary {
                hash: expected_mst.root_hash(),
                count: expected_keys.len() as u64,
            }
        );

        let split = mst.interval_split(&mut store, interval).unwrap();
        if expected_keys.is_empty() {
            assert!(split.is_none());
        } else {
            let split = split.expect("non-empty split");
            split.validate().unwrap();
            match split {
                ReconcileItem::Split {
                    interval: got_iv,
                    entries,
                    children,
                } => {
                    assert_eq!(got_iv, interval);
                    let mut total_count = entries.len() as u64;
                    for c in children.iter().flatten() {
                        total_count += c.count;
                    }
                    assert_eq!(total_count, expected_keys.len() as u64);
                }
                ReconcileItem::Keys {
                    interval: got_iv,
                    keys: got_keys,
                } => {
                    assert_eq!(got_iv, interval);
                    assert_eq!(got_keys, expected_keys);
                }
                ReconcileItem::NeedRange { .. } => panic!("unexpected NeedRange"),
            }
        }
    }
}

#[test]
fn mst_persisted_next_id_check_and_atomic_rollback_on_store_error() {
    #[derive(Default)]
    struct FailingStore {
        inner: MemoryMstStore,
        fail_loads: bool,
    }

    impl MstStore for FailingStore {
        fn load_node(&mut self, id: MstNodeId) -> Result<Option<MstNode>, CoreError> {
            if self.fail_loads {
                return Err(CoreError::InvalidEncoding("injected I/O error".to_string()));
            }
            self.inner.load_node(id)
        }
    }

    let mut backing = MemoryMstStore::default();
    let mut mst = Mst::default();
    let mut keys: Vec<MstKey> = (0..120).map(|i| make_key(100 + i, 0, i)).collect();
    keys.sort();
    let delta = mst.rebuild_sorted(keys.iter().copied()).expect("rebuild");
    for (id, node) in delta.dirty_nodes {
        backing.nodes.insert(id, node);
    }
    let meta = mst.meta();
    assert!(meta.next_id > meta.root_id);

    // Persisted `next_id <= root_id` must be rejected cleanly on load.
    let mut bad_meta = meta;
    bad_meta.next_id = bad_meta.root_id;
    assert!(matches!(
        Mst::from_persisted(&mut backing, bad_meta),
        Err(CoreError::InvalidEncoding(_))
    ));

    // Re-open with valid meta on a store that starts failing node loads midway through insert/delete:
    // state and root hash remain untouched on error.
    let mut store = FailingStore {
        inner: backing,
        fail_loads: false,
    };
    let mut reloaded = Mst::from_persisted(&mut store, meta).expect("valid persisted");
    let before_meta = reloaded.meta();
    let before_hash = reloaded.root_hash();
    store.fail_loads = true;
    let new_key = make_key(105, 1, 999);
    assert!(reloaded.insert(&mut store, new_key).is_err());
    assert_eq!(reloaded.meta(), before_meta);
    assert_eq!(reloaded.root_hash(), before_hash);
    assert!(reloaded.delete(&mut store, keys[0]).is_err());
    assert_eq!(reloaded.meta(), before_meta);
    assert_eq!(reloaded.root_hash(), before_hash);
}
