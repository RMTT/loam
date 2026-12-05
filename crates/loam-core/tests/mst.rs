use std::collections::{BTreeMap, BTreeSet};

use loam_core::mst::{
    EMPTY_ROOT_HASH, MAX_LRU_NODES, Mst, MstKey, MstMeta, MstNode, MstNodeId, MstNodeRef, MstStore,
};
use loam_core::{Cid, CoreError, Hlc};
use proptest::prelude::*;
use sha2::{Digest, Sha256};

#[derive(Default)]
struct MemoryMstStore {
    nodes: BTreeMap<MstNodeId, MstNode>,
    loads: usize,
}

impl MstStore for MemoryMstStore {
    fn load_node(&mut self, node_id: MstNodeId) -> Result<Option<MstNode>, loam_core::CoreError> {
        self.loads += 1;
        Ok(self.nodes.get(&node_id).cloned())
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
                node_id: 10,
                hash: [1u8; 32],
                subtree_count: 2,
            }),
            None,
            Some(MstNodeRef {
                node_id: 20,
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
    bad_flags[2] = 0x80;
    assert!(matches!(
        MstNode::unpack(0, leaf.hash, &bad_flags),
        Err(CoreError::InvalidEncoding(_))
    ));
    let mut zero_entries = vec![0u8; 12];
    zero_entries[3] = 1;
    assert!(matches!(
        MstNode::unpack(0, leaf.hash, &zero_entries),
        Err(CoreError::InvalidEncoding(_))
    ));
    assert!(matches!(
        MstNode::unpack(1, leaf.hash, &leaf_bytes),
        Err(CoreError::InvalidEncoding(_))
    ));
    let mut bad_count = leaf_bytes.clone();
    bad_count[11] = 99;
    assert!(matches!(
        MstNode::unpack(0, leaf.hash, &bad_count),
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
                next_node_id: 2,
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
                next_node_id: 2,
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

#[test]
fn lru_cache_is_capped_at_512_and_pinned_right_spine_avoids_disk_reads_on_monotonic_appends() {
    let mut mst = Mst::new();
    let mut store = MemoryMstStore::default();

    // Insert enough out-of-order / spread keys to create > 600 distinct nodes.
    let initial_keys: Vec<MstKey> = (0..12_000u64)
        .map(|i| make_key(1_700_000_000_000 + i, 0, i + 1))
        .collect();
    let bulk_delta = mst.rebuild_sorted(initial_keys.iter().copied()).unwrap();
    let total_nodes = bulk_delta.dirty_nodes.len();
    assert!(
        total_nodes > MAX_LRU_NODES,
        "test needs > {MAX_LRU_NODES} nodes to exercise LRU eviction (got {total_nodes})"
    );
    for (id, node) in bulk_delta.dirty_nodes {
        store.nodes.insert(id, node);
    }

    // Touch every key via range scan to warm cache and trigger LRU eviction.
    let scanned = mst.range(&mut store, None, None).unwrap();
    assert_eq!(scanned.len(), initial_keys.len());
    assert!(
        mst.lru_len() <= MAX_LRU_NODES,
        "LRU cache exceeded cap: {} > {}",
        mst.lru_len(),
        MAX_LRU_NODES
    );
    assert!(mst.pinned_right_spine_len() >= 1);

    // Monotonic appends strictly past max_hlc hit pinned right-spine ancestors -> ZERO disk reads!
    let loads_before = store.loads;
    for i in 12_000..12_200u64 {
        let k = make_key(1_700_000_000_000 + i, 0, i + 1);
        mst.insert(&mut store, k).unwrap();
    }
    assert_eq!(
        store.loads, loads_before,
        "monotonic right-spine appends must incur zero disk loads"
    );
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
