//! Value-free Blind CRDT Metadata Engine, automatic horizon garbage collection,
//! `CompactedDocCheckpoint` CAS folding, and paginated Causal-Cut Bootstrap for the
//! optional Loam **Authority**.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::ops::Bound;
use std::sync::Arc;

use loam_core::{
    AuthorityApiError, BootstrapCursor, BootstrapDocChunk, BootstrapDocMeta, BootstrapRequest,
    BootstrapResponse, Cid, Clock, CompactedDocCheckpointRequest, DOMAIN_TAG_CHECKPOINT,
    DOMAIN_TAG_DOC, DocOpKindMeta, DocOpMeta, EventBlockMeta, FieldOpMeta, Hlc, LwwStamp,
    MapKeyOpKind, NodeId, RelayPullRequest, RelayPullResponse, RelayPushRequest, RelayPushResponse,
    SyncFilter, compute_checkpoint_cid,
};
use sha2::{Digest, Sha256};

use crate::MAX_PULL_LIMIT;
use crate::causal_router::{CausalRouter, CutBlockTarget, HorizonPruneSummary};

const MAX_PINNED_CUTS: usize = 16;

/// Unique identifier for an encrypted per-**Document** chunk retained in the **Authority**.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ChunkId {
    /// Originating **EventBlock** **Cid** or `CompactedDocCheckpoint` identifier.
    pub cid: Cid,
    /// Original zero-based index inside `EventBlockMeta::docs` (`0` for checkpoints).
    pub doc_index: u32,
}

/// Computes the deterministic SHA-256 CAS digest over a canonicalized set of [`ChunkId`]s.
///
/// Preimage: `SHA-256("loam:chunkset:v1:" || u32(len) || (cid[32] || u32(doc_index))*)`.
///
/// # Examples
///
/// ```
/// use loam_authority::{ChunkId, compute_chunk_set_hash};
/// use loam_core::Cid;
///
/// let a = ChunkId { cid: Cid([1u8; 32]), doc_index: 0 };
/// let b = ChunkId { cid: Cid([2u8; 32]), doc_index: 1 };
/// assert_eq!(compute_chunk_set_hash(&[a, b]), compute_chunk_set_hash(&[b, a, a]));
/// ```
#[must_use]
pub fn compute_chunk_set_hash(chunks: &[ChunkId]) -> [u8; 32] {
    let mut canon = chunks.to_vec();
    canon.sort_unstable();
    canon.dedup();
    let mut hasher = Sha256::new();
    hasher.update(b"loam:chunkset:v1:");
    let len = u32::try_from(canon.len()).expect("chunk set length fits u32");
    hasher.update(len.to_be_bytes());
    for id in canon {
        hasher.update(id.cid.0);
        hasher.update(id.doc_index.to_be_bytes());
    }
    hasher.finalize().into()
}

/// Summary returned by [`BlindCrdtEngine::compact_to_horizon`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompactionSummary {
    /// Causal-log pruning summary emitted by the underlying [`CausalRouter`].
    pub prune: HorizonPruneSummary,
    /// Number of zero-ref pre-horizon chunks deleted from `doc_chunks`.
    pub reclaimed_chunks: usize,
    /// Total ciphertext bytes reclaimed across deleted chunks.
    pub reclaimed_bytes: usize,
    /// Number of empty tombstoned **Document** metadata entries removed from `crdt_docs`.
    pub flattened_docs: usize,
}

#[derive(Debug, Clone)]
struct StoredDocChunk {
    id: ChunkId,
    hlc_ts: Hlc,
    node_id: NodeId,
    block_nonce: [u8; 16],
    domain_tag: u32,
    doc_meta: DocOpMeta,
    ciphertext: Vec<u8>,
    ref_count: usize,
}

impl StoredDocChunk {
    fn to_bootstrap_chunk(&self) -> BootstrapDocChunk {
        BootstrapDocChunk {
            cid: self.id.cid,
            hlc_ts: self.hlc_ts,
            node_id: self.node_id,
            block_nonce: self.block_nonce,
            doc_index: self.id.doc_index,
            domain_tag: self.domain_tag,
            doc_meta: self.doc_meta.clone(),
            ciphertext: self.ciphertext.clone(),
        }
    }
}

#[derive(Debug, Clone, Default)]
struct MapKeyMeta {
    parent_hashes: Vec<[u8; 16]>,
    scalar_slot: Option<(LwwStamp, ChunkId)>,
    map_slot: Option<(LwwStamp, ChunkId)>,
    tombstone_slot: Option<(LwwStamp, ChunkId)>,
}

impl MapKeyMeta {
    const fn is_empty(&self) -> bool {
        self.scalar_slot.is_none() && self.map_slot.is_none() && self.tombstone_slot.is_none()
    }

    fn max_stamp(&self) -> Option<LwwStamp> {
        [self.scalar_slot, self.map_slot, self.tombstone_slot]
            .into_iter()
            .flatten()
            .map(|(s, _)| s)
            .max()
    }

    fn all_chunk_ids(&self, out: &mut Vec<ChunkId>) {
        if let Some((_, id)) = self.scalar_slot {
            out.push(id);
        }
        if let Some((_, id)) = self.map_slot {
            out.push(id);
        }
        if let Some((_, id)) = self.tombstone_slot {
            out.push(id);
        }
    }
}

#[derive(Debug, Clone, Default)]
struct MapFieldMeta {
    scalar_slot: Option<(LwwStamp, ChunkId)>,
    full_map: Option<(LwwStamp, ChunkId)>,
    ensure_map_owner: Option<(LwwStamp, ChunkId)>,
    keys: HashMap<[u8; 16], MapKeyMeta>,
}

impl MapFieldMeta {
    fn is_empty(&self) -> bool {
        self.scalar_slot.is_none()
            && self.full_map.is_none()
            && self.ensure_map_owner.is_none()
            && self.keys.is_empty()
    }

    fn all_chunk_ids(&self, out: &mut Vec<ChunkId>) {
        if let Some((_, id)) = self.scalar_slot {
            out.push(id);
        }
        if let Some((_, id)) = self.full_map {
            out.push(id);
        }
        if let Some((_, id)) = self.ensure_map_owner {
            out.push(id);
        }
        for key in self.keys.values() {
            key.all_chunk_ids(out);
        }
    }
}

#[derive(Debug, Clone)]
struct CrdtDocMeta {
    collection: String,
    doc_id: String,
    scope: Option<String>,
    tombstone: Option<LwwStamp>,
    scalars: BTreeMap<String, (LwwStamp, ChunkId)>,
    maps: BTreeMap<String, MapFieldMeta>,
}

impl CrdtDocMeta {
    fn new(collection: String, doc_id: String, scope: Option<String>) -> Self {
        Self {
            collection,
            doc_id,
            scope,
            tombstone: None,
            scalars: BTreeMap::new(),
            maps: BTreeMap::new(),
        }
    }

    fn is_empty(&self) -> bool {
        self.tombstone.is_none() && self.scalars.is_empty() && self.maps.is_empty()
    }

    fn all_chunk_ids(&self) -> Vec<ChunkId> {
        let mut ids = Vec::new();
        for &(_, id) in self.scalars.values() {
            ids.push(id);
        }
        for map in self.maps.values() {
            map.all_chunk_ids(&mut ids);
        }
        ids
    }

    fn to_bootstrap_meta(&self) -> BootstrapDocMeta {
        BootstrapDocMeta {
            collection: self.collection.clone(),
            doc_id: self.doc_id.clone(),
            scope: self.scope.clone(),
            tombstone: self.tombstone,
        }
    }
}

fn inc_ref(chunks: &mut HashMap<ChunkId, StoredDocChunk>, id: ChunkId) {
    let chunk = chunks
        .get_mut(&id)
        .expect("referenced chunk must exist in doc_chunks");
    chunk.ref_count = chunk
        .ref_count
        .checked_add(1)
        .expect("chunk ref_count overflow");
}

fn dec_ref(chunks: &mut HashMap<ChunkId, StoredDocChunk>, id: ChunkId) {
    let chunk = chunks
        .get_mut(&id)
        .expect("released chunk must exist in doc_chunks");
    chunk.ref_count = chunk
        .ref_count
        .checked_sub(1)
        .expect("chunk ref_count underflow");
}

fn replace_slot(
    chunks: &mut HashMap<ChunkId, StoredDocChunk>,
    slot: &mut Option<(LwwStamp, ChunkId)>,
    next: Option<(LwwStamp, ChunkId)>,
) {
    if let Some((_, old_id)) = slot.take() {
        dec_ref(chunks, old_id);
    }
    if let Some((_, new_id)) = next {
        inc_ref(chunks, new_id);
    }
    *slot = next;
}

fn clear_slot_if(
    chunks: &mut HashMap<ChunkId, StoredDocChunk>,
    slot: &mut Option<(LwwStamp, ChunkId)>,
    pred: impl FnOnce(LwwStamp, ChunkId) -> bool,
) {
    if let Some((s, id)) = *slot
        && pred(s, id)
    {
        *slot = None;
        dec_ref(chunks, id);
    }
}

#[derive(Debug, Clone, Default)]
struct CrdtState {
    docs: BTreeMap<(String, String), CrdtDocMeta>,
    chunks: HashMap<ChunkId, StoredDocChunk>,
}

impl CrdtState {
    fn apply_sequenced_block(
        &mut self,
        meta: &EventBlockMeta,
        block_nonce: [u8; 16],
        ciphertexts: &[Vec<u8>],
    ) {
        let stamp = LwwStamp::new(meta.hlc_ts, meta.node_id);
        let mut ct_cursor = 0usize;
        for (idx, doc_meta) in meta.docs.iter().enumerate() {
            if matches!(doc_meta.op_kind, DocOpKindMeta::DeleteDoc) {
                self.apply_doc_op_meta(doc_meta, stamp, None);
                continue;
            }
            let doc_index = u32::try_from(idx).expect("doc index fits u32");
            let id = ChunkId {
                cid: meta.cid,
                doc_index,
            };
            let ciphertext = ciphertexts[ct_cursor].clone();
            ct_cursor += 1;
            self.chunks.entry(id).or_insert_with(|| StoredDocChunk {
                id,
                hlc_ts: meta.hlc_ts,
                node_id: meta.node_id,
                block_nonce,
                domain_tag: DOMAIN_TAG_DOC,
                doc_meta: doc_meta.clone(),
                ciphertext,
                ref_count: 0,
            });
            self.apply_doc_op_meta(doc_meta, stamp, Some(id));
        }
    }

    fn apply_doc_op_meta(&mut self, doc_meta: &DocOpMeta, stamp: LwwStamp, chunk: Option<ChunkId>) {
        let key = (doc_meta.collection.clone(), doc_meta.doc_id.clone());
        let doc = self.docs.entry(key).or_insert_with(|| {
            CrdtDocMeta::new(
                doc_meta.collection.clone(),
                doc_meta.doc_id.clone(),
                doc_meta.scope.clone(),
            )
        });
        let chunks = &mut self.chunks;

        if matches!(doc_meta.op_kind, DocOpKindMeta::DeleteDoc) {
            if doc.tombstone.is_none_or(|prev| stamp > prev) {
                doc.tombstone = Some(stamp);
                release_doc_slots_up_to(chunks, doc, stamp);
            }
            return;
        }

        if doc.tombstone.is_some_and(|t| stamp <= t) {
            return;
        }
        let chunk_id = chunk.expect("non-DeleteDoc must supply ChunkId");

        for field in doc_meta.op_kind.fields() {
            match field {
                FieldOpMeta::Scalar { name } => {
                    if let Some(map) = doc.maps.get_mut(name) {
                        let beats_field = map.scalar_slot.is_none_or(|(prev, _)| stamp > prev)
                            && map.full_map.is_none_or(|(prev, _)| stamp > prev)
                            && map.ensure_map_owner.is_none_or(|(prev, _)| stamp > prev);
                        if beats_field {
                            replace_slot(chunks, &mut map.scalar_slot, Some((stamp, chunk_id)));
                            clear_slot_if(chunks, &mut map.full_map, |s, _| s <= stamp);
                            clear_slot_if(chunks, &mut map.ensure_map_owner, |s, _| s <= stamp);
                            for entry in map.keys.values_mut() {
                                clear_slot_if(chunks, &mut entry.scalar_slot, |s, _| s <= stamp);
                                clear_slot_if(chunks, &mut entry.map_slot, |s, _| s <= stamp);
                                clear_slot_if(chunks, &mut entry.tombstone_slot, |s, _| s <= stamp);
                            }
                            map.keys.retain(|_, entry| !entry.is_empty());
                        }
                    } else if doc.scalars.get(name).is_none_or(|(prev, _)| stamp > *prev) {
                        let slot = doc.scalars.entry(name.clone()).or_insert_with(|| {
                            inc_ref(chunks, chunk_id);
                            (stamp, chunk_id)
                        });
                        if slot.0 != stamp || slot.1 != chunk_id {
                            let mut opt = Some(*slot);
                            replace_slot(chunks, &mut opt, Some((stamp, chunk_id)));
                            *slot = opt.expect("just set Some");
                        }
                    }
                }
                FieldOpMeta::MapFull { name } => {
                    let map = promote_scalar_to_map(chunks, doc, name);
                    if map.scalar_slot.is_some_and(|(s, _)| stamp <= s) {
                        continue;
                    }
                    if map.full_map.is_none_or(|(prev, _)| stamp > prev) {
                        replace_slot(chunks, &mut map.full_map, Some((stamp, chunk_id)));
                        clear_slot_if(chunks, &mut map.scalar_slot, |s, _| s < stamp);
                        clear_slot_if(chunks, &mut map.ensure_map_owner, |s, _| s <= stamp);
                        for entry in map.keys.values_mut() {
                            clear_slot_if(chunks, &mut entry.scalar_slot, |s, _| s <= stamp);
                            clear_slot_if(chunks, &mut entry.map_slot, |s, _| s <= stamp);
                            clear_slot_if(chunks, &mut entry.tombstone_slot, |s, _| s <= stamp);
                        }
                        map.keys.retain(|_, entry| !entry.is_empty());
                    }
                }
                FieldOpMeta::MapDelta {
                    name,
                    ensure_map,
                    ops,
                } => {
                    let mut field_cutoff = doc.tombstone;
                    let map = promote_scalar_to_map(chunks, doc, name);
                    if let Some((s, _)) = map.scalar_slot {
                        field_cutoff = Some(field_cutoff.map_or(s, |c| c.max(s)));
                    }
                    if let Some((s, _)) = map.full_map {
                        field_cutoff = Some(field_cutoff.map_or(s, |c| c.max(s)));
                    }
                    if field_cutoff.is_some_and(|c| stamp <= c) {
                        continue;
                    }

                    let has_non_remove = ops.iter().any(|op| op.kind != MapKeyOpKind::Remove);
                    if *ensure_map && map.ensure_map_owner.is_none_or(|(prev, _)| stamp > prev) {
                        replace_slot(chunks, &mut map.ensure_map_owner, Some((stamp, chunk_id)));
                    }
                    if *ensure_map || has_non_remove {
                        clear_slot_if(chunks, &mut map.scalar_slot, |s, _| s < stamp);
                    }

                    for op in ops {
                        if is_dominated_by_ancestor(&map.keys, &op.parent_hashes, stamp) {
                            continue;
                        }
                        let (mut updated, suppress_equal) =
                            (false, op.kind != MapKeyOpKind::SetMap);
                        {
                            let entry = map.keys.entry(op.key_hash).or_default();
                            if entry.parent_hashes.is_empty() && !op.parent_hashes.is_empty() {
                                entry.parent_hashes = op.parent_hashes.clone();
                            }
                            match op.kind {
                                MapKeyOpKind::SetScalar => {
                                    if entry.max_stamp().is_none_or(|prev| stamp > prev) {
                                        replace_slot(
                                            chunks,
                                            &mut entry.scalar_slot,
                                            Some((stamp, chunk_id)),
                                        );
                                        clear_slot_if(chunks, &mut entry.map_slot, |s, _| {
                                            s <= stamp
                                        });
                                        clear_slot_if(chunks, &mut entry.tombstone_slot, |s, _| {
                                            s <= stamp
                                        });
                                        updated = true;
                                    }
                                }
                                MapKeyOpKind::Remove => {
                                    if entry.max_stamp().is_none_or(|prev| stamp > prev) {
                                        replace_slot(
                                            chunks,
                                            &mut entry.tombstone_slot,
                                            Some((stamp, chunk_id)),
                                        );
                                        clear_slot_if(chunks, &mut entry.scalar_slot, |s, _| {
                                            s <= stamp
                                        });
                                        clear_slot_if(chunks, &mut entry.map_slot, |s, _| {
                                            s <= stamp
                                        });
                                        updated = true;
                                    }
                                }
                                MapKeyOpKind::SetMap => {
                                    if entry.max_stamp().is_none_or(|prev| stamp > prev) {
                                        replace_slot(
                                            chunks,
                                            &mut entry.map_slot,
                                            Some((stamp, chunk_id)),
                                        );
                                        clear_slot_if(chunks, &mut entry.scalar_slot, |s, _| {
                                            s < stamp
                                        });
                                        clear_slot_if(chunks, &mut entry.tombstone_slot, |s, _| {
                                            s < stamp
                                        });
                                        updated = true;
                                    }
                                }
                            }
                        }

                        if updated {
                            let target_hash = op.key_hash;
                            for (desc_hash, desc) in &mut map.keys {
                                if *desc_hash == target_hash
                                    || !desc.parent_hashes.contains(&target_hash)
                                {
                                    continue;
                                }
                                let pred = |s: LwwStamp, _: ChunkId| {
                                    if suppress_equal {
                                        s <= stamp
                                    } else {
                                        s < stamp
                                    }
                                };
                                clear_slot_if(chunks, &mut desc.scalar_slot, pred);
                                clear_slot_if(chunks, &mut desc.map_slot, pred);
                                clear_slot_if(chunks, &mut desc.tombstone_slot, pred);
                            }
                        }
                    }

                    map.keys.retain(|_, entry| !entry.is_empty());
                }
            }
        }
    }

    fn compact_metadata_and_gc(&mut self, horizon_hlc: Hlc) -> (usize, usize, usize) {
        let chunks = &mut self.chunks;
        let mut flattened_docs = 0usize;

        for doc in self.docs.values_mut() {
            let mut had_flattened_tombstone = false;
            if doc.tombstone.is_some_and(|tomb| tomb.hlc_ts <= horizon_hlc) {
                doc.tombstone = None;
                had_flattened_tombstone = true;
            }

            for map in doc.maps.values_mut() {
                let full_stamp = map.full_map.map(|(s, _)| s);
                let mut drop_tombstones = Vec::new();
                for (&key_hash, entry) in &map.keys {
                    let Some((tomb_stamp, _)) = entry.tombstone_slot else {
                        continue;
                    };
                    if tomb_stamp.hlc_ts > horizon_hlc {
                        continue;
                    }
                    let blocked_by_full = full_stamp.is_some_and(|fs| fs < tomb_stamp);
                    let blocked_by_ancestor_map = entry.parent_hashes.iter().any(|anc_hash| {
                        map.keys
                            .get(anc_hash)
                            .and_then(|anc| anc.map_slot)
                            .is_some_and(|(ms, _)| ms < tomb_stamp)
                    });
                    if !blocked_by_full && !blocked_by_ancestor_map {
                        drop_tombstones.push(key_hash);
                    }
                }
                for key_hash in drop_tombstones {
                    if let Some(entry) = map.keys.get_mut(&key_hash) {
                        replace_slot(chunks, &mut entry.tombstone_slot, None);
                    }
                }
                map.keys.retain(|_, entry| !entry.is_empty());
            }
            doc.maps.retain(|_, map| !map.is_empty());

            if had_flattened_tombstone && doc.is_empty() {
                flattened_docs += 1;
            }
        }
        self.docs.retain(|_, doc| !doc.is_empty());

        let to_delete: Vec<ChunkId> = chunks
            .iter()
            .filter(|(_, c)| c.ref_count == 0 && c.hlc_ts <= horizon_hlc)
            .map(|(&id, _)| id)
            .collect();
        let reclaimed_chunks = to_delete.len();
        let mut reclaimed_bytes = 0usize;
        for id in to_delete {
            if let Some(removed) = chunks.remove(&id) {
                reclaimed_bytes = reclaimed_bytes.saturating_add(removed.ciphertext.len());
            }
        }

        (reclaimed_chunks, reclaimed_bytes, flattened_docs)
    }

    fn doc_pre_horizon_chunk_ids(
        &self,
        collection: &str,
        doc_id: &str,
        horizon_hlc: Hlc,
    ) -> Vec<ChunkId> {
        let Some(doc) = self.docs.get(&(collection.to_owned(), doc_id.to_owned())) else {
            return Vec::new();
        };
        let mut ids: Vec<ChunkId> = doc
            .all_chunk_ids()
            .into_iter()
            .filter(|id| {
                self.chunks
                    .get(id)
                    .is_some_and(|chunk| chunk.hlc_ts <= horizon_hlc)
            })
            .collect();
        ids.sort_unstable();
        ids.dedup();
        ids
    }

    #[cfg(test)]
    fn assert_ref_counts_exact(&self) {
        let mut expected: HashMap<ChunkId, usize> = HashMap::new();
        for doc in self.docs.values() {
            for id in doc.all_chunk_ids() {
                *expected.entry(id).or_insert(0) += 1;
            }
        }
        for (&id, chunk) in &self.chunks {
            let count = expected.get(&id).copied().unwrap_or(0);
            assert_eq!(
                chunk.ref_count, count,
                "ref_count mismatch for chunk {id:?}: stored {}, counted {count}",
                chunk.ref_count
            );
        }
        for id in expected.keys() {
            assert!(
                self.chunks.contains_key(id),
                "referenced chunk {id:?} missing from doc_chunks"
            );
        }
    }
}

fn promote_scalar_to_map<'a>(
    chunks: &mut HashMap<ChunkId, StoredDocChunk>,
    doc: &'a mut CrdtDocMeta,
    name: &str,
) -> &'a mut MapFieldMeta {
    let existing_scalar = doc.scalars.remove(name);
    let map = doc.maps.entry(name.to_owned()).or_default();
    if let Some((s, id)) = existing_scalar
        && let Some((_, prev_id)) = map.scalar_slot.replace((s, id))
    {
        dec_ref(chunks, prev_id);
    }
    map
}

fn is_dominated_by_ancestor(
    keys: &HashMap<[u8; 16], MapKeyMeta>,
    parent_hashes: &[[u8; 16]],
    stamp: LwwStamp,
) -> bool {
    parent_hashes.iter().any(|anc_hash| {
        let Some(anc) = keys.get(anc_hash) else {
            return false;
        };
        anc.scalar_slot.is_some_and(|(s, _)| s >= stamp)
            || anc.tombstone_slot.is_some_and(|(s, _)| s >= stamp)
            || anc.map_slot.is_some_and(|(s, _)| s > stamp)
    })
}

fn release_doc_slots_up_to(
    chunks: &mut HashMap<ChunkId, StoredDocChunk>,
    doc: &mut CrdtDocMeta,
    stamp: LwwStamp,
) {
    let stale_scalars: Vec<String> = doc
        .scalars
        .iter()
        .filter(|(_, (s, _))| *s <= stamp)
        .map(|(k, _)| k.clone())
        .collect();
    for k in stale_scalars {
        if let Some((_, id)) = doc.scalars.remove(&k) {
            dec_ref(chunks, id);
        }
    }
    for map in doc.maps.values_mut() {
        clear_slot_if(chunks, &mut map.scalar_slot, |s, _| s <= stamp);
        clear_slot_if(chunks, &mut map.full_map, |s, _| s <= stamp);
        clear_slot_if(chunks, &mut map.ensure_map_owner, |s, _| s <= stamp);
        for entry in map.keys.values_mut() {
            clear_slot_if(chunks, &mut entry.scalar_slot, |s, _| s <= stamp);
            clear_slot_if(chunks, &mut entry.map_slot, |s, _| s <= stamp);
            clear_slot_if(chunks, &mut entry.tombstone_slot, |s, _| s <= stamp);
        }
        map.keys.retain(|_, entry| !entry.is_empty());
    }
    doc.maps.retain(|_, map| !map.is_empty());
}

fn release_doc_pre_horizon_slots(
    chunks: &mut HashMap<ChunkId, StoredDocChunk>,
    doc: &mut CrdtDocMeta,
    horizon_hlc: Hlc,
) {
    let pre_horizon = |chunk_id: ChunkId, chunks: &HashMap<ChunkId, StoredDocChunk>| {
        chunks
            .get(&chunk_id)
            .is_some_and(|c| c.hlc_ts <= horizon_hlc)
    };
    let stale_scalars: Vec<String> = doc
        .scalars
        .iter()
        .filter(|(_, (_, id))| pre_horizon(*id, chunks))
        .map(|(k, _)| k.clone())
        .collect();
    for k in stale_scalars {
        if let Some((_, id)) = doc.scalars.remove(&k) {
            dec_ref(chunks, id);
        }
    }
    for map in doc.maps.values_mut() {
        if let Some((_, id)) = map.scalar_slot
            && pre_horizon(id, chunks)
        {
            replace_slot(chunks, &mut map.scalar_slot, None);
        }
        if let Some((_, id)) = map.full_map
            && pre_horizon(id, chunks)
        {
            replace_slot(chunks, &mut map.full_map, None);
        }
        if let Some((_, id)) = map.ensure_map_owner
            && pre_horizon(id, chunks)
        {
            replace_slot(chunks, &mut map.ensure_map_owner, None);
        }
        for entry in map.keys.values_mut() {
            if let Some((_, id)) = entry.scalar_slot
                && pre_horizon(id, chunks)
            {
                replace_slot(chunks, &mut entry.scalar_slot, None);
            }
            if let Some((_, id)) = entry.map_slot
                && pre_horizon(id, chunks)
            {
                replace_slot(chunks, &mut entry.map_slot, None);
            }
            if let Some((_, id)) = entry.tombstone_slot
                && pre_horizon(id, chunks)
            {
                replace_slot(chunks, &mut entry.tombstone_slot, None);
            }
        }
        map.keys.retain(|_, entry| !entry.is_empty());
    }
    doc.maps.retain(|_, map| !map.is_empty());
}

#[derive(Debug, Clone)]
struct PinnedCut {
    state: CrdtState,
    frontier: Vec<Cid>,
    cut_hlc: Hlc,
    horizon_hlc: Hlc,
    horizon_frontier: Vec<Cid>,
    boundary_anchors: Vec<Cid>,
    cut_block_targets: Vec<CutBlockTarget>,
}

fn merge_cut_boundary_anchors(
    base_anchors: &[Cid],
    in_scope_cids: impl IntoIterator<Item = Cid>,
) -> Vec<Cid> {
    let mut merged = Vec::with_capacity(base_anchors.len());
    merged.extend_from_slice(base_anchors);
    merged.extend(in_scope_cids);
    merged.sort_unstable();
    merged.dedup();
    merged
}

/// Transport-agnostic **Authority** engine pairing [`CausalRouter`] with value-free `crdt_docs`
/// metadata tracking, ref-counted `doc_chunks` garbage collection, `CompactedDocCheckpoint` CAS
/// folding, and paginated Causal-Cut Bootstrap.
///
/// # Examples
///
/// ```
/// use std::sync::Arc;
/// use loam_authority::BlindCrdtEngine;
/// use loam_core::{BootstrapRequest, ManualClock, SyncFilter};
///
/// let mut engine = BlindCrdtEngine::new(Some(30_000), Arc::new(ManualClock::new(1_000)));
/// let page = engine
///     .bootstrap(&BootstrapRequest {
///         filter: SyncFilter::Full,
///         cut_seq: None,
///         cursor: None,
///         limit: 32,
///     })
///     .unwrap();
/// assert_eq!(page.cut_seq, 0);
/// assert!(page.chunks.is_empty());
/// ```
pub struct BlindCrdtEngine {
    router: CausalRouter,
    state: CrdtState,
    active_cuts: BTreeMap<u64, PinnedCut>,
}

impl std::fmt::Debug for BlindCrdtEngine {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BlindCrdtEngine")
            .field("router", &self.router)
            .field("live_docs", &self.state.docs.len())
            .field("live_chunks", &self.state.chunks.len())
            .field("pinned_cuts", &self.active_cuts.len())
            .finish()
    }
}

impl BlindCrdtEngine {
    /// Creates a new empty [`BlindCrdtEngine`].
    #[must_use]
    pub fn new(max_clock_skew_ms: Option<u64>, clock: Arc<dyn Clock>) -> Self {
        Self {
            router: CausalRouter::new(max_clock_skew_ms, clock),
            state: CrdtState::default(),
            active_cuts: BTreeMap::new(),
        }
    }

    /// Borrows the underlying [`CausalRouter`].
    #[must_use]
    pub const fn router(&self) -> &CausalRouter {
        &self.router
    }

    pub(crate) const fn router_mut(&mut self) -> &mut CausalRouter {
        &mut self.router
    }

    /// Returns the number of encrypted **Document** chunks currently retained in `doc_chunks`.
    #[must_use]
    pub fn live_chunk_count(&self) -> usize {
        self.state.chunks.len()
    }

    /// Returns the number of **Document** metadata entries currently tracked in `crdt_docs`.
    #[must_use]
    pub fn live_doc_count(&self) -> usize {
        self.state.docs.len()
    }

    /// Validates and sequences an encrypted push batch via [`CausalRouter`], then folds newly
    /// sequenced block metadata and encrypted chunks into `crdt_docs` / `doc_chunks`.
    ///
    /// # Errors
    ///
    /// Returns any [`AuthorityApiError`] raised by [`CausalRouter::push_encrypted_blocks`].
    pub fn push_encrypted_blocks(
        &mut self,
        req: &RelayPushRequest,
    ) -> Result<RelayPushResponse, AuthorityApiError> {
        let (resp, sequenced) = self.router.push_encrypted_blocks_with_sequenced(req)?;
        for seq in sequenced {
            let parts = self
                .router
                .sequenced_block_parts(seq)
                .expect("just sequenced block must exist");
            self.state
                .apply_sequenced_block(parts.meta, parts.block_nonce, parts.ciphertexts);
        }
        Ok(resp)
    }

    /// Pulls matching (optionally sliced) encrypted blocks via [`CausalRouter`].
    ///
    /// # Errors
    ///
    /// Returns any [`AuthorityApiError`] raised by [`CausalRouter::pull_encrypted_blocks`].
    pub fn pull_encrypted_blocks(
        &self,
        req: &RelayPullRequest,
    ) -> Result<RelayPullResponse, AuthorityApiError> {
        self.router.pull_encrypted_blocks(req)
    }

    /// Advances the **Stability Horizon** to `horizon_hlc`, prunes `causal_log`, flattens winning
    /// pre-horizon tombstones, retains `MapDelta` `Remove` tombstones needed over older live
    /// `MapFull` chunks (or older ancestor `SetMap` entries), and deletes zero-ref pre-horizon
    /// chunks without decrypting any payload.
    ///
    /// # Errors
    ///
    /// Returns [`AuthorityApiError`] (`invalid_request`, 400) if `horizon_hlc` moves backward or
    /// uses the reserved `u64::MAX` timestamp.
    pub fn compact_to_horizon(
        &mut self,
        horizon_hlc: Hlc,
    ) -> Result<CompactionSummary, AuthorityApiError> {
        let prune = self.router.prune_up_to_horizon(horizon_hlc)?;
        self.active_cuts
            .retain(|&cut_seq, _| cut_seq >= prune.max_pruned_seq);
        let (reclaimed_chunks, reclaimed_bytes, flattened_docs) =
            self.state.compact_metadata_and_gc(horizon_hlc);
        Ok(CompactionSummary {
            prune,
            reclaimed_chunks,
            reclaimed_bytes,
            flattened_docs,
        })
    }

    /// Returns the optimistic CAS `expected_chunk_set_hash` over all pre-horizon chunks
    /// (`hlc_ts <= horizon_hlc`) currently referenced by `(collection, doc_id)`, or `None` if no
    /// such chunks remain.
    #[must_use]
    pub fn doc_pre_horizon_chunk_set_hash(
        &self,
        collection: &str,
        doc_id: &str,
        horizon_hlc: Hlc,
    ) -> Option<[u8; 32]> {
        let ids = self
            .state
            .doc_pre_horizon_chunk_ids(collection, doc_id, horizon_hlc);
        (!ids.is_empty()).then(|| compute_chunk_set_hash(&ids))
    }

    /// Atomically replaces fragmented pre-horizon chunks (`hlc_ts <= req.horizon_hlc`) for a
    /// single **Document** with one encrypted `CompactedDocCheckpoint` chunk when
    /// `req.expected_chunk_set_hash` matches.
    ///
    /// # Errors
    ///
    /// Returns [`AuthorityApiError`] without mutating state on:
    /// - `invalid_request` (400): invalid DTO, empty ciphertext, `horizon_hlc == Hlc::ZERO`, or
    ///   mismatched `checkpoint_cid`.
    /// - `scope_conflict` (409): mismatched collection scopedness or document immutable scope.
    /// - `checkpoint_conflict` (409): `horizon_hlc > current_horizon` or mismatched/empty
    ///   `expected_chunk_set_hash`.
    pub fn apply_checkpoint(
        &mut self,
        req: &CompactedDocCheckpointRequest,
    ) -> Result<usize, AuthorityApiError> {
        req.validate().map_err(|e| {
            AuthorityApiError::invalid_request(format!("invalid checkpoint metadata: {e}"))
        })?;
        if req.ciphertext.is_empty() {
            return Err(AuthorityApiError::invalid_request(
                "checkpoint ciphertext cannot be empty",
            ));
        }
        if req.horizon_hlc == Hlc::ZERO {
            return Err(AuthorityApiError::invalid_request(
                "checkpoint horizon_hlc must be > Hlc::ZERO",
            ));
        }
        if req.horizon_hlc > self.router.horizon_hlc() {
            return Err(AuthorityApiError::checkpoint_conflict(format!(
                "checkpoint horizon_hlc {:?} exceeds current horizon {:?}",
                req.horizon_hlc,
                self.router.horizon_hlc()
            )));
        }
        let expected_cid = compute_checkpoint_cid(
            req.horizon_hlc,
            req.node_id,
            req.expected_chunk_set_hash,
            &req.doc_meta,
        )
        .map_err(|e| {
            AuthorityApiError::invalid_request(format!("checkpoint cid computation failed: {e}"))
        })?;
        if req.checkpoint_cid != expected_cid {
            return Err(AuthorityApiError::invalid_request(format!(
                "checkpoint_cid {} does not match computed digest {expected_cid}",
                req.checkpoint_cid
            )));
        }

        let col = req.doc_meta.collection.as_str();
        let doc_id = req.doc_meta.doc_id.as_str();
        let scope = req.doc_meta.scope.as_deref();
        if let Some(is_scoped) = self.router.collection_is_scoped(col)
            && is_scoped != scope.is_some()
        {
            return Err(AuthorityApiError::scope_conflict(format!(
                "Collection '{col}' scope presence mismatch in checkpoint"
            )));
        }
        if let Some(false) = self.router.doc_scope_matches(col, doc_id, scope) {
            return Err(AuthorityApiError::scope_conflict(format!(
                "Document '{col}:{doc_id}' immutable scope mismatch in checkpoint"
            )));
        }
        if let Some(existing_doc) = self.state.docs.get(&(col.to_owned(), doc_id.to_owned()))
            && existing_doc.scope.as_deref() != scope
        {
            return Err(AuthorityApiError::scope_conflict(format!(
                "Document '{col}:{doc_id}' scope mismatch against crdt_docs"
            )));
        }

        let pre_horizon_ids = self
            .state
            .doc_pre_horizon_chunk_ids(col, doc_id, req.horizon_hlc);
        if pre_horizon_ids.is_empty() {
            return Err(AuthorityApiError::checkpoint_conflict(format!(
                "no live pre-horizon chunks exist for '{col}:{doc_id}'"
            )));
        }
        let actual_hash = compute_chunk_set_hash(&pre_horizon_ids);
        if actual_hash != req.expected_chunk_set_hash {
            return Err(AuthorityApiError::checkpoint_conflict(format!(
                "expected_chunk_set_hash mismatch for '{col}:{doc_id}'"
            )));
        }

        let doc_key = (col.to_owned(), doc_id.to_owned());
        if let Some(doc) = self.state.docs.get_mut(&doc_key) {
            release_doc_pre_horizon_slots(&mut self.state.chunks, doc, req.horizon_hlc);
        }

        let cp_id = ChunkId {
            cid: req.checkpoint_cid,
            doc_index: 0,
        };
        let cp_stamp = LwwStamp::new(req.horizon_hlc, req.node_id);
        self.state.chunks.insert(
            cp_id,
            StoredDocChunk {
                id: cp_id,
                hlc_ts: req.horizon_hlc,
                node_id: req.node_id,
                block_nonce: req.block_nonce,
                domain_tag: DOMAIN_TAG_CHECKPOINT,
                doc_meta: req.doc_meta.clone(),
                ciphertext: req.ciphertext.clone(),
                ref_count: 0,
            },
        );
        self.state
            .apply_doc_op_meta(&req.doc_meta, cp_stamp, Some(cp_id));

        let mut replaced = 0usize;
        for old_id in pre_horizon_ids {
            if self
                .state
                .chunks
                .get(&old_id)
                .is_some_and(|c| c.ref_count == 0)
            {
                self.state.chunks.remove(&old_id);
                replaced += 1;
            }
        }
        if self
            .state
            .chunks
            .get(&cp_id)
            .is_some_and(|c| c.ref_count == 0)
        {
            self.state.chunks.remove(&cp_id);
        }

        Ok(replaced)
    }

    /// Streams paginated Causal-Cut Bootstrap responses anchored to one consistent `cut_seq`,
    /// returning live encrypted chunks, surviving pre-horizon metadata watermarks, `cut_hlc`,
    /// `horizon_hlc`, `horizon_frontier`, `frontier`, `boundary_anchors`, and `next_cursor`.
    ///
    /// # Errors
    ///
    /// Returns [`AuthorityApiError`] on invalid pagination/filter parameters (`invalid_request`,
    /// 400) or when the requested `cut_seq` has already been compacted away (`join_state_mismatch`,
    /// 409).
    pub fn bootstrap(
        &mut self,
        req: &BootstrapRequest,
    ) -> Result<BootstrapResponse, AuthorityApiError> {
        if req.limit == 0 {
            return Err(AuthorityApiError::invalid_request(
                "bootstrap limit must be >= 1",
            ));
        }
        req.filter.validate().map_err(|e| {
            AuthorityApiError::invalid_request(format!("invalid SyncFilter in bootstrap: {e}"))
        })?;
        self.router
            .validate_filter_against_collections(&req.filter)?;
        if req.cursor.is_some() && req.cut_seq.is_none() {
            return Err(AuthorityApiError::invalid_request(
                "bootstrap continuation cursor requires pinned cut_seq",
            ));
        }

        let latest = self.router.latest_causal_seq();
        let cut_seq = match req.cut_seq {
            None => latest,
            Some(seq) if seq > latest => {
                return Err(AuthorityApiError::invalid_request(format!(
                    "bootstrap cut_seq {seq} exceeds latest_causal_seq {latest}"
                )));
            }
            Some(seq) if seq < self.router.max_pruned_seq() => {
                return Err(AuthorityApiError::join_state_mismatch(
                    format!(
                        "bootstrap cut_seq {seq} is below max_pruned_seq {}",
                        self.router.max_pruned_seq()
                    ),
                    self.router.horizon_hlc(),
                    self.router.max_pruned_seq(),
                ));
            }
            Some(seq) => seq,
        };

        if cut_seq == 0 {
            return Ok(BootstrapResponse {
                cut_seq: 0,
                cut_hlc: self.router.horizon_hlc(),
                horizon_hlc: self.router.horizon_hlc(),
                horizon_frontier: self.router.cached_horizon_frontier(),
                frontier: Vec::new(),
                boundary_anchors: self.router.compacted_anchors(),
                chunks: Vec::new(),
                docs: Vec::new(),
                next_cursor: None,
            });
        }

        let cap = req.limit.min(MAX_PULL_LIMIT) as usize;
        let (
            docs_out,
            chunks_out,
            next_cursor,
            cut_hlc,
            horizon_hlc,
            horizon_frontier,
            frontier,
            boundary_anchors,
        ) = if let Some(pinned) = self.active_cuts.get(&cut_seq) {
            let (docs, chunks, next_cursor) =
                paginate_crdt_state(&pinned.state, &req.filter, req.cursor.as_ref(), cap);
            let boundary_anchors = merge_cut_boundary_anchors(
                &pinned.boundary_anchors,
                pinned
                    .cut_block_targets
                    .iter()
                    .filter(|entry| {
                        req.filter.is_full()
                            || entry
                                .targets
                                .iter()
                                .any(|(col, scope)| req.filter.matches(col, scope.as_deref()))
                    })
                    .map(|entry| entry.cid),
            );
            (
                docs,
                chunks,
                next_cursor,
                pinned.cut_hlc,
                pinned.horizon_hlc,
                pinned.horizon_frontier.clone(),
                pinned.frontier.clone(),
                boundary_anchors,
            )
        } else if cut_seq == latest {
            let (docs, chunks, next_cursor) =
                paginate_crdt_state(&self.state, &req.filter, req.cursor.as_ref(), cap);
            let (frontier, cut_hlc) = self.router.frontier_and_cut_hlc_at_seq(cut_seq);
            let horizon_hlc = self.router.horizon_hlc();
            let horizon_frontier = self.router.cached_horizon_frontier();
            let base_boundary_anchors = self.router.compacted_anchors();
            let boundary_anchors = merge_cut_boundary_anchors(
                &base_boundary_anchors,
                self.router.in_scope_cids_up_to(cut_seq, &req.filter),
            );
            if next_cursor.is_some() {
                let cut_block_targets = self.router.snapshot_cut_block_targets(cut_seq);
                while self.active_cuts.len() >= MAX_PINNED_CUTS {
                    self.active_cuts.pop_first();
                }
                self.active_cuts.insert(
                    cut_seq,
                    PinnedCut {
                        state: self.state.clone(),
                        frontier: frontier.clone(),
                        cut_hlc,
                        horizon_hlc,
                        horizon_frontier: horizon_frontier.clone(),
                        boundary_anchors: base_boundary_anchors,
                        cut_block_targets,
                    },
                );
            }
            (
                docs,
                chunks,
                next_cursor,
                cut_hlc,
                horizon_hlc,
                horizon_frontier,
                frontier,
                boundary_anchors,
            )
        } else if self.router.horizon_hlc() == Hlc::ZERO {
            let mut replayed = CrdtState::default();
            for seq in self.router.sequenced_seqs_up_to(cut_seq) {
                let parts = self
                    .router
                    .sequenced_block_parts(seq)
                    .expect("seq <= cut_seq exists");
                replayed.apply_sequenced_block(parts.meta, parts.block_nonce, parts.ciphertexts);
            }
            let (docs, chunks, next_cursor) =
                paginate_crdt_state(&replayed, &req.filter, req.cursor.as_ref(), cap);
            let (frontier, cut_hlc) = self.router.frontier_and_cut_hlc_at_seq(cut_seq);
            let horizon_hlc = self.router.horizon_hlc();
            let horizon_frontier = self.router.cached_horizon_frontier();
            let base_boundary_anchors = self.router.compacted_anchors();
            let boundary_anchors = merge_cut_boundary_anchors(
                &base_boundary_anchors,
                self.router.in_scope_cids_up_to(cut_seq, &req.filter),
            );
            if next_cursor.is_some() {
                let cut_block_targets = self.router.snapshot_cut_block_targets(cut_seq);
                while self.active_cuts.len() >= MAX_PINNED_CUTS {
                    self.active_cuts.pop_first();
                }
                self.active_cuts.insert(
                    cut_seq,
                    PinnedCut {
                        state: replayed,
                        frontier: frontier.clone(),
                        cut_hlc,
                        horizon_hlc,
                        horizon_frontier: horizon_frontier.clone(),
                        boundary_anchors: base_boundary_anchors,
                        cut_block_targets,
                    },
                );
            }
            (
                docs,
                chunks,
                next_cursor,
                cut_hlc,
                horizon_hlc,
                horizon_frontier,
                frontier,
                boundary_anchors,
            )
        } else {
            return Err(AuthorityApiError::join_state_mismatch(
                format!("bootstrap cut_seq {cut_seq} is no longer pinned after compaction"),
                self.router.horizon_hlc(),
                self.router.max_pruned_seq(),
            ));
        };

        Ok(BootstrapResponse {
            cut_seq,
            cut_hlc,
            horizon_hlc,
            horizon_frontier,
            frontier,
            boundary_anchors,
            chunks: chunks_out,
            docs: docs_out,
            next_cursor,
        })
    }
}

fn paginate_crdt_state(
    state: &CrdtState,
    filter: &SyncFilter,
    cursor: Option<&BootstrapCursor>,
    cap: usize,
) -> (
    Vec<BootstrapDocMeta>,
    Vec<BootstrapDocChunk>,
    Option<BootstrapCursor>,
) {
    let start_bound = match cursor {
        Some(c) => Bound::Excluded((c.after_collection.clone(), c.after_doc_id.clone())),
        None => Bound::Unbounded,
    };
    let matching_docs: Vec<(&CrdtDocMeta, Vec<ChunkId>)> = state
        .docs
        .range::<(String, String), _>((start_bound, Bound::Unbounded))
        .map(|(_, doc)| doc)
        .filter(|doc| filter.matches(&doc.collection, doc.scope.as_deref()))
        .take(cap + 1)
        .map(|doc| (doc, doc.all_chunk_ids()))
        .collect();

    let has_more = matching_docs.len() > cap;
    let page_docs = if has_more {
        &matching_docs[..cap]
    } else {
        &matching_docs[..]
    };

    let mut chunk_id_set: BTreeSet<ChunkId> = BTreeSet::new();
    let mut docs_out = Vec::with_capacity(page_docs.len());
    for (doc, doc_chunks) in page_docs {
        docs_out.push(doc.to_bootstrap_meta());
        chunk_id_set.extend(doc_chunks);
    }

    let mut chunks_out: Vec<BootstrapDocChunk> = chunk_id_set
        .into_iter()
        .filter_map(|id| state.chunks.get(&id))
        .map(StoredDocChunk::to_bootstrap_chunk)
        .collect();
    chunks_out.sort_unstable_by_key(|c| (c.hlc_ts, c.cid, c.doc_index));

    let next_cursor = if has_more {
        page_docs.last().map(|(doc, _)| BootstrapCursor {
            after_collection: doc.collection.clone(),
            after_doc_id: doc.doc_id.clone(),
        })
    } else {
        None
    };

    (docs_out, chunks_out, next_cursor)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::sync::Arc;

    use loam_core::{
        BootstrapRequest, Cid, CollectionFilter, CompactedDocCheckpointRequest, CoreError, DocOp,
        DocOpMeta, EncryptedRelayBlock, EncryptionContext, EventBlock, Hlc, Id, LoamMap,
        ManualClock, MapDelta, MapKey, NodeId, PayloadCipher, RelayPushRequest, SyncFilter, Value,
        compute_checkpoint_cid, compute_payload_commitment, encode_doc_op_bytes,
    };
    use sha2::{Digest, Sha256};

    use super::{BlindCrdtEngine, ChunkId, compute_chunk_set_hash};

    struct UnitCipher;

    impl PayloadCipher for UnitCipher {
        fn encrypt_doc(
            &self,
            ctx: &EncryptionContext<'_>,
            plaintext: &[u8],
            aad: &[u8],
        ) -> Result<Vec<u8>, CoreError> {
            let mut hasher = Sha256::new();
            hasher.update(ctx.block_nonce);
            hasher.update(ctx.doc_index.to_be_bytes());
            hasher.update(ctx.domain_tag.to_be_bytes());
            hasher.update(aad);
            let mask: [u8; 32] = hasher.finalize().into();
            Ok(plaintext
                .iter()
                .enumerate()
                .map(|(i, b)| b ^ mask[i % 32])
                .collect())
        }

        fn decrypt_doc(
            &self,
            ctx: &EncryptionContext<'_>,
            ciphertext: &[u8],
            aad: &[u8],
        ) -> Result<Vec<u8>, CoreError> {
            self.encrypt_doc(ctx, ciphertext, aad)
        }

        fn hash_map_path(
            &self,
            collection: &str,
            scope: Option<&str>,
            doc_id: &str,
            field_name: &str,
            path: &[&MapKey],
        ) -> Result<[u8; 16], CoreError> {
            let mut hasher = Sha256::new();
            hasher.update(collection.as_bytes());
            hasher.update(scope.unwrap_or("").as_bytes());
            hasher.update(doc_id.as_bytes());
            hasher.update(field_name.as_bytes());
            for seg in path {
                hasher.update(format!("{seg:?}").as_bytes());
            }
            let digest: [u8; 32] = hasher.finalize().into();
            let mut out = [0u8; 16];
            out.copy_from_slice(&digest[..16]);
            Ok(out)
        }
    }

    fn key_hash(doc_id: &str, field: &str, path: &[&MapKey]) -> [u8; 16] {
        UnitCipher
            .hash_map_path("tasks", Some("proj:A"), doc_id, field, path)
            .expect("hash")
    }

    fn push_enc(engine: &mut BlindCrdtEngine, block: &EventBlock, nonce_byte: u8) {
        let enc = EncryptedRelayBlock::from_event_block(block, [nonce_byte; 16], &UnitCipher)
            .expect("encrypt");
        engine
            .push_encrypted_blocks(&RelayPushRequest {
                node_id: block.node_id,
                blocks: vec![enc],
            })
            .expect("push");
        engine.state.assert_ref_counts_exact();
    }

    fn scoped_block(
        parents: Vec<Cid>,
        doc_id: &str,
        scope: &str,
        op: DocOp,
        hlc_ms: u64,
        node: NodeId,
    ) -> EventBlock {
        let id = Id::raw("tasks", doc_id);
        EventBlock::new_scoped(
            parents,
            BTreeMap::from([(id.clone(), op)]),
            BTreeMap::from([(id, scope.to_string())]),
            Hlc::new(hlc_ms, 0),
            node,
        )
        .expect("block")
    }

    #[test]
    fn pre_horizon_map_delta_remove_retained_over_live_older_map_full() {
        let mut engine = BlindCrdtEngine::new(None, Arc::new(ManualClock::new(10_000)));
        let node = NodeId([0x01; 32]);

        let mut initial_map = LoamMap::new();
        initial_map.insert(MapKey::Text("k1".to_string()), Value::Integer(1));
        initial_map.insert(MapKey::Text("k2".to_string()), Value::Integer(2));
        let b_full = scoped_block(
            vec![],
            "t1",
            "proj:A",
            DocOp::Upsert(BTreeMap::from([
                ("project_id".to_string(), Value::Text("proj:A".to_string())),
                ("meta".to_string(), Value::Map(initial_map)),
            ])),
            100,
            node,
        );
        push_enc(&mut engine, &b_full, 1);

        let b_rem = scoped_block(
            vec![b_full.cid],
            "t1",
            "proj:A",
            DocOp::Patch {
                fields: BTreeMap::new(),
                maps: BTreeMap::from([(
                    "meta".to_string(),
                    MapDelta::new().remove(MapKey::Text("k1".to_string())),
                )]),
            },
            150,
            node,
        );
        push_enc(&mut engine, &b_rem, 2);

        // Compact past both b_full (100) and b_rem (150).
        engine
            .compact_to_horizon(Hlc::new(200, 0))
            .expect("compact 200");
        engine.state.assert_ref_counts_exact();

        // Both the older MapFull chunk AND the MapDelta Remove tombstone chunk MUST remain live
        // so bootstrap never resurrects k1.
        let k1_hash = key_hash("t1", "meta", &[&MapKey::Text("k1".to_string())]);
        let doc = engine
            .state
            .docs
            .get(&("tasks".to_string(), "t1".to_string()))
            .expect("doc retained");
        let meta_field = doc.maps.get("meta").expect("meta retained");
        assert!(meta_field.full_map.is_some());
        assert!(
            meta_field
                .keys
                .get(&k1_hash)
                .is_some_and(|e| e.tombstone_slot.is_some()),
            "MapDelta Remove tombstone must be retained over live older MapFull"
        );
        assert!(engine.state.chunks.contains_key(&ChunkId {
            cid: b_full.cid,
            doc_index: 0
        }));
        assert!(engine.state.chunks.contains_key(&ChunkId {
            cid: b_rem.cid,
            doc_index: 0
        }));
    }

    #[test]
    fn nested_parent_hashes_enforce_adr0007_ancestor_dominance_and_delta_slot_drop() {
        let mut engine = BlindCrdtEngine::new(None, Arc::new(ManualClock::new(10_000)));
        let node = NodeId([0x02; 32]);
        let outer = MapKey::Text("outer".to_string());
        let inner = MapKey::Text("inner".to_string());
        let outer_hash = key_hash("t1", "meta", &[&outer]);
        let inner_hash = key_hash("t1", "meta", &[&outer, &inner]);

        // 1. Write nested descendant outer.inner = "old" at HLC 100.
        let b1 = scoped_block(
            vec![],
            "t1",
            "proj:A",
            DocOp::Patch {
                fields: BTreeMap::new(),
                maps: BTreeMap::from([(
                    "meta".to_string(),
                    MapDelta::new().patch(
                        outer.clone(),
                        MapDelta::new().set(inner.clone(), Value::Text("old".to_string())),
                    ),
                )]),
            },
            100,
            node,
        );
        push_enc(&mut engine, &b1, 1);

        // 2. Newer ancestor outer = "scalar-override" at HLC 200 suppresses outer.inner.
        let b2 = scoped_block(
            vec![b1.cid],
            "t1",
            "proj:A",
            DocOp::Patch {
                fields: BTreeMap::new(),
                maps: BTreeMap::from([(
                    "meta".to_string(),
                    MapDelta::new().set(outer.clone(), Value::Text("scalar-override".to_string())),
                )]),
            },
            200,
            node,
        );
        push_enc(&mut engine, &b2, 2);

        {
            let doc = &engine.state.docs[&("tasks".to_string(), "t1".to_string())];
            let meta = &doc.maps["meta"];
            assert!(meta.keys.contains_key(&outer_hash));
            assert!(
                !meta.keys.contains_key(&inner_hash),
                "newer ancestor scalar must suppress older descendant entry"
            );
        }

        // 3. Stale descendant delta arriving out-of-order (via concurrent branch) at HLC 150
        //    must be suppressed by ancestor scalar at HLC 200.
        let b_stale_desc = scoped_block(
            vec![],
            "t1",
            "proj:A",
            DocOp::Patch {
                fields: BTreeMap::new(),
                maps: BTreeMap::from([(
                    "meta".to_string(),
                    MapDelta::new().patch(
                        outer.clone(),
                        MapDelta::new().set(inner.clone(), Value::Text("stale".to_string())),
                    ),
                )]),
            },
            150,
            NodeId([0x03; 32]),
        );
        push_enc(&mut engine, &b_stale_desc, 3);
        let doc = &engine.state.docs[&("tasks".to_string(), "t1".to_string())];
        assert!(!doc.maps["meta"].keys.contains_key(&inner_hash));

        // 4. Compacting through 250 reclaims b1 (100) and b_stale_desc (150) whose slots were
        //    superseded, while keeping b2 (200).
        let summary = engine
            .compact_to_horizon(Hlc::new(250, 0))
            .expect("compact");
        engine.state.assert_ref_counts_exact();
        assert_eq!(summary.reclaimed_chunks, 2);
        assert!(!engine.state.chunks.contains_key(&ChunkId {
            cid: b1.cid,
            doc_index: 0
        }));
        assert!(!engine.state.chunks.contains_key(&ChunkId {
            cid: b_stale_desc.cid,
            doc_index: 0
        }));
        assert!(engine.state.chunks.contains_key(&ChunkId {
            cid: b2.cid,
            doc_index: 0
        }));

        // 5. Out-of-order stale SetScalar arriving after newer Remove on the same key_hash
        //    must be ignored (ref_count == 0) and reclaimed on compaction.
        let k_race = MapKey::Text("race".to_string());
        let b_rem_new = scoped_block(
            vec![b2.cid],
            "t1",
            "proj:A",
            DocOp::Patch {
                fields: BTreeMap::new(),
                maps: BTreeMap::from([(
                    "meta".to_string(),
                    MapDelta::new().remove(k_race.clone()),
                )]),
            },
            400,
            node,
        );
        let b_set_stale = scoped_block(
            vec![],
            "t1",
            "proj:A",
            DocOp::Patch {
                fields: BTreeMap::new(),
                maps: BTreeMap::from([(
                    "meta".to_string(),
                    MapDelta::new().set(k_race.clone(), Value::Integer(1)),
                )]),
            },
            300,
            NodeId([0x04; 32]),
        );
        push_enc(&mut engine, &b_rem_new, 4);
        push_enc(&mut engine, &b_set_stale, 5);
        assert_eq!(
            engine.state.chunks[&ChunkId {
                cid: b_set_stale.cid,
                doc_index: 0
            }]
                .ref_count,
            0,
            "stale SetScalar arriving after newer Remove must not take a ref"
        );
        engine
            .compact_to_horizon(Hlc::new(450, 0))
            .expect("compact 450");
        engine.state.assert_ref_counts_exact();
        assert!(!engine.state.chunks.contains_key(&ChunkId {
            cid: b_set_stale.cid,
            doc_index: 0
        }));

        // 6. Ancestor Remove and SetMap dominance suppress older descendant entries.
        let branch = MapKey::Text("branch".to_string());
        let leaf = MapKey::Text("leaf".to_string());
        let leaf_hash = key_hash("t1", "meta", &[&branch, &leaf]);
        let b_branch_desc = scoped_block(
            vec![b_rem_new.cid],
            "t1",
            "proj:A",
            DocOp::Patch {
                fields: BTreeMap::new(),
                maps: BTreeMap::from([(
                    "meta".to_string(),
                    MapDelta::new().patch(
                        branch.clone(),
                        MapDelta::new().set(leaf.clone(), Value::Text("v".to_string())),
                    ),
                )]),
            },
            500,
            node,
        );
        let b_branch_rem = scoped_block(
            vec![b_branch_desc.cid],
            "t1",
            "proj:A",
            DocOp::Patch {
                fields: BTreeMap::new(),
                maps: BTreeMap::from([(
                    "meta".to_string(),
                    MapDelta::new().remove(branch.clone()),
                )]),
            },
            550,
            node,
        );
        let b_branch_setmap_stale = scoped_block(
            vec![b_branch_desc.cid],
            "t1",
            "proj:A",
            DocOp::Patch {
                fields: BTreeMap::new(),
                maps: BTreeMap::from([(
                    "meta".to_string(),
                    MapDelta::new().set(branch.clone(), Value::Map(LoamMap::new())),
                )]),
            },
            520,
            NodeId([0x05; 32]),
        );
        push_enc(&mut engine, &b_branch_desc, 6);
        push_enc(&mut engine, &b_branch_rem, 7);
        push_enc(&mut engine, &b_branch_setmap_stale, 8);
        assert!(
            !engine.state.docs[&("tasks".to_string(), "t1".to_string())].maps["meta"]
                .keys
                .contains_key(&leaf_hash),
            "ancestor Remove must suppress older descendant entry"
        );
        // SetMap at 520 is older than Remove at 550 so it must not acquire a ref.
        assert_eq!(
            engine.state.chunks[&ChunkId {
                cid: b_branch_setmap_stale.cid,
                doc_index: 0
            }]
                .ref_count,
            0
        );

        // Newer SetMap at 600 replaces Remove at 550 and suppresses older descendant at 580.
        let b_desc_580 = scoped_block(
            vec![],
            "t1",
            "proj:A",
            DocOp::Patch {
                fields: BTreeMap::new(),
                maps: BTreeMap::from([(
                    "meta".to_string(),
                    MapDelta::new().patch(
                        branch.clone(),
                        MapDelta::new().set(leaf.clone(), Value::Text("v580".to_string())),
                    ),
                )]),
            },
            580,
            NodeId([0x06; 32]),
        );
        let b_branch_setmap_600 = scoped_block(
            vec![b_branch_rem.cid],
            "t1",
            "proj:A",
            DocOp::Patch {
                fields: BTreeMap::new(),
                maps: BTreeMap::from([(
                    "meta".to_string(),
                    MapDelta::new().set(branch.clone(), Value::Map(LoamMap::new())),
                )]),
            },
            600,
            node,
        );
        push_enc(&mut engine, &b_desc_580, 9);
        push_enc(&mut engine, &b_branch_setmap_600, 10);
        assert!(
            !engine.state.docs[&("tasks".to_string(), "t1".to_string())].maps["meta"]
                .keys
                .contains_key(&leaf_hash),
            "newer ancestor SetMap must suppress older descendant entry"
        );

        // 7. 2-key MapDelta chunk stays live (ref_count == 1) while only one owned key is
        //    superseded, and drops to 0 (reclaimed) once both keys are superseded.
        let k_a = MapKey::Text("k_a".to_string());
        let k_b = MapKey::Text("k_b".to_string());
        let b_two_keys = scoped_block(
            vec![b_branch_setmap_600.cid],
            "t1",
            "proj:A",
            DocOp::Patch {
                fields: BTreeMap::new(),
                maps: BTreeMap::from([(
                    "meta".to_string(),
                    MapDelta::new()
                        .set(k_a.clone(), Value::Integer(1))
                        .set(k_b.clone(), Value::Integer(2)),
                )]),
            },
            700,
            node,
        );
        let b_sup_a = scoped_block(
            vec![b_two_keys.cid],
            "t1",
            "proj:A",
            DocOp::Patch {
                fields: BTreeMap::new(),
                maps: BTreeMap::from([(
                    "meta".to_string(),
                    MapDelta::new().set(k_a, Value::Integer(10)),
                )]),
            },
            750,
            node,
        );
        push_enc(&mut engine, &b_two_keys, 11);
        push_enc(&mut engine, &b_sup_a, 12);
        let two_id = ChunkId {
            cid: b_two_keys.cid,
            doc_index: 0,
        };
        assert_eq!(engine.state.chunks[&two_id].ref_count, 1);
        engine
            .compact_to_horizon(Hlc::new(800, 0))
            .expect("compact 800");
        assert!(
            engine.state.chunks.contains_key(&two_id),
            "2-key MapDelta chunk must stay live while k_b is unsuperseded"
        );

        let b_sup_b = scoped_block(
            vec![b_sup_a.cid],
            "t1",
            "proj:A",
            DocOp::Patch {
                fields: BTreeMap::new(),
                maps: BTreeMap::from([(
                    "meta".to_string(),
                    MapDelta::new().set(k_b, Value::Integer(20)),
                )]),
            },
            850,
            node,
        );
        push_enc(&mut engine, &b_sup_b, 13);
        assert_eq!(engine.state.chunks[&two_id].ref_count, 0);
        engine
            .compact_to_horizon(Hlc::new(900, 0))
            .expect("compact 900");
        engine.state.assert_ref_counts_exact();
        assert!(
            !engine.state.chunks.contains_key(&two_id),
            "2-key MapDelta chunk must be reclaimed once both owned keys are superseded"
        );
    }

    #[test]
    fn ref_count_stays_exact_across_inserts_supersedes_tombstones_and_checkpoints() {
        let mut engine = BlindCrdtEngine::new(None, Arc::new(ManualClock::new(10_000)));
        let node = NodeId([0x04; 32]);

        let b1 = scoped_block(
            vec![],
            "t1",
            "proj:A",
            DocOp::Upsert(BTreeMap::from([
                ("project_id".to_string(), Value::Text("proj:A".to_string())),
                ("title".to_string(), Value::Text("v1".to_string())),
                ("status".to_string(), Value::Text("open".to_string())),
            ])),
            100,
            node,
        );
        let b2 = scoped_block(
            vec![b1.cid],
            "t1",
            "proj:A",
            DocOp::Upsert(BTreeMap::from([(
                "title".to_string(),
                Value::Text("v2".to_string()),
            )])),
            120,
            node,
        );
        let b3_post = scoped_block(
            vec![b2.cid],
            "t1",
            "proj:A",
            DocOp::Upsert(BTreeMap::from([(
                "status".to_string(),
                Value::Text("done".to_string()),
            )])),
            300,
            node,
        );
        // Concurrent doc t2 deleted before horizon.
        let t2_create = scoped_block(
            vec![],
            "t2",
            "proj:A",
            DocOp::Upsert(BTreeMap::from([
                ("project_id".to_string(), Value::Text("proj:A".to_string())),
                ("title".to_string(), Value::Text("temp".to_string())),
            ])),
            110,
            node,
        );
        let t2_del = scoped_block(
            vec![t2_create.cid],
            "t2",
            "proj:A",
            DocOp::DeleteDoc,
            130,
            node,
        );

        for (i, b) in [b1.clone(), b2.clone(), b3_post.clone(), t2_create, t2_del]
            .iter()
            .enumerate()
        {
            push_enc(&mut engine, b, i as u8 + 1);
        }

        let summary = engine
            .compact_to_horizon(Hlc::new(200, 0))
            .expect("compact");
        engine.state.assert_ref_counts_exact();
        assert_eq!(summary.flattened_docs, 1);

        // Build checkpoint replacing b1 + b2 at horizon 200 while preserving post-horizon b3_post.
        let expected_hash = engine
            .doc_pre_horizon_chunk_set_hash("tasks", "t1", Hlc::new(200, 0))
            .expect("pre-horizon hash");
        assert_eq!(
            expected_hash,
            compute_chunk_set_hash(&[
                ChunkId {
                    cid: b1.cid,
                    doc_index: 0
                },
                ChunkId {
                    cid: b2.cid,
                    doc_index: 0
                },
            ])
        );
        let op = DocOp::Upsert(BTreeMap::from([
            ("project_id".to_string(), Value::Text("proj:A".to_string())),
            ("title".to_string(), Value::Text("v2".to_string())),
            ("status".to_string(), Value::Text("open".to_string())),
        ]));
        let op_bytes = encode_doc_op_bytes(&op).expect("encode");
        let commit = compute_payload_commitment([0x77; 16], &op_bytes);
        let doc_meta = DocOpMeta::from_doc_op(
            &Id::raw("tasks", "t1"),
            Some("proj:A".to_string()),
            &op,
            commit,
        )
        .expect("doc meta");
        let cp_cid = compute_checkpoint_cid(Hlc::new(200, 0), node, expected_hash, &doc_meta)
            .expect("cp cid");
        let replaced = engine
            .apply_checkpoint(&CompactedDocCheckpointRequest {
                checkpoint_cid: cp_cid,
                horizon_hlc: Hlc::new(200, 0),
                node_id: node,
                expected_chunk_set_hash: expected_hash,
                block_nonce: [0x55; 16],
                doc_meta,
                ciphertext: vec![1, 2, 3, 4],
            })
            .expect("apply checkpoint");
        assert_eq!(replaced, 2);
        engine.state.assert_ref_counts_exact();
        assert!(engine.state.chunks.contains_key(&ChunkId {
            cid: b3_post.cid,
            doc_index: 0
        }));
    }

    #[test]
    fn cut_hlc_covers_max_global_frontier_hlc_even_when_subscribed_chunks_have_lower_hlc() {
        let mut engine = BlindCrdtEngine::new(None, Arc::new(ManualClock::new(10_000)));
        let node = NodeId([0x05; 32]);

        let a = scoped_block(
            vec![],
            "a1",
            "proj:A",
            DocOp::Upsert(BTreeMap::from([
                ("project_id".to_string(), Value::Text("proj:A".to_string())),
                ("title".to_string(), Value::Text("low".to_string())),
            ])),
            100,
            node,
        );
        let b_high = scoped_block(
            vec![a.cid],
            "b1",
            "proj:B",
            DocOp::Upsert(BTreeMap::from([
                ("project_id".to_string(), Value::Text("proj:B".to_string())),
                ("title".to_string(), Value::Text("high".to_string())),
            ])),
            950,
            node,
        );
        push_enc(&mut engine, &a, 1);
        push_enc(&mut engine, &b_high, 2);

        let resp = engine
            .bootstrap(&BootstrapRequest {
                filter: SyncFilter::partial(vec![
                    CollectionFilter::scoped("tasks", ["proj:A".to_string()]).expect("filter"),
                ])
                .expect("sync filter"),
                cut_seq: None,
                cursor: None,
                limit: 10,
            })
            .expect("bootstrap");

        assert_eq!(resp.cut_seq, 2);
        assert_eq!(resp.frontier, vec![b_high.cid]);
        assert!(resp.cut_hlc >= Hlc::new(950, 0));
        assert_eq!(resp.chunks.len(), 1);
        assert_eq!(resp.chunks[0].hlc_ts, Hlc::new(100, 0));
    }

    #[test]
    fn bootstrap_boundary_anchors_include_in_scope_cids_without_leakage_across_compaction() {
        let mut engine = BlindCrdtEngine::new(None, Arc::new(ManualClock::new(10_000)));
        let node = NodeId([0x06; 32]);

        let a1 = scoped_block(
            vec![],
            "a1",
            "proj:A",
            DocOp::Upsert(BTreeMap::from([
                ("project_id".to_string(), Value::Text("proj:A".to_string())),
                ("title".to_string(), Value::Text("A1".to_string())),
            ])),
            100,
            node,
        );
        let b1 = scoped_block(
            vec![a1.cid],
            "b1",
            "proj:B",
            DocOp::Upsert(BTreeMap::from([
                ("project_id".to_string(), Value::Text("proj:B".to_string())),
                ("title".to_string(), Value::Text("B1".to_string())),
            ])),
            200,
            node,
        );
        let a2 = scoped_block(
            vec![b1.cid],
            "a2",
            "proj:A",
            DocOp::Upsert(BTreeMap::from([
                ("project_id".to_string(), Value::Text("proj:A".to_string())),
                ("title".to_string(), Value::Text("A2".to_string())),
            ])),
            300,
            node,
        );
        let b2 = scoped_block(
            vec![a2.cid],
            "b2",
            "proj:B",
            DocOp::Upsert(BTreeMap::from([
                ("project_id".to_string(), Value::Text("proj:B".to_string())),
                ("title".to_string(), Value::Text("B2".to_string())),
            ])),
            400,
            node,
        );
        push_enc(&mut engine, &a1, 1);
        push_enc(&mut engine, &b1, 2);
        push_enc(&mut engine, &a2, 3);
        push_enc(&mut engine, &b2, 4);

        let filter_a = SyncFilter::partial(vec![
            CollectionFilter::scoped("tasks", ["proj:A".to_string()]).expect("filter"),
        ])
        .expect("sync filter");

        // Page 1 pins cut_seq = 4 with limit = 1 (docs: a1, a2).
        let page1 = engine
            .bootstrap(&BootstrapRequest {
                filter: filter_a.clone(),
                cut_seq: None,
                cursor: None,
                limit: 1,
            })
            .expect("page 1");
        assert_eq!(page1.cut_seq, 4);
        assert!(page1.next_cursor.is_some());

        let mut expected = vec![a1.cid, a2.cid];
        expected.sort_unstable();
        assert_eq!(page1.boundary_anchors, expected);
        assert!(!page1.boundary_anchors.contains(&b1.cid));
        assert!(!page1.boundary_anchors.contains(&b2.cid));

        // Compact past a1/b1 mid-pagination; page 2 must still emit identical boundary_anchors.
        engine
            .compact_to_horizon(Hlc::new(200, 0))
            .expect("compact mid-pagination");
        let page2 = engine
            .bootstrap(&BootstrapRequest {
                filter: filter_a,
                cut_seq: Some(page1.cut_seq),
                cursor: page1.next_cursor.clone(),
                limit: 1,
            })
            .expect("page 2");
        assert!(page2.next_cursor.is_none());
        assert_eq!(page2.boundary_anchors, page1.boundary_anchors);
    }
}
