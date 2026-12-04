use std::collections::BTreeMap;

use loam_core::codec::{BinaryReader, decode_value, encode_value, put_len, put_str};
use loam_core::{CoreError, Hlc, LwwStamp, NodeId, Value};
use serde::{Deserialize, Serialize};

use crate::schema::CollectionSchema;

/// Winning LWW entry for a single **Document** field inside `_loam_doc_state`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FieldWinner {
    /// Winning `(hlc_ts, node_id)` Last-Write-Wins stamp.
    pub stamp: LwwStamp,
    /// Winning field value.
    pub value: Value,
    /// Whether the event that wrote this winning value is **Causally Stable**.
    pub is_stable: bool,
}

/// **Document**-level deletion tombstone watermark stored inside `_loam_doc_state`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct TombstoneWinner {
    /// Winning `(hlc_ts, node_id)` deletion stamp.
    pub stamp: LwwStamp,
    /// Whether the deletion event is **Causally Stable**.
    pub is_stable: bool,
}

/// Summary metadata indexed as SQL columns on `_loam_doc_state` for `<collection>_meta` views.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DocMetaSummary {
    /// Whether the **Document** is projected as live into its **Present Table**.
    pub is_live: bool,
    /// Maximum winning HLC across fields and tombstone.
    pub updated_hlc: Hlc,
    /// Replica identifier associated with `updated_hlc`.
    pub updated_by: NodeId,
    /// `true` iff every winning field value (and any tombstone) has `is_stable == true`.
    pub is_stable: bool,
}

/// Per-**Document** Last-Write-Wins CRDT state persisted in `_loam_doc_state`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DocState {
    /// Per-field winning values and LWW stamps.
    pub fields: BTreeMap<String, FieldWinner>,
    /// Optional **Document** deletion watermark.
    pub tombstone: Option<TombstoneWinner>,
}

impl DocState {
    /// Merges a map of field updates using per-field [`LwwStamp`] arbitration.
    pub fn apply_upsert(
        &mut self,
        incoming_fields: &BTreeMap<String, Value>,
        incoming: LwwStamp,
        is_stable: bool,
    ) -> bool {
        let mut changed = false;
        for (field_name, val) in incoming_fields {
            let replace = match self.fields.get(field_name) {
                None => true,
                Some(existing) => incoming > existing.stamp,
            };
            if replace {
                self.fields.insert(
                    field_name.clone(),
                    FieldWinner {
                        stamp: incoming,
                        value: val.clone(),
                        is_stable,
                    },
                );
                changed = true;
            }
        }
        changed
    }

    /// Merges a **Document** deletion tombstone using [`LwwStamp`] arbitration.
    pub fn apply_delete(&mut self, incoming: LwwStamp, is_stable: bool) -> bool {
        match &mut self.tombstone {
            None => {
                self.tombstone = Some(TombstoneWinner {
                    stamp: incoming,
                    is_stable,
                });
                true
            }
            Some(existing) => {
                if incoming > existing.stamp {
                    *existing = TombstoneWinner {
                        stamp: incoming,
                        is_stable,
                    };
                    true
                } else {
                    false
                }
            }
        }
    }

    /// Evaluates liveness, max stamp, and all-field stability for `schema`.
    #[must_use]
    pub fn evaluate(&self, schema: &CollectionSchema) -> DocMetaSummary {
        let max_field = self.fields.values().map(|w| w.stamp).max();
        let tomb = self.tombstone.map(|t| t.stamp);

        let max_overall = match (max_field, tomb) {
            (Some(c), Some(t)) => c.max(t),
            (Some(c), None) => c,
            (None, Some(t)) => t,
            (None, None) => LwwStamp::new(Hlc::ZERO, NodeId([0u8; 32])),
        };

        let beats_tombstone = match (max_field, tomb) {
            (Some(c), Some(t)) => c > t,
            (Some(_), None) => true,
            (None, _) => false,
        };

        let has_required_not_null = beats_tombstone
            && schema.fields.iter().all(|field_def| {
                if field_def.nullable {
                    true
                } else {
                    self.fields
                        .get(&field_def.name)
                        .is_some_and(|winner| !winner.value.is_null())
                }
            });

        let all_fields_stable = self.fields.values().all(|w| w.is_stable);
        let tomb_stable = self.tombstone.is_none_or(|t| t.is_stable);

        DocMetaSummary {
            is_live: has_required_not_null,
            updated_hlc: max_overall.hlc_ts,
            updated_by: max_overall.node_id,
            is_stable: all_fields_stable
                && tomb_stable
                && (!self.fields.is_empty() || self.tombstone.is_some()),
        }
    }

    /// Encodes `DocState` into compact binary bytes for `_loam_doc_state.state_blob`.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::InvalidEncoding`] if any field count or value exceeds `u32::MAX`.
    pub fn to_bytes(&self) -> Result<Vec<u8>, CoreError> {
        let mut buf = Vec::new();
        put_len(&mut buf, self.fields.len())?;
        for (name, winner) in &self.fields {
            put_str(&mut buf, name)?;
            encode_stamp_and_stability(&mut buf, winner.stamp, winner.is_stable);
            encode_value(&mut buf, &winner.value)?;
        }
        match self.tombstone {
            None => buf.push(0),
            Some(t) => {
                buf.push(1);
                encode_stamp_and_stability(&mut buf, t.stamp, t.is_stable);
            }
        }
        Ok(buf)
    }

    /// Decodes `DocState` from `_loam_doc_state.state_blob`.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::InvalidEncoding`] if the blob is malformed.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CoreError> {
        let mut reader = BinaryReader::new(bytes);
        let field_count = reader.read_u32()? as usize;
        let mut fields = BTreeMap::new();
        for _ in 0..field_count {
            let name = reader.read_str()?;
            let (stamp, is_stable) = decode_stamp_and_stability(&mut reader)?;
            let value = decode_value(&mut reader)?;
            fields.insert(
                name,
                FieldWinner {
                    stamp,
                    value,
                    is_stable,
                },
            );
        }
        let tombstone = match reader.read_u8()? {
            0 => None,
            1 => {
                let (stamp, is_stable) = decode_stamp_and_stability(&mut reader)?;
                Some(TombstoneWinner { stamp, is_stable })
            }
            other => {
                return Err(CoreError::InvalidEncoding(format!(
                    "invalid tombstone flag {other}"
                )));
            }
        };
        if !reader.is_empty() {
            return Err(CoreError::InvalidEncoding(
                "trailing bytes in state_blob".to_string(),
            ));
        }
        Ok(Self { fields, tombstone })
    }
}

fn encode_stamp_and_stability(buf: &mut Vec<u8>, stamp: LwwStamp, is_stable: bool) {
    buf.extend_from_slice(&stamp.hlc_ts.to_bytes());
    buf.extend_from_slice(&stamp.node_id.0);
    buf.push(u8::from(is_stable));
}

fn decode_stamp_and_stability(
    reader: &mut BinaryReader<'_>,
) -> Result<(LwwStamp, bool), CoreError> {
    let hlc_ts = Hlc::from_bytes(reader.read_array::<10>()?);
    let node_id = NodeId(reader.read_array::<32>()?);
    let is_stable = reader.read_u8()? != 0;
    Ok((LwwStamp::new(hlc_ts, node_id), is_stable))
}
