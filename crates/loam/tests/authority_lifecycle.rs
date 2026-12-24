use std::collections::HashMap;
use std::sync::Arc;

use loam::{
    AUTHORITY_HORIZON_KEY, Authority, BootstrapRequest, BootstrapResponse, CollectionFilter,
    CoreError, EncryptionContext, Fields, Hlc, Id, LoamConfig, LoamDb, LoamError, LoamMap,
    ManualClock, MapKey, MemoryAuthority, NodeId, PayloadCipher, RelayPullRequest, SyncFilter,
    SyncMode, Value, collection,
};

#[collection("projects")]
#[derive(Debug, Clone, PartialEq)]
struct Project {
    name: String,
}

#[collection("tasks", scope = "project_id")]
#[derive(Debug, Clone, PartialEq)]
struct Task {
    project_id: String,
    title: String,
    meta: LoamMap<MapKey, Value>,
}

#[collection("audit_logs")]
#[derive(Debug, Clone, PartialEq)]
struct AuditLog {
    summary: String,
}

#[collection("local_notes", replicated = false)]
#[derive(Debug, Clone, PartialEq)]
struct LocalNote {
    body: String,
}

/// Test-only application-supplied `PayloadCipher` with per-`(collection, scope)` key isolation.
struct AppCipher {
    keys: HashMap<(String, Option<String>), u64>,
    default_key: u64,
}

impl AppCipher {
    fn new(default_key: u64) -> Self {
        Self {
            keys: HashMap::new(),
            default_key,
        }
    }

    fn with_scope_key(mut self, collection: &str, scope: Option<&str>, key: u64) -> Self {
        self.keys
            .insert((collection.to_string(), scope.map(str::to_string)), key);
        self
    }

    fn key_for(&self, collection: &str, scope: Option<&str>) -> u64 {
        self.keys
            .get(&(collection.to_string(), scope.map(str::to_string)))
            .copied()
            .unwrap_or(self.default_key)
    }

    fn tag_for(&self, key: u64, ctx: &EncryptionContext<'_>, aad: &[u8], pt: &[u8]) -> [u8; 16] {
        let mut h1 = 0xcbf2_9ce4_8422_2325u64 ^ key;
        let mut h2 = 0x8422_2325_cbf2_9ce4u64 ^ key.rotate_left(19);
        let feed = |h1: &mut u64, h2: &mut u64, bytes: &[u8]| {
            for &b in bytes {
                *h1 ^= u64::from(b);
                *h1 = h1.wrapping_mul(0x100_0000_01b3);
                *h2 ^= u64::from(b).wrapping_add(0x9e);
                *h2 = h2.wrapping_mul(0x100_0000_01b3).rotate_left(7);
            }
        };
        feed(&mut h1, &mut h2, &ctx.block_nonce);
        feed(&mut h1, &mut h2, &ctx.doc_index.to_be_bytes());
        feed(&mut h1, &mut h2, &ctx.domain_tag.to_be_bytes());
        feed(&mut h1, &mut h2, aad);
        feed(&mut h1, &mut h2, pt);
        let mut out = [0u8; 16];
        out[..8].copy_from_slice(&h1.to_be_bytes());
        out[8..].copy_from_slice(&h2.to_be_bytes());
        out
    }

    fn mask_byte(key: u64, ctx: &EncryptionContext<'_>, idx: usize) -> u8 {
        let mut v = key ^ u64::from(ctx.block_nonce[idx % 16]);
        v ^= u64::from(ctx.doc_index).wrapping_mul(0x9e37_79b9);
        v ^= u64::from(ctx.domain_tag).wrapping_mul(0x517c_c1b7);
        v ^= (idx as u64).wrapping_mul(0x27d4_eb2f);
        v = v.wrapping_mul(0xbf58_476d_1ce4_e5b9);
        (v >> 24) as u8
    }
}

impl PayloadCipher for AppCipher {
    fn encrypt_doc(
        &self,
        ctx: &EncryptionContext<'_>,
        plaintext: &[u8],
        aad: &[u8],
    ) -> Result<Vec<u8>, CoreError> {
        let key = self.key_for(ctx.collection, ctx.scope);
        let tag = self.tag_for(key, ctx, aad, plaintext);
        let mut out = Vec::with_capacity(plaintext.len() + 16);
        for (i, &b) in plaintext.iter().enumerate() {
            out.push(b ^ Self::mask_byte(key, ctx, i));
        }
        out.extend_from_slice(&tag);
        Ok(out)
    }

    fn decrypt_doc(
        &self,
        ctx: &EncryptionContext<'_>,
        ciphertext: &[u8],
        aad: &[u8],
    ) -> Result<Vec<u8>, CoreError> {
        if ciphertext.len() < 16 {
            return Err(CoreError::Crypto("truncated ciphertext".to_string()));
        }
        let key = self.key_for(ctx.collection, ctx.scope);
        let (body, tag) = ciphertext.split_at(ciphertext.len() - 16);
        let mut pt = Vec::with_capacity(body.len());
        for (i, &b) in body.iter().enumerate() {
            pt.push(b ^ Self::mask_byte(key, ctx, i));
        }
        let expected = self.tag_for(key, ctx, aad, &pt);
        if tag != expected {
            return Err(CoreError::Crypto("AAD or tag mismatch".to_string()));
        }
        Ok(pt)
    }

    fn hash_map_path(
        &self,
        collection: &str,
        scope: Option<&str>,
        doc_id: &str,
        field_name: &str,
        path: &[&MapKey],
    ) -> Result<[u8; 16], CoreError> {
        let key = self.key_for(collection, scope);
        let mut h1 = 0xcbf2_9ce4_8422_2325u64 ^ key;
        let mut h2 = 0x517c_c1b7_2722_0a95u64 ^ key;
        for b in collection
            .bytes()
            .chain(b"|".iter().copied())
            .chain(scope.unwrap_or("").bytes())
            .chain(b"|".iter().copied())
            .chain(doc_id.bytes())
            .chain(b"|".iter().copied())
            .chain(field_name.bytes())
            .chain(path.iter().flat_map(|k| format!("{k:?}").into_bytes()))
        {
            h1 ^= u64::from(b);
            h1 = h1.wrapping_mul(0x100_0000_01b3);
            h2 ^= u64::from(b);
            h2 = h2.wrapping_mul(0x100_0000_01b3).rotate_left(5);
        }
        let mut out = [0u8; 16];
        out[..8].copy_from_slice(&h1.to_be_bytes());
        out[8..].copy_from_slice(&h2.to_be_bytes());
        Ok(out)
    }
}

fn register_app(db: &mut LoamDb) {
    db.register::<Project>().expect("register projects");
    db.register::<Task>().expect("register tasks");
    db.register::<AuditLog>().expect("register audit_logs");
    db.register::<LocalNote>().expect("register local_notes");
}

fn open_full_offline(node: u8, clock: Arc<ManualClock>) -> LoamDb {
    let mut db =
        LoamDb::open_in_memory_with_config(LoamConfig::new(NodeId([node; 32])).with_clock(clock))
            .expect("open full offline");
    register_app(&mut db);
    db
}

fn open_full_with_cipher(
    node: u8,
    clock: Arc<ManualClock>,
    cipher: Arc<dyn PayloadCipher>,
) -> LoamDb {
    let mut db = LoamDb::open_in_memory_with_config(
        LoamConfig::new(NodeId([node; 32]))
            .with_clock(clock)
            .with_cipher(cipher),
    )
    .expect("open full with cipher");
    register_app(&mut db);
    db
}

fn open_partial(
    node: u8,
    clock: Arc<ManualClock>,
    filter: SyncFilter,
    cipher: Arc<dyn PayloadCipher>,
) -> LoamDb {
    let mut db = LoamDb::open_in_memory_with_config(
        LoamConfig::new(NodeId([node; 32]))
            .with_clock(clock)
            .with_sync_mode(SyncMode::partial(filter).expect("partial mode"))
            .with_cipher(cipher),
    )
    .expect("open partial");
    register_app(&mut db);
    db
}

fn fetch_all_bootstrap(
    svc: &dyn Authority,
    filter: SyncFilter,
    limit: u32,
) -> Vec<BootstrapResponse> {
    let mut pages = Vec::new();
    let mut cut_seq = None;
    let mut cursor = None;
    loop {
        let page = svc
            .bootstrap(&BootstrapRequest {
                filter: filter.clone(),
                cut_seq,
                cursor,
                limit,
            })
            .expect("bootstrap page");
        cut_seq = Some(page.cut_seq);
        cursor = page.next_cursor.clone();
        pages.push(page);
        if cursor.is_none() {
            break;
        }
    }
    pages
}

fn join_client(db: &mut LoamDb, svc: &dyn Authority) {
    let node_id = db.config().node_id;
    let req = db.authority().prepare_join().expect("prepare join");
    let resp = svc.join_node(node_id, &req).expect("join node");
    db.authority().apply_join(&resp).expect("apply join");
    let kv = svc.list_kv(None, None).expect("list kv");
    db.authority()
        .apply_records(&kv.records)
        .expect("apply kv records");
}

fn push_client(db: &mut LoamDb, svc: &dyn Authority) -> bool {
    let Some(req) = db.authority().prepare_push().expect("prepare push") else {
        return false;
    };
    let max_hlc = req
        .blocks
        .iter()
        .map(|b| b.meta.hlc_ts)
        .max()
        .expect("non-empty push");
    svc.push_blocks(&req).expect("push blocks");
    db.authority()
        .record_pushed_hlc(max_hlc)
        .expect("record pushed");
    true
}

fn pull_client(db: &mut LoamDb, svc: &dyn Authority, limit: u32) -> usize {
    let mut total_applied = 0usize;
    loop {
        let after_seq = db.authority().last_pulled_seq().expect("last pulled seq");
        let resp = svc
            .pull_blocks(&RelayPullRequest {
                after_seq,
                limit,
                filter: db.sync_mode().filter().clone(),
            })
            .expect("pull blocks");
        let has_more = resp.has_more;
        let report = db
            .authority()
            .apply_relay_blocks(&resp)
            .expect("apply relay blocks");
        total_applied += report.applied;
        if !has_more {
            break;
        }
    }
    total_applied
}

fn ack_and_sync_horizon(db: &mut LoamDb, svc: &dyn Authority) {
    let ack_req = db.authority().prepare_ack().expect("prepare ack");
    let ack_resp = svc.ack(&ack_req).expect("ack");
    db.authority()
        .apply_horizon(ack_resp.horizon)
        .expect("apply horizon");
}

fn drive_rbsr(initiator: &mut LoamDb, responder: &mut LoamDb) {
    let (mut init_sess, mut msg) = initiator.sync().initiate().expect("initiate");
    let mut resp_sess = responder.sync().responder().expect("responder");
    let mut to_responder = true;
    for _ in 0..32 {
        let next = if to_responder {
            responder
                .sync()
                .step(&mut resp_sess, msg)
                .expect("resp step")
        } else {
            initiator
                .sync()
                .step(&mut init_sess, msg)
                .expect("init step")
        };
        let Some(reply) = next else { break };
        msg = reply;
        to_responder = !to_responder;
    }
}

fn contains_bytes(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && haystack.windows(needle.len()).any(|w| w == needle)
}

#[test]
fn scenario_1_offline_p2p_full_sync_then_attach_to_authority_preserving_cids() {
    let clock = Arc::new(ManualClock::new(1_000));
    let mut a = open_full_offline(1, Arc::clone(&clock));
    let mut b = open_full_offline(2, Arc::clone(&clock));

    let p_id = a
        .create(&Project {
            name: "Alpha".to_string(),
        })
        .expect("create project");
    clock.advance_ms(10);
    let t_id = a
        .create(&Task {
            project_id: p_id.as_str().to_string(),
            title: "Offline task".to_string(),
            meta: LoamMap::from([(MapKey::from("k1"), Value::from("v1"))]),
        })
        .expect("create task");

    let cids_before = a
        .sync()
        .export_since(&[])
        .expect("export")
        .into_iter()
        .map(|bl| bl.cid)
        .collect::<Vec<_>>();
    assert_eq!(cids_before.len(), 2);

    // P2P RBSR sync without Authority or PayloadCipher.
    drive_rbsr(&mut a, &mut b);
    assert_eq!(a.sync_root_hash().unwrap(), b.sync_root_hash().unwrap());
    assert!(b.get(&t_id).unwrap().is_some());

    // Later attach to an Authority with an application cipher; original EventBlock CIDs remain identical.
    let cipher = Arc::new(AppCipher::new(0x1234)) as Arc<dyn PayloadCipher>;
    let svc = MemoryAuthority::new("auth-s1", None, Arc::clone(&clock) as _);
    let mut a_attached = open_full_with_cipher(1, Arc::clone(&clock), Arc::clone(&cipher));
    let blocks = a.sync().export_since(&[]).expect("export full");
    a_attached
        .sync()
        .load_blocks(blocks)
        .expect("load into attached");
    join_client(&mut a_attached, &svc);
    assert!(push_client(&mut a_attached, &svc));

    let pulled = svc
        .pull_blocks(&RelayPullRequest {
            after_seq: 0,
            limit: 10,
            filter: SyncFilter::Full,
        })
        .expect("pull");
    let authority_cids: Vec<_> = pulled.blocks.iter().map(|b| b.meta.cid).collect();
    assert_eq!(authority_cids, cids_before);
}

#[test]
fn scenario_2_encrypted_full_sync_with_per_scope_keys_and_zero_plaintext_on_authority() {
    let clock = Arc::new(ManualClock::new(2_000));
    let cipher = Arc::new(
        AppCipher::new(0x100)
            .with_scope_key("tasks", Some("proj:A"), 0xAAA1)
            .with_scope_key("tasks", Some("proj:B"), 0xBBB2),
    ) as Arc<dyn PayloadCipher>;
    let svc = MemoryAuthority::new("auth-s2", None, Arc::clone(&clock) as _);

    let mut a = open_full_with_cipher(10, Arc::clone(&clock), Arc::clone(&cipher));
    let mut b = open_full_with_cipher(11, Arc::clone(&clock), Arc::clone(&cipher));
    join_client(&mut a, &svc);
    join_client(&mut b, &svc);

    let t_a = a
        .create(&Task {
            project_id: "proj:A".to_string(),
            title: "TOP_SECRET_ALPHA_TITLE".to_string(),
            meta: LoamMap::from([(
                MapKey::from("SUPER_SECRET_MAP_KEY"),
                Value::from("SUPER_SECRET_MAP_VAL"),
            )]),
        })
        .expect("create t_a");
    clock.advance_ms(10);
    a.patch(
        &t_a,
        Fields::new().set(
            "meta",
            LoamMap::from([
                (
                    MapKey::from("SUPER_SECRET_MAP_KEY"),
                    Value::from("SUPER_SECRET_MAP_VAL"),
                ),
                (
                    MapKey::from("DELTA_SECRET_KEY"),
                    Value::from("DELTA_SECRET_VAL"),
                ),
            ]),
        ),
    )
    .expect("patch map delta");

    assert!(push_client(&mut a, &svc));
    let pulled_raw = svc
        .pull_blocks(&RelayPullRequest {
            after_seq: 0,
            limit: 10,
            filter: SyncFilter::Full,
        })
        .expect("pull raw");
    let meta_debug = format!("{pulled_raw:?}");
    for secret in [
        b"TOP_SECRET_ALPHA_TITLE".as_slice(),
        b"SUPER_SECRET_MAP_KEY".as_slice(),
        b"SUPER_SECRET_MAP_VAL".as_slice(),
        b"DELTA_SECRET_KEY".as_slice(),
        b"DELTA_SECRET_VAL".as_slice(),
    ] {
        assert!(
            !contains_bytes(meta_debug.as_bytes(), secret),
            "Authority metadata leaked plaintext: {}",
            String::from_utf8_lossy(secret)
        );
        for blk in &pulled_raw.blocks {
            for ct in &blk.ciphertexts {
                assert!(
                    !contains_bytes(ct, secret),
                    "Authority ciphertext leaked plaintext: {}",
                    String::from_utf8_lossy(secret)
                );
            }
        }
    }

    assert!(pull_client(&mut b, &svc, 10) >= 2);
    let doc_b = b.get(&t_a).unwrap().expect("b got t_a");
    assert_eq!(doc_b.title, "TOP_SECRET_ALPHA_TITLE");
    assert_eq!(
        doc_b.meta.get(&MapKey::from("DELTA_SECRET_KEY")),
        Some(&Value::from("DELTA_SECRET_VAL"))
    );
}

#[test]
fn scenario_3_partial_sync_causal_cut_bootstrap_sliced_pulls_zero_mst_and_sql_joins() {
    let clock = Arc::new(ManualClock::new(3_000));
    let cipher = Arc::new(AppCipher::new(0x3333)) as Arc<dyn PayloadCipher>;
    let svc = MemoryAuthority::new("auth-s3", None, Arc::clone(&clock) as _);

    let mut full = open_full_with_cipher(20, Arc::clone(&clock), Arc::clone(&cipher));
    join_client(&mut full, &svc);

    let proj_a = full.create(&Project { name: "A".into() }).unwrap();
    clock.advance_ms(5);
    let proj_b = full.create(&Project { name: "B".into() }).unwrap();
    clock.advance_ms(5);
    full.create(&Task {
        project_id: proj_a.as_str().to_string(),
        title: "Task A1".into(),
        meta: LoamMap::new(),
    })
    .unwrap();
    clock.advance_ms(5);
    full.create(&Task {
        project_id: proj_b.as_str().to_string(),
        title: "Task B1".into(),
        meta: LoamMap::new(),
    })
    .unwrap();
    clock.advance_ms(5);
    full.create(&AuditLog {
        summary: "Global secret audit".into(),
    })
    .unwrap();
    assert!(push_client(&mut full, &svc));

    // Partial replica subscribes to all `projects` and `tasks` in `proj_a` only.
    let filter = SyncFilter::partial(vec![
        CollectionFilter::whole("projects").unwrap(),
        CollectionFilter::scoped("tasks", [proj_a.as_str().to_string()]).unwrap(),
    ])
    .unwrap();
    let mut partial = open_partial(21, Arc::clone(&clock), filter.clone(), Arc::clone(&cipher));
    let pages = fetch_all_bootstrap(&svc, filter, 1);
    partial
        .authority()
        .cold_start_from_bootstrap(&pages)
        .expect("bootstrap partial");
    join_client(&mut partial, &svc);

    // Zero _mst_nodes rows and P2P sync rejected.
    let mst_exists: i64 = partial
        .sql_query_one(
            "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = '_mst_nodes'",
            [],
            |r| r.get(0),
        )
        .unwrap()
        .unwrap();
    if mst_exists > 0 {
        let count: i64 = partial
            .sql_query_one("SELECT COUNT(*) FROM _mst_nodes", [], |r| r.get(0))
            .unwrap()
            .unwrap();
        assert_eq!(count, 0);
    }
    assert!(matches!(
        partial.sync().initiate(),
        Err(LoamError::PartialSyncRequiresAuthority(_))
    ));

    // Incremental pull over E_b (skipped) -> E_a2 (projected_parents skips E_b).
    clock.advance_ms(10);
    full.create(&Task {
        project_id: proj_b.as_str().to_string(),
        title: "Task B2".into(),
        meta: LoamMap::new(),
    })
    .unwrap();
    clock.advance_ms(10);
    full.create(&Task {
        project_id: proj_a.as_str().to_string(),
        title: "Task A2".into(),
        meta: LoamMap::new(),
    })
    .unwrap();
    assert!(push_client(&mut full, &svc));
    assert_eq!(pull_client(&mut partial, &svc, 10), 1);

    // Consistent cross-Collection SQL JOIN across subscribed slices; zero audit_logs or proj_b tasks.
    let joined: Vec<(String, String)> = partial
        .sql_query(
            "SELECT p.name, t.title FROM projects p JOIN tasks t ON t.project_id = p._id ORDER BY t.title ASC",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .expect("sql join");
    assert_eq!(
        joined,
        vec![
            ("A".to_string(), "Task A1".to_string()),
            ("A".to_string(), "Task A2".to_string()),
        ]
    );
    let audit_count: i64 = partial
        .sql_query_one("SELECT COUNT(*) FROM audit_logs", [], |r| r.get(0))
        .unwrap()
        .unwrap();
    assert_eq!(audit_count, 0);
}

#[test]
fn scenario_4_partial_local_writes_frontier_anchoring_convergence_and_scope_conflict_recovery() {
    let clock = Arc::new(ManualClock::new(4_000));
    let cipher = Arc::new(AppCipher::new(0x4444)) as Arc<dyn PayloadCipher>;
    let svc = MemoryAuthority::new("auth-s4", None, Arc::clone(&clock) as _);

    let filter_a = SyncFilter::partial(vec![
        CollectionFilter::scoped("tasks", ["proj:A".into()]).unwrap(),
    ])
    .unwrap();
    let mut p_a = open_partial(
        30,
        Arc::clone(&clock),
        filter_a.clone(),
        Arc::clone(&cipher),
    );

    // Pre-bootstrap guard: replicated write rejected; local-only write succeeds immediately.
    assert!(matches!(
        p_a.create(&Task {
            project_id: "proj:A".into(),
            title: "Too early".into(),
            meta: LoamMap::new(),
        }),
        Err(LoamError::PartialBootstrapRequired(_))
    ));
    p_a.put(
        &LocalNote::id("n1"),
        &LocalNote {
            body: "Local works offline".into(),
        },
    )
    .expect("local-only write succeeds pre-bootstrap");

    // Empty cut_seq = 0 bootstrap unlocks replicated writes.
    let empty_pages = fetch_all_bootstrap(&svc, filter_a.clone(), 10);
    assert_eq!(empty_pages[0].cut_seq, 0);
    p_a.authority()
        .cold_start_from_bootstrap(&empty_pages)
        .expect("empty bootstrap");
    join_client(&mut p_a, &svc);

    // Out-of-filter write aborts whole transaction atomically (including local-only write).
    let tx_err = p_a.tx(|tx| {
        tx.put(
            &LocalNote::id("n2"),
            &LocalNote {
                body: "must roll back".into(),
            },
        )?;
        tx.create(&Task {
            project_id: "proj:B".into(),
            title: "forbidden".into(),
            meta: LoamMap::new(),
        })?;
        Ok(())
    });
    assert!(matches!(tx_err, Err(LoamError::OutsideSyncFilter(_))));
    assert!(p_a.get(&LocalNote::id("n2")).unwrap().is_none());

    // Valid mixed replicated + local-only tx succeeds; only replicated doc enters EventBlock.
    let t1 = p_a
        .tx(|tx| {
            tx.put(
                &LocalNote::id("n3"),
                &LocalNote {
                    body: "keep me".into(),
                },
            )?;
            tx.create(&Task {
                project_id: "proj:A".into(),
                title: "E1[A]".into(),
                meta: LoamMap::new(),
            })
        })
        .expect("mixed tx");
    assert!(push_client(&mut p_a, &svc));

    // Scope mutation rejected with ImmutableScope.
    assert!(matches!(
        p_a.patch(&t1, Fields::new().set("project_id", "proj:B")),
        Err(LoamError::ImmutableScope(_))
    ));

    // Full node and overlapping partial node (p_a2) both join and converge on p_a's writes.
    let mut full = open_full_with_cipher(31, Arc::clone(&clock), Arc::clone(&cipher));
    join_client(&mut full, &svc);
    pull_client(&mut full, &svc, 10);
    let mut p_a2 = open_partial(
        32,
        Arc::clone(&clock),
        filter_a.clone(),
        Arc::clone(&cipher),
    );
    let p_a2_pages = fetch_all_bootstrap(&svc, filter_a.clone(), 10);
    p_a2.authority()
        .cold_start_from_bootstrap(&p_a2_pages)
        .expect("bootstrap p_a2");
    join_client(&mut p_a2, &svc);
    assert_eq!(p_a2.get(&t1).unwrap().unwrap().title, "E1[A]");

    clock.advance_ms(50);
    full.create(&Task {
        project_id: "proj:B".into(),
        title: "E2[B]".into(),
        meta: LoamMap::new(),
    })
    .unwrap();
    push_client(&mut full, &svc);
    pull_client(&mut p_a, &svc, 10);
    pull_client(&mut p_a2, &svc, 10);
    pull_client(&mut full, &svc, 10);

    ack_and_sync_horizon(&mut full, &svc);
    ack_and_sync_horizon(&mut p_a, &svc);
    ack_and_sync_horizon(&mut p_a2, &svc);
    ack_and_sync_horizon(&mut full, &svc);
    full.authority().compact_to_horizon().expect("compact full");

    // Partial node writes after horizon retirement; full and overlapping partial nodes converge.
    clock.advance_ms(50);
    let t_after = p_a
        .create(&Task {
            project_id: "proj:A".into(),
            title: "After compaction".into(),
            meta: LoamMap::new(),
        })
        .expect("write after compaction");
    push_client(&mut p_a, &svc);
    pull_client(&mut full, &svc, 10);
    pull_client(&mut p_a2, &svc, 10);
    assert_eq!(
        full.get(&t_after).unwrap().unwrap().title,
        "After compaction"
    );
    assert_eq!(
        p_a2.get(&t_after).unwrap().unwrap().title,
        "After compaction"
    );

    // Stabilize t_after before triggering the cross-scope conflict so only shared_id is evicted.
    pull_client(&mut p_a, &svc, 10);
    ack_and_sync_horizon(&mut full, &svc);
    ack_and_sync_horizon(&mut p_a, &svc);
    ack_and_sync_horizon(&mut p_a2, &svc);
    ack_and_sync_horizon(&mut full, &svc);
    ack_and_sync_horizon(&mut p_a, &svc);
    ack_and_sync_horizon(&mut p_a2, &svc);

    // Cross-scope put() collision -> Authority returns scope_conflict -> fast_forward_to_bootstrap recovers.
    let shared_id = Task::id("collide-1");
    clock.advance_ms(50);
    full.put(
        &shared_id,
        &Task {
            project_id: "proj:B".into(),
            title: "Owner B".into(),
            meta: LoamMap::new(),
        },
    )
    .unwrap();
    push_client(&mut full, &svc);

    clock.advance_ms(50);
    p_a.put(
        &shared_id,
        &Task {
            project_id: "proj:A".into(),
            title: "Conflicting A".into(),
            meta: LoamMap::new(),
        },
    )
    .unwrap();
    let bad_push = p_a.authority().prepare_push().unwrap().unwrap();
    let err = svc
        .push_blocks(&bad_push)
        .expect_err("must reject scope conflict");
    assert_eq!(err.error.code, "scope_conflict");

    let ff_pages = fetch_all_bootstrap(&svc, filter_a, 10);
    let ff = p_a
        .authority()
        .fast_forward_to_bootstrap(&ff_pages)
        .expect("fast forward recover");
    assert_eq!(ff.evicted_blocks.len(), 1);
    assert_eq!(p_a.authority().rejected_blocks().unwrap().len(), 1);
    assert!(p_a.get(&shared_id).unwrap().is_none());
    assert_eq!(
        p_a.get(&t_after).unwrap().unwrap().title,
        "After compaction"
    );
    assert!(p_a.get(&LocalNote::id("n3")).unwrap().is_some());
}

#[test]
fn scenario_5_multi_doc_cross_filter_tx_with_zero_leakage_merkle_multiproofs() {
    let clock = Arc::new(ManualClock::new(5_000));
    let cipher = Arc::new(AppCipher::new(0x5555)) as Arc<dyn PayloadCipher>;
    let svc = MemoryAuthority::new("auth-s5", None, Arc::clone(&clock) as _);

    let mut full = open_full_with_cipher(40, Arc::clone(&clock), Arc::clone(&cipher));
    join_client(&mut full, &svc);

    let (id_a, id_b, id_audit) = full
        .tx(|tx| {
            let a = tx.create(&Task {
                project_id: "proj:A".into(),
                title: "Visible A".into(),
                meta: LoamMap::new(),
            })?;
            let b = tx.create(&Task {
                project_id: "proj:B".into(),
                title: "Hidden B".into(),
                meta: LoamMap::new(),
            })?;
            let aud = tx.create(&AuditLog {
                summary: "Hidden audit".into(),
            })?;
            Ok((a, b, aud))
        })
        .expect("multi-doc cross-filter tx");
    let expected_cid = full.sync().frontier()[0];
    push_client(&mut full, &svc);

    let filter_a = SyncFilter::partial(vec![
        CollectionFilter::scoped("tasks", ["proj:A".into()]).unwrap(),
    ])
    .unwrap();
    let pulled = svc
        .pull_blocks(&RelayPullRequest {
            after_seq: 0,
            limit: 10,
            filter: filter_a.clone(),
        })
        .expect("pull sliced");
    assert_eq!(pulled.blocks.len(), 1);
    let sliced = &pulled.blocks[0];
    assert_eq!(sliced.meta.cid, expected_cid);
    assert_eq!(sliced.meta.docs.len(), 1);
    assert!(sliced.merkle_proof.is_some());

    // Zero leakage of unsubscribed doc IDs or collection names.
    let meta_debug = format!("{:?}", sliced.meta);
    assert!(!contains_bytes(
        meta_debug.as_bytes(),
        id_b.as_str().as_bytes()
    ));
    assert!(!contains_bytes(
        meta_debug.as_bytes(),
        id_audit.as_str().as_bytes()
    ));
    assert!(!contains_bytes(meta_debug.as_bytes(), b"audit_logs"));
    assert!(!contains_bytes(meta_debug.as_bytes(), b"proj:B"));

    // Partial client cryptographically verifies the exact global CID and materializes Visible A.
    let mut fresh = open_partial(42, Arc::clone(&clock), filter_a, Arc::clone(&cipher));
    fresh
        .authority()
        .cold_start_from_bootstrap(&[BootstrapResponse {
            cut_seq: 0,
            cut_hlc: Hlc::ZERO,
            horizon_hlc: Hlc::ZERO,
            horizon_frontier: vec![],
            frontier: vec![],
            boundary_anchors: vec![],
            chunks: vec![],
            docs: vec![],
            next_cursor: None,
        }])
        .expect("empty bootstrap");
    assert_eq!(
        fresh
            .authority()
            .apply_relay_blocks(&pulled)
            .unwrap()
            .applied,
        1
    );
    assert_eq!(fresh.get(&id_a).unwrap().unwrap().title, "Visible A");
    assert!(fresh.get(&id_b).unwrap().is_none());
    assert!(fresh.get(&id_audit).unwrap().is_none());
}

#[test]
fn scenario_6_two_stage_horizon_consensus_blind_crdt_compaction_and_doc_checkpoint() {
    let clock = Arc::new(ManualClock::new(6_000));
    let cipher = Arc::new(AppCipher::new(0x6666)) as Arc<dyn PayloadCipher>;
    let svc = MemoryAuthority::new("auth-s6", None, Arc::clone(&clock) as _);

    let mut full = open_full_with_cipher(50, Arc::clone(&clock), Arc::clone(&cipher));
    let filter_a = SyncFilter::partial(vec![
        CollectionFilter::scoped("tasks", ["proj:A".into()]).unwrap(),
    ])
    .unwrap();
    let mut p_a = open_partial(
        51,
        Arc::clone(&clock),
        filter_a.clone(),
        Arc::clone(&cipher),
    );
    let pages = fetch_all_bootstrap(&svc, filter_a.clone(), 10);
    p_a.authority().cold_start_from_bootstrap(&pages).unwrap();
    join_client(&mut full, &svc);
    join_client(&mut p_a, &svc);

    // Hot doc receives multiple edits (MapFull + MapDelta remove + scalar overwrite).
    let hot = full
        .create(&Task {
            project_id: "proj:A".into(),
            title: "v1".into(),
            meta: LoamMap::from([
                (MapKey::from("drop"), Value::from(1i64)),
                (MapKey::from("keep"), Value::from(2i64)),
            ]),
        })
        .unwrap();
    clock.advance_ms(10);
    full.patch(
        &hot,
        Fields::new().set("title", "v2").set(
            "meta",
            LoamMap::from([(MapKey::from("keep"), Value::from(2i64))]),
        ),
    )
    .unwrap();
    push_client(&mut full, &svc);
    pull_client(&mut p_a, &svc, 10);

    // Partial node writes unpushed local doc -> prepare_ack holds pushed_hlc at horizon_hlc (ZERO).
    clock.advance_ms(10);
    p_a.create(&Task {
        project_id: "proj:A".into(),
        title: "offline-unpushed".into(),
        meta: LoamMap::new(),
    })
    .unwrap();
    let held_ack = p_a.authority().prepare_ack().unwrap();
    assert_eq!(held_ack.pushed_hlc, Hlc::ZERO);
    let r = svc.ack(&held_ack).unwrap();
    assert_eq!(r.horizon.horizon_hlc, Hlc::ZERO);

    // Push offline write; full also pushes an out-of-scope proj:B write.
    // Partial node's 0-match pull advances pulled_seq past proj:B and unblocks Stage-2 consensus.
    push_client(&mut p_a, &svc);
    clock.advance_ms(10);
    full.create(&Task {
        project_id: "proj:B".into(),
        title: "out-of-scope-b".into(),
        meta: LoamMap::new(),
    })
    .unwrap();
    push_client(&mut full, &svc);
    pull_client(&mut full, &svc, 10);
    let seq_before_zero_pull = p_a.authority().last_pulled_seq().unwrap();
    let latest_seq = svc.status().unwrap().latest_causal_seq;
    assert_eq!(pull_client(&mut p_a, &svc, 10), 0);
    assert!(p_a.authority().last_pulled_seq().unwrap() > seq_before_zero_pull);
    assert_eq!(p_a.authority().last_pulled_seq().unwrap(), latest_seq);

    let ack_f = svc.ack(&full.authority().prepare_ack().unwrap()).unwrap();
    let ack_p = svc.ack(&p_a.authority().prepare_ack().unwrap()).unwrap();
    assert!(ack_p.horizon.horizon_hlc > Hlc::ZERO);
    let horizon = ack_p.horizon.clone();
    assert_eq!(ack_f.horizon.horizon_hlc, Hlc::ZERO);
    assert!(!horizon.horizon_frontier.is_empty());
    full.authority().apply_horizon(horizon.clone()).unwrap();
    p_a.authority().apply_horizon(horizon.clone()).unwrap();

    // Verify blind CRDT compaction alone (before checkpoint folding) retains the MapDelta Remove
    // tombstone over the live older MapFull chunk so `drop` stays absent on bootstrap.
    let chunks_before_cp = svc.with_service(|s| s.engine().live_chunk_count());
    let mut late_pre_cp = open_partial(
        53,
        Arc::clone(&clock),
        filter_a.clone(),
        Arc::clone(&cipher),
    );
    let pre_cp_pages = fetch_all_bootstrap(&svc, filter_a.clone(), 10);
    late_pre_cp
        .authority()
        .cold_start_from_bootstrap(&pre_cp_pages)
        .unwrap();
    let got_pre_cp = late_pre_cp.get(&hot).unwrap().expect("hot doc pre-cp");
    assert_eq!(got_pre_cp.title, "v2");
    assert_eq!(got_pre_cp.meta.get(&MapKey::from("drop")), None);
    assert_eq!(
        got_pre_cp.meta.get(&MapKey::from("keep")),
        Some(&Value::from(2i64))
    );

    // Optional CompactedDocCheckpoint folds pre-horizon chunks for `hot` into 1 ciphertext.
    let expected_hash = svc
        .doc_pre_horizon_chunk_set_hash("tasks", hot.as_str(), horizon.horizon_hlc)
        .unwrap()
        .expected_chunk_set_hash
        .expect("hot has pre-horizon chunks");
    let cp = full
        .authority()
        .prepare_doc_checkpoint(
            &Id::raw("tasks", hot.as_str()),
            horizon.horizon_hlc,
            expected_hash,
        )
        .expect("prepare checkpoint");
    assert!(
        svc.apply_checkpoint(&cp)
            .expect("apply checkpoint")
            .replaced_chunks
            >= 1
    );
    assert!(svc.with_service(|s| s.engine().live_chunk_count()) < chunks_before_cp);

    // Bootstrap from Authority yields the folded `hot` doc with `drop` absent and `keep == 2`.
    let mut late = open_partial(
        52,
        Arc::clone(&clock),
        filter_a.clone(),
        Arc::clone(&cipher),
    );
    let late_pages = fetch_all_bootstrap(&svc, filter_a, 10);
    late.authority()
        .cold_start_from_bootstrap(&late_pages)
        .unwrap();
    let got_hot = late.get(&hot).unwrap().expect("hot doc present");
    assert_eq!(got_hot.title, "v2");
    assert_eq!(got_hot.meta.get(&MapKey::from("drop")), None);
    assert_eq!(
        got_hot.meta.get(&MapKey::from("keep")),
        Some(&Value::from(2i64))
    );

    // Record check that `_loam/horizon` KV carries `horizon_frontier`.
    let rec = svc.get_kv(AUTHORITY_HORIZON_KEY).unwrap();
    assert!(!rec.deleted);
}

#[test]
fn scenario_7_dynamic_filter_expand_shrink_and_leave_vs_leave_and_reset_to_full() {
    let clock = Arc::new(ManualClock::new(7_000));
    let cipher = Arc::new(AppCipher::new(0x7777)) as Arc<dyn PayloadCipher>;
    let svc = MemoryAuthority::new("auth-s7", None, Arc::clone(&clock) as _);

    let mut full = open_full_with_cipher(60, Arc::clone(&clock), Arc::clone(&cipher));
    join_client(&mut full, &svc);

    // Bootstrap partial node at cut_seq 0 BEFORE full pushes the multi-doc tx so p pulls the
    // sliced block (with id_b stripped) into _loam_history_log prior to expand_filter.
    let filter_a = SyncFilter::partial(vec![
        CollectionFilter::scoped("tasks", ["proj:A".into()]).unwrap(),
    ])
    .unwrap();
    let mut p = open_partial(
        61,
        Arc::clone(&clock),
        filter_a.clone(),
        Arc::clone(&cipher),
    );
    let init_pages = fetch_all_bootstrap(&svc, filter_a.clone(), 10);
    p.authority()
        .cold_start_from_bootstrap(&init_pages)
        .unwrap();
    join_client(&mut p, &svc);
    p.put(
        &LocalNote::id("keep"),
        &LocalNote {
            body: "local survived".into(),
        },
    )
    .unwrap();

    let (id_a, id_b) = full
        .tx(|tx| {
            let a = tx.create(&Task {
                project_id: "proj:A".into(),
                title: "A-orig".into(),
                meta: LoamMap::new(),
            })?;
            let b = tx.create(&Task {
                project_id: "proj:B".into(),
                title: "B-from-multi".into(),
                meta: LoamMap::new(),
            })?;
            Ok((a, b))
        })
        .unwrap();
    push_client(&mut full, &svc);
    assert_eq!(pull_client(&mut p, &svc, 10), 1);
    assert_eq!(p.get(&id_a).unwrap().unwrap().title, "A-orig");
    assert!(p.get(&id_b).unwrap().is_none());

    // New proj:A write on full (not yet pulled by p) + unpushed local patch on p.
    clock.advance_ms(10);
    let id_a2 = full
        .create(&Task {
            project_id: "proj:A".into(),
            title: "A-catchup".into(),
            meta: LoamMap::new(),
        })
        .unwrap();
    push_client(&mut full, &svc);

    clock.advance_ms(10);
    p.patch(&id_a, Fields::new().set("title", "A-unpushed"))
        .unwrap();

    // Expand filter to add proj:B at cut_seq while catching up existing filter_a slice.
    let add_b = SyncFilter::partial(vec![
        CollectionFilter::scoped("tasks", ["proj:B".into()]).unwrap(),
    ])
    .unwrap();
    let delta_pages = fetch_all_bootstrap(&svc, add_b.clone(), 10);
    let existing_after_seq = p.authority().last_pulled_seq().unwrap();
    let existing_pulls = svc
        .pull_blocks(&RelayPullRequest {
            after_seq: existing_after_seq,
            limit: 10,
            filter: filter_a.clone(),
        })
        .unwrap();
    p.authority()
        .expand_filter(add_b.clone(), &delta_pages, &[existing_pulls])
        .expect("expand_filter");
    assert_eq!(p.get(&id_a).unwrap().unwrap().title, "A-unpushed");
    assert_eq!(p.get(&id_a2).unwrap().unwrap().title, "A-catchup");
    assert_eq!(p.get(&id_b).unwrap().unwrap().title, "B-from-multi");

    // Shrink proj:A fails while id_a has unpushed local write; succeeds after push with no tombstones.
    assert!(matches!(
        p.authority().shrink_filter(filter_a.clone()),
        Err(LoamError::UnpushedLocalWrites(_))
    ));
    assert!(push_client(&mut p, &svc));
    let after_shrink_a = p.authority().shrink_filter(filter_a).expect("shrink A");
    assert!(after_shrink_a.matches("tasks", Some("proj:B")));
    assert!(!after_shrink_a.matches("tasks", Some("proj:A")));
    assert!(p.get(&id_a).unwrap().is_none());
    // Full node still holds A-unpushed (no CRDT DeleteDoc emitted).
    pull_client(&mut full, &svc, 10);
    assert_eq!(full.get(&id_a).unwrap().unwrap().title, "A-unpushed");

    // Shrink remaining proj:B down to empty SyncFilter::Partial(vec![]).
    let empty = p.authority().shrink_filter(add_b).expect("shrink to empty");
    assert_eq!(empty, SyncFilter::Partial(vec![]));

    // leave() rejects Partial; leave_and_reset_to_full() resets to Full preserving local_notes.
    assert!(matches!(
        p.authority().leave(),
        Err(LoamError::PartialSyncRequiresAuthority(_))
    ));
    p.authority()
        .leave_and_reset_to_full()
        .expect("leave_and_reset_to_full");
    assert_eq!(p.sync_mode(), &SyncMode::Full);
    assert!(!p.is_partial_bootstrapped());
    assert!(p.get(&LocalNote::id("keep")).unwrap().is_some());
    assert!(p.get(&id_b).unwrap().is_none());
    assert!(p.authority().authority_id().unwrap().is_none());
}

#[test]
fn scenario_8_bound_with_authority_full_and_partial_lifecycle() {
    let clock = Arc::new(ManualClock::new(8_000));
    let cipher = Arc::new(AppCipher::new(0x8888)) as Arc<dyn PayloadCipher>;
    let auth = Arc::new(MemoryAuthority::new(
        "auth-s8",
        None,
        Arc::clone(&clock) as _,
    )) as Arc<dyn Authority>;

    let mut full = LoamDb::open_in_memory_with_config(
        LoamConfig::new(NodeId([80; 32]))
            .with_clock(Arc::clone(&clock))
            .with_cipher(Arc::clone(&cipher))
            .with_authority(Arc::clone(&auth)),
    )
    .expect("open full bound");
    register_app(&mut full);

    let filter_a = SyncFilter::partial(vec![
        CollectionFilter::scoped("tasks", ["proj:A".into()]).unwrap(),
    ])
    .unwrap();
    let mut partial = LoamDb::open_in_memory_with_config(
        LoamConfig::new(NodeId([81; 32]))
            .with_clock(Arc::clone(&clock))
            .with_sync_mode(SyncMode::partial(filter_a.clone()).expect("partial mode"))
            .with_cipher(Arc::clone(&cipher))
            .with_authority(Arc::clone(&auth)),
    )
    .expect("open partial bound");
    register_app(&mut partial);

    // Discovery, cold start, and join via bound Authority.
    assert_eq!(full.authority().status().unwrap().authority_id, "auth-s8");
    assert_eq!(full.authority().join().unwrap().authority_id, "auth-s8");
    partial.authority().cold_start().expect("cold_start");
    assert_eq!(partial.authority().join().unwrap().authority_id, "auth-s8");

    partial
        .put(
            &LocalNote::id("local-s8"),
            &LocalNote {
                body: "keep me".into(),
            },
        )
        .unwrap();

    // Create documents on full and synchronize both replicas with one-call sync().
    let t_a1 = full
        .create(&Task {
            project_id: "proj:A".into(),
            title: "Bound A1".into(),
            meta: LoamMap::from([(MapKey::from("k"), Value::from("v1"))]),
        })
        .unwrap();
    clock.advance_ms(10);
    let t_b1 = full
        .create(&Task {
            project_id: "proj:B".into(),
            title: "Bound B1".into(),
            meta: LoamMap::new(),
        })
        .unwrap();
    clock.advance_ms(10);
    full.patch(&t_a1, Fields::new().set("title", "Bound A1 v2"))
        .unwrap();

    let f_rep = full.authority().sync().expect("full sync");
    assert_eq!(f_rep.push.blocks_pushed, 3);
    let p_rep = partial.authority().sync().expect("partial sync");
    assert_eq!(p_rep.pull.applied, 2);
    assert_eq!(partial.get(&t_a1).unwrap().unwrap().title, "Bound A1 v2");
    assert!(partial.get(&t_b1).unwrap().is_none());

    // CAS consensus KV put/delete/sync_kv across both bound replicas.
    // Note: partial's preceding sync().ack() may also bump `_loam/horizon` on the Authority,
    // so sync_kv() fetches `_loam/horizon` + `app/mode` together.
    let kv1 = full
        .authority()
        .put_kv("app/mode", 0, r#""normal""#)
        .expect("put_kv");
    assert!(partial.authority().sync_kv().unwrap() >= 1);
    assert_eq!(partial.authority().sync_kv().unwrap(), 0);
    assert_eq!(
        partial
            .authority()
            .consensus_get("app/mode")
            .unwrap()
            .unwrap()
            .value
            .as_deref(),
        Some(r#""normal""#)
    );
    let kv2 = partial
        .authority()
        .put_kv("app/partial_flag", 0, "true")
        .expect("partial put_kv");
    assert!(kv2.version > kv1.version);
    full.authority()
        .delete_kv("app/mode", kv1.version)
        .expect("delete_kv");
    assert_eq!(partial.authority().sync_kv().unwrap(), 1);
    assert!(
        partial
            .authority()
            .consensus_get("app/mode")
            .unwrap()
            .unwrap()
            .deleted
    );
    assert!(
        full.authority()
            .consensus_get("app/partial_flag")
            .unwrap()
            .is_some()
    );

    // Advance two-stage Stability Horizon via bound sync() and upload a doc checkpoint.
    let _ = full.authority().sync().unwrap();
    let p_sync2 = partial.authority().sync().unwrap();
    assert!(p_sync2.horizon.horizon_hlc > Hlc::ZERO);
    let _ = full.authority().sync().expect("full sync horizon");
    assert_eq!(
        full.authority().horizon().unwrap().unwrap().horizon_hlc,
        p_sync2.horizon.horizon_hlc
    );
    let cp_resp = full
        .authority()
        .upload_doc_checkpoint(&Id::raw("tasks", t_a1.as_str()))
        .expect("upload_doc_checkpoint")
        .expect("checkpoint uploaded");
    assert!(cp_resp.replaced_chunks >= 1);

    // Multi-doc tx + expand_filter_from_authority preserving unpushed local edit.
    clock.advance_ms(10);
    let (multi_a, multi_b) = full
        .tx(|tx| {
            let a = tx.create(&Task {
                project_id: "proj:A".into(),
                title: "Multi A".into(),
                meta: LoamMap::new(),
            })?;
            let b = tx.create(&Task {
                project_id: "proj:B".into(),
                title: "Multi B".into(),
                meta: LoamMap::new(),
            })?;
            Ok((a, b))
        })
        .unwrap();
    full.authority().push().expect("push multi");
    assert_eq!(partial.authority().pull().unwrap().applied, 1);
    assert_eq!(partial.get(&multi_a).unwrap().unwrap().title, "Multi A");
    assert!(partial.get(&multi_b).unwrap().is_none());

    // Push one additional proj:A task after partial's pull so expand_filter_from_authority
    // exercises both delta bootstrap and the existing-slice catch-up loop.
    clock.advance_ms(10);
    let catchup_a = full
        .create(&Task {
            project_id: "proj:A".into(),
            title: "Catchup A".into(),
            meta: LoamMap::new(),
        })
        .unwrap();
    full.authority().push().expect("push catchup_a");

    clock.advance_ms(10);
    partial
        .patch(&multi_a, Fields::new().set("title", "Multi A local"))
        .unwrap();
    let add_b = SyncFilter::partial(vec![
        CollectionFilter::scoped("tasks", ["proj:B".into()]).unwrap(),
    ])
    .unwrap();
    partial
        .authority()
        .expand_filter_from_authority(add_b)
        .expect("expand_filter_from_authority");
    assert_eq!(
        partial.get(&multi_a).unwrap().unwrap().title,
        "Multi A local"
    );
    assert_eq!(partial.get(&catchup_a).unwrap().unwrap().title, "Catchup A");
    assert_eq!(partial.get(&multi_b).unwrap().unwrap().title, "Multi B");
    assert_eq!(partial.get(&t_b1).unwrap().unwrap().title, "Bound B1");
    partial.authority().push().expect("push local multi_a edit");

    // Scope conflict surfaces as LoamError::AuthorityApi and recovers via fast_forward().
    let mut partial2 = LoamDb::open_in_memory_with_config(
        LoamConfig::new(NodeId([82; 32]))
            .with_clock(Arc::clone(&clock))
            .with_sync_mode(SyncMode::partial(filter_a).expect("partial mode"))
            .with_cipher(Arc::clone(&cipher))
            .with_authority(Arc::clone(&auth)),
    )
    .expect("open partial2 bound");
    register_app(&mut partial2);
    partial2.authority().cold_start().expect("cold_start p2");
    partial2.authority().join().expect("join p2");

    clock.advance_ms(10);
    let shared_id = Task::id("shared-conflict-s8");
    full.put(
        &shared_id,
        &Task {
            project_id: "proj:B".into(),
            title: "Winner B".into(),
            meta: LoamMap::new(),
        },
    )
    .unwrap();
    full.authority().push().unwrap();

    clock.advance_ms(10);
    partial2
        .put(
            &shared_id,
            &Task {
                project_id: "proj:A".into(),
                title: "Conflicting A".into(),
                meta: LoamMap::new(),
            },
        )
        .unwrap();
    let push_err = partial2
        .authority()
        .push()
        .expect_err("must reject scope_conflict");
    match push_err {
        LoamError::AuthorityApi(api_err) => {
            assert_eq!(api_err.error.code, "scope_conflict");
            assert_eq!(api_err.http_status(), 409);
        }
        other => panic!("expected AuthorityApi(scope_conflict), got {other:?}"),
    }
    let ff = partial2.authority().fast_forward().expect("fast_forward");
    assert_eq!(ff.evicted_blocks.len(), 1);
    assert!(partial2.get(&shared_id).unwrap().is_none());

    // Remote deregister + local leave / leave_and_reset_to_full.
    partial2.authority().leave_node().expect("leave_node p2");
    partial2
        .authority()
        .leave_and_reset_to_full()
        .expect("reset p2");
    partial.authority().leave_node().expect("leave_node p");
    partial
        .authority()
        .leave_and_reset_to_full()
        .expect("reset p");
    assert_eq!(partial.sync_mode(), &SyncMode::Full);
    assert!(partial.get(&LocalNote::id("local-s8")).unwrap().is_some());
    assert!(partial.authority().authority_id().unwrap().is_none());

    full.authority().leave_node().expect("leave_node full");
    full.authority().leave().expect("leave full");
    assert!(full.authority().authority_id().unwrap().is_none());
}
