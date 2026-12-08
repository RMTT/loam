<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/logo-wordmark-dark.svg" />
    <source media="(prefers-color-scheme: light)" srcset="assets/logo-wordmark-light.svg" />
    <img alt="Loam" src="assets/logo-wordmark-light.svg" height="72" />
  </picture>
</p>

<p align="center">
  Local-first Document database and relational projection engine built on Rust and SQLite.
</p>


## Capabilities

- Guarantee Causal and Eventual consistency.
- Sync database via peer-to-peer or blind relay server.
- Optional Authority for consensus.

## Quick start

```rust
use loam::{Fields, Id, LoamDb, LoamError, LoamMap, NodeId, collection, params};

#[collection("projects")]
#[derive(Debug, Clone, PartialEq)]
struct Project {
    #[loam(index)]
    code: String,
    name: String,
    prefs: LoamMap<String, LoamMap<String, String>>,
}

#[collection("tasks", index("idx_tasks_project_done", "project_id", "done"))]
#[derive(Debug, Clone, PartialEq)]
struct Task {
    project_id: Id<Project>,
    title: String,
    done: bool,
}

#[collection("ui_drafts", replicated = false)]
#[derive(Debug, Clone, PartialEq)]
struct UiDraft {
    note: String,
}

fn main() -> Result<(), LoamError> {
    let mut db = LoamDb::open("workspace.sqlite", NodeId([1u8; 32]))?;
    db.register::<Project>()?;
    db.register::<Task>()?;
    db.register::<UiDraft>()?;

    // Create a replicated Document with a nested typed LoamMap field.
    let mut prefs: LoamMap<String, LoamMap<String, String>> = LoamMap::new();
    prefs
        .entry("ui".into())
        .or_default()
        .insert("theme".into(), "light".into());

    let project_id = db.create(&Project {
        code: "LOAM".into(),
        name: "Loam Engine".into(),
        prefs,
    })?;

    // Mix replicated and local-only writes in one SQLite transaction.
    // The resulting EventBlock records only replicated mutations.
    let task_id = db.tx(|tx| {
        let id = tx.create(&Task {
            project_id: project_id.clone(),
            title: "Project Documents to SQL Present Tables".into(),
            done: false,
        })?;
        tx.put(
            &UiDraft::id(id.as_str()),
            &UiDraft {
                note: "Local scratchpad".into(),
            },
        )?;
        Ok(id)
    })?;

    // Patch scalar fields and update a nested LoamMap entry using standard Map methods.
    db.patch(&task_id, Fields::new().set("done", true))?;
    db.update(&project_id, |p| {
        p.prefs
            .entry("ui".into())
            .or_default()
            .insert("theme".into(), "dark".into());
    })?;

    // Query indexed Present Table columns and inspect the typed LoamMap directly.
    let projects = db
        .query::<Project>()
        .filter("code = ?1", params!["LOAM"])
        .fetch()?;
    assert_eq!(
        projects[0].prefs["ui"].get("theme").map(String::as_str),
        Some("dark")
    );

    // Open a concurrent WAL reader and join replicated and local Present Tables.
    let reader = db.open_reader()?;
    let summary: Option<String> = reader.sql_query_one(
        "SELECT t.title || ' [' || d.note || ']'
         FROM tasks t
         JOIN ui_drafts d ON d._id = t._id
         WHERE t.project_id = ?1",
        params![project_id.as_str()],
        |row| row.get(0),
    )?;
    println!("{summary:?}");

    Ok(())
}
```

Run the example:

```sh
nix develop -c cargo run --example basic_documents
```

## Development

The Nix flake provides Rust, Clippy, Rustfmt, and SQLite. Run formatting, linting, and the workspace test suite inside `nix develop`:

```sh
nix develop -c bash -c "cargo fmt --check && cargo clippy --all-targets --all-features -- -D warnings && cargo test --workspace"
```

## References

- P. S. Almeida, “Approaches to Conflict-free Replicated Data Types,” ACM Comput. Surv., vol. 57, no. 2, pp. 1–36, Feb. 2025, doi: 10.1145/3695249.
- N. Faria and J. Pereira, “CRDV: Conflict-free Replicated Data Views,” Proc. ACM Manag. Data, vol. 3, no. 1, pp. 1–27, Feb. 2025, doi: 10.1145/3709675.
- A. Auvolat and F. Taïani, “Merkle Search Trees: Efficient State-Based CRDTs in Open Networks,” in 2019 38th Symposium on Reliable Distributed Systems (SRDS), Lyon, France: IEEE, Oct. 2019, pp. 221–22109. doi: 10.1109/SRDS47363.2019.00032.
- A. Meyer, “Range-Based Set Reconciliation,” Feb. 07, 2023, arXiv: arXiv:2212.13567. doi: 10.48550/arXiv.2212.13567.
