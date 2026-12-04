//! Local-first Pipelined Merkle-CRDT **Document** database with SQL **Present Table** support.
//!
//! Declare replicated or local-only **Collection**s with [`#[collection]`](loam_macros::collection)
//! and interact with **Document**s through [`LoamDb`], [`LoamTx`], [`LoamReader`], and [`Doc`].
//!
//! # Examples
//!
//! ```
//! use loam::{collection, Doc, LoamDb, NodeId};
//!
//! #[collection("todos")]
//! #[derive(Debug, Clone, PartialEq)]
//! struct Todo {
//!     title: String,
//!     done: bool,
//! }
//!
//! #[collection("ui_prefs", replicated = false)]
//! #[derive(Debug, Clone, PartialEq)]
//! struct UiPref {
//!     theme: String,
//! }
//!
//! let mut db = LoamDb::open_in_memory(NodeId([1u8; 32])).unwrap();
//! db.register::<Todo>().unwrap();
//! db.register::<UiPref>().unwrap();
//!
//! let item = Todo {
//!     title: "Model CRDT Documents".to_string(),
//!     done: false,
//! };
//! let (id, todo_block) = db.insert(&item).unwrap();
//! assert!(todo_block.is_some());
//! assert_eq!(db.get::<Todo>(&id).unwrap(), Some(Doc::new(&id, item)));
//!
//! let pref = UiPref {
//!     theme: "dark".to_string(),
//! };
//! let pref_block = db.insert_with_id("appearance", &pref).unwrap();
//! assert!(pref_block.is_none(), "local-only collection emits no EventBlock");
//! ```

pub use loam_core::{
    Cid, Clock, CoreError, DocKey, DocOp, EventBlock, FieldType, Hlc, LwwStamp, ManualClock,
    NodeId, SystemClock, Value,
};
pub use loam_db::{
    CollectionSchema, DOC_ID_COLUMN, Doc, DocMetaSummary, Document, FieldDef, IndexDef, LoamConfig,
    LoamDb, LoamError, LoamReader, LoamTx, generate_uuid_v7,
};
pub use loam_macros::collection;
pub use rusqlite::{self, params};
