//! Subscription filter and sync mode types for **Authority** partial sync.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

use crate::error::CoreError;

static FULL_SYNC_FILTER: SyncFilter = SyncFilter::Full;

#[derive(Deserialize)]
struct CollectionFilterWire {
    collection: String,
    #[serde(default)]
    scopes: Option<BTreeSet<String>>,
}

/// Subscription rule targeting one replicated **Collection** and an optional set of immutable
/// **Scope** values.
///
/// - `scopes: None` subscribes to the entire **Collection**.
/// - `scopes: Some(set)` subscribes only to **Document**s whose immutable **Scope** is in `set`
///   (`Some(BTreeSet::new())` is valid and matches zero **Document**s).
///
/// # Examples
///
/// ```
/// use loam_core::CollectionFilter;
///
/// let all_projects = CollectionFilter::whole("projects").unwrap();
/// assert!(all_projects.matches("projects", None));
///
/// let proj_a = CollectionFilter::scoped("tasks", ["proj:A".to_string()]).unwrap();
/// assert!(proj_a.matches("tasks", Some("proj:A")));
/// assert!(!proj_a.matches("tasks", Some("proj:B")));
/// assert!(!proj_a.matches("tasks", None));
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "CollectionFilterWire")]
pub struct CollectionFilter {
    /// Target **Collection** name.
    pub collection: String,
    /// `None` = whole **Collection**; `Some(set)` = only matching **Scope**s (`Some(empty)` matches none).
    #[serde(default)]
    pub scopes: Option<BTreeSet<String>>,
}

impl CollectionFilter {
    /// Creates a filter matching every **Document** in `collection`.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::InvalidEncoding`] if `collection` is empty.
    pub fn whole(collection: impl Into<String>) -> Result<Self, CoreError> {
        let filter = Self {
            collection: collection.into(),
            scopes: None,
        };
        filter.validate()?;
        Ok(filter)
    }

    /// Creates a filter matching only **Document**s in `collection` whose **Scope** is in `scopes`.
    ///
    /// An empty `scopes` iterator is valid and matches zero **Document**s.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::InvalidEncoding`] if `collection` is empty or any scope string is empty.
    pub fn scoped(
        collection: impl Into<String>,
        scopes: impl IntoIterator<Item = String>,
    ) -> Result<Self, CoreError> {
        let filter = Self {
            collection: collection.into(),
            scopes: Some(scopes.into_iter().collect()),
        };
        filter.validate()?;
        Ok(filter)
    }

    /// Validates that `collection` and every scope string (when `scopes` is `Some`) are non-empty.
    ///
    /// `scopes: Some(BTreeSet::new())` is explicitly allowed.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::InvalidEncoding`] if `collection` is empty or any scope entry is empty.
    pub fn validate(&self) -> Result<(), CoreError> {
        if self.collection.is_empty() {
            return Err(CoreError::InvalidEncoding(
                "CollectionFilter collection name cannot be empty".to_string(),
            ));
        }
        if let Some(scopes) = &self.scopes
            && scopes.iter().any(String::is_empty)
        {
            return Err(CoreError::InvalidEncoding(format!(
                "CollectionFilter for '{}' cannot contain an empty scope string",
                self.collection
            )));
        }
        Ok(())
    }

    /// Returns `true` if a **Document** in `(collection, scope)` matches this filter.
    #[must_use]
    pub fn matches(&self, collection: &str, scope: Option<&str>) -> bool {
        if self.collection != collection {
            return false;
        }
        match &self.scopes {
            None => true,
            Some(set) => scope.is_some_and(|s| set.contains(s)),
        }
    }
}

impl TryFrom<CollectionFilterWire> for CollectionFilter {
    type Error = CoreError;

    fn try_from(wire: CollectionFilterWire) -> Result<Self, Self::Error> {
        let filter = Self {
            collection: wire.collection,
            scopes: wire.scopes,
        };
        filter.validate()?;
        Ok(filter)
    }
}

#[derive(Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
enum SyncFilterWireRef<'a> {
    Full,
    Partial { collections: &'a [CollectionFilter] },
}

#[derive(Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
enum SyncFilterWire {
    Full,
    Partial { collections: Vec<CollectionFilter> },
}

/// Filter describing which replicated **Collection**s and **Scope**s a replica or pull request
/// subscribes to.
///
/// `SyncFilter::Partial(vec![])` is valid and matches zero replicated **Document**s.
///
/// # Examples
///
/// ```
/// use loam_core::{CollectionFilter, SyncFilter};
///
/// assert!(SyncFilter::Full.matches("audit_logs", None));
///
/// let empty = SyncFilter::partial(vec![]).unwrap();
/// assert!(!empty.matches("tasks", Some("proj:A")));
///
/// let partial = SyncFilter::partial(vec![CollectionFilter::whole("projects").unwrap()]).unwrap();
/// assert!(partial.matches("projects", None));
/// assert!(!partial.matches("audit_logs", None));
/// assert_eq!(
///     serde_json::to_string(&SyncFilter::Full).unwrap(),
///     r#"{"type":"full"}"#
/// );
/// ```
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(try_from = "SyncFilterWire")]
pub enum SyncFilter {
    /// Subscribes to every replicated **Collection** and **Scope**.
    #[default]
    Full,
    /// Subscribes only to **Document**s matching at least one [`CollectionFilter`].
    Partial(Vec<CollectionFilter>),
}

impl Serialize for SyncFilter {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let wire = match self {
            Self::Full => SyncFilterWireRef::Full,
            Self::Partial(collections) => SyncFilterWireRef::Partial { collections },
        };
        wire.serialize(serializer)
    }
}

impl SyncFilter {
    /// Constructs and validates a [`SyncFilter::Partial`].
    ///
    /// An empty `filters` vector is valid and matches zero replicated **Document**s.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::InvalidEncoding`] if any [`CollectionFilter`] fails validation.
    pub fn partial(filters: Vec<CollectionFilter>) -> Result<Self, CoreError> {
        let filter = Self::Partial(filters);
        filter.validate()?;
        Ok(filter)
    }

    /// Validates all nested [`CollectionFilter`] rules.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::InvalidEncoding`] if any nested filter is invalid.
    pub fn validate(&self) -> Result<(), CoreError> {
        if let Self::Partial(filters) = self {
            for f in filters {
                f.validate()?;
            }
        }
        Ok(())
    }

    /// Returns `true` if a **Document** in `(collection, scope)` matches this filter.
    #[must_use]
    pub fn matches(&self, collection: &str, scope: Option<&str>) -> bool {
        match self {
            Self::Full => true,
            Self::Partial(filters) => filters.iter().any(|f| f.matches(collection, scope)),
        }
    }

    /// Returns `true` when this filter is [`SyncFilter::Full`].
    #[must_use]
    pub const fn is_full(&self) -> bool {
        matches!(self, Self::Full)
    }

    /// Returns `true` when this filter is [`SyncFilter::Partial`].
    #[must_use]
    pub const fn is_partial(&self) -> bool {
        matches!(self, Self::Partial(_))
    }
}

impl TryFrom<SyncFilterWire> for SyncFilter {
    type Error = CoreError;

    fn try_from(wire: SyncFilterWire) -> Result<Self, Self::Error> {
        let filter = match wire {
            SyncFilterWire::Full => Self::Full,
            SyncFilterWire::Partial { collections } => Self::Partial(collections),
        };
        filter.validate()?;
        Ok(filter)
    }
}

#[derive(Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
enum SyncModeWireRef<'a> {
    Full,
    Partial { filter: &'a SyncFilter },
}

#[derive(Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
enum SyncModeWire {
    Full,
    Partial { filter: SyncFilter },
}

/// Replica synchronization topology mode.
///
/// Maintains the invariant that [`SyncMode::Partial`] always wraps a [`SyncFilter::Partial`],
/// never [`SyncFilter::Full`].
///
/// # Examples
///
/// ```
/// use loam_core::{CollectionFilter, SyncFilter, SyncMode};
///
/// assert!(SyncMode::Full.is_full());
/// assert!(SyncMode::partial(SyncFilter::Full).is_err());
///
/// let mode = SyncMode::from_collection_filters(vec![CollectionFilter::whole("projects").unwrap()]).unwrap();
/// assert!(mode.is_partial());
/// assert!(mode.filter().matches("projects", None));
/// assert_eq!(
///     serde_json::to_string(&SyncMode::Full).unwrap(),
///     r#"{"type":"full"}"#
/// );
/// ```
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(try_from = "SyncModeWire")]
pub enum SyncMode {
    /// Full replication over the global **EventBlock** DAG (offline/P2P or **Authority**).
    #[default]
    Full,
    /// **Authority**-only partial replication restricted to a [`SyncFilter::Partial`].
    Partial(SyncFilter),
}

impl Serialize for SyncMode {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let wire = match self {
            Self::Full => SyncModeWireRef::Full,
            Self::Partial(filter) => SyncModeWireRef::Partial { filter },
        };
        wire.serialize(serializer)
    }
}

impl SyncMode {
    /// Constructs and validates [`SyncMode::Partial`] from `filter`.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::InvalidEncoding`] if `filter` is [`SyncFilter::Full`] or contains an
    /// invalid [`CollectionFilter`].
    pub fn partial(filter: SyncFilter) -> Result<Self, CoreError> {
        let mode = Self::Partial(filter);
        mode.validate()?;
        Ok(mode)
    }

    /// Constructs and validates [`SyncMode::Partial`] from a list of [`CollectionFilter`] rules.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::InvalidEncoding`] if any [`CollectionFilter`] fails validation.
    pub fn from_collection_filters(filters: Vec<CollectionFilter>) -> Result<Self, CoreError> {
        Self::partial(SyncFilter::Partial(filters))
    }

    /// Validates that [`SyncMode::Partial`] does not wrap [`SyncFilter::Full`] and that all
    /// nested filter entries are valid.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::InvalidEncoding`] if any invariant is violated.
    pub fn validate(&self) -> Result<(), CoreError> {
        if let Self::Partial(filter) = self {
            if matches!(filter, SyncFilter::Full) {
                return Err(CoreError::InvalidEncoding(
                    "SyncMode::Partial cannot wrap SyncFilter::Full".to_string(),
                ));
            }
            filter.validate()?;
        }
        Ok(())
    }

    /// Returns the effective [`SyncFilter`] for this mode.
    #[must_use]
    pub fn filter(&self) -> &SyncFilter {
        match self {
            Self::Full => &FULL_SYNC_FILTER,
            Self::Partial(filter) => filter,
        }
    }

    /// Returns `true` when this mode is [`SyncMode::Full`].
    #[must_use]
    pub const fn is_full(&self) -> bool {
        matches!(self, Self::Full)
    }

    /// Returns `true` when this mode is [`SyncMode::Partial`].
    #[must_use]
    pub const fn is_partial(&self) -> bool {
        matches!(self, Self::Partial(_))
    }
}

impl TryFrom<SyncModeWire> for SyncMode {
    type Error = CoreError;

    fn try_from(wire: SyncModeWire) -> Result<Self, Self::Error> {
        let mode = match wire {
            SyncModeWire::Full => Self::Full,
            SyncModeWire::Partial { filter } => Self::Partial(filter),
        };
        mode.validate()?;
        Ok(mode)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sync_mode_partial_rejects_full_filter() {
        assert!(matches!(
            SyncMode::partial(SyncFilter::Full),
            Err(CoreError::InvalidEncoding(_))
        ));
        assert!(matches!(
            SyncMode::Partial(SyncFilter::Full).validate(),
            Err(CoreError::InvalidEncoding(_))
        ));
        assert!(
            serde_json::from_str::<SyncMode>(r#"{"type":"partial","filter":{"type":"full"}}"#)
                .is_err()
        );
        assert!(serde_json::from_str::<SyncMode>(r#"{"Partial":"Full"}"#).is_err());
    }

    #[test]
    fn collection_filter_matching_and_validation_edge_cases() {
        let whole = CollectionFilter::whole("tasks").expect("valid whole filter");
        assert!(whole.matches("tasks", None));
        assert!(whole.matches("tasks", Some("proj:A")));
        assert!(!whole.matches("projects", Some("proj:A")));

        let empty_scopes = CollectionFilter::scoped("tasks", Vec::<String>::new())
            .expect("empty scope set is valid");
        assert!(!empty_scopes.matches("tasks", None));
        assert!(!empty_scopes.matches("tasks", Some("proj:A")));

        let scoped =
            CollectionFilter::scoped("tasks", ["proj:A".to_string(), "proj:C".to_string()])
                .expect("valid scoped filter");
        assert!(scoped.matches("tasks", Some("proj:A")));
        assert!(scoped.matches("tasks", Some("proj:C")));
        assert!(!scoped.matches("tasks", Some("proj:B")));
        assert!(!scoped.matches("tasks", None));
        assert!(!scoped.matches("other", Some("proj:A")));

        assert!(CollectionFilter::whole("").is_err());
        assert!(CollectionFilter::scoped("tasks", ["".to_string()]).is_err());
        assert!(
            serde_json::from_str::<CollectionFilter>(r#"{"collection":"","scopes":null}"#).is_err()
        );
        assert!(
            serde_json::from_str::<CollectionFilter>(r#"{"collection":"tasks","scopes":[""]}"#)
                .is_err()
        );
    }
}
