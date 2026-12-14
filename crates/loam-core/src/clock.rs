use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::error::CoreError;

/// 32-byte unique replica identifier (e.g., an Ed25519 public key) used for deterministic LWW
/// tie-breaking.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct NodeId(pub [u8; 32]);

impl NodeId {
    /// Returns the raw 32-byte array.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Constructs a [`NodeId`] from a 32-byte slice.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::InvalidEncoding`] if `bytes.len() != 32`.
    pub fn from_slice(bytes: &[u8]) -> Result<Self, CoreError> {
        let arr: [u8; 32] = bytes.try_into().map_err(|_| {
            CoreError::InvalidEncoding(format!("node_id must be 32 bytes, got {}", bytes.len()))
        })?;
        Ok(Self(arr))
    }
}

impl fmt::Debug for NodeId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "NodeId({})", hex::encode(self.0))
    }
}

impl fmt::Display for NodeId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&hex::encode(self.0))
    }
}

/// Source of physical wall-clock milliseconds since the Unix epoch.
pub trait Clock: Send + Sync {
    /// Returns the current physical timestamp in Unix epoch milliseconds.
    fn now_ms(&self) -> u64;
}

/// OS system wall clock backed by [`SystemTime::now`].
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now_ms(&self) -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
            .unwrap_or(0)
    }
}

/// Deterministic controllable wall clock for tests and simulations.
#[derive(Debug)]
pub struct ManualClock {
    ms: AtomicU64,
}

impl ManualClock {
    /// Creates a new manual clock initialized to `initial_ms`.
    #[must_use]
    pub const fn new(initial_ms: u64) -> Self {
        Self {
            ms: AtomicU64::new(initial_ms),
        }
    }

    /// Sets the manual clock to `ms`.
    pub fn set_ms(&self, ms: u64) {
        self.ms.store(ms, Ordering::SeqCst);
    }

    /// Advances the manual clock by `delta_ms`, saturating at `u64::MAX`.
    pub fn advance_ms(&self, delta_ms: u64) {
        let _ = self
            .ms
            .try_update(Ordering::SeqCst, Ordering::SeqCst, |cur| {
                Some(cur.saturating_add(delta_ms))
            });
    }
}

impl Clock for ManualClock {
    fn now_ms(&self) -> u64 {
        self.ms.load(Ordering::SeqCst)
    }
}

/// Hybrid Logical Clock timestamp consisting of a full 64-bit physical Unix-epoch millisecond
/// timestamp and a 16-bit logical counter.
///
/// Encodes as a 10-byte big-endian byte array (`physical_ms || counter`) whose lexicographical
/// unsigned byte order matches `(physical_ms, counter)` identically in SQLite `BLOB` indexes and
/// **MST** keys.
///
/// # Examples
///
/// ```
/// use loam_core::Hlc;
///
/// let ts = Hlc::new(1_700_000_000_000, 7);
/// assert_eq!(ts.physical_ms, 1_700_000_000_000);
/// assert_eq!(ts.counter, 7);
/// assert_eq!(Hlc::from_bytes(ts.to_bytes()), ts);
/// ```
#[derive(Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct Hlc {
    /// Physical Unix-epoch timestamp in milliseconds.
    pub physical_ms: u64,
    /// Logical counter breaking ties within the same millisecond.
    pub counter: u16,
}

impl Hlc {
    /// Zero HLC timestamp (`physical_ms = 0, counter = 0`).
    pub const ZERO: Self = Self {
        physical_ms: 0,
        counter: 0,
    };

    /// Constructs an [`Hlc`] from physical milliseconds and a 16-bit logical counter.
    #[must_use]
    pub const fn new(physical_ms: u64, counter: u16) -> Self {
        Self {
            physical_ms,
            counter,
        }
    }

    /// Encodes this [`Hlc`] as a 10-byte big-endian array (`physical_ms || counter`).
    #[must_use]
    pub const fn to_bytes(self) -> [u8; 10] {
        let ms = self.physical_ms.to_be_bytes();
        let cnt = self.counter.to_be_bytes();
        [
            ms[0], ms[1], ms[2], ms[3], ms[4], ms[5], ms[6], ms[7], cnt[0], cnt[1],
        ]
    }

    /// Decodes a 10-byte big-endian array (`physical_ms || counter`) into an [`Hlc`].
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 10]) -> Self {
        let physical_ms = u64::from_be_bytes([
            bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
        ]);
        let counter = u16::from_be_bytes([bytes[8], bytes[9]]);
        Self {
            physical_ms,
            counter,
        }
    }

    /// Decodes a 10-byte big-endian slice into an [`Hlc`].
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::InvalidHlc`] if `bytes.len() != 10`.
    pub fn from_slice(bytes: &[u8]) -> Result<Self, CoreError> {
        let arr: [u8; 10] = bytes.try_into().map_err(|_| {
            CoreError::InvalidHlc(format!("HLC must be 10 bytes, got {}", bytes.len()))
        })?;
        Ok(Self::from_bytes(arr))
    }

    /// Returns the physical Unix epoch millisecond component.
    #[must_use]
    pub const fn physical_ms(self) -> u64 {
        self.physical_ms
    }

    /// Returns the 16-bit logical counter component.
    #[must_use]
    pub const fn counter(self) -> u16 {
        self.counter
    }

    /// Incorporates an incoming [`Hlc`] timestamp into this clock ceiling.
    ///
    /// Note that this method is unbounded: an untrusted `remote` timestamp at or near `u64::MAX`
    /// will advance the local clock ceiling permanently (causing subsequent [`Self::tick`] calls
    /// to overflow). Prefer [`Self::observe_bounded`] when ingesting untrusted peer timestamps.
    pub fn observe(&mut self, remote: Self) {
        if remote > *self {
            *self = remote;
        }
    }

    /// Incorporates an incoming [`Hlc`] timestamp after enforcing physical drift bounds.
    ///
    /// Rejects `remote.physical_ms == u64::MAX` or any timestamp exceeding
    /// `now_ms.saturating_add(max_drift_ms)` with [`CoreError::InvalidHlc`].
    ///
    /// # Examples
    ///
    /// ```
    /// use loam_core::{CoreError, Hlc};
    ///
    /// let mut clock = Hlc::new(1_000, 0);
    /// assert!(clock.observe_bounded(Hlc::new(1_200, 3), 1_000, 500).is_ok());
    /// assert!(matches!(
    ///     clock.observe_bounded(Hlc::new(2_000, 0), 1_000, 500),
    ///     Err(CoreError::InvalidHlc(_))
    /// ));
    /// ```
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::InvalidHlc`] if `remote.physical_ms` is `u64::MAX` or exceeds
    /// `now_ms.saturating_add(max_drift_ms)`.
    pub fn observe_bounded(
        &mut self,
        remote: Self,
        now_ms: u64,
        max_drift_ms: u64,
    ) -> Result<(), CoreError> {
        if remote.physical_ms == u64::MAX {
            return Err(CoreError::InvalidHlc(
                "remote HLC physical_ms cannot be u64::MAX".to_string(),
            ));
        }
        let max_allowed = now_ms.saturating_add(max_drift_ms);
        if remote.physical_ms > max_allowed {
            return Err(CoreError::InvalidHlc(format!(
                "remote HLC physical_ms {} exceeds drift bound {} (now_ms={now_ms}, max_drift_ms={max_drift_ms})",
                remote.physical_ms, max_allowed
            )));
        }
        self.observe(remote);
        Ok(())
    }

    /// Advances this [`Hlc`] to a fresh timestamp strictly greater than its current value.
    ///
    /// # Examples
    ///
    /// ```
    /// use loam_core::Hlc;
    ///
    /// let mut clock = Hlc::ZERO;
    /// let t1 = clock.tick(1_000).unwrap();
    /// let t2 = clock.tick(1_000).unwrap();
    /// assert!(t2 > t1);
    /// assert_eq!(t2.counter, 1);
    /// ```
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::InvalidHlc`] if both `physical_ms` and `counter` are at `MAX`.
    pub fn tick(&mut self, now_ms: u64) -> Result<Self, CoreError> {
        let next = if now_ms > self.physical_ms {
            Self::new(now_ms, 0)
        } else if self.counter < u16::MAX {
            Self::new(self.physical_ms, self.counter + 1)
        } else {
            let next_ms = self.physical_ms.checked_add(1).ok_or_else(|| {
                CoreError::InvalidHlc("HLC physical_ms overflowed u64::MAX".to_string())
            })?;
            Self::new(next_ms, 0)
        };
        *self = next;
        Ok(next)
    }
}

impl fmt::Debug for Hlc {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Hlc(ms={}, cnt={})", self.physical_ms, self.counter)
    }
}

/// Total Last-Write-Wins order stamp `(hlc_ts, node_id)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct LwwStamp {
    /// Hybrid Logical Clock timestamp.
    pub hlc_ts: Hlc,
    /// Originating replica identifier tie-breaker.
    pub node_id: NodeId,
}

impl LwwStamp {
    /// Constructs a new [`LwwStamp`].
    #[must_use]
    pub const fn new(hlc_ts: Hlc, node_id: NodeId) -> Self {
        Self { hlc_ts, node_id }
    }
}
