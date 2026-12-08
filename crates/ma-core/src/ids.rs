//! Strong ULID-backed identifiers, content digests, and safe Object Store keys.

use std::backtrace::Backtrace;
use std::error::Error;
use std::fmt::{self, Display, Formatter};
use std::str::FromStr;

use schemars::JsonSchema;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use ulid::Ulid;

/// Error returned when parsing a strong identifier, bundle digest, or object key fails.
#[derive(Debug)]
pub struct IdError {
    kind: ErrorKind,
    backtrace: Backtrace,
}

#[derive(Debug)]
enum ErrorKind {
    Prefix {
        expected: &'static str,
        actual: String,
    },
    Ulid(String),
    Digest(String),
    ObjectKey {
        key: String,
        reason: &'static str,
    },
}

impl IdError {
    fn new(kind: ErrorKind) -> Self {
        Self {
            kind,
            backtrace: Backtrace::capture(),
        }
    }

    /// Returns `true` when the identifier did not start with its required prefix.
    #[must_use]
    pub fn is_invalid_prefix(&self) -> bool {
        matches!(self.kind, ErrorKind::Prefix { .. })
    }

    /// Returns `true` when the object key failed path safety checks.
    #[must_use]
    pub fn is_invalid_object_key(&self) -> bool {
        matches!(self.kind, ErrorKind::ObjectKey { .. })
    }

    /// Returns the captured backtrace for diagnostics.
    #[must_use]
    pub fn backtrace(&self) -> &Backtrace {
        &self.backtrace
    }
}

impl Display for IdError {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match &self.kind {
            ErrorKind::Prefix { expected, actual } => {
                write!(f, "expected prefix '{expected}', got '{actual}'")
            }
            ErrorKind::Ulid(val) => write!(f, "invalid ULID suffix in '{val}'"),
            ErrorKind::Digest(val) => {
                write!(
                    f,
                    "expected 'sha256:<64 lowercase hex>' digest, got '{val}'"
                )
            }
            ErrorKind::ObjectKey { key, reason } => {
                write!(f, "invalid object key '{key}': {reason}")
            }
        }
    }
}

impl Error for IdError {}

macro_rules! define_prefixed_id {
    ($name:ident, $prefix:literal, $doc:literal) => {
        #[doc = $doc]
        #[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, JsonSchema)]
        #[schemars(transparent)]
        pub struct $name(String);

        impl $name {
            /// Prefix enforced on all string representations of this identifier.
            pub const PREFIX: &'static str = $prefix;

            /// Generates a new sortable ULID-backed identifier with the canonical prefix.
            #[must_use]
            pub fn new() -> Self {
                Self(format!("{}{}", Self::PREFIX, Ulid::new()))
            }

            /// Borrows the canonical prefixed identifier string.
            #[must_use]
            pub fn as_str(&self) -> &str {
                &self.0
            }
        }

        impl Default for $name {
            fn default() -> Self {
                Self::new()
            }
        }

        impl Display for $name {
            fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
                f.write_str(&self.0)
            }
        }

        impl FromStr for $name {
            type Err = IdError;

            fn from_str(s: &str) -> Result<Self, Self::Err> {
                let Some(rest) = s.strip_prefix(Self::PREFIX) else {
                    return Err(IdError::new(ErrorKind::Prefix {
                        expected: Self::PREFIX,
                        actual: s.to_owned(),
                    }));
                };
                let ulid = Ulid::from_string(rest)
                    .map_err(|_err| IdError::new(ErrorKind::Ulid(s.to_owned())))?;
                Ok(Self(format!("{}{ulid}", Self::PREFIX)))
            }
        }

        impl TryFrom<String> for $name {
            type Error = IdError;

            fn try_from(value: String) -> Result<Self, Self::Error> {
                Self::from_str(&value)
            }
        }

        impl Serialize for $name {
            fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                serializer.serialize_str(&self.0)
            }
        }

        impl<'de> Deserialize<'de> for $name {
            fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
                let raw = String::deserialize(deserializer)?;
                Self::from_str(&raw).map_err(serde::de::Error::custom)
            }
        }
    };
}

define_prefixed_id!(
    TriggerEventId,
    "evt_",
    "Unique identifier for a normalized Trigger Event (`evt_`)."
);
define_prefixed_id!(
    FlowRunId,
    "run_",
    "Unique identifier for a Flow Run (`run_`)."
);
define_prefixed_id!(
    InvocationId,
    "inv_",
    "Unique identifier for a Micro Agent Invocation (`inv_`)."
);
define_prefixed_id!(
    SandboxId,
    "sbx_",
    "Unique identifier for an ephemeral Sandbox (`sbx_`)."
);
define_prefixed_id!(
    ActionId,
    "act_",
    "Unique identifier for a host-executed Action (`act_`)."
);
define_prefixed_id!(
    ArtifactId,
    "art_",
    "Unique identifier for a persisted Artifact (`art_`)."
);
define_prefixed_id!(
    AlertId,
    "alt_",
    "Unique identifier for a Runtime alert (`alt_`)."
);

/// Immutable content-addressed manifest bundle digest (`sha256:<64 lowercase hex>`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, JsonSchema)]
#[schemars(transparent)]
pub struct BundleDigest(String);

impl BundleDigest {
    /// Prefix enforced on all bundle digests.
    pub const PREFIX: &'static str = "sha256:";

    /// Constructs a [`BundleDigest`] from a 64-character lowercase hex SHA-256 string.
    ///
    /// # Errors
    ///
    /// Returns [`IdError`] if `hex_str` is not 64 lowercase hexadecimal characters.
    pub fn from_hex(hex_str: impl AsRef<str>) -> Result<Self, IdError> {
        let hex_str = hex_str.as_ref();
        if !is_valid_sha256_hex(hex_str) {
            return Err(IdError::new(ErrorKind::Digest(hex_str.to_owned())));
        }
        Ok(Self(format!("{}{hex_str}", Self::PREFIX)))
    }

    /// Borrows the full `sha256:<hex>` digest string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Borrows the 64-character lowercase hexadecimal portion without the `sha256:` prefix.
    #[must_use]
    pub fn hex(&self) -> &str {
        self.0.strip_prefix(Self::PREFIX).unwrap_or(&self.0)
    }
}

impl Display for BundleDigest {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl FromStr for BundleDigest {
    type Err = IdError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let Some(hex_part) = s.strip_prefix(Self::PREFIX) else {
            return Err(IdError::new(ErrorKind::Digest(s.to_owned())));
        };
        Self::from_hex(hex_part)
    }
}

impl TryFrom<String> for BundleDigest {
    type Error = IdError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::from_str(&value)
    }
}

impl Serialize for BundleDigest {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for BundleDigest {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        Self::from_str(&raw).map_err(serde::de::Error::custom)
    }
}

/// Validated, forward-slash-delimited relative Object Store key preventing path traversal.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, JsonSchema)]
#[schemars(transparent)]
pub struct ObjectKey(String);

impl ObjectKey {
    /// Parses and validates a relative Object Store key.
    ///
    /// # Errors
    ///
    /// Returns [`IdError`] if the key is empty, starts with `/`, contains `\` or NUL, or
    /// includes empty/`.`/`..` path segments.
    pub fn parse(raw: impl AsRef<str>) -> Result<Self, IdError> {
        let key = raw.as_ref();
        if key.is_empty() {
            return Err(IdError::new(ErrorKind::ObjectKey {
                key: key.to_owned(),
                reason: "object key must not be empty",
            }));
        }
        if key.starts_with('/') {
            return Err(IdError::new(ErrorKind::ObjectKey {
                key: key.to_owned(),
                reason: "object key must be relative",
            }));
        }
        if key.contains('\\') || key.contains('\0') {
            return Err(IdError::new(ErrorKind::ObjectKey {
                key: key.to_owned(),
                reason: "object key contains forbidden characters",
            }));
        }
        for segment in key.split('/') {
            if segment.is_empty() || segment == "." || segment == ".." {
                return Err(IdError::new(ErrorKind::ObjectKey {
                    key: key.to_owned(),
                    reason: "object key contains forbidden path segment",
                }));
            }
        }
        Ok(Self(key.to_owned()))
    }

    /// Borrows the normalized forward-slash object key.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl Display for ObjectKey {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl FromStr for ObjectKey {
    type Err = IdError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

impl Serialize for ObjectKey {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for ObjectKey {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        Self::parse(&raw).map_err(serde::de::Error::custom)
    }
}

/// Returns `true` when `s` is exactly 64 lowercase hexadecimal ASCII characters.
#[must_use]
pub fn is_valid_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}
