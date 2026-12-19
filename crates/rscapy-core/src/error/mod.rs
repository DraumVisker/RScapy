use std::fmt;

#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    UnexpectedEof {
        offset: usize,
        expected: usize,
        remaining: usize,
    },

    InvalidField {
        field: String,
        reason: String,
    },

    InvalidLength {
        expected: usize,
        actual: usize,
    },

    UnknownProtocol {
        protocol: String,
    },

    UnsupportedProtocol {
        protocol: String,
    },

    InvalidChecksum {
        expected: u64,
        actual: u64,
    },

    MalformedPacket {
        offset: usize,
        reason: String,
    },

    ResourceLimitExceeded {
        resource: String,
        limit: usize,
        actual: usize,
    },

    ArithmeticOverflow,

    UnsupportedOperation {
        operation: String,
    },

    InvalidConfiguration {
        reason: String,
    },

    Io {
        reason: String,
    },

    Internal {
        reason: String,
    },
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnexpectedEof {
                offset,
                expected,
                remaining,
            } => write!(
                f,
                "unexpected end of input at offset {offset}: \
                 expected {expected} bytes, remaining {remaining}"
            ),

            Self::InvalidField { field, reason } => {
                write!(f, "invalid field '{field}': {reason}")
            }

            Self::InvalidLength { expected, actual } => {
                write!(f, "invalid length: expected {expected}, got {actual}")
            }

            Self::UnknownProtocol { protocol } => {
                write!(f, "unknown protocol: {protocol}")
            }

            Self::UnsupportedProtocol { protocol } => {
                write!(f, "unsupported protocol: {protocol}")
            }

            Self::InvalidChecksum { expected, actual } => {
                write!(
                    f,
                    "invalid checksum: expected {expected:#x}, \
                     got {actual:#x}"
                )
            }

            Self::MalformedPacket { offset, reason } => {
                write!(f, "malformed packet at offset {offset}: {reason}")
            }

            Self::ResourceLimitExceeded {
                resource,
                limit,
                actual,
            } => write!(
                f,
                "resource limit exceeded for '{resource}': \
                 limit {limit}, actual {actual}"
            ),

            Self::ArithmeticOverflow => {
                write!(f, "arithmetic overflow")
            }

            Self::UnsupportedOperation { operation } => {
                write!(f, "unsupported operation: {operation}")
            }

            Self::InvalidConfiguration { reason } => {
                write!(f, "invalid configuration: {reason}")
            }

            Self::Io { reason } => {
                write!(f, "I/O error: {reason}")
            }

            Self::Internal { reason } => {
                write!(f, "internal error: {reason}")
            }
        }
    }
}

impl std::error::Error for Error {}

impl From<std::io::Error> for Error {
    fn from(error: std::io::Error) -> Self {
        Self::Io {
            reason: error.to_string(),
        }
    }
}

pub type Result<T> = std::result::Result<T, Error>;
