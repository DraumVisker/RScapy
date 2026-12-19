use rscapy_core::error::{Error, Result};
use rscapy_core::limits::ResourceLimits;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum WireMode {
    #[default]
    Automatic,
    Manual,
    Raw,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FieldPolicy<T> {
    Automatic,
    Explicit(T),
}

impl<T> FieldPolicy<T> {
    pub fn resolve(self, automatic: impl FnOnce() -> T) -> T {
        match self {
            Self::Automatic => automatic(),
            Self::Explicit(value) => value,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ValidationPolicy {
    #[default]
    Strict,
    Permissive,
    Disabled,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WirePolicy {
    pub mode: WireMode,
    pub validation: ValidationPolicy,
}

impl Default for WirePolicy {
    fn default() -> Self {
        Self {
            mode: WireMode::Automatic,
            validation: ValidationPolicy::Strict,
        }
    }
}

impl WirePolicy {
    pub const fn manual() -> Self {
        Self {
            mode: WireMode::Manual,
            validation: ValidationPolicy::Permissive,
        }
    }

    pub const fn raw() -> Self {
        Self {
            mode: WireMode::Raw,
            validation: ValidationPolicy::Disabled,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WirePacket {
    bytes: Vec<u8>,
    policy: WirePolicy,
}

impl WirePacket {
    pub fn new(bytes: Vec<u8>, policy: WirePolicy, limits: &ResourceLimits) -> Result<Self> {
        limits.check_packet_size(bytes.len())?;

        Ok(Self { bytes, policy })
    }

    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    pub fn into_bytes(self) -> Vec<u8> {
        self.bytes
    }

    pub fn policy(&self) -> WirePolicy {
        self.policy
    }

    pub fn set_policy(&mut self, policy: WirePolicy) {
        self.policy = policy;
    }

    pub fn len(&self) -> usize {
        self.bytes.len()
    }

    pub fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }

    pub fn replace(
        &mut self,
        offset: usize,
        length: usize,
        replacement: &[u8],
        limits: &ResourceLimits,
    ) -> Result<()> {
        let end = offset
            .checked_add(length)
            .ok_or(Error::ArithmeticOverflow)?;

        if end > self.bytes.len() {
            return Err(Error::InvalidField {
                field: "wire_range".into(),
                reason: "range exceeds packet".into(),
            });
        }

        let new_length = self
            .bytes
            .len()
            .checked_sub(length)
            .and_then(|size| size.checked_add(replacement.len()))
            .ok_or(Error::ArithmeticOverflow)?;

        limits.check_packet_size(new_length)?;

        self.bytes
            .try_reserve(new_length.saturating_sub(self.bytes.len()))
            .map_err(|error| Error::Internal {
                reason: error.to_string(),
            })?;

        self.bytes.splice(offset..end, replacement.iter().copied());

        Ok(())
    }

    pub fn append(&mut self, bytes: &[u8], limits: &ResourceLimits) -> Result<()> {
        self.replace(self.len(), 0, bytes, limits)
    }

    pub fn truncate(&mut self, length: usize) -> Result<()> {
        if length > self.bytes.len() {
            return Err(Error::InvalidLength {
                expected: self.bytes.len(),
                actual: length,
            });
        }

        self.bytes.truncate(length);

        Ok(())
    }
}
