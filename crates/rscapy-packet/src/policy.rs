#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum BuildMode {
    #[default]
    Automatic,
    Manual,
    Raw,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ValidationPolicy {
    #[default]
    Strict,
    Warn,
    Disabled,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum FieldPolicy {
    #[default]
    Automatic,
    Preserve,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PacketPolicy {
    pub mode: BuildMode,
    pub validation: ValidationPolicy,
    pub checksum: FieldPolicy,
    pub length: FieldPolicy,
}

impl Default for PacketPolicy {
    fn default() -> Self {
        Self::automatic()
    }
}

impl PacketPolicy {
    pub const fn automatic() -> Self {
        Self {
            mode: BuildMode::Automatic,
            validation: ValidationPolicy::Strict,
            checksum: FieldPolicy::Automatic,
            length: FieldPolicy::Automatic,
        }
    }

    pub const fn manual() -> Self {
        Self {
            mode: BuildMode::Manual,
            validation: ValidationPolicy::Warn,
            checksum: FieldPolicy::Preserve,
            length: FieldPolicy::Preserve,
        }
    }

    pub const fn raw() -> Self {
        Self {
            mode: BuildMode::Raw,
            validation: ValidationPolicy::Disabled,
            checksum: FieldPolicy::Preserve,
            length: FieldPolicy::Preserve,
        }
    }
}
