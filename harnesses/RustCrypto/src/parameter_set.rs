//! ML-KEM parameter-set selection.

#[derive(Clone, Copy)]
pub(crate) enum ParameterSet {
    MlKem512,
    MlKem768,
    MlKem1024,
}

impl ParameterSet {
    // Parse a supported security level.
    pub(crate) fn parse(value: &str) -> Option<Self> {
        match value {
            "512" => Some(Self::MlKem512),
            "768" => Some(Self::MlKem768),
            "1024" => Some(Self::MlKem1024),
            _ => None,
        }
    }

    // Return the standardized algorithm label for result metadata.
    pub(crate) fn algorithm_name(self) -> &'static str {
        match self {
            Self::MlKem512 => "ML-KEM-512",
            Self::MlKem768 => "ML-KEM-768",
            Self::MlKem1024 => "ML-KEM-1024",
        }
    }

    // Return the numeric parameter-set level.
    pub(crate) fn level(self) -> u16 {
        match self {
            Self::MlKem512 => 512,
            Self::MlKem768 => 768,
            Self::MlKem1024 => 1024,
        }
    }
}
