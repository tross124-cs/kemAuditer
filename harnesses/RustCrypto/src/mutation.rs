//! Invalid-ciphertext mutation strategies.

use std::ops::IndexMut;

#[derive(Clone, Copy)]
pub(crate) enum MutationMethod {
    FirstBit,
    LastBit,
    RandomBits,
}

impl MutationMethod {
    // Parse a supported mutation name.
    pub(crate) fn parse(value: &str) -> Option<Self> {
        match value {
            "first-bit" => Some(Self::FirstBit),
            "last-bit" => Some(Self::LastBit),
            "random-bits" => Some(Self::RandomBits),
            _ => None,
        }
    }

    // Return the stable command-line and output label.
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::FirstBit => "first-bit",
            Self::LastBit => "last-bit",
            Self::RandomBits => "random-bits",
        }
    }
}

// Apply the selected bit flip or random XOR mask to a ciphertext copy.
pub(crate) fn alter_ciphertext<C>(ciphertext: &C, method: MutationMethod) -> Result<C, String>
where
    C: AsRef<[u8]> + Clone + IndexMut<usize, Output = u8>,
{
    let bytes = ciphertext.as_ref();
    if bytes.is_empty() {
        return Err("Cannot mutate an empty ciphertext.".to_owned());
    }

    let mut altered = ciphertext.clone();
    match method {
        MutationMethod::FirstBit => altered[0] ^= 0x80,
        MutationMethod::LastBit => altered[bytes.len() - 1] ^= 0x01,
        MutationMethod::RandomBits => {
            let mut mask = vec![0u8; bytes.len()];
            loop {
                getrandom::fill(&mut mask)
                    .map_err(|error| format!("Failed to create mutation mask: {error}"))?;
                if mask.iter().any(|byte| *byte != 0) {
                    break;
                }
            }
            for (index, byte) in mask.iter().enumerate() {
                altered[index] ^= *byte;
            }
        }
    }
    Ok(altered)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn first_bit_mutation_flips_the_high_bit_of_the_first_byte() {
        let ciphertext = [0x00, 0x55, 0xff];
        let altered =
            alter_ciphertext(&ciphertext, MutationMethod::FirstBit).expect("mutation succeeds");
        assert_eq!(altered, [0x80, 0x55, 0xff]);
    }

    #[test]
    fn last_bit_mutation_flips_the_low_bit_of_the_last_byte() {
        let ciphertext = [0x00, 0x55, 0xfe];
        let altered =
            alter_ciphertext(&ciphertext, MutationMethod::LastBit).expect("mutation succeeds");
        assert_eq!(altered, [0x00, 0x55, 0xff]);
    }

    #[test]
    fn random_bits_mutation_always_changes_the_ciphertext() {
        let ciphertext = [0x00; 32];
        let altered =
            alter_ciphertext(&ciphertext, MutationMethod::RandomBits).expect("mutation succeeds");
        assert_ne!(altered, ciphertext);
    }
}
