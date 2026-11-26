//! Generic ML-KEM operations and implementations for levels 512, 768, and 1024.

use libcrux_ml_kem::{
    KEY_GENERATION_SEED_SIZE, MlKemSharedSecret, SHARED_SECRET_SIZE, mlkem512, mlkem768, mlkem1024,
};

pub(crate) trait Kem {
    type Ciphertext: AsRef<[u8]> + Clone + std::ops::IndexMut<usize, Output = u8>;
    type KeyPair;
    type PrivateKey;
    type PublicKey;

    fn generate_key_pair(randomness: [u8; KEY_GENERATION_SEED_SIZE]) -> Self::KeyPair;
    fn public_key(key_pair: &Self::KeyPair) -> &Self::PublicKey;
    fn private_key(key_pair: &Self::KeyPair) -> &Self::PrivateKey;
    fn encapsulate(
        public_key: &Self::PublicKey,
        randomness: [u8; SHARED_SECRET_SIZE],
    ) -> (Self::Ciphertext, MlKemSharedSecret);
    fn decapsulate(
        private_key: &Self::PrivateKey,
        ciphertext: &Self::Ciphertext,
    ) -> MlKemSharedSecret;
}

pub(crate) struct MlKem512;

impl Kem for MlKem512 {
    type Ciphertext = mlkem512::MlKem512Ciphertext;
    type KeyPair = mlkem512::MlKem512KeyPair;
    type PrivateKey = mlkem512::MlKem512PrivateKey;
    type PublicKey = mlkem512::MlKem512PublicKey;

    fn generate_key_pair(randomness: [u8; KEY_GENERATION_SEED_SIZE]) -> Self::KeyPair {
        mlkem512::generate_key_pair(randomness)
    }

    fn public_key(key_pair: &Self::KeyPair) -> &Self::PublicKey {
        key_pair.public_key()
    }

    fn private_key(key_pair: &Self::KeyPair) -> &Self::PrivateKey {
        key_pair.private_key()
    }

    fn encapsulate(
        public_key: &Self::PublicKey,
        randomness: [u8; SHARED_SECRET_SIZE],
    ) -> (Self::Ciphertext, MlKemSharedSecret) {
        mlkem512::encapsulate(public_key, randomness)
    }

    fn decapsulate(
        private_key: &Self::PrivateKey,
        ciphertext: &Self::Ciphertext,
    ) -> MlKemSharedSecret {
        mlkem512::decapsulate(private_key, ciphertext)
    }
}

pub(crate) struct MlKem768;

impl Kem for MlKem768 {
    type Ciphertext = mlkem768::MlKem768Ciphertext;
    type KeyPair = mlkem768::MlKem768KeyPair;
    type PrivateKey = mlkem768::MlKem768PrivateKey;
    type PublicKey = mlkem768::MlKem768PublicKey;

    fn generate_key_pair(randomness: [u8; KEY_GENERATION_SEED_SIZE]) -> Self::KeyPair {
        mlkem768::generate_key_pair(randomness)
    }

    fn public_key(key_pair: &Self::KeyPair) -> &Self::PublicKey {
        key_pair.public_key()
    }

    fn private_key(key_pair: &Self::KeyPair) -> &Self::PrivateKey {
        key_pair.private_key()
    }

    fn encapsulate(
        public_key: &Self::PublicKey,
        randomness: [u8; SHARED_SECRET_SIZE],
    ) -> (Self::Ciphertext, MlKemSharedSecret) {
        mlkem768::encapsulate(public_key, randomness)
    }

    fn decapsulate(
        private_key: &Self::PrivateKey,
        ciphertext: &Self::Ciphertext,
    ) -> MlKemSharedSecret {
        mlkem768::decapsulate(private_key, ciphertext)
    }
}

pub(crate) struct MlKem1024;

impl Kem for MlKem1024 {
    type Ciphertext = mlkem1024::MlKem1024Ciphertext;
    type KeyPair = mlkem1024::MlKem1024KeyPair;
    type PrivateKey = mlkem1024::MlKem1024PrivateKey;
    type PublicKey = mlkem1024::MlKem1024PublicKey;

    fn generate_key_pair(randomness: [u8; KEY_GENERATION_SEED_SIZE]) -> Self::KeyPair {
        mlkem1024::generate_key_pair(randomness)
    }

    fn public_key(key_pair: &Self::KeyPair) -> &Self::PublicKey {
        key_pair.public_key()
    }

    fn private_key(key_pair: &Self::KeyPair) -> &Self::PrivateKey {
        key_pair.private_key()
    }

    fn encapsulate(
        public_key: &Self::PublicKey,
        randomness: [u8; SHARED_SECRET_SIZE],
    ) -> (Self::Ciphertext, MlKemSharedSecret) {
        mlkem1024::encapsulate(public_key, randomness)
    }

    fn decapsulate(
        private_key: &Self::PrivateKey,
        ciphertext: &Self::Ciphertext,
    ) -> MlKemSharedSecret {
        mlkem1024::decapsulate(private_key, ciphertext)
    }
}
