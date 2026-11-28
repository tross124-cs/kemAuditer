//! RustCrypto ML-KEM key generation, encapsulation, and decapsulation adapters.

use ml_kem::{
    Kem as RustCryptoKem, MlKem512, MlKem768, MlKem1024,
    kem::{Ciphertext, Decapsulate, Encapsulate, SharedKey},
};

pub(crate) trait HarnessKem: RustCryptoKem {
    // Generate a keypair using the system cryptographic random source.
    fn new_keypair() -> (Self::DecapsulationKey, Self::EncapsulationKey);

    // Encapsulate a fresh shared secret to the public key.
    fn encapsulate(public_key: &Self::EncapsulationKey) -> (Ciphertext<Self>, SharedKey<Self>);

    // Decapsulate one fixed-size ciphertext, including implicit rejection.
    fn decapsulate(
        private_key: &Self::DecapsulationKey,
        ciphertext: &Ciphertext<Self>,
    ) -> SharedKey<Self>;
}

macro_rules! implement_harness_kem {
    ($algorithm:ty) => {
        impl HarnessKem for $algorithm {
            fn new_keypair() -> (Self::DecapsulationKey, Self::EncapsulationKey) {
                <Self as RustCryptoKem>::generate_keypair()
            }

            fn encapsulate(
                public_key: &Self::EncapsulationKey,
            ) -> (Ciphertext<Self>, SharedKey<Self>) {
                public_key.encapsulate()
            }

            fn decapsulate(
                private_key: &Self::DecapsulationKey,
                ciphertext: &Ciphertext<Self>,
            ) -> SharedKey<Self> {
                private_key.decapsulate(ciphertext)
            }
        }
    };
}

implement_harness_kem!(MlKem512);
implement_harness_kem!(MlKem768);
implement_harness_kem!(MlKem1024);
