#ifndef PQ_CRYSTALS_KEM_CONFIG_H
#define PQ_CRYSTALS_KEM_CONFIG_H

#include "api.h"

#ifndef KYBER_LEVEL
#error "KYBER_LEVEL must be supplied as 512, 768, or 1024"
#endif

#if KYBER_LEVEL == 512
#define KEM_ALGORITHM_NAME "Kyber512"
#define KEM_ALGORITHM_FILENAME "kyber-512"
#define KEM_CRYPTO_PUBLICKEYBYTES pqcrystals_kyber512_ref_PUBLICKEYBYTES
#define KEM_CRYPTO_SECRETKEYBYTES pqcrystals_kyber512_ref_SECRETKEYBYTES
#define KEM_CRYPTO_CIPHERTEXTBYTES pqcrystals_kyber512_ref_CIPHERTEXTBYTES
#define KEM_CRYPTO_BYTES pqcrystals_kyber512_ref_BYTES
#define KEM_KEYPAIR pqcrystals_kyber512_ref_keypair
#define KEM_ENCAPSULATE pqcrystals_kyber512_ref_enc
#define KEM_DECAPSULATE pqcrystals_kyber512_ref_dec
#elif KYBER_LEVEL == 768
#define KEM_ALGORITHM_NAME "Kyber768"
#define KEM_ALGORITHM_FILENAME "kyber-768"
#define KEM_CRYPTO_PUBLICKEYBYTES pqcrystals_kyber768_ref_PUBLICKEYBYTES
#define KEM_CRYPTO_SECRETKEYBYTES pqcrystals_kyber768_ref_SECRETKEYBYTES
#define KEM_CRYPTO_CIPHERTEXTBYTES pqcrystals_kyber768_ref_CIPHERTEXTBYTES
#define KEM_CRYPTO_BYTES pqcrystals_kyber768_ref_BYTES
#define KEM_KEYPAIR pqcrystals_kyber768_ref_keypair
#define KEM_ENCAPSULATE pqcrystals_kyber768_ref_enc
#define KEM_DECAPSULATE pqcrystals_kyber768_ref_dec
#elif KYBER_LEVEL == 1024
#define KEM_ALGORITHM_NAME "Kyber1024"
#define KEM_ALGORITHM_FILENAME "kyber-1024"
#define KEM_CRYPTO_PUBLICKEYBYTES pqcrystals_kyber1024_ref_PUBLICKEYBYTES
#define KEM_CRYPTO_SECRETKEYBYTES pqcrystals_kyber1024_ref_SECRETKEYBYTES
#define KEM_CRYPTO_CIPHERTEXTBYTES pqcrystals_kyber1024_ref_CIPHERTEXTBYTES
#define KEM_CRYPTO_BYTES pqcrystals_kyber1024_ref_BYTES
#define KEM_KEYPAIR pqcrystals_kyber1024_ref_keypair
#define KEM_ENCAPSULATE pqcrystals_kyber1024_ref_enc
#define KEM_DECAPSULATE pqcrystals_kyber1024_ref_dec
#else
#error "KYBER_LEVEL must be 512, 768, or 1024"
#endif

#define KEM_LIBRARY_NAME "pq-crystals-kyber"

#endif
