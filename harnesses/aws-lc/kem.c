#include "kem.h"

#include <openssl/err.h>

#include <stdio.h>

/* Print the operation name and any details in AWS-LC's error queue. */
static void report_aws_lc_error(const char *operation) {
    fprintf(stderr, "AWS-LC %s failed.\n", operation);
    ERR_print_errors_fp(stderr);
}

/* Generate and return a keypair for the selected ML-KEM parameter set. */
EVP_PKEY *kem_generate_keypair(void) {
    EVP_PKEY_CTX *context = EVP_PKEY_CTX_new_id(EVP_PKEY_KEM, NULL);
    EVP_PKEY *key = NULL;

    if (context == NULL ||
            !EVP_PKEY_CTX_kem_set_params(context, KEM_PARAMETER_NID) ||
            !EVP_PKEY_keygen_init(context) ||
            !EVP_PKEY_keygen(context, &key)) {
        report_aws_lc_error("ML-KEM keypair generation");
        EVP_PKEY_free(key);
        key = NULL;
    }

    EVP_PKEY_CTX_free(context);
    return key;
}

/* Create a reusable AWS-LC context for encapsulation or decapsulation. */
EVP_PKEY_CTX *kem_create_operation_context(EVP_PKEY *key) {
    EVP_PKEY_CTX *context = EVP_PKEY_CTX_new(key, NULL);
    if (context == NULL) {
        report_aws_lc_error("KEM operation-context creation");
    }
    return context;
}

/* Encapsulate into caller-owned ciphertext and shared-secret buffers. */
int kem_encapsulate(
    EVP_PKEY_CTX *context,
    uint8_t *ciphertext,
    uint8_t *shared_secret) {
    size_t ciphertext_length = KEM_CRYPTO_CIPHERTEXTBYTES;
    size_t shared_secret_length = KEM_CRYPTO_BYTES;

    if (context == NULL || ciphertext == NULL || shared_secret == NULL ||
            !EVP_PKEY_encapsulate(
                context,
                ciphertext,
                &ciphertext_length,
                shared_secret,
                &shared_secret_length) ||
            ciphertext_length != KEM_CRYPTO_CIPHERTEXTBYTES ||
            shared_secret_length != KEM_CRYPTO_BYTES) {
        report_aws_lc_error("ML-KEM encapsulation");
        return 0;
    }
    return 1;
}

/* Decapsulate into a caller-owned shared-secret buffer. */
int kem_decapsulate(
    EVP_PKEY_CTX *context,
    uint8_t *shared_secret,
    const uint8_t *ciphertext) {
    size_t shared_secret_length = KEM_CRYPTO_BYTES;

    if (context == NULL || shared_secret == NULL || ciphertext == NULL ||
            !EVP_PKEY_decapsulate(
                context,
                shared_secret,
                &shared_secret_length,
                ciphertext,
                KEM_CRYPTO_CIPHERTEXTBYTES) ||
            shared_secret_length != KEM_CRYPTO_BYTES) {
        report_aws_lc_error("ML-KEM decapsulation");
        return 0;
    }
    return 1;
}
