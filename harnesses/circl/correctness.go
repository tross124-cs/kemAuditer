package main

import (
	"crypto/subtle"
	"fmt"
	"os"

	"github.com/cloudflare/circl/kem"
)

// runCorrectness verifies valid-secret recovery and implicit rejection.
func runCorrectness(scheme kem.Scheme, mutation string, batches, batchSize int) error {
	var acceptedMismatches int
	var rejectedMatches int

	debug := os.Getenv("KEMAUDITER_DEBUG") == "1"
	for batch := 0; batch < batches; batch++ {
		if debug {
			fmt.Printf("Correctness batch %d/%d\n", batch+1, batches)
		}

		keypair, err := generateKeypair(scheme)
		if err != nil {
			return fmt.Errorf("correctness batch %d: %w", batch+1, err)
		}

		secrets := make([][]byte, batchSize)
		validCiphertexts := make([][]byte, batchSize)
		invalidCiphertexts := make([][]byte, batchSize)
		for i := 0; i < batchSize; i++ {
			ciphertext, secret, err := keypair.encapsulate()
			if err != nil {
				return fmt.Errorf("encapsulate correctness batch %d ciphertext %d: %w", batch+1, i+1, err)
			}
			invalidCiphertext, err := mutateCiphertext(ciphertext, mutation)
			if err != nil {
				return fmt.Errorf("mutate correctness batch %d ciphertext %d: %w", batch+1, i+1, err)
			}
			secrets[i] = secret
			validCiphertexts[i] = ciphertext
			invalidCiphertexts[i] = invalidCiphertext
		}

		for i := 0; i < batchSize; i++ {
			acceptedSecret, err := keypair.decapsulate(validCiphertexts[i])
			if err != nil {
				return fmt.Errorf("decapsulate valid ciphertext in batch %d ciphertext %d: %w", batch+1, i+1, err)
			}
			rejectedSecret, err := keypair.decapsulate(invalidCiphertexts[i])
			if err != nil {
				return fmt.Errorf("decapsulate mutated ciphertext in batch %d ciphertext %d: %w", batch+1, i+1, err)
			}
			acceptedMismatches += 1 - subtle.ConstantTimeCompare(secrets[i], acceptedSecret)
			rejectedMatches += subtle.ConstantTimeCompare(secrets[i], rejectedSecret)
		}
	}

	if acceptedMismatches != 0 || rejectedMatches != 0 {
		return fmt.Errorf(
			"correctness failed: %d valid-secret mismatches, %d invalid-secret matches",
			acceptedMismatches,
			rejectedMatches,
		)
	}
	fmt.Printf("Correctness verified across %d batches of %d ciphertexts.\n", batches, batchSize)
	return nil
}
