package main

import (
	"crypto/subtle"
	"fmt"
	"os"
)

func runCorrectness(operations kemOperations, mutation string, batches, batchSize int) error {
	var acceptedMismatches int
	var rejectedMatches int

	debug := os.Getenv("KEMAUDITER_DEBUG") == "1"
	for batch := 0; batch < batches; batch++ {
		if debug {
			fmt.Printf("Correctness batch %d/%d\n", batch+1, batches)
		}

		privateKey, publicKey, err := operations.keypair()
		if err != nil {
			return fmt.Errorf("generate keypair for correctness batch %d: %w", batch+1, err)
		}

		secrets := make([]sharedSecret, batchSize)
		validCiphertexts := make([][]byte, batchSize)
		invalidCiphertexts := make([][]byte, batchSize)
		for i := 0; i < batchSize; i++ {
			ciphertext, secret, err := operations.encapsulate(publicKey)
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
			acceptedSecret, err := operations.decapsulate(privateKey, validCiphertexts[i])
			if err != nil {
				return fmt.Errorf("decapsulate valid ciphertext in batch %d ciphertext %d: %w", batch+1, i+1, err)
			}
			rejectedSecret, err := operations.decapsulate(privateKey, invalidCiphertexts[i])
			if err != nil {
				return fmt.Errorf("decapsulate mutated ciphertext in batch %d ciphertext %d: %w", batch+1, i+1, err)
			}
			acceptedMismatches += 1 - subtle.ConstantTimeCompare(secrets[i][:], acceptedSecret[:])
			rejectedMatches += subtle.ConstantTimeCompare(secrets[i][:], rejectedSecret[:])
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
