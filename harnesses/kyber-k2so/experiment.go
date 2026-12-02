package main

import (
	"crypto/rand"
	"fmt"
	"os"
	"time"
)

// resultSink keeps decapsulation outputs observable to the compiler.
var resultSink byte

func warmup(operations kemOperations, mutation string) error {
	privateKey, publicKey, err := operations.keypair()
	if err != nil {
		return fmt.Errorf("warmup keypair generation: %w", err)
	}
	ciphertext, secret, err := operations.encapsulate(publicKey)
	if err != nil {
		return fmt.Errorf("warmup encapsulation: %w", err)
	}
	acceptedSecret, err := operations.decapsulate(privateKey, ciphertext)
	if err != nil {
		return fmt.Errorf("warmup valid decapsulation: %w", err)
	}
	invalidCiphertext, err := mutateCiphertext(ciphertext, mutation)
	if err != nil {
		return fmt.Errorf("warmup ciphertext mutation: %w", err)
	}
	rejectedSecret, err := operations.decapsulate(privateKey, invalidCiphertext)
	if err != nil {
		return fmt.Errorf("warmup mutated decapsulation: %w", err)
	}
	resultSink ^= secret[0] ^ acceptedSecret[0] ^ rejectedSecret[0]
	return nil
}

func measureSample(
	operations kemOperations,
	privateKey []byte,
	ciphertexts [][]byte,
) (float64, error) {
	started := time.Now()
	for i, ciphertext := range ciphertexts {
		secret, err := operations.decapsulate(privateKey, ciphertext)
		if err != nil {
			return 0, fmt.Errorf("decapsulate ciphertext %d: %w", i+1, err)
		}
		resultSink ^= secret[0]
	}
	return float64(time.Since(started).Nanoseconds()) / float64(len(ciphertexts)), nil
}

func runExperiment(level, mutation string, batches, batchSize int) error {
	operations, err := operationsFor(level)
	if err != nil {
		return err
	}
	if batches < 1 || batchSize < 1 {
		return fmt.Errorf("batches and batch-size must be positive")
	}
	if err := warmup(operations, mutation); err != nil {
		return err
	}

	validResults := make([]float64, batches)
	invalidResults := make([]float64, batches)
	debug := os.Getenv("KEMAUDITER_DEBUG") == "1"
	for batch := 0; batch < batches; batch++ {
		if debug {
			fmt.Printf("Timing batch %d/%d\n", batch+1, batches)
		}

		validPrivateKey, validPublicKey, err := operations.keypair()
		if err != nil {
			return fmt.Errorf("generate valid-sample keypair for batch %d: %w", batch+1, err)
		}
		invalidPrivateKey, invalidPublicKey, err := operations.keypair()
		if err != nil {
			return fmt.Errorf("generate invalid-sample keypair for batch %d: %w", batch+1, err)
		}

		validCiphertexts := make([][]byte, batchSize)
		invalidCiphertexts := make([][]byte, batchSize)
		for i := 0; i < batchSize; i++ {
			validCiphertext, validSecret, err := operations.encapsulate(validPublicKey)
			if err != nil {
				return fmt.Errorf("encapsulate valid batch %d ciphertext %d: %w", batch+1, i+1, err)
			}
			invalidCandidate, invalidSecret, err := operations.encapsulate(invalidPublicKey)
			if err != nil {
				return fmt.Errorf("encapsulate invalid batch %d ciphertext %d: %w", batch+1, i+1, err)
			}
			invalidCiphertext, err := mutateCiphertext(invalidCandidate, mutation)
			if err != nil {
				return fmt.Errorf("mutate experiment batch %d ciphertext %d: %w", batch+1, i+1, err)
			}
			validCiphertexts[i] = validCiphertext
			invalidCiphertexts[i] = invalidCiphertext
			resultSink ^= validSecret[0] ^ invalidSecret[0]
		}

		var order [1]byte
		if _, err := rand.Read(order[:]); err != nil {
			return fmt.Errorf("randomize sample order for batch %d: %w", batch+1, err)
		}
		first, second := validCiphertexts, invalidCiphertexts
		firstResult, secondResult := &validResults[batch], &invalidResults[batch]
		if order[0]&1 == 0 {
			first, second = invalidCiphertexts, validCiphertexts
			firstResult, secondResult = &invalidResults[batch], &validResults[batch]
		}

		firstPrivateKey := validPrivateKey
		secondPrivateKey := invalidPrivateKey
		if order[0]&1 == 0 {
			firstPrivateKey, secondPrivateKey = invalidPrivateKey, validPrivateKey
		}
		*firstResult, err = measureSample(operations, firstPrivateKey, first)
		if err != nil {
			return fmt.Errorf("time first sample in batch %d: %w", batch+1, err)
		}
		*secondResult, err = measureSample(operations, secondPrivateKey, second)
		if err != nil {
			return fmt.Errorf("time second sample in batch %d: %w", batch+1, err)
		}
	}

	if err := exportResults(level, mutation, batches, batchSize, validResults, invalidResults); err != nil {
		return err
	}
	fmt.Printf("Timing experiment completed: %d valid and %d invalid measurements.\n", batches, batches)
	return nil
}
