package main

import (
	"crypto/rand"
	"fmt"
	"os"
	"time"

	"github.com/cloudflare/circl/kem"
)

// resultSink keeps decapsulation outputs observable to the compiler.
var resultSink byte

// warmup exercises valid and mutated decapsulation before collecting timings.
func warmup(scheme kem.Scheme, mutation string) error {
	keypair, err := generateKeypair(scheme)
	if err != nil {
		return fmt.Errorf("warmup keypair generation: %w", err)
	}
	ciphertext, sharedKey, err := keypair.encapsulate()
	if err != nil {
		return fmt.Errorf("warmup encapsulation: %w", err)
	}
	acceptedKey, err := keypair.decapsulate(ciphertext)
	if err != nil {
		return fmt.Errorf("warmup valid decapsulation: %w", err)
	}
	invalidCiphertext, err := mutateCiphertext(ciphertext, mutation)
	if err != nil {
		return fmt.Errorf("warmup ciphertext mutation: %w", err)
	}
	rejectedKey, err := keypair.decapsulate(invalidCiphertext)
	if err != nil {
		return fmt.Errorf("warmup mutated decapsulation: %w", err)
	}
	resultSink ^= sharedKey[0] ^ acceptedKey[0] ^ rejectedKey[0]
	return nil
}

// measureSample times a full batch of decapsulations and returns ns per item.
func measureSample(keypair *kemKeypair, ciphertexts [][]byte) (float64, error) {
	started := time.Now()
	for i, ciphertext := range ciphertexts {
		sharedKey, err := keypair.decapsulate(ciphertext)
		if err != nil {
			return 0, fmt.Errorf("decapsulate ciphertext %d: %w", i+1, err)
		}
		resultSink ^= sharedKey[0]
	}
	return float64(time.Since(started).Nanoseconds()) / float64(len(ciphertexts)), nil
}

// runExperiment measures valid and invalid samples in randomized order per batch.
func runExperiment(
	scheme kem.Scheme,
	level, mutation string,
	batches, batchSize int,
) error {
	if batches < 1 || batchSize < 1 {
		return fmt.Errorf("batches and batch-size must be positive")
	}
	if err := warmup(scheme, mutation); err != nil {
		return err
	}

	validResults := make([]float64, batches)
	invalidResults := make([]float64, batches)
	debug := os.Getenv("KEMAUDITER_DEBUG") == "1"
	for batch := 0; batch < batches; batch++ {
		if debug {
			fmt.Printf("Timing batch %d/%d\n", batch+1, batches)
		}

		validKeypair, err := generateKeypair(scheme)
		if err != nil {
			return fmt.Errorf("valid sample keypair for batch %d: %w", batch+1, err)
		}
		invalidKeypair, err := generateKeypair(scheme)
		if err != nil {
			return fmt.Errorf("invalid sample keypair for batch %d: %w", batch+1, err)
		}

		validCiphertexts := make([][]byte, batchSize)
		invalidCiphertexts := make([][]byte, batchSize)
		for i := 0; i < batchSize; i++ {
			validCiphertext, validSharedKey, err := validKeypair.encapsulate()
			if err != nil {
				return fmt.Errorf("encapsulate valid batch %d ciphertext %d: %w", batch+1, i+1, err)
			}
			invalidCandidate, invalidSharedKey, err := invalidKeypair.encapsulate()
			if err != nil {
				return fmt.Errorf("encapsulate invalid batch %d ciphertext %d: %w", batch+1, i+1, err)
			}
			invalidCiphertext, err := mutateCiphertext(invalidCandidate, mutation)
			if err != nil {
				return fmt.Errorf("mutate experiment batch %d ciphertext %d: %w", batch+1, i+1, err)
			}
			validCiphertexts[i] = validCiphertext
			invalidCiphertexts[i] = invalidCiphertext
			resultSink ^= validSharedKey[0] ^ invalidSharedKey[0]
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

		firstKeypair := validKeypair
		secondKeypair := invalidKeypair
		if order[0]&1 == 0 {
			firstKeypair, secondKeypair = invalidKeypair, validKeypair
		}
		*firstResult, err = measureSample(firstKeypair, first)
		if err != nil {
			return fmt.Errorf("time first sample in batch %d: %w", batch+1, err)
		}
		*secondResult, err = measureSample(secondKeypair, second)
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
