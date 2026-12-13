package main

import (
	"fmt"
	"os"
	"strconv"
	"time"
)

// resultSink keeps decapsulation outputs observable to the compiler.
var resultSink byte

type preparedSample struct {
	operations  kemOperations
	privateKey  []byte
	ciphertexts [][]byte
}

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
	invalid bool,
) (float64, error) {
	delayMilliseconds := int64(0)
	if value := os.Getenv("KEMAUDITER_DELAY"); value != "" {
		parsed, err := strconv.ParseInt(value, 10, 64)
		if err != nil || parsed < 0 || parsed > 2_147_483_647 {
			return 0, fmt.Errorf("invalid KEMAUDITER_DELAY milliseconds value %q", value)
		}
		delayMilliseconds = parsed
	}
	started := time.Now()
	delay := time.Duration(delayMilliseconds) * time.Millisecond
	for i, ciphertext := range ciphertexts {
		if invalid && delay > 0 {
			deadline := time.Now().Add(delay)
			for time.Now().Before(deadline) {
			}
		}
		secret, err := operations.decapsulate(privateKey, ciphertext)
		if err != nil {
			return 0, fmt.Errorf("decapsulate ciphertext %d: %w", i+1, err)
		}
		resultSink ^= secret[0]
	}
	return float64(time.Since(started).Nanoseconds()) / float64(len(ciphertexts)), nil
}

func runOneSample(level, sample string, batchSize int) (float64, error) {
	prepared, err := prepareSample(level, sample, batchSize)
	if err != nil {
		return 0, err
	}
	return measureSample(prepared.operations, prepared.privateKey, prepared.ciphertexts, sample != "valid")
}

func prepareSample(level, sample string, batchSize int) (*preparedSample, error) {
	operations, err := operationsFor(level)
	if err != nil {
		return nil, err
	}
	mutation, valid, err := mutationForSample(sample)
	if err != nil {
		return nil, err
	}
	warmupMutation := mutation
	if valid {
		warmupMutation = "first-bit"
	}
	if err := warmup(operations, warmupMutation); err != nil {
		return nil, err
	}
	privateKey, publicKey, err := operations.keypair()
	if err != nil {
		return nil, fmt.Errorf("sample keypair generation: %w", err)
	}
	ciphertexts := make([][]byte, batchSize)
	for i := range ciphertexts {
		ciphertext, secret, err := operations.encapsulate(publicKey)
		if err != nil {
			return nil, fmt.Errorf("encapsulate sample ciphertext %d: %w", i+1, err)
		}
		if !valid {
			ciphertext, err = mutateCiphertext(ciphertext, mutation)
			if err != nil {
				return nil, fmt.Errorf("mutate sample ciphertext %d: %w", i+1, err)
			}
		}
		ciphertexts[i] = ciphertext
		resultSink ^= secret[0]
	}
	return &preparedSample{
		operations: operations, privateKey: privateKey, ciphertexts: ciphertexts,
	}, nil
}

func prepareWorkerSamples(level string, batchSize int) (map[string]*preparedSample, error) {
	samples := make(map[string]*preparedSample, 4)
	for _, name := range []string{"valid", "invalid-first-bit", "invalid-last-bit", "invalid-random-bits"} {
		prepared, err := prepareSample(level, name, batchSize)
		if err != nil {
			return nil, err
		}
		samples[name] = prepared
	}
	return samples, nil
}

func mutationForSample(sample string) (string, bool, error) {
	switch sample {
	case "valid":
		return "", true, nil
	case "invalid-first-bit":
		return "first-bit", false, nil
	case "invalid-last-bit":
		return "last-bit", false, nil
	case "invalid-random-bits":
		return "random-bits", false, nil
	default:
		return "", false, fmt.Errorf("unsupported sample category %q", sample)
	}
}
