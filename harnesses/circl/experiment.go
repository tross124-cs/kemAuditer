package main

import (
	"fmt"
	"os"
	"strconv"
	"time"

	"github.com/cloudflare/circl/kem"
)

// resultSink keeps decapsulation outputs observable to the compiler.
var resultSink byte

type preparedSample struct {
	keypair     *kemKeypair
	ciphertexts [][]byte
	invalid     bool
}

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
func measureSample(keypair *kemKeypair, ciphertexts [][]byte, invalid bool) (float64, error) {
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
		sharedKey, err := keypair.decapsulate(ciphertext)
		if err != nil {
			return 0, fmt.Errorf("decapsulate ciphertext %d: %w", i+1, err)
		}
		resultSink ^= sharedKey[0]
	}
	return float64(time.Since(started).Nanoseconds()) / float64(len(ciphertexts)), nil
}

// runExperiment creates and times one selected sample batch.
func runOneSample(
	scheme kem.Scheme,
	sample string,
	batchSize int,
) (float64, error) {
	prepared, err := prepareSample(scheme, sample, batchSize)
	if err != nil {
		return 0, err
	}
	return measureSample(prepared.keypair, prepared.ciphertexts, prepared.invalid)
}

func prepareSample(
	scheme kem.Scheme,
	sample string,
	batchSize int,
) (*preparedSample, error) {
	mutation, valid, err := mutationForSample(sample)
	if err != nil {
		return nil, err
	}
	warmupMutation := mutation
	if valid {
		warmupMutation = "first-bit"
	}
	if err := warmup(scheme, warmupMutation); err != nil {
		return nil, err
	}
	keypair, err := generateKeypair(scheme)
	if err != nil {
		return nil, fmt.Errorf("sample keypair generation: %w", err)
	}
	ciphertexts := make([][]byte, batchSize)
	for i := range ciphertexts {
		ciphertext, sharedKey, err := keypair.encapsulate()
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
		resultSink ^= sharedKey[0]
	}
	return &preparedSample{keypair: keypair, ciphertexts: ciphertexts, invalid: !valid}, nil
}

func prepareWorkerSamples(scheme kem.Scheme, batchSize int) (map[string]*preparedSample, error) {
	samples := make(map[string]*preparedSample, 4)
	for _, name := range []string{"valid", "invalid-first-bit", "invalid-last-bit", "invalid-random-bits"} {
		prepared, err := prepareSample(scheme, name, batchSize)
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
