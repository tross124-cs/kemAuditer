package main

import (
	"crypto/rand"
	"fmt"
)

const (
	mutationFirstBit  = "first-bit"
	mutationLastBit   = "last-bit"
	mutationRandomBit = "random-bits"
)

func mutationIsSupported(method string) bool {
	switch method {
	case mutationFirstBit, mutationLastBit, mutationRandomBit:
		return true
	default:
		return false
	}
}

// mutateCiphertext copies a ciphertext and applies the selected mutation mode.
func mutateCiphertext(ciphertext []byte, method string) ([]byte, error) {
	if len(ciphertext) == 0 {
		return nil, fmt.Errorf("cannot mutate an empty ciphertext")
	}

	mutated := append([]byte(nil), ciphertext...)
	switch method {
	case mutationFirstBit:
		mutated[0] ^= 0x80
	case mutationLastBit:
		mutated[len(mutated)-1] ^= 0x01
	case mutationRandomBit:
		mask := make([]byte, len(mutated))
		for {
			if _, err := rand.Read(mask); err != nil {
				return nil, fmt.Errorf("generate random mutation mask: %w", err)
			}
			nonzero := false
			for _, value := range mask {
				nonzero = nonzero || value != 0
			}
			if nonzero {
				break
			}
		}
		for i := range mutated {
			mutated[i] ^= mask[i]
		}
	default:
		return nil, fmt.Errorf("unsupported mutation method %q", method)
	}
	return mutated, nil
}
