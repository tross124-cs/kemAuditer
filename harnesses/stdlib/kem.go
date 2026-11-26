package main

import (
	"crypto/mlkem"
	"fmt"
)

type kemKeypair struct {
	encapsulateFunc func() (sharedKey, ciphertext []byte)
	decapsulateFunc func(ciphertext []byte) ([]byte, error)
}

// generateKeypair creates the selected standard-library ML-KEM keypair.
func generateKeypair(level string) (*kemKeypair, error) {
	switch level {
	case "768":
		key, err := mlkem.GenerateKey768()
		if err != nil {
			return nil, fmt.Errorf("generate ML-KEM-768 keypair: %w", err)
		}
		encapsulationKey := key.EncapsulationKey()
		return &kemKeypair{
			encapsulateFunc: encapsulationKey.Encapsulate,
			decapsulateFunc: key.Decapsulate,
		}, nil
	case "1024":
		key, err := mlkem.GenerateKey1024()
		if err != nil {
			return nil, fmt.Errorf("generate ML-KEM-1024 keypair: %w", err)
		}
		encapsulationKey := key.EncapsulationKey()
		return &kemKeypair{
			encapsulateFunc: encapsulationKey.Encapsulate,
			decapsulateFunc: key.Decapsulate,
		}, nil
	default:
		return nil, fmt.Errorf("Go crypto/mlkem supports levels 768 and 1024, not %q", level)
	}
}

// encapsulate returns a fresh ciphertext and the shared key it carries.
func (keypair *kemKeypair) encapsulate() (ciphertext, sharedKey []byte) {
	sharedKey, ciphertext = keypair.encapsulateFunc()
	return ciphertext, sharedKey
}

// decapsulate derives the shared key, including implicit rejection for invalid ciphertexts.
func (keypair *kemKeypair) decapsulate(ciphertext []byte) ([]byte, error) {
	return keypair.decapsulateFunc(ciphertext)
}
