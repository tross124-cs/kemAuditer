package main

import (
	"fmt"

	"github.com/cloudflare/circl/kem"
	"github.com/cloudflare/circl/kem/mlkem/mlkem1024"
	"github.com/cloudflare/circl/kem/mlkem/mlkem512"
	"github.com/cloudflare/circl/kem/mlkem/mlkem768"
)

type kemKeypair struct {
	scheme     kem.Scheme
	publicKey  kem.PublicKey
	privateKey kem.PrivateKey
}

// schemeFor selects CIRCL's FIPS 203 scheme for the requested parameter set.
func schemeFor(level string) (kem.Scheme, error) {
	switch level {
	case "512":
		return mlkem512.Scheme(), nil
	case "768":
		return mlkem768.Scheme(), nil
	case "1024":
		return mlkem1024.Scheme(), nil
	default:
		return nil, fmt.Errorf("unsupported ML-KEM level %q; choose 512, 768, or 1024", level)
	}
}

// generateKeypair creates a keypair using CIRCL's secure random source.
func generateKeypair(scheme kem.Scheme) (*kemKeypair, error) {
	publicKey, privateKey, err := scheme.GenerateKeyPair()
	if err != nil {
		return nil, fmt.Errorf("generate %s keypair: %w", scheme.Name(), err)
	}
	return &kemKeypair{
		scheme:     scheme,
		publicKey:  publicKey,
		privateKey: privateKey,
	}, nil
}

// encapsulate returns a fresh ciphertext and its shared secret.
func (keypair *kemKeypair) encapsulate() (ciphertext, sharedKey []byte, err error) {
	ciphertext, sharedKey, err = keypair.scheme.Encapsulate(keypair.publicKey)
	if err != nil {
		return nil, nil, fmt.Errorf("%s encapsulation: %w", keypair.scheme.Name(), err)
	}
	return ciphertext, sharedKey, nil
}

// decapsulate derives the shared key, including implicit rejection for invalid ciphertexts.
func (keypair *kemKeypair) decapsulate(ciphertext []byte) ([]byte, error) {
	sharedKey, err := keypair.scheme.Decapsulate(keypair.privateKey, ciphertext)
	if err != nil {
		return nil, fmt.Errorf("%s decapsulation: %w", keypair.scheme.Name(), err)
	}
	return sharedKey, nil
}
