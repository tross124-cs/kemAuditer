package main

import (
	"fmt"

	kyberk2so "github.com/symbolicsoft/kyber-k2so"
)

type sharedSecret [kyberk2so.KyberSSBytes]byte

type kemOperations struct {
	keypair     func() (privateKey, publicKey []byte, err error)
	encapsulate func(publicKey []byte) (ciphertext []byte, secret sharedSecret, err error)
	decapsulate func(privateKey, ciphertext []byte) (sharedSecret, error)
}

func operationsFor(level string) (kemOperations, error) {
	switch level {
	case "512":
		return kemOperations{
			keypair: func() ([]byte, []byte, error) {
				privateKey, publicKey, err := kyberk2so.KemKeypair512()
				return privateKey[:], publicKey[:], err
			},
			encapsulate: func(publicKey []byte) ([]byte, sharedSecret, error) {
				var key [kyberk2so.Kyber512PKBytes]byte
				if len(publicKey) != len(key) {
					return nil, sharedSecret{}, fmt.Errorf("ML-KEM-512 public key has length %d, want %d", len(publicKey), len(key))
				}
				copy(key[:], publicKey)
				ciphertext, secret, err := kyberk2so.KemEncrypt512(key)
				return ciphertext[:], sharedSecret(secret), err
			},
			decapsulate: func(privateKey, ciphertext []byte) (sharedSecret, error) {
				var sk [kyberk2so.Kyber512SKBytes]byte
				var ct [kyberk2so.Kyber512CTBytes]byte
				if len(privateKey) != len(sk) || len(ciphertext) != len(ct) {
					return sharedSecret{}, fmt.Errorf("ML-KEM-512 key or ciphertext has an invalid length")
				}
				copy(sk[:], privateKey)
				copy(ct[:], ciphertext)
				secret, err := kyberk2so.KemDecrypt512(ct, sk)
				return sharedSecret(secret), err
			},
		}, nil
	case "768":
		return kemOperations{
			keypair: func() ([]byte, []byte, error) {
				privateKey, publicKey, err := kyberk2so.KemKeypair768()
				return privateKey[:], publicKey[:], err
			},
			encapsulate: func(publicKey []byte) ([]byte, sharedSecret, error) {
				var key [kyberk2so.Kyber768PKBytes]byte
				if len(publicKey) != len(key) {
					return nil, sharedSecret{}, fmt.Errorf("ML-KEM-768 public key has length %d, want %d", len(publicKey), len(key))
				}
				copy(key[:], publicKey)
				ciphertext, secret, err := kyberk2so.KemEncrypt768(key)
				return ciphertext[:], sharedSecret(secret), err
			},
			decapsulate: func(privateKey, ciphertext []byte) (sharedSecret, error) {
				var sk [kyberk2so.Kyber768SKBytes]byte
				var ct [kyberk2so.Kyber768CTBytes]byte
				if len(privateKey) != len(sk) || len(ciphertext) != len(ct) {
					return sharedSecret{}, fmt.Errorf("ML-KEM-768 key or ciphertext has an invalid length")
				}
				copy(sk[:], privateKey)
				copy(ct[:], ciphertext)
				secret, err := kyberk2so.KemDecrypt768(ct, sk)
				return sharedSecret(secret), err
			},
		}, nil
	case "1024":
		return kemOperations{
			keypair: func() ([]byte, []byte, error) {
				privateKey, publicKey, err := kyberk2so.KemKeypair1024()
				return privateKey[:], publicKey[:], err
			},
			encapsulate: func(publicKey []byte) ([]byte, sharedSecret, error) {
				var key [kyberk2so.Kyber1024PKBytes]byte
				if len(publicKey) != len(key) {
					return nil, sharedSecret{}, fmt.Errorf("ML-KEM-1024 public key has length %d, want %d", len(publicKey), len(key))
				}
				copy(key[:], publicKey)
				ciphertext, secret, err := kyberk2so.KemEncrypt1024(key)
				return ciphertext[:], sharedSecret(secret), err
			},
			decapsulate: func(privateKey, ciphertext []byte) (sharedSecret, error) {
				var sk [kyberk2so.Kyber1024SKBytes]byte
				var ct [kyberk2so.Kyber1024CTBytes]byte
				if len(privateKey) != len(sk) || len(ciphertext) != len(ct) {
					return sharedSecret{}, fmt.Errorf("ML-KEM-1024 key or ciphertext has an invalid length")
				}
				copy(sk[:], privateKey)
				copy(ct[:], ciphertext)
				secret, err := kyberk2so.KemDecrypt1024(ct, sk)
				return sharedSecret(secret), err
			},
		}, nil
	default:
		return kemOperations{}, fmt.Errorf("unsupported ML-KEM level %q; choose 512, 768, or 1024", level)
	}
}
