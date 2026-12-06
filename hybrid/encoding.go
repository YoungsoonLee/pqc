package hybrid

import (
	"bytes"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"fmt"
)

// Every key, ciphertext and signature produced by this package starts with a
// 6-byte header:
//
//	"PQ" | version (1 byte) | kind (1 byte) | suite (uint16, big endian)
//
// The suite identifies the algorithms, so data stays readable when new suites
// are added (crypto agility), and the kind stops one type of object from being
// parsed as another.
const (
	headerSize    = 6
	formatVersion = 1
)

type kind byte

const (
	kindEncryptionKey kind = iota + 1
	kindDecryptionKey
	kindCiphertext
	kindKEMCiphertext
	kindVerifyingKey
	kindSigningKey
	kindSignature
)

var kindNames = map[kind]string{
	kindEncryptionKey: "PQC HYBRID ENCRYPTION KEY",
	kindDecryptionKey: "PQC HYBRID DECRYPTION KEY",
	kindCiphertext:    "PQC HYBRID CIPHERTEXT",
	kindKEMCiphertext: "PQC HYBRID KEM CIPHERTEXT",
	kindVerifyingKey:  "PQC HYBRID VERIFYING KEY",
	kindSigningKey:    "PQC HYBRID SIGNING KEY",
	kindSignature:     "PQC HYBRID SIGNATURE",
}

// Errors returned by Parse*, Open, Decapsulate and Verify.
var (
	ErrFormat        = errors.New("hybrid: malformed or truncated data")
	ErrWrongKind     = errors.New("hybrid: data is a different kind of object")
	ErrUnsupported   = errors.New("hybrid: unsupported version or algorithm suite")
	ErrSuiteMismatch = errors.New("hybrid: key and data use different algorithm suites")
	ErrDecrypt       = errors.New("hybrid: decryption failed")
	ErrVerify        = errors.New("hybrid: signature verification failed")
)

func header(k kind, suite uint16) []byte {
	return []byte{'P', 'Q', formatVersion, byte(k), byte(suite >> 8), byte(suite)}
}

// splitHeader validates the header and returns the suite and the payload.
// PEM input is accepted transparently.
func splitHeader(data []byte, want kind) (uint16, []byte, error) {
	data = maybePEM(data)
	if len(data) < headerSize || data[0] != 'P' || data[1] != 'Q' {
		return 0, nil, ErrFormat
	}
	if data[2] != formatVersion {
		return 0, nil, fmt.Errorf("%w: format version %d", ErrUnsupported, data[2])
	}
	if kind(data[3]) != want {
		got := kindNames[kind(data[3])]
		if got == "" {
			got = fmt.Sprintf("kind %d", data[3])
		}
		return 0, nil, fmt.Errorf("%w: want %s, got %s", ErrWrongKind, kindNames[want], got)
	}
	return binary.BigEndian.Uint16(data[4:6]), data[headerSize:], nil
}

var pemPrefix = []byte("-----BEGIN ")

func maybePEM(data []byte) []byte {
	trimmed := bytes.TrimSpace(data)
	if !bytes.HasPrefix(trimmed, pemPrefix) {
		return data
	}
	block, _ := pem.Decode(trimmed)
	if block == nil {
		return data
	}
	return block.Bytes
}

// EncodePEM wraps any key, ciphertext or signature from this package in a PEM
// block, e.g. "-----BEGIN PQC HYBRID SIGNING KEY-----". All Parse functions,
// Open and Verify accept the PEM form as well as raw bytes.
func EncodePEM(data []byte) []byte {
	typ := "PQC HYBRID DATA"
	if len(data) >= headerSize && data[0] == 'P' && data[1] == 'Q' {
		if n, ok := kindNames[kind(data[3])]; ok {
			typ = n
		}
	}
	return pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: data})
}
