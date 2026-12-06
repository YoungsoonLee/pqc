package hybrid

import (
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/subtle"
	"fmt"
)

// SigSuite identifies a hybrid signature algorithm pair.
type SigSuite uint16

const (
	// SigEd25519MLDSA65 signs with both Ed25519 and ML-DSA-65 (FIPS 204).
	// A signature is valid only if both parts verify, so it stays secure as
	// long as either algorithm is unbroken.
	SigEd25519MLDSA65 SigSuite = 0x0001
)

func (s SigSuite) String() string {
	if s == SigEd25519MLDSA65 {
		return "Ed25519+ML-DSA-65"
	}
	return fmt.Sprintf("SigSuite(0x%04x)", uint16(s))
}

const (
	edSeedSize = ed25519.SeedSize
	edPubSize  = ed25519.PublicKeySize
	edSigSize  = ed25519.SignatureSize
	mlSeedSize = mldsa.PrivateKeySize
	mlPubSize  = mldsa.MLDSA65PublicKeySize
	mlSigSize  = mldsa.MLDSA65SignatureSize

	sigDomain = "github.com/YoungsoonLee/pqc/hybrid sig v1"
)

func mlParams() mldsa.Parameters { return mldsa.MLDSA65() }

// SigningKey is the private half of a hybrid signature key pair. Keep it secret.
type SigningKey struct {
	ed ed25519.PrivateKey
	ml *mldsa.PrivateKey
}

// VerifyingKey is the public half of a hybrid signature key pair. Share it freely.
type VerifyingKey struct {
	ed ed25519.PublicKey
	ml *mldsa.PublicKey
}

// GenerateSigningKey creates a new Ed25519 + ML-DSA-65 key pair.
// Get the public half with VerifyingKey.
func GenerateSigningKey() (*SigningKey, error) {
	_, ed, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	ml, err := mldsa.GenerateKey(mlParams())
	if err != nil {
		return nil, err
	}
	return &SigningKey{ed: ed, ml: ml}, nil
}

// VerifyingKey returns the public key to give to verifiers.
func (sk *SigningKey) VerifyingKey() *VerifyingKey {
	return &VerifyingKey{ed: sk.ed.Public().(ed25519.PublicKey), ml: sk.ml.PublicKey()}
}

// Suite reports the algorithm suite of the key.
func (sk *SigningKey) Suite() SigSuite { return SigEd25519MLDSA65 }

// Suite reports the algorithm suite of the key.
func (vk *VerifyingKey) Suite() SigSuite { return SigEd25519MLDSA65 }

// Bytes encodes the private key (the two 32-byte seeds). Store it as securely
// as any other secret.
func (sk *SigningKey) Bytes() []byte {
	out := header(kindSigningKey, uint16(SigEd25519MLDSA65))
	out = append(out, sk.ed.Seed()...)
	return append(out, sk.ml.Bytes()...)
}

// Bytes encodes the public key.
func (vk *VerifyingKey) Bytes() []byte {
	out := header(kindVerifyingKey, uint16(SigEd25519MLDSA65))
	out = append(out, vk.ed...)
	return append(out, vk.ml.Bytes()...)
}

// Equal reports whether two verifying keys are the same.
func (vk *VerifyingKey) Equal(other *VerifyingKey) bool {
	return subtle.ConstantTimeCompare(vk.Bytes(), other.Bytes()) == 1
}

func checkSigSuite(id uint16) error {
	if SigSuite(id) != SigEd25519MLDSA65 {
		return fmt.Errorf("%w: signature suite 0x%04x", ErrUnsupported, id)
	}
	return nil
}

// ParseSigningKey decodes a key produced by SigningKey.Bytes (raw or PEM).
func ParseSigningKey(data []byte) (*SigningKey, error) {
	id, body, err := splitHeader(data, kindSigningKey)
	if err != nil {
		return nil, err
	}
	if err := checkSigSuite(id); err != nil {
		return nil, err
	}
	if len(body) != edSeedSize+mlSeedSize {
		return nil, ErrFormat
	}
	ml, err := mldsa.NewPrivateKey(mlParams(), body[edSeedSize:])
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrFormat, err)
	}
	return &SigningKey{ed: ed25519.NewKeyFromSeed(body[:edSeedSize]), ml: ml}, nil
}

// ParseVerifyingKey decodes a key produced by VerifyingKey.Bytes (raw or PEM).
func ParseVerifyingKey(data []byte) (*VerifyingKey, error) {
	id, body, err := splitHeader(data, kindVerifyingKey)
	if err != nil {
		return nil, err
	}
	if err := checkSigSuite(id); err != nil {
		return nil, err
	}
	if len(body) != edPubSize+mlPubSize {
		return nil, ErrFormat
	}
	ml, err := mldsa.NewPublicKey(mlParams(), body[edPubSize:])
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrFormat, err)
	}
	ed := make(ed25519.PublicKey, edPubSize)
	copy(ed, body[:edPubSize])
	return &VerifyingKey{ed: ed, ml: ml}, nil
}

// messageRepresentative binds both signatures to this package, the suite and
// the header, so a signature cannot be stripped down to one component and
// reused elsewhere.
func messageRepresentative(h, message []byte) []byte {
	m := make([]byte, 0, len(sigDomain)+len(h)+len(message))
	m = append(m, sigDomain...)
	m = append(m, h...)
	return append(m, message...)
}

// Sign signs message with both algorithms.
//
// Output layout: header | Ed25519 signature (64 bytes) | ML-DSA-65 signature (3309 bytes).
func (sk *SigningKey) Sign(message []byte) ([]byte, error) {
	h := header(kindSignature, uint16(SigEd25519MLDSA65))
	m := messageRepresentative(h, message)
	mlSig, err := sk.ml.Sign(nil, m, nil)
	if err != nil {
		return nil, err
	}
	out := make([]byte, 0, len(h)+edSigSize+mlSigSize)
	out = append(out, h...)
	out = append(out, ed25519.Sign(sk.ed, m)...)
	return append(out, mlSig...), nil
}

// Verify checks a signature made by Sign. It returns nil only if both the
// Ed25519 and the ML-DSA-65 signatures are valid.
func (vk *VerifyingKey) Verify(message, signature []byte) error {
	id, body, err := splitHeader(signature, kindSignature)
	if err != nil {
		return err
	}
	if err := checkSigSuite(id); err != nil {
		return err
	}
	if len(body) != edSigSize+mlSigSize {
		return ErrFormat
	}
	m := messageRepresentative(header(kindSignature, id), message)
	edOK := ed25519.Verify(vk.ed, m, body[:edSigSize])
	mlErr := mldsa.Verify(vk.ml, m, body[edSigSize:], nil)
	if !edOK || mlErr != nil {
		return ErrVerify
	}
	return nil
}
