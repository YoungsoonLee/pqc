package hybrid

import (
	"crypto/hpke"
	"encoding/binary"
	"fmt"
)

// KEMSuite selects the hybrid key encapsulation used for encryption.
// Every suite combines ML-KEM (FIPS 203) with a classical ECDH curve, so the
// result is secure as long as either one is unbroken.
type KEMSuite int

const (
	// KEMDefault is ML-KEM-768 + X25519 ("X-Wing"). Use this unless you have a reason not to.
	KEMDefault KEMSuite = iota
	// KEMP256 is ML-KEM-768 + P-256, for environments that require NIST curves.
	KEMP256
	// KEMHigh is ML-KEM-1024 + P-384, for the highest security level (e.g. CNSA 2.0-style policies).
	KEMHigh
)

func (s KEMSuite) kem() (hpke.KEM, error) {
	switch s {
	case KEMDefault:
		return hpke.MLKEM768X25519(), nil
	case KEMP256:
		return hpke.MLKEM768P256(), nil
	case KEMHigh:
		return hpke.MLKEM1024P384(), nil
	}
	return nil, fmt.Errorf("%w: KEM suite %d", ErrUnsupported, int(s))
}

func (s KEMSuite) String() string {
	switch s {
	case KEMDefault:
		return "ML-KEM-768+X25519"
	case KEMP256:
		return "ML-KEM-768+P-256"
	case KEMHigh:
		return "ML-KEM-1024+P-384"
	}
	return fmt.Sprintf("KEMSuite(%d)", int(s))
}

// kemByID maps the HPKE KEM identifier stored in headers back to a KEM.
// Only hybrid KEMs are accepted.
func kemByID(id uint16) (hpke.KEM, KEMSuite, error) {
	for _, s := range []KEMSuite{KEMDefault, KEMP256, KEMHigh} {
		k, _ := s.kem()
		if k.ID() == id {
			return k, s, nil
		}
	}
	return nil, 0, fmt.Errorf("%w: KEM id 0x%04x", ErrUnsupported, id)
}

// The symmetric part is fixed for format version 1.
var (
	kdf  = hpke.HKDFSHA256()
	aead = hpke.AES256GCM()
)

const (
	sealInfo  = "github.com/YoungsoonLee/pqc/hybrid seal v1"
	kemInfo   = "github.com/YoungsoonLee/pqc/hybrid kem v1"
	sharedLen = 32
)

// DecryptionKey is the private half of a hybrid encryption key pair. Keep it secret.
type DecryptionKey struct {
	k     hpke.PrivateKey
	suite KEMSuite
}

// EncryptionKey is the public half of a hybrid encryption key pair. Share it freely.
type EncryptionKey struct {
	k     hpke.PublicKey
	suite KEMSuite
}

// GenerateDecryptionKey creates a new key pair with the default suite
// (ML-KEM-768 + X25519). Get the public half with EncryptionKey.
func GenerateDecryptionKey() (*DecryptionKey, error) {
	return GenerateDecryptionKeyWithSuite(KEMDefault)
}

// GenerateDecryptionKeyWithSuite creates a new key pair with the given suite.
func GenerateDecryptionKeyWithSuite(s KEMSuite) (*DecryptionKey, error) {
	k, err := s.kem()
	if err != nil {
		return nil, err
	}
	priv, err := k.GenerateKey()
	if err != nil {
		return nil, err
	}
	return &DecryptionKey{k: priv, suite: s}, nil
}

// EncryptionKey returns the public key to give to senders.
func (dk *DecryptionKey) EncryptionKey() *EncryptionKey {
	return &EncryptionKey{k: dk.k.PublicKey(), suite: dk.suite}
}

// Suite reports the algorithm suite of the key.
func (dk *DecryptionKey) Suite() KEMSuite { return dk.suite }

// Suite reports the algorithm suite of the key.
func (ek *EncryptionKey) Suite() KEMSuite { return ek.suite }

// Bytes encodes the private key. Store it as securely as any other secret.
func (dk *DecryptionKey) Bytes() ([]byte, error) {
	b, err := dk.k.Bytes()
	if err != nil {
		return nil, err
	}
	return append(header(kindDecryptionKey, dk.k.KEM().ID()), b...), nil
}

// Bytes encodes the public key.
func (ek *EncryptionKey) Bytes() []byte {
	return append(header(kindEncryptionKey, ek.k.KEM().ID()), ek.k.Bytes()...)
}

// ParseDecryptionKey decodes a key produced by DecryptionKey.Bytes (raw or PEM).
func ParseDecryptionKey(data []byte) (*DecryptionKey, error) {
	id, body, err := splitHeader(data, kindDecryptionKey)
	if err != nil {
		return nil, err
	}
	k, s, err := kemByID(id)
	if err != nil {
		return nil, err
	}
	priv, err := k.NewPrivateKey(body)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrFormat, err)
	}
	return &DecryptionKey{k: priv, suite: s}, nil
}

// ParseEncryptionKey decodes a key produced by EncryptionKey.Bytes (raw or PEM).
func ParseEncryptionKey(data []byte) (*EncryptionKey, error) {
	id, body, err := splitHeader(data, kindEncryptionKey)
	if err != nil {
		return nil, err
	}
	k, s, err := kemByID(id)
	if err != nil {
		return nil, err
	}
	pub, err := k.NewPublicKey(body)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrFormat, err)
	}
	return &EncryptionKey{k: pub, suite: s}, nil
}

// Seal encrypts plaintext so that only the holder of the matching
// DecryptionKey can read it. aad is optional public data (e.g. a record ID)
// that is authenticated but not encrypted; Open must be given the same aad.
//
// Output layout: header | uint16 len(enc) | enc | AES-256-GCM ciphertext.
// Each call uses a fresh encapsulation, so sealing the same plaintext twice
// gives different ciphertexts.
func Seal(ek *EncryptionKey, plaintext, aad []byte) ([]byte, error) {
	h := header(kindCiphertext, ek.k.KEM().ID())
	enc, sender, err := hpke.NewSender(ek.k, kdf, aead, append([]byte(sealInfo), h...))
	if err != nil {
		return nil, err
	}
	ct, err := sender.Seal(aad, plaintext)
	if err != nil {
		return nil, err
	}
	out := make([]byte, 0, len(h)+2+len(enc)+len(ct))
	out = append(out, h...)
	out = binary.BigEndian.AppendUint16(out, uint16(len(enc)))
	out = append(out, enc...)
	return append(out, ct...), nil
}

// Open decrypts a ciphertext produced by Seal. It returns ErrDecrypt if the
// ciphertext was modified, the aad differs, or the key is wrong.
func Open(dk *DecryptionKey, ciphertext, aad []byte) ([]byte, error) {
	id, body, err := splitHeader(ciphertext, kindCiphertext)
	if err != nil {
		return nil, err
	}
	if id != dk.k.KEM().ID() {
		return nil, ErrSuiteMismatch
	}
	enc, ct, err := splitEnc(body)
	if err != nil {
		return nil, err
	}
	h := header(kindCiphertext, id)
	r, err := hpke.NewRecipient(enc, dk.k, kdf, aead, append([]byte(sealInfo), h...))
	if err != nil {
		return nil, ErrDecrypt
	}
	pt, err := r.Open(aad, ct)
	if err != nil {
		return nil, ErrDecrypt
	}
	return pt, nil
}

func splitEnc(body []byte) (enc, rest []byte, err error) {
	if len(body) < 2 {
		return nil, nil, ErrFormat
	}
	n := int(binary.BigEndian.Uint16(body))
	if len(body) < 2+n {
		return nil, nil, ErrFormat
	}
	return body[2 : 2+n], body[2+n:], nil
}

// Encapsulate creates a fresh 32-byte shared secret and a ciphertext that
// lets the DecryptionKey holder derive the same secret. Use it when you need
// a key for your own protocol (e.g. to encrypt a stream); for plain messages
// prefer Seal. label separates secrets used for different purposes and must
// match in Decapsulate.
func (ek *EncryptionKey) Encapsulate(label string) (sharedSecret, ciphertext []byte, err error) {
	h := header(kindKEMCiphertext, ek.k.KEM().ID())
	enc, sender, err := hpke.NewSender(ek.k, kdf, hpke.ExportOnly(), append([]byte(kemInfo), h...))
	if err != nil {
		return nil, nil, err
	}
	secret, err := sender.Export(label, sharedLen)
	if err != nil {
		return nil, nil, err
	}
	out := append(h, binary.BigEndian.AppendUint16(nil, uint16(len(enc)))...)
	return secret, append(out, enc...), nil
}

// Decapsulate recovers the shared secret from a ciphertext made by Encapsulate.
//
// Like ML-KEM itself, a wrong key or a modified ciphertext does not return an
// error: it yields a different, unpredictable secret, which makes whatever is
// encrypted with it fail to decrypt.
func (dk *DecryptionKey) Decapsulate(ciphertext []byte, label string) ([]byte, error) {
	id, body, err := splitHeader(ciphertext, kindKEMCiphertext)
	if err != nil {
		return nil, err
	}
	if id != dk.k.KEM().ID() {
		return nil, ErrSuiteMismatch
	}
	enc, rest, err := splitEnc(body)
	if err != nil || len(rest) != 0 {
		return nil, ErrFormat
	}
	h := header(kindKEMCiphertext, id)
	r, err := hpke.NewRecipient(enc, dk.k, kdf, hpke.ExportOnly(), append([]byte(kemInfo), h...))
	if err != nil {
		return nil, ErrDecrypt
	}
	return r.Export(label, sharedLen)
}
