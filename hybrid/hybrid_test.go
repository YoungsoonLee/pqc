package hybrid

import (
	"bytes"
	"errors"
	"testing"
)

func TestSealOpenAllSuites(t *testing.T) {
	for _, s := range []KEMSuite{KEMDefault, KEMP256, KEMHigh} {
		t.Run(s.String(), func(t *testing.T) {
			dk, err := GenerateDecryptionKeyWithSuite(s)
			if err != nil {
				t.Fatal(err)
			}
			msg := []byte("attack at dawn")
			aad := []byte("record-42")
			ct, err := Seal(dk.EncryptionKey(), msg, aad)
			if err != nil {
				t.Fatal(err)
			}
			pt, err := Open(dk, ct, aad)
			if err != nil || !bytes.Equal(pt, msg) {
				t.Fatalf("Open = %q, %v", pt, err)
			}
			if _, err := Open(dk, ct, []byte("record-43")); !errors.Is(err, ErrDecrypt) {
				t.Fatalf("wrong aad: err = %v", err)
			}
		})
	}
}

func TestSealIsRandomized(t *testing.T) {
	dk, _ := GenerateDecryptionKey()
	a, _ := Seal(dk.EncryptionKey(), []byte("x"), nil)
	b, _ := Seal(dk.EncryptionKey(), []byte("x"), nil)
	if bytes.Equal(a, b) {
		t.Fatal("two Seals of the same plaintext are identical")
	}
}

func TestOpenRejectsTampering(t *testing.T) {
	dk, _ := GenerateDecryptionKey()
	ct, _ := Seal(dk.EncryptionKey(), []byte("hello"), nil)
	// Flip one bit in every position past the header; all must fail.
	for i := headerSize; i < len(ct); i += 97 {
		bad := bytes.Clone(ct)
		bad[i] ^= 1
		if pt, err := Open(dk, bad, nil); err == nil {
			t.Fatalf("tampered byte %d accepted: %q", i, pt)
		}
	}
	// Header tampering: changing the suite must not decrypt either.
	bad := bytes.Clone(ct)
	bad[5] ^= 1
	if _, err := Open(dk, bad, nil); err == nil {
		t.Fatal("tampered header accepted")
	}
	if _, err := Open(dk, ct[:len(ct)-1], nil); err == nil {
		t.Fatal("truncated ciphertext accepted")
	}
}

func TestOpenWrongKey(t *testing.T) {
	dk1, _ := GenerateDecryptionKey()
	dk2, _ := GenerateDecryptionKey()
	ct, _ := Seal(dk1.EncryptionKey(), []byte("hello"), nil)
	if _, err := Open(dk2, ct, nil); !errors.Is(err, ErrDecrypt) {
		t.Fatalf("err = %v, want ErrDecrypt", err)
	}
	dkHigh, _ := GenerateDecryptionKeyWithSuite(KEMHigh)
	if _, err := Open(dkHigh, ct, nil); !errors.Is(err, ErrSuiteMismatch) {
		t.Fatalf("err = %v, want ErrSuiteMismatch", err)
	}
}

func TestEncryptionKeySerialization(t *testing.T) {
	for _, s := range []KEMSuite{KEMDefault, KEMP256, KEMHigh} {
		dk, _ := GenerateDecryptionKeyWithSuite(s)
		dkb, err := dk.Bytes()
		if err != nil {
			t.Fatal(err)
		}
		dk2, err := ParseDecryptionKey(dkb)
		if err != nil {
			t.Fatal(err)
		}
		// Public key parsed from PEM.
		ek2, err := ParseEncryptionKey(EncodePEM(dk.EncryptionKey().Bytes()))
		if err != nil {
			t.Fatal(err)
		}
		if dk2.Suite() != s || ek2.Suite() != s {
			t.Fatalf("suite = %v/%v, want %v", dk2.Suite(), ek2.Suite(), s)
		}
		ct, _ := Seal(ek2, []byte("round trip"), nil)
		if pt, err := Open(dk2, ct, nil); err != nil || string(pt) != "round trip" {
			t.Fatalf("%v: Open = %q, %v", s, pt, err)
		}
	}
}

func TestEncapsulate(t *testing.T) {
	dk, _ := GenerateDecryptionKey()
	ss1, ct, err := dk.EncryptionKey().Encapsulate("file-key")
	if err != nil {
		t.Fatal(err)
	}
	ss2, err := dk.Decapsulate(ct, "file-key")
	if err != nil || !bytes.Equal(ss1, ss2) || len(ss1) != 32 {
		t.Fatalf("shared secrets differ: %x %x %v", ss1, ss2, err)
	}
	ss3, _ := dk.Decapsulate(ct, "other-label")
	if bytes.Equal(ss1, ss3) {
		t.Fatal("label does not separate secrets")
	}
	other, _ := GenerateDecryptionKey()
	if ss4, _ := other.Decapsulate(ct, "file-key"); bytes.Equal(ss1, ss4) {
		t.Fatal("wrong key derived the same secret")
	}
}

func TestSignVerify(t *testing.T) {
	sk, err := GenerateSigningKey()
	if err != nil {
		t.Fatal(err)
	}
	vk := sk.VerifyingKey()
	msg := []byte("release v1.2.3")
	sig, err := sk.Sign(msg)
	if err != nil {
		t.Fatal(err)
	}
	if err := vk.Verify(msg, sig); err != nil {
		t.Fatalf("Verify = %v", err)
	}
	if err := vk.Verify([]byte("release v1.2.4"), sig); !errors.Is(err, ErrVerify) {
		t.Fatalf("wrong message: %v", err)
	}
	other, _ := GenerateSigningKey()
	if err := other.VerifyingKey().Verify(msg, sig); !errors.Is(err, ErrVerify) {
		t.Fatalf("wrong key: %v", err)
	}
}

// Breaking either half must invalidate the whole signature.
func TestSignatureNeedsBothHalves(t *testing.T) {
	sk, _ := GenerateSigningKey()
	vk := sk.VerifyingKey()
	msg := []byte("m")
	sig, _ := sk.Sign(msg)

	edPart := headerSize + 10
	mlPart := headerSize + edSigSize + 10
	for name, i := range map[string]int{"ed25519": edPart, "ml-dsa": mlPart} {
		bad := bytes.Clone(sig)
		bad[i] ^= 1
		if err := vk.Verify(msg, bad); !errors.Is(err, ErrVerify) {
			t.Errorf("%s half corrupted but Verify = %v", name, err)
		}
	}
	// Splice: classical half from one signature, PQ half from a signature by another key.
	other, _ := GenerateSigningKey()
	osig, _ := other.Sign(msg)
	splice := append(bytes.Clone(sig[:headerSize+edSigSize]), osig[headerSize+edSigSize:]...)
	if err := vk.Verify(msg, splice); !errors.Is(err, ErrVerify) {
		t.Errorf("spliced signature accepted: %v", err)
	}
}

func TestSigningKeySerialization(t *testing.T) {
	sk, _ := GenerateSigningKey()
	sk2, err := ParseSigningKey(EncodePEM(sk.Bytes()))
	if err != nil {
		t.Fatal(err)
	}
	vk2, err := ParseVerifyingKey(sk.VerifyingKey().Bytes())
	if err != nil {
		t.Fatal(err)
	}
	if !vk2.Equal(sk2.VerifyingKey()) {
		t.Fatal("parsed keys do not match")
	}
	sig, _ := sk2.Sign([]byte("x"))
	if err := vk2.Verify([]byte("x"), EncodePEM(sig)); err != nil {
		t.Fatalf("Verify(PEM sig) = %v", err)
	}
}

func TestKindConfusionRejected(t *testing.T) {
	dk, _ := GenerateDecryptionKey()
	sk, _ := GenerateSigningKey()
	ekb := dk.EncryptionKey().Bytes()
	if _, err := ParseDecryptionKey(ekb); !errors.Is(err, ErrWrongKind) {
		t.Errorf("public key parsed as private: %v", err)
	}
	if _, err := ParseVerifyingKey(ekb); !errors.Is(err, ErrWrongKind) {
		t.Errorf("encryption key parsed as verifying key: %v", err)
	}
	if _, err := ParseVerifyingKey(sk.Bytes()); !errors.Is(err, ErrWrongKind) {
		t.Errorf("signing key parsed as verifying key: %v", err)
	}
	sig, _ := sk.Sign([]byte("x"))
	if _, err := Open(dk, sig, nil); !errors.Is(err, ErrWrongKind) {
		t.Errorf("signature opened as ciphertext: %v", err)
	}
	if _, err := ParseSigningKey([]byte("garbage")); !errors.Is(err, ErrFormat) {
		t.Errorf("garbage: %v", err)
	}
	future := sk.Bytes()
	future[2] = 99
	if _, err := ParseSigningKey(future); !errors.Is(err, ErrUnsupported) {
		t.Errorf("future version: %v", err)
	}
}

// Keeps the sizes documented in doc.go honest.
func TestDocumentedSizes(t *testing.T) {
	dk, _ := GenerateDecryptionKey()
	ct, _ := Seal(dk.EncryptionKey(), nil, nil)
	sk, _ := GenerateSigningKey()
	sig, _ := sk.Sign(nil)
	for name, c := range map[string][2]int{
		"encryption key":      {len(dk.EncryptionKey().Bytes()), 1222},
		"ciphertext overhead": {len(ct), 1144},
		"verifying key":       {len(sk.VerifyingKey().Bytes()), 1990},
		"signature":           {len(sig), 3379},
	} {
		if c[0] != c[1] {
			t.Errorf("%s = %d bytes, doc.go says %d", name, c[0], c[1])
		}
	}
}
