package hybrid

import (
	"bytes"
	"sync"
	"testing"
)

// Fixed keys and objects shared by the fuzz targets (key generation is too
// slow to repeat per input).
var fuzzFixture = sync.OnceValue(func() (f struct {
	dk  *DecryptionKey
	sk  *SigningKey
	ct  []byte
	kct []byte
	sig []byte
	msg []byte
}) {
	f.dk, _ = GenerateDecryptionKey()
	f.sk, _ = GenerateSigningKey()
	f.msg = []byte("fuzz message")
	f.ct, _ = Seal(f.dk.EncryptionKey(), f.msg, []byte("aad"))
	_, f.kct, _ = f.dk.EncryptionKey().Encapsulate("label")
	f.sig, _ = f.sk.Sign(f.msg)
	return f
})

func addSeeds(f *testing.F, seeds ...[]byte) {
	for _, s := range seeds {
		f.Add(s)
		f.Add(EncodePEM(s))
		if len(s) > headerSize {
			f.Add(s[:headerSize])
			f.Add(s[:len(s)/2])
		}
	}
	f.Add([]byte{})
	f.Add([]byte("PQ"))
	f.Add([]byte("-----BEGIN PQC HYBRID SIGNATURE-----\n-----END PQC HYBRID SIGNATURE-----\n"))
}

// Parsers must never panic, whatever the input.
func FuzzParse(f *testing.F) {
	fx := fuzzFixture()
	dkb, _ := fx.dk.Bytes()
	addSeeds(f, dkb, fx.dk.EncryptionKey().Bytes(), fx.sk.Bytes(), fx.sk.VerifyingKey().Bytes())
	f.Fuzz(func(t *testing.T, data []byte) {
		ParseDecryptionKey(data)
		ParseEncryptionKey(data)
		ParseSigningKey(data)
		ParseVerifyingKey(data)
	})
}

// Open must never panic, and must only succeed on the genuine ciphertext:
// any other accepted input would be a forgery.
func FuzzOpen(f *testing.F) {
	fx := fuzzFixture()
	addSeeds(f, fx.ct)
	f.Fuzz(func(t *testing.T, data []byte) {
		pt, err := Open(fx.dk, data, []byte("aad"))
		if err != nil {
			return
		}
		if !bytes.Equal(maybePEM(data), fx.ct) {
			t.Fatalf("Open accepted a modified ciphertext (%d bytes)", len(data))
		}
		if !bytes.Equal(pt, fx.msg) {
			t.Fatalf("Open returned wrong plaintext %q", pt)
		}
	})
}

// Verify must never panic, and must only accept the genuine signature.
func FuzzVerify(f *testing.F) {
	fx := fuzzFixture()
	vk := fx.sk.VerifyingKey()
	addSeeds(f, fx.sig)
	f.Fuzz(func(t *testing.T, data []byte) {
		if err := vk.Verify(fx.msg, data); err != nil {
			return
		}
		if !bytes.Equal(maybePEM(data), fx.sig) {
			t.Fatalf("Verify accepted a different signature (%d bytes)", len(data))
		}
	})
}

// Decapsulate must never panic. (A modified ciphertext legitimately yields a
// different secret rather than an error.)
func FuzzDecapsulate(f *testing.F) {
	fx := fuzzFixture()
	addSeeds(f, fx.kct)
	f.Fuzz(func(t *testing.T, data []byte) {
		fx.dk.Decapsulate(data, "label")
	})
}
