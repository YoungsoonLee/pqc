// Package hybrid provides easy-to-use, quantum-resistant encryption and
// signatures for applications.
//
// Everything is "hybrid": a post-quantum algorithm (ML-KEM / ML-DSA, NIST
// FIPS 203 / 204) is combined with a classical one (X25519 / Ed25519), so the
// result is secure as long as either of them is unbroken. This is the
// approach recommended during the transition period by most national
// security agencies.
//
// Encrypt for a recipient:
//
//	dk, _ := hybrid.GenerateDecryptionKey()    // recipient, keep secret
//	ek := dk.EncryptionKey()                   // publish this
//
//	ct, _ := hybrid.Seal(ek, []byte("secret"), nil)
//	pt, _ := hybrid.Open(dk, ct, nil)
//
// Sign and verify:
//
//	sk, _ := hybrid.GenerateSigningKey()       // signer, keep secret
//	vk := sk.VerifyingKey()                    // publish this
//
//	sig, _ := sk.Sign(msg)
//	err := vk.Verify(msg, sig)                 // nil means valid
//
// Store keys with Bytes (or EncodePEM) and load them with the Parse functions.
//
// # Algorithms
//
// Encryption uses HPKE (RFC 9180) from the Go standard library with a hybrid
// KEM from draft-ietf-hpke-pq: ML-KEM-768+X25519 ("X-Wing") by default,
// HKDF-SHA256 and AES-256-GCM. KEMP256 and KEMHigh select ML-KEM-768+P-256 and
// ML-KEM-1024+P-384.
//
// Signatures are Ed25519 and ML-DSA-65 over the same domain-separated message;
// both must verify. The construction follows the idea of the IETF composite
// signatures draft but is not wire-compatible with it.
//
// # Wire format
//
// Every key, ciphertext and signature starts with a 6-byte header carrying a
// format version, the object kind and the algorithm suite, so new algorithms
// can be added later without breaking stored data. The format is specific to
// this package; use it between systems that both use this package.
//
// # Sizes
//
//	                      default suite
//	encryption key        1,222 bytes
//	ciphertext overhead   1,144 bytes + plaintext
//	verifying key         1,990 bytes
//	signature             3,379 bytes
//
// This package does not implement any cryptographic primitive itself; it only
// combines crypto/hpke, crypto/mlkem, crypto/mldsa and crypto/ed25519.
package hybrid
