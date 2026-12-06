package hybrid_test

import (
	"fmt"

	"github.com/YoungsoonLee/pqc/hybrid"
)

func Example_encrypt() {
	// The recipient creates a key pair once and publishes the encryption key.
	dk, err := hybrid.GenerateDecryptionKey()
	if err != nil {
		panic(err)
	}
	published := dk.EncryptionKey().Bytes()

	// A sender encrypts with the published key.
	ek, err := hybrid.ParseEncryptionKey(published)
	if err != nil {
		panic(err)
	}
	ciphertext, err := hybrid.Seal(ek, []byte("card number 1234"), nil)
	if err != nil {
		panic(err)
	}

	// Only the recipient can decrypt.
	plaintext, err := hybrid.Open(dk, ciphertext, nil)
	if err != nil {
		panic(err)
	}
	fmt.Println(string(plaintext))
	// Output: card number 1234
}

func Example_sign() {
	sk, err := hybrid.GenerateSigningKey()
	if err != nil {
		panic(err)
	}
	vk := sk.VerifyingKey()

	msg := []byte("release v1.0.0 sha256:abcd")
	sig, err := sk.Sign(msg)
	if err != nil {
		panic(err)
	}

	fmt.Println("valid:", vk.Verify(msg, sig) == nil)
	fmt.Println("tampered:", vk.Verify([]byte("release v1.0.1 sha256:abcd"), sig) == nil)
	// Output:
	// valid: true
	// tampered: false
}
