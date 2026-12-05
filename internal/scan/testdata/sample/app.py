from cryptography.hazmat.primitives.asymmetric import rsa, ec, x25519
key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
peer = x25519.X25519PrivateKey.generate()
