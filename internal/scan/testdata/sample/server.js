const { generateKeyPairSync, createECDH } = require('crypto');
const { publicKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
const ecdh = createECDH('prime256v1');
