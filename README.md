# CryptoLab

A local-first cryptography workspace built with React, TypeScript, Vite, Tailwind CSS, Framer Motion, Lucide React and the Web Crypto API.

## Run locally

```bash
npm install
npm run dev
```

Open the local URL printed by Vite (normally http://localhost:5173).

## Production build

```bash
npm run build
npm run preview
```

## Features

- **AES:** AES-128/192/256, GCM/CBC/CTR, secure key generation, HEX/Base64 keys, text encryption/decryption and JSON-wrapped binary file encryption/decryption.
- **SHA:** SHA-1/224/256/384/512, text and file hashing, expected digest comparison. SHA-224 uses `@noble/hashes`.
- **RSA:** RSA-2048/3072/4096 key generation, PEM export/import by pasting PEM, RSA-OAEP/SHA-256 encryption/decryption, RSA-PSS/SHA-256 signatures and verification.
- **ECC:** P-256/P-384/P-521 ECDH and ECDSA key pairs, ECIES-style encryption using ephemeral ECDH + HKDF-SHA-256 + AES-256-GCM, ECDSA/SHA-256 signatures and verification.
- Dark/light theme, responsive UI, notifications and motion effects.

## Important implementation notes

- All cryptographic operations run in the browser. Use `localhost` or HTTPS because Web Crypto and clipboard APIs require a secure context.
- AES-GCM is authenticated encryption. AES-CBC and AES-CTR do not authenticate ciphertext; use GCM for normal use.
- AES file encryption currently creates a JSON container encoded in Base64. It preserves file bytes; the decrypted output is downloaded as a binary file.
- RSA-OAEP supports short messages only. With SHA-256, the maximum plaintext length is `modulusBytes - 2*32 - 2`.
- RSA encryption and RSA-PSS signing use separate key pairs.
- ECC ECDH and ECDSA use separate key pairs. The ECIES-style payload stores curve, ephemeral public key, salt, IV and ciphertext.
- SHA is one-way hashing; there is no SHA decryption feature.
- The app does not transmit plaintext or private keys to a server. Downloaded private-key PEM files are unencrypted; protect them.
- The SHA file helper reads the selected file into memory before hashing. For very large files, use a streaming-capable hashing implementation.
- Browser Web Crypto support varies by browser and curve. Test in a current Chromium, Firefox or Safari release.

## Scope notes

This project provides PEM key import by pasting a PEM string into the corresponding key field. It does not yet provide drag-and-drop key files, encrypted private-key PEM/passphrase support, streaming hash of very large files, or binary ECC/RSA file encryption. AES supports binary file encryption/decryption.
