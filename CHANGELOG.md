# Changelog

## 0.1.0

First version. Unaudited.

- ChaCha20, HChaCha20, XChaCha20 and Poly1305 (one-shot and streaming);
  the ChaCha20-Poly1305 and XChaCha20-Poly1305 AEADs.
- AES-128, AES-192 and AES-256 as a bitsliced, table-free cipher; AES-CTR;
  AES-GCM with 12-byte nonces or IVs of any length.
- `Sealer`: streaming encryption for all three AEADs, giving the one-shot
  output byte for byte. Decryption is one-shot only and checks the tag
  before releasing plaintext.
- X25519 with refusal of low-order peers; Ed25519 key generation, signing
  and verification with strict rules (reduced `S`, canonical keys and `R`,
  small-order keys refused).
- `Key`, `Nonce`, `XNonce` with length checks; `ct_equal`, best-effort
  `zeroize`, random keys and nonces from the OS, hex helpers;
  `CinnabarError`.
- Examples: `seal` (XChaCha20-Poly1305 file encryption, readable with
  Python's `cryptography`) and `sign` (Ed25519 with OpenSSL PEM keys).
