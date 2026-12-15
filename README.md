# Cinnabar

Modern symmetric and elliptic-curve cryptography in pure Cave:
ChaCha20-Poly1305 and XChaCha20-Poly1305, AES-GCM and AES-CTR (bitsliced,
table-free AES), X25519 key agreement and Ed25519 signatures, with
constant-time comparison, best-effort zeroization, length-checked key and
nonce types, and typed errors. Nothing here calls C, and there are no
dependencies: the SHA-512 that Ed25519 needs is a private copy adapted from
the Pyrite quarry.

## Security status: unaudited

**This library has not been audited.** It was written by an AI model and has
been reviewed by no one else. It passes every
published test vector listed under [Tests](#tests) and agrees with OpenSSL,
Go's `crypto` and `x/crypto`, and Python's `cryptography` on 240,000 random
operations, but that shows the arithmetic is right, not that the code is
free of side channels or subtle misuse hazards. Do not use it to protect
anything that matters until someone who knows the field has read it. Where
the built-in modules cover a need (`crypto::random_bytes`, `crypto::equal`,
`password`, `digest`), prefer them.

What the code does about side channels, and what it cannot promise, is set
out in [Side channels](#side-channels).

## Using it

Depend on the package by its source root in your application's
`quarry.manifest`:

```
entry:src/main.cave
dep:cinnabar=../cinnabar/src
```

and build with Quarry:

```sh
quarry build --compiler /path/to/cave --manifest my-app/quarry.manifest
```

Call functions by their qualified names (`cinnabar::x25519`). To write
`Result<_, CinnabarError>` in your own signatures, or to use `?` on
Cinnabar's results, add `use std::Result` and `use cinnabar::CinnabarError`.

Cinnabar was developed and tested with `cave 0.1.0-beta.1`. Build with
`--release` for real use: the cryptography is 10 to 30 times slower
without it (see [Throughput](#throughput)).

### Choosing

| Need | Use |
|---|---|
| Encrypt messages or files with a shared key | `xchacha20poly1305_seal` / `_open` with a random `XNonce` per message |
| Interoperate with TLS-style ChaCha20-Poly1305 (RFC 8439) | `chacha20poly1305_seal` / `_open` |
| Interoperate with AES-GCM | `aes_gcm_seal` / `_open` (or `_iv` for IVs that are not 12 bytes) |
| Encrypt a message too large to hold at once | a `Sealer` (encryption only; see [Limits](#limits)) |
| Agree on a key with a peer | `x25519_public`, `x25519`, then hash the result |
| Sign and verify | `ed25519_generate` / `ed25519_from_seed`, `ed25519_sign`, `ed25519_verify` or `ed25519_check` |
| Compare tags or secrets | `ct_equal` |
| Raw keystreams, block cipher, MAC | `chacha20_xor`, `xchacha20_xor`, `aes_ctr_xor`, `aes_encrypt_block`, `poly1305`: building blocks without integrity, for protocols that need them |

## Guide

Every function appends its output to a `bytes` buffer you own and returns
`Result<i32, CinnabarError>` (the count appended) when its input can be
wrong. A function that fails appends nothing. No input makes a function
trap.

### Authenticated encryption

XChaCha20-Poly1305 takes a 24-byte nonce, which is long enough to choose at
random for every message. The sealed output is the ciphertext followed by a
16-byte tag. Opening checks the tag, in constant time, before it releases a
single byte of plaintext.

```cave
use std::Result
use cinnabar::CinnabarError

fn demo() -> Result<i32, CinnabarError> {
    let key = cinnabar::key_random()?
    let nonce = cinnabar::xnonce_random()?          // random 24-byte nonces are safe
    let aad = std::bytes_from_str("header v1")      // authenticated, not encrypted
    let msg = std::bytes_from_str("attack at dawn")

    var sealed: bytes = seq_new()
    cinnabar::xchacha20poly1305_seal(&key, &nonce, &aad, &msg, &mut sealed)?
    print(len(sealed))                              // 30: 14 bytes of ciphertext, 16 of tag

    var opened: bytes = seq_new()
    cinnabar::xchacha20poly1305_open(&key, &nonce, &aad, &sealed, &mut opened)?
    print(&opened)                                  // attack at dawn

    sealed[3] = sealed[3] ^ 1                       // flip one bit
    var again: bytes = seq_new()
    match cinnabar::xchacha20poly1305_open(&key, &nonce, &aad, &sealed, &mut again) {
        Ok(n) => { print("opened?!") }
        Err(e) => { print(len(again)) }             // 0: nothing was released
    }
    return Result::Ok(0)
}

fn main() -> i32 {
    match demo() {
        Ok(n) => { return 0 }
        Err(e) => { return 1 }
    }
}
```

`chacha20poly1305_seal` and `aes_gcm_seal` are used the same way with a
12-byte `Nonce`. A 12-byte nonce chosen at random is safe for only about
2^32 messages under one key; for more, count messages, or use the X variant.

**Never use a nonce twice with the same key.** With any of these three
AEADs that reveals the XOR of the two plaintexts, and it lets an attacker
forge messages (for GCM, it leaks the authentication key). The type system
cannot stop you: a `Nonce` is a plain value.

### Streaming encryption

A `Sealer` encrypts a message fed in chunks of any size and gives exactly
the bytes of the one-shot function. It is a copyable value with no heap
storage.

```cave
use std::Result
use cinnabar::CinnabarError

fn demo() -> Result<i32, CinnabarError> {
    let key = cinnabar::key_random()?
    let nonce = cinnabar::nonce_random()?
    let aad = std::bytes_from_str("")
    let msg = std::bytes_from_str("a message fed to the sealer in three pieces")

    var st = cinnabar::chacha20poly1305_sealer(&key, &nonce, &aad)
    var streamed: bytes = seq_new()
    cinnabar::sealer_update(&mut st, msg[0:5], &mut streamed)?
    cinnabar::sealer_update(&mut st, msg[5:30], &mut streamed)?
    cinnabar::sealer_update(&mut st, msg[30:len(msg)], &mut streamed)?
    cinnabar::sealer_finish(&mut st, &mut streamed)?          // appends the tag

    var oneshot: bytes = seq_new()
    cinnabar::chacha20poly1305_seal(&key, &nonce, &aad, &msg, &mut oneshot)?
    print(std::bytes_eq(&streamed, &oneshot))                  // true
    match cinnabar::sealer_update(&mut st, msg[0:1], &mut streamed) {
        Ok(n) => { print("still open?!") }
        Err(e) => { print("finished") }                        // Err(Finished)
    }
    return Result::Ok(0)
}

fn main() -> i32 {
    match demo() {
        Ok(n) => { return 0 }
        Err(e) => { return 1 }
    }
}
```

There is deliberately no streaming decryptor. For large data, split it into
independently sealed chunks with distinct nonces (and bind the chunk index
and a final-chunk flag into the AAD), so each chunk is verified before it is
used.

### X25519

```cave
use std::Result
use cinnabar::CinnabarError

fn demo() -> Result<i32, CinnabarError> {
    var a_secret: bytes = seq_new()
    var b_secret: bytes = seq_new()
    cinnabar::random_bytes(32, &mut a_secret)?
    cinnabar::random_bytes(32, &mut b_secret)?
    var a_public: bytes = seq_new()
    var b_public: bytes = seq_new()
    cinnabar::x25519_public(&a_secret, &mut a_public)?
    cinnabar::x25519_public(&b_secret, &mut b_public)?

    var a_shared: bytes = seq_new()
    var b_shared: bytes = seq_new()
    cinnabar::x25519(&a_secret, &b_public, &mut a_shared)?
    cinnabar::x25519(&b_secret, &a_public, &mut b_shared)?
    print(cinnabar::ct_equal(&a_shared, &b_shared))           // true

    var zero: bytes = seq_new()
    for i in 0..32 {
        push(zero, 0 as u8)
    }
    var bad: bytes = seq_new()
    match cinnabar::x25519(&a_secret, &zero, &mut bad) {
        Ok(n) => { print("accepted") }
        Err(e) => { print("low-order peer refused") }           // this one
    }
    cinnabar::zeroize(&mut a_secret)
    cinnabar::zeroize(&mut b_secret)
    return Result::Ok(0)
}

fn main() -> i32 {
    match demo() {
        Ok(n) => { return 0 }
        Err(e) => { return 1 }
    }
}
```

The 32-byte secret is any random bytes; X25519 clamps it. `x25519` refuses
a peer value of small order (`Err(LowOrderPoint)`, the all-zero result RFC
7748 section 6.1 says to check for). Feed the shared secret, together with
both public values, to a key-derivation function (HKDF from the Pyrite
quarry, for instance) rather than using it as a key directly.

### Ed25519

Signing is deterministic (RFC 8032): no random nonce to get wrong.

```cave
use std::Result
use cinnabar::CinnabarError

fn demo() -> Result<i32, CinnabarError> {
    // The seed of RFC 8032's TEST 2. To make a new key: cinnabar::ed25519_generate()
    var seed: bytes = seq_new()
    cinnabar::hex_decode(&std::bytes_from_str("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb"), &mut seed)?
    let sk = cinnabar::ed25519_from_seed(&seed)?
    var public: bytes = seq_new()
    cinnabar::ed25519_public(&sk, &mut public)

    var msg: bytes = seq_new()
    push(msg, 114 as u8)                            // the one byte 0x72
    var sig: bytes = seq_new()
    cinnabar::ed25519_sign(&sk, &msg, &mut sig)
    var line: bytes = seq_new()
    cinnabar::append_hex(&mut line, sig[0:16])
    print(&line)                                    // 92a009a9f0d4cab8720e820b5f642540

    print(cinnabar::ed25519_verify(&public, &msg, &sig))       // true

    msg[0] = 115 as u8
    match cinnabar::ed25519_check(&public, &msg, &sig) {
        Ok(v) => { print("valid") }
        Err(e) => {
            match e {
                BadSignature => { print("bad signature") }
                _ => { print("malformed key or signature") }
            }
        }
    }
    return Result::Ok(0)
}

fn main() -> i32 {
    match demo() {
        Ok(n) => { return 0 }
        Err(e) => { return 1 }
    }
}
```

`ed25519_verify` gives a bare `bool`; `ed25519_check` says why a signature
was refused. The verification rules are described under
[Ed25519 verification rules](#ed25519-verification-rules).

## API

### Types and errors

| Item | Meaning |
|---|---|
| `CinnabarError` | `KeyLength`, `NonceLength`, `InputLength`, `Authentication`, `TooLong`, `BadPublicKey`, `BadSignature`, `LowOrderPoint`, `BadHex`, `Finished`, `Random(errno)` |
| `Key` | 32-byte key for ChaCha20, XChaCha20 and their AEADs |
| `Nonce` | 12-byte nonce for ChaCha20, ChaCha20-Poly1305 and AES-GCM |
| `XNonce` | 24-byte nonce for XChaCha20 and XChaCha20-Poly1305 |
| `AesKey` | expanded AES-128, AES-192 or AES-256 key (about 1 KB; pass by reference) |
| `Poly1305` | Poly1305 streaming state |
| `Sealer` | streaming AEAD encryptor (about 1.3 KB) |
| `SigningKey` | Ed25519 seed with its derived scalar, prefix and public key |

### Keys, nonces, utilities

| Function | Does |
|---|---|
| `key_from(b) -> Result<Key, _>` | `Err(KeyLength)` unless 32 bytes |
| `key_random() -> Result<Key, _>` | from the OS random source |
| `key_bytes(&k, &mut out)` | appends the 32 bytes |
| `nonce_from`, `nonce_random`, `nonce_bytes` | the same for `Nonce` (12 bytes, else `Err(NonceLength)`) |
| `xnonce_from`, `xnonce_random`, `xnonce_bytes` | the same for `XNonce` (24 bytes) |
| `random_bytes(n, &mut out)` | `n` bytes from getrandom |
| `ct_equal(a, b) -> bool` | constant-time comparison (time depends only on the lengths) |
| `zeroize(&mut b)`, `zeroize_key`, `zeroize_aes_key`, `zeroize_signing_key` | overwrite with zeros, best effort |
| `append_hex(&mut out, data)` | lowercase hex |
| `hex_decode(text, &mut out)` | hex to bytes; `Err(BadHex)`; not constant-time |

### ChaCha20 and Poly1305

| Function | Does |
|---|---|
| `chacha20poly1305_seal(&key, &nonce, aad, msg, &mut out)` | RFC 8439 AEAD; appends ciphertext and tag |
| `chacha20poly1305_open(&key, &nonce, aad, sealed, &mut out)` | checks, then appends plaintext; `Err(Authentication)`, `Err(InputLength)` |
| `xchacha20poly1305_seal`, `xchacha20poly1305_open` | the same with an `XNonce` |
| `chacha20_xor(&key, &nonce, counter, data, &mut out)` | raw keystream XOR from 32-bit block `counter`; `Err(TooLong)` if it would wrap |
| `xchacha20_xor(&key, &xnonce, counter, data, &mut out)` | the same for XChaCha20 |
| `hchacha20(&key, input16, &mut out)` | the 32-byte HChaCha20 subkey |
| `poly1305(key32, msg, &mut out)` | one-time MAC; 16-byte tag |
| `poly1305_new(key32)`, `poly1305_update(&mut st, data)`, `poly1305_finish(&st, &mut out)` | streaming Poly1305; `finish` leaves the state unchanged |

### AES

| Function | Does |
|---|---|
| `aes_key(key) -> Result<AesKey, _>` | 16, 24 or 32 bytes, else `Err(KeyLength)` |
| `aes_rounds(&k) -> i32` | 10, 12 or 14 |
| `aes_gcm_seal(&k, &nonce, aad, msg, &mut out)` | SP 800-38D with a 12-byte nonce and 16-byte tag |
| `aes_gcm_open(&k, &nonce, aad, sealed, &mut out)` | checks, then appends plaintext |
| `aes_gcm_seal_iv`, `aes_gcm_open_iv` | the same with an IV of any non-empty length |
| `aes_ctr_xor(&k, iv16, data, &mut out)` | SP 800-38A CTR, 128-bit big-endian counter (as OpenSSL's `aes-*-ctr`) |
| `aes_encrypt_block`, `aes_decrypt_block` | the raw block cipher on one 16-byte block |

### Streaming

| Function | Does |
|---|---|
| `chacha20poly1305_sealer(&key, &nonce, aad) -> Sealer` | |
| `xchacha20poly1305_sealer(&key, &xnonce, aad) -> Sealer` | |
| `aes_gcm_sealer(&k, &nonce, aad) -> Sealer` | |
| `sealer_update(&mut st, chunk, &mut out)` | appends the chunk's ciphertext; `Err(TooLong)`, `Err(Finished)` |
| `sealer_finish(&mut st, &mut out)` | appends the tag and closes the state |

### X25519 and Ed25519

| Function | Does |
|---|---|
| `x25519_public(secret32, &mut out)` | the public value (secret times the base point) |
| `x25519(secret32, public32, &mut out)` | the shared secret; `Err(LowOrderPoint)` for an all-zero result |
| `ed25519_generate() -> Result<SigningKey, _>` | a key from a random seed |
| `ed25519_from_seed(seed32) -> Result<SigningKey, _>` | the RFC 8032 private key is the seed |
| `ed25519_seed(&sk, &mut out)`, `ed25519_public(&sk, &mut out)` | append the 32-byte seed or public key |
| `ed25519_sign(&sk, msg, &mut out)` | appends the 64-byte signature |
| `ed25519_verify(public, msg, sig) -> bool` | |
| `ed25519_check(public, msg, sig) -> Result<bool, _>` | `Ok(true)`, or `Err(InputLength)`, `Err(BadPublicKey)`, `Err(BadSignature)` |

## Ed25519 verification rules

RFC 8032 leaves some choices to the verifier, and implementations differ.
Cinnabar's:

- **`S` must be below the group order L.** A signature whose `S` is not
  reduced is refused (RFC 8032 requires this; it stops anyone making a
  second valid signature by adding L). OpenSSL, Go and libsodium agree.
- **The public key must be a canonical encoding:** its `y` coordinate below
  p = 2^255 - 19, and not the encoding of `x = 0` with the sign bit set.
- **Public keys of small order are refused** (`Err(BadPublicKey)`): the
  eight points whose order divides 8, in any encoding. With such a key, one
  signature can be valid for every message; libsodium refuses them too.
  OpenSSL 3.5 and Go accept them (checked: both verify a forged signature
  under the identity key that Cinnabar refuses).
- **Keys with a small-order component are accepted** (points of mixed
  order, which are not in the prime-order subgroup), as OpenSSL, Go and
  libsodium accept them. Refusing them would cost a scalar multiplication per
  verification.
- **The equation is the cofactorless one,** `[S]B = R + [k]A`, checked by
  encoding the right-hand side and comparing it with the bytes of `R`, so a
  non-canonical `R` never verifies. This is what OpenSSL, Go and libsodium
  do; the cofactored variant (which multiplies by 8) accepts a few more
  signatures, so systems that need consensus between implementations
  should know which one they use.

Signing is pure Ed25519; Ed25519ph and Ed25519ctx are not provided.

## Side channels

The goal is that the time taken, and the memory addresses touched, depend
only on public values (lengths, nonces, public keys and the like), never on
keys, plaintext or secret scalars. Here is what was done, and what was not.

**At the Cave level**, no function branches on secret data or uses it as an
array index:

- ChaCha20, Poly1305 and the AEAD constructions are naturally free of
  secret-dependent branches and lookups.
- AES is bitsliced in the layout of BearSSL's `aes_ct64`: four blocks at a
  time in eight 64-bit words, the S-box computed as a Boyar–Peralta circuit,
  no tables at all. The key schedule uses the same circuit.
- GHASH multiplies with integer multiplications whose carries are masked
  away (BearSSL's `ghash_ctmul64`), not with tables.
- X25519 uses a Montgomery ladder of fixed length with masked conditional
  swaps. Ed25519 signing multiplies the base point by a signed radix-16
  method that reads every table entry and keeps one by masks. Scalar
  reduction mod L is branch-free.
- Tags are compared with `ct_equal`, which reads every byte and tests only
  the final result.
- Ed25519 verification is **not** constant-time (it uses a sliding-window
  double multiplication), which is fine because all its inputs are public.

**Below the Cave level** nothing is guaranteed. Cave compiles to C, and a C
compiler may turn arithmetic into branches. One such case was found and
removed: Cave emits `>>` on a signed integer as a test of its sign, and GCC
compiled some of those tests in Poly1305 and GHASH as conditional jumps on
secret bits. Every right shift of secret data now operates on a value the
compiler can see is not negative. Then the emitted C of a `--release`
build was compiled with GCC 16.2 at `-O2` for x86-64, and every conditional
jump in 75 secret-handling functions was listed (the script is in
`_crosscheck/cinnabar/ct_audit.sh`); each one remaining tests a loop
counter, a length, an array bound, a public flag or the stack protector.
That is one compiler, one version, one architecture and one set of flags.
Other compilers, and future versions of this one, may differ; the check was
done by reading the disassembly, not by timing measurements.

Also outside the code's control:

- **Integer multiplication** is assumed to take constant time. It does on
  current x86-64 and AArch64 desktop and server CPUs, but not on some small
  embedded cores.
- **Bounds and overflow checks** that Cave inserts depend only on lengths.
- **Zeroization is best effort.** `zeroize` and the `zeroize_*` functions
  overwrite the bytes they are given, but Cave values are copied when moved
  and buffers are reallocated as they grow, and the C compiler may remove
  stores it considers dead. Earlier copies of a key may remain in memory.
  Key types are plain copyable values (needed so they can be passed and
  stored freely in Cave) and are not wiped automatically.
- **Power, electromagnetic and fault attacks** are not addressed at all.
- `hex_decode` is not constant-time; do not use it on secrets an attacker
  can time (key files read once at start-up are fine).

## Limits

- **Lengths.** A Cave buffer holds at most 2^31 - 1 bytes, so that is the
  most one call takes or produces. A `Sealer` may be fed more, up to what a
  nonce allows: 2^38 - 64 bytes for ChaCha20-Poly1305 and
  XChaCha20-Poly1305 (`Err(TooLong)` beyond), 2^36 - 32 bytes for AES-GCM.
  Streams were tested only up to tens of megabytes.
- **No streaming decryption** (see above).
- **AES-GCM** produces and accepts only full 16-byte tags. Truncated tags
  are not supported.
- **No AES-CBC, ECB mode, AES-SIV, AES-GCM-SIV, ChaCha20 with a 64-bit
  nonce, Ed25519ph/ctx, X448 or Ed448.** No key derivation: use HKDF from
  Pyrite.
- **No nonce bookkeeping.** Nothing detects a reused nonce; choose
  XChaCha20-Poly1305 with random nonces where you can.
- **Speed.** Bitsliced AES and GHASH in a language without unsigned
  integers or a carry-less multiply are slow beside AES-NI hardware (see
  below); prefer ChaCha20-Poly1305 where you choose the algorithm.

## Throughput

Measured on the development host (one core at about 2.5 GHz, GCC 16 behind
`cave build --release`, other jobs running), timing many repetitions of
each operation with the shell clock. 1 MB is 10^6 bytes. Treat these as a
guide to relative cost; a build without `--release` (what `quarry build`
makes) is 10 to 30 times slower.

| Operation | Speed |
|---|---|
| ChaCha20 (keystream XOR, 1 MiB messages) | 505 MB/s |
| Poly1305 | 1180 MB/s |
| ChaCha20-Poly1305 seal, 1 MiB messages | 346 MB/s |
| ChaCha20-Poly1305 seal, 64-byte messages | 132 MB/s |
| XChaCha20-Poly1305 seal, 1 MiB messages | 359 MB/s |
| AES-256-CTR | 90 MB/s |
| AES-256-GCM seal, 1 MiB messages | 73 MB/s |
| AES-256-GCM seal, 64-byte messages | 26 MB/s |
| X25519 shared secret | 11,300 per second |
| Ed25519 key from seed | 9,900 per second |
| Ed25519 sign, 64-byte message | 9,400 per second |
| Ed25519 verify, 64-byte message | 9,300 per second |
| Ed25519 sign, 1 MiB message (SHA-512 bound) | 116 per second |

The RFC 7748 iterated X25519 test took 94 to 102 seconds for its
1,000,000 iterations. AES-128 runs 10 rounds to AES-256's 14, so it is
somewhat faster than the AES-256 rows (not measured).

## Examples

Both examples are built with Quarry and interoperate with standard tools.

```sh
quarry build --compiler /path/to/cave --manifest examples/seal/quarry.manifest
quarry build --compiler /path/to/cave --manifest examples/sign/quarry.manifest
```

### `seal`: file encryption with XChaCha20-Poly1305

```sh
examples/seal/quarry-out keygen my.key          # 32 random bytes as 64 hex digits
examples/seal/quarry-out seal my.key notes.txt notes.sealed
examples/seal/quarry-out open my.key notes.sealed notes.txt
```

A sealed file is `CNS1`, a random 24-byte nonce, the ciphertext and the
16-byte tag, with the four bytes `CNS1` as associated data. The key file
holds 32 raw bytes or 64 hex digits. `open` writes nothing unless the tag
verifies (exit status 1, "authentication failed"). The format is plain
XChaCha20-Poly1305, so other implementations read it:
`_crosscheck/cinnabar/seal_interop.py` opens and seals the same files with
Python's `cryptography` (its ChaCha20-Poly1305 plus a few lines of
HChaCha20). Files sealed by either side were opened by the other, byte for
byte. Whole files are held in memory, and the key file is created with the
default permissions: restrict it yourself.

### `sign`: Ed25519 with OpenSSL-compatible keys

```sh
examples/sign/quarry-out keygen key.pem pub.pem    # PKCS#8 and SubjectPublicKeyInfo PEM
examples/sign/quarry-out sign key.pem file.bin file.sig
examples/sign/quarry-out verify pub.pem file.bin file.sig
examples/sign/quarry-out public key.pem pub.pem
```

Keys are PEM in OpenSSL's formats for Ed25519, and a signature file holds
the raw 64 bytes. Checked:

```sh
openssl pkeyutl -verify -pubin -inkey pub.pem -rawin -in file.bin -sigfile file.sig
#   Signature Verified Successfully   (a key and signature made by the example)

openssl genpkey -algorithm ed25519 -out okey.pem
openssl pkey -in okey.pem -pubout -out opub.pem
openssl pkeyutl -sign -inkey okey.pem -rawin -in file.bin -out o.sig
examples/sign/quarry-out verify opub.pem file.bin o.sig     # Signature Verified Successfully
examples/sign/quarry-out sign okey.pem file.bin c.sig       # c.sig is identical to o.sig
examples/sign/quarry-out public okey.pem cpub.pem           # cpub.pem is identical to opub.pem
```

Python's `cryptography` also verified the example's signatures, and both
OpenSSL and the example refused a signature after one byte of the file
changed.

## Tests

```sh
cave test tests/cinnabar_test.cave --dep cinnabar=src
```

322 tests. They hold the published vectors:

- RFC 8439: the ChaCha20 block and encryption examples (2.3.2, 2.4.2), the
  Poly1305 example (2.5.2), key generation (2.6.2), the AEAD example (2.8.2),
  and appendix A.1 to A.5;
- draft-irtf-cfrg-xchacha: HChaCha20 (2.2.1) and XChaCha20-Poly1305 (A.3.1);
- FIPS 197: appendix B and C.1 to C.3 (AES-128, AES-192, AES-256);
- NIST SP 800-38A: CTR-AES128, CTR-AES192 and CTR-AES256 (F.5.1, F.5.3,
  F.5.5);
- the GCM specification's test cases 1 to 18 (all three key sizes,
  including the 8-byte and 60-byte IVs);
- RFC 7748: both X25519 vectors, the Diffie-Hellman example of section 6.1,
  and the iterated test for 1 and 1,000 iterations (the 1,000,000-iteration
  result, `7c3911e0…5424`, was checked outside the test file, as above);
- RFC 8032: TEST 1, 2, 3, TEST 1024 and TEST SHA(abc);

and, with expected values computed by the independent references below,
messages of every length around the block boundaries, streaming with every
chunk size, counter edges (wrapping at 2^32, CTR carries across 128 bits),
every way a tag, nonce, key or AAD can be wrong, wrong lengths for every
argument, the small-order and non-canonical points and signatures described
above, signatures with `S + L`, a mixed-order key, and a chain of 1,024
Ed25519 signatures each over the previous one. Add `--release` to run them
faster.

Beyond the test file, a driver built with `--release` was run against Python
`cryptography` 51 (OpenSSL 3.5) and Go 1.27 with `golang.org/x/crypto`
(which has XChaCha20-Poly1305) on random keys, nonces, associated data and
messages of 0 to 5,000 bytes, valid and tampered, through every operation
including the streaming sealers with random chunk sizes: 240,000 operations
and 430,000 comparisons with no difference. The scripts are in
`_crosscheck/cinnabar/` next to the quarries.

Not done: the Wycheproof test vectors and the 1,024-message `sign.input`
file of RFC 8032 were not available offline, so they have not been run.

## Credits

The field arithmetic and base-point method follow the ref10 Ed25519 code
(Bernstein, Duif, Lange, Schwabe, Yang); the bitsliced AES and the GHASH
multiplier follow Thomas Pornin's BearSSL; the S-box circuit is Boyar and
Peralta's; Poly1305 uses Andrew Moon's "donna" layout. The SHA-512 is
adapted from the Pyrite quarry. All were reimplemented here in Cave.

## License

MIT or Apache-2.0, at your option.
