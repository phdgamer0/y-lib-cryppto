# Cryptographic Hash Functions for y-- (Ymm)

Cryptography for y--, on OpenSSL (version 3 or later) and the bundled hash-library:

- **Hashes:** CRC32, MD5, SHA-1, SHA-256, SHA-3 and Keccak in four sizes, and through `Digest` every digest OpenSSL
  has (SHA-384, SHA-512, BLAKE2, ...). HMAC with any of them. `HashFile`, and an incremental `Hasher`.
- **Random:** `RandomBytes`, `RandomHex`, `RandomInt`, `GenerateKey`, from the system's cryptographic source.
- **Key derivation:** `Pbkdf2` and `Scrypt` for passwords, `Hkdf` for key material.
- **Ciphers:** `Encrypt` / `Decrypt` with any OpenSSL cipher: AES-GCM and ChaCha20-Poly1305 (authenticated), AES-CBC, AES-CTR.
- **Key pairs:** `GenerateKeyPair` for RSA, elliptic curves, Ed25519, Ed448, X25519, X448; PEM export and import
  (optionally password-protected); `sign`, `verify`, RSA `encrypt` / `decrypt`, and `derive` for key agreement.
- **Certificates (X.509):** `CreateCertificate` (self-signed, or signed by an issuer; host names and IP addresses;
  certificate authorities), `LoadCertificate`, `VerifyChain` / `ChainError`, and reading every part of a certificate.
- **Encodings:** hex, Base64, text and bytes, and `ConstantTimeEqual`.

Bytes are a list of ints from 0 to 255. Where a function asks for data, a str is taken as its bytes.
Not included: TLS connections (they belong to the Http library, which takes the PEM text made here) and
certificate signing requests.

## Installation

This library is an official external module for the **y--** (**Ymm**) programming language. You can install it effortlessly via **`yenv`**:

```bash
yenv install crypto
```

This will automatically clone the repository, build the shared library (`liby-crypto.so` / `y-crypto.dll`), and register it in `~/.yenv/lib/`.

## Usage

```ymm
import Crypto

define function main(): {
    println(Crypto.SHA256("hello world"))
    println(Crypto.Digest("sha512", "hello world"))
    println(Crypto.Hmac("sha256", "message", "key"))

    ~ a password becomes a key; a message is encrypted and authenticated
    let salt = Crypto.RandomBytes(16)
    let key = Crypto.Scrypt("correct horse", salt, 32768, 8, 1, 32)
    let nonce = Crypto.RandomBytes(12)
    let box = Crypto.Encrypt("aes-256-gcm", key, nonce, "attack at dawn")
    println(Crypto.TextOf(Crypto.Decrypt("aes-256-gcm", key, nonce, box)))

    ~ a key pair signs; anyone with the public key verifies
    let pair = Crypto.GenerateKeyPair("ed25519")
    let sig = pair.sign("document")
    let pub = Crypto.LoadPublicKey(pair.publicPem())
    println(pub.verify("document", sig))

    ~ two sides agree on a secret
    let mine = Crypto.GenerateKeyPair("x25519")
    let theirs = Crypto.GenerateKeyPair("x25519")
    println(mine.derive(theirs) === theirs.derive(mine))
}
```

Rules that keep it safe: never use a nonce twice with one key; prefer the authenticated ciphers; pass the result
of `derive` through `Hkdf` before using it as a cipher key; MD5 and SHA-1 are for checksums of old formats only.
Compare results with `===` (in y-- `==` compares truthiness).

Every function checks its arguments: `Crypto.HmacSHA256("data", 5)` raises
`TypeError: Crypto.HmacSHA256: argument 2 'key' must be str, got int`.

## Building and testing

The library is written on [`y-lib-kit`](../y-lib-kit) (`ymmlib.hpp`). With `y---lang` and `y-lib-kit` next to this
folder: `bash ../y-lib-kit/libtest.sh . ../y---lang` builds it, runs `tests/` on the VM, from `.ymc` and as a
native executable, and rewrites `docs/` from the library's own declarations.

## Documentation

Full documentation, including manual pages and reference texts, are available in the [`docs/`](docs/) directory:
- `crypto.txt`: plain text reference
- `crypto.man`: man page
- `crypto.json`: the same content for tools (language server, strict checker)

You can view the documentation using:
```bash
man -l docs/crypto.man
```

## License

This project is licensed under the same license as the **y--** programming language. See the [LICENSE](LICENSE) file for details.
