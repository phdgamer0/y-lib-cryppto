# Crypto for y-- (Ymm)

Cryptography for y--, on OpenSSL (3.0 or later; some algorithms need a newer version and say so when missing).
Objects you create and call methods on, one-shot functions where there is no object. All names are snake_case, every
fixed set of choices is a y-- Enum, and every object frees its OpenSSL resources when it is no longer used: there is
nothing to initialise or release.

| Part | What it offers |
|---|---|
| Hashes | `Crypto.Hash(Crypto.HashAlgorithm.SHA256)` with `update`, `digest`, `hex_digest`, `reset`, `copy`; one-shots `Crypto.sha256(data)` (hex), `Crypto.digest(alg, data)` (bytes), `Crypto.hash_file(alg, path)`. 23 algorithms: MD5, SHA-1, SHA-2 (all six), SHA-3, SHAKE128/256 (chosen output length), BLAKE2b/2s, RIPEMD-160, SM3, Keccak (the pre-SHA-3 padding), CRC-32 |
| MACs | `Crypto.Hmac(alg, key)`, `Crypto.Cmac(cipher, key)`, `Crypto.Kmac(variant, key)`, `Crypto.Poly1305(key)`, all with `update`, `digest`, `hex_digest`, `reset`; one-shots `Crypto.hmac(alg, key, data)`, `Crypto.hex_hmac(...)` |
| Ciphers | `Crypto.Cipher(algorithm, mode, direction, key, iv)` with `update_aad`, `update`, `finish`, `tag`, `set_tag`; one-shots `Crypto.encrypt(...)` / `Crypto.decrypt(...)`. AES, ARIA, Camellia, SM4, 3DES, ChaCha20, ChaCha20-Poly1305 in the modes ECB, CBC, CFB, CFB8, OFB, CTR, GCM, CCM, OCB, XTS |
| Key derivation | `pbkdf2`, `scrypt`, `argon2` (D, I, ID), `hkdf` (extract, expand or both), `x963kdf`, `sskdf` |
| Random | `random_bytes`, `random_hex`, `random_int`, `generate_key` |
| Key pairs | `Crypto.Key.generate(Crypto.KeyType.ED25519)`, `Key.from_private_pem`, `from_public_pem`, `from_private_der`, `from_public_der`, `from_raw_private`, `from_raw_public`; methods `sign`, `verify`, `encrypt`, `decrypt`, `derive`, `encapsulate`, `decapsulate`, `public_key`, `private_pem(password)`, `public_pem`, `private_der`, `public_der`, `raw_public`, `raw_private`, `type`, `bits`, `curve`, `matches`. RSA (PKCS1, PSS, OAEP), EC (P-256, P-384, P-521, secp256k1, Brainpool), Ed25519, Ed448, X25519, X448, ML-DSA and ML-KEM (OpenSSL 3.5 or later) |
| Certificates | `Crypto.Certificate.create(...)` (self-signed or issued, alternative names, authorities), `from_request`, `from_pem`, `from_der`; methods `pem`, `der`, `subject`, `issuer`, `serial`, `not_before`, `not_after`, `valid_now`, `is_ca`, `alt_names`, `fingerprint`, `signature_algorithm`, `public_key`, `signed_by`, `matches_host`, `verify_chain`, `chain_error`. `Crypto.CertificateRequest` (CSR): `create`, `from_pem`, `pem`, `der`, `subject`, `alt_names`, `public_key`, `verify` |
| Encodings | `to_hex`, `from_hex`, `to_base64`, `from_base64` (also the URL-safe form), `bytes_of`, `text_of`, `constant_time_equal`, `version` |

Bytes are a list of ints from 0 to 255. Where data is asked, a str is taken as its bytes. The algorithm families are
enums: `Crypto.HashAlgorithm`, `CipherAlgorithm`, `CipherMode`, `CipherDirection`, `CipherPadding`, `KeyType`,
`EcCurve`, `RsaPadding`, `Argon2Variant`, `HkdfMode`, `KmacVariant` (`Crypto.HashAlgorithm.names()` lists the members).

Not included: TLS connections (the Http library takes the PEM text made here), PKCS#12 and CMS containers,
certificate revocation lists, SLH-DSA, the other OpenSSL key derivation functions (TLS PRF, KBKDF, SSH and SRTP
KDFs, which exist for protocol stacks), SipHash and GMAC, and the legacy algorithms (MD4, MDC-2, DES, RC4, Blowfish).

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
    let A = Crypto.HashAlgorithm
    println(Crypto.sha256("hello world"))
    println(Crypto.hex_digest(A.SHA512, "hello world"))
    println(Crypto.hex_hmac(A.SHA256, "key", "message"))

    ~ a hash fed piece by piece
    let h = Crypto.Hash(A.SHA3_256)
    h.update("hello ").update("world")
    println(h.hex_digest())

    ~ a password becomes a key; a message is encrypted and authenticated
    let C = Crypto.CipherAlgorithm
    let salt = Crypto.random_bytes(16)
    let key = Crypto.argon2("correct horse", salt, 32)
    let nonce = Crypto.random_bytes(12)
    let box = Crypto.encrypt(C.AES, Crypto.CipherMode.GCM, key, nonce, "attack at dawn")
    println(Crypto.text_of(Crypto.decrypt(C.AES, Crypto.CipherMode.GCM, key, nonce, box)))

    ~ a key pair signs; anyone with the public key verifies
    let pair = Crypto.Key.generate(Crypto.KeyType.ED25519)
    let sig = pair.sign("document")
    let pub = Crypto.Key.from_public_pem(pair.public_pem())
    println(pub.verify("document", sig))

    ~ two sides agree on a secret
    let mine = Crypto.Key.generate(Crypto.KeyType.X25519)
    let theirs = Crypto.Key.generate(Crypto.KeyType.X25519)
    println(mine.derive(theirs) === theirs.derive(mine))

    ~ a small certificate authority
    let ca_key = Crypto.Key.generate(Crypto.KeyType.EC)
    let ca = Crypto.Certificate.create({"CN": "My Root"}, ca_key, ca_key, 3650, None, None, true)
    let server_key = Crypto.Key.generate(Crypto.KeyType.EC)
    let cert = Crypto.Certificate.create({"CN": "localhost"}, server_key, ca_key, 30, ca, ["localhost", "127.0.0.1"])
    ~ or with names, skipping the optional parameters in between: Crypto.Certificate.create({"CN": "root"}, key, key, 30, %is_ca = true)
    println(cert.verify_chain([ca]), cert.matches_host("localhost"))
}
```

Rules that keep it safe: never use a nonce twice with one key; prefer the authenticated modes (GCM, OCB, CCM,
ChaCha20-Poly1305); pass the result of `derive` through `hkdf` before using it as a cipher key; MD5, SHA-1 and CRC-32
are for checksums of old formats only. Compare results with `===` (in y-- `==` compares truthiness).

Every function checks its arguments: `Crypto.hmac(Crypto.HashAlgorithm.SHA256, "key", 5)` raises
`TypeError: Crypto.hmac: argument 3 'data' must be str | list[int], got int`, and a wrong key length, a bad nonce, a
tag that does not match or a closed object raises ValueError.

Changed from the first version: the flat PascalCase functions are gone (`SHA256(x)` is `sha256(x)`, `Hmac("sha256", d, k)` is
`hex_hmac(HashAlgorithm.SHA256, k, d)` with the key first, `Encrypt("aes-256-gcm", ...)` is `encrypt(CipherAlgorithm.AES,
CipherMode.GCM, ...)`, `GenerateKeyPair("ed25519")` is `Key.generate(KeyType.ED25519)`, `CreateCertificate` is
`Certificate.create`). Hashing a list, dict or number is no longer done: pass a str or bytes.

## Building and testing

The library is written on [`y-lib-kit`](../y-lib-kit) (`ymmlib.hpp`). With `y---lang` and `y-lib-kit` next to this
folder: `bash ../y-lib-kit/libtest.sh . ../y---lang` builds it, runs `tests/` on the VM, from `.ymc` and as a
native executable, and rewrites `docs/` from the library's own declarations.

On Windows (Visual Studio) OpenSSL is linked into the DLL (`libcrypto_static.lib` of the OpenSSL 3 developer package), so no OpenSSL DLL is needed at run time.

## Documentation

Full documentation, including manual pages and reference texts, are available in the [`docs/`](docs/) directory:
- `crypto.txt`: plain text reference
- `crypto.man`: man page
- `crypto.json`: the same content for tools (language server, strict checker)

You can view the documentation using:
```bash
man -l docs/crypto.man
```

## Code of other projects

The library contains code of these projects.

- OpenSSL 3, from the OpenSSL that is installed on the build machine. On Windows its static libraries are linked into the DLL. On Linux and macOS the library links the OpenSSL of the system and contains none. OpenSSL 3 is under the Apache License 2.0: [LICENSE.txt](https://github.com/openssl/openssl/blob/openssl-3.5.0/LICENSE.txt).
- The hash functions Keccak (SHA-3) and CRC32 by Stephan Brumme, copied into `hash-library/` and built on every system. zlib licence: [hash-library/LICENSE](hash-library/LICENSE).

## License

This project is licensed under the same license as the **y--** programming language. See the [LICENSE](LICENSE) file for details.
