# Cryptographic Hash Functions for y-- (Ymm)

Hash functions for y--: CRC32, MD5, SHA-1, SHA-256, SHA-3 and Keccak (224, 256, 384, 512 bits), Double-SHA-256, HMAC (MD5, SHA-1, SHA-256), file hashing, and an incremental `Hasher`. It does not offer ciphers, key derivation or random bytes.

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
    println(Crypto.SHA3("hello world", 512))
    println(Crypto.HmacSHA256("message", "key"))
    println(Crypto.HashFile("sha256", "data.bin"))

    let h = Crypto.Hasher("sha256")
    h.add("hello ")
    h.add("world")
    println(h.hex())
}
```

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
