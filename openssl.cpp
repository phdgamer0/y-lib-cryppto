// The OpenSSL part of Crypto: any digest, HMAC, random bytes, encodings, key derivation, ciphers, key pairs.
// Only the EVP interface is used (OpenSSL 3 and later).
#include "ymmlib.hpp"
#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/kdf.h>
#include <openssl/pem.h>
#include <openssl/rand.h>
#include <openssl/rsa.h>
#include <algorithm>
#include <cstring>
#include "hasher.hpp"
using namespace ymmlib;

static const char *DATA = "str | list[int]";

[[noreturn]] static void fail(Args &a, const std::string &fn, const std::string &what) {
	char buf[256] = "";
	if (unsigned long e = ERR_get_error())
		ERR_error_string_n(e, buf, sizeof buf);
	ERR_clear_error();
	throw ValueError(fn + ": " + what + (buf[0] ? std::string(" (") + buf + ")" : ""), a.line, a.col);
}
// text or bytes: a str is taken as its bytes
static std::string dataArg(Args &a, size_t i, const std::string &fn) {
	return a.v(i).type == ValueType::STRING ? a.s(i) : bytesOf(a.v(i), fn, a.line, a.col);
}
static const unsigned char *u(const std::string &s) { return reinterpret_cast<const unsigned char *>(s.data()); }
static std::string hexOf(const std::string &b) {
	std::string o;
	for (unsigned char ch : b) {
		o += "0123456789abcdef"[ch >> 4];
		o += "0123456789abcdef"[ch & 15];
	}
	return o;
}
static const EVP_MD *mdArg(Args &a, size_t i, const std::string &fn, const char *def = "sha256") {
	std::string name = a.has(i) ? a.s(i) : def;
	const EVP_MD *md = EVP_get_digestbyname(name.c_str());
	if (!md) { // a provider name such as "sha2-512": fetched once and kept for the life of the library
		static std::unordered_map<std::string, EVP_MD *> fetched;
		auto it = fetched.find(name);
		md = it != fetched.end() ? it->second : (fetched[name] = EVP_MD_fetch(nullptr, name.c_str(), nullptr));
		ERR_clear_error();
	}
	if (!md)
		throw ValueError(fn + ": unknown digest '" + name + "'; Crypto.Digests() lists the names", a.line, a.col);
	return md;
}
static long long lenArg(Args &a, size_t i, const std::string &fn, const char *what, long long lo, long long hi) {
	long long n = a.i(i);
	if (n < lo || n > hi)
		throw ValueError(fn + ": " + what + " must be from " + std::to_string(lo) + " to " + std::to_string(hi) + ", got " + std::to_string(n), a.line, a.col);
	return n;
}
static std::string digestOf(Args &a, const EVP_MD *md, const std::string &data, const std::string &fn) {
	unsigned char out[EVP_MAX_MD_SIZE];
	unsigned int n = 0;
	if (!EVP_Digest(data.data(), data.size(), out, &n, md, nullptr))
		fail(a, fn, "digest failed");
	return std::string(reinterpret_cast<char *>(out), n);
}

Hasher *opensslHasher(const std::string &name) {
	const EVP_MD *md = EVP_get_digestbyname(name.c_str());
	if (!md)
		return nullptr;
	std::shared_ptr<EVP_MD_CTX> ctx(EVP_MD_CTX_new(), EVP_MD_CTX_free);
	EVP_DigestInit_ex(ctx.get(), md, nullptr);
	return new Hasher{
		[ctx](const std::string &s) { EVP_DigestUpdate(ctx.get(), s.data(), s.size()); },
		[ctx]() { // on a copy, so more data can follow
			std::shared_ptr<EVP_MD_CTX> c(EVP_MD_CTX_new(), EVP_MD_CTX_free);
			unsigned char out[EVP_MAX_MD_SIZE];
			unsigned int n = 0;
			EVP_MD_CTX_copy_ex(c.get(), ctx.get());
			EVP_DigestFinal_ex(c.get(), out, &n);
			return hexOf(std::string(reinterpret_cast<char *>(out), n));
		},
		[ctx, md]() { EVP_DigestInit_ex(ctx.get(), md, nullptr); }};
}

struct Key {
	EVP_PKEY *pkey;
	bool priv;
};
static std::string pemOf(Args &a, const std::string &fn, const std::function<int(BIO *)> &write) {
	BIO *bio = BIO_new(BIO_s_mem());
	if (!write(bio)) {
		BIO_free(bio);
		fail(a, fn, "cannot write the key");
	}
	char *p = nullptr;
	long n = BIO_get_mem_data(bio, &p);
	std::string out(p, (size_t)n);
	BIO_free(bio);
	return out;
}
// the digest for a signature: none for Ed25519 / Ed448 (they hash inside), else the named one
static const EVP_MD *signMd(Args &a, size_t i, Key *k, const std::string &fn) {
	if (EVP_PKEY_is_a(k->pkey, "ED25519") || EVP_PKEY_is_a(k->pkey, "ED448"))
		return nullptr;
	return mdArg(a, i, fn);
}

struct Cipher { // an EVP cipher context freed on every path
	EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
	~Cipher() { EVP_CIPHER_CTX_free(ctx); }
};
static Value crypt(Args &a, bool enc) {
	const std::string fn = enc ? "Crypto.Encrypt" : "Crypto.Decrypt";
	const EVP_CIPHER *c = EVP_get_cipherbyname(a.s(0).c_str());
	if (!c)
		throw ValueError(fn + ": unknown cipher '" + a.s(0) + "'; Crypto.Ciphers() lists the names", a.line, a.col);
	std::string key = dataArg(a, 1, fn), iv = dataArg(a, 2, fn), in = dataArg(a, 3, fn), aad = a.has(4) ? dataArg(a, 4, fn) : "";
	bool aead = EVP_CIPHER_get_flags(c) & EVP_CIPH_FLAG_AEAD_CIPHER;
	const size_t TAG = 16;
	if ((int)key.size() != EVP_CIPHER_get_key_length(c))
		throw ValueError(fn + ": " + a.s(0) + " needs a key of " + std::to_string(EVP_CIPHER_get_key_length(c)) + " bytes, got " + std::to_string(key.size()), a.line, a.col);
	if (!aead && (int)iv.size() != EVP_CIPHER_get_iv_length(c))
		throw ValueError(fn + ": " + a.s(0) + " needs an iv of " + std::to_string(EVP_CIPHER_get_iv_length(c)) + " bytes, got " + std::to_string(iv.size()), a.line, a.col);
	if (aead && iv.empty())
		throw ValueError(fn + ": " + a.s(0) + " needs a nonce (12 bytes is the usual size)", a.line, a.col);
	if (!aead && !aad.empty())
		throw ValueError(fn + ": " + a.s(0) + " is not an authenticated cipher, it takes no extra data", a.line, a.col);
	if (aead && !enc && in.size() < TAG)
		throw ValueError(fn + ": the input is shorter than the 16-byte tag", a.line, a.col);
	std::string tag;
	if (aead && !enc) {
		tag = in.substr(in.size() - TAG);
		in.resize(in.size() - TAG);
	}
	Cipher x;
	int n = 0, m = 0;
	std::string out(in.size() + EVP_MAX_BLOCK_LENGTH, '\0');
	auto *o = reinterpret_cast<unsigned char *>(&out[0]);
	if (!EVP_CipherInit_ex(x.ctx, c, nullptr, nullptr, nullptr, enc) ||
		 (aead && !EVP_CIPHER_CTX_ctrl(x.ctx, EVP_CTRL_AEAD_SET_IVLEN, (int)iv.size(), nullptr)) ||
		 !EVP_CipherInit_ex(x.ctx, nullptr, nullptr, u(key), u(iv), enc))
		fail(a, fn, "cannot start the cipher");
	if (aead && !enc && !EVP_CIPHER_CTX_ctrl(x.ctx, EVP_CTRL_AEAD_SET_TAG, (int)TAG, &tag[0]))
		fail(a, fn, "cannot set the tag");
	if (!aad.empty() && !EVP_CipherUpdate(x.ctx, nullptr, &n, u(aad), (int)aad.size()))
		fail(a, fn, "cannot add the extra data");
	if (!EVP_CipherUpdate(x.ctx, o, &n, u(in), (int)in.size()))
		fail(a, fn, "cipher failed");
	if (!EVP_CipherFinal_ex(x.ctx, o + n, &m)) {
		ERR_clear_error();
		throw ValueError(fn + (aead ? ": the data, the extra data, the nonce or the key is wrong (the tag does not match)" : ": wrong key, iv or padding"), a.line, a.col);
	}
	out.resize((size_t)(n + m));
	if (aead && enc) {
		std::string t(TAG, '\0');
		if (!EVP_CIPHER_CTX_ctrl(x.ctx, EVP_CTRL_AEAD_GET_TAG, (int)TAG, &t[0]))
			fail(a, fn, "cannot read the tag");
		out += t;
	}
	return bytesValue(out);
}

// every name of an algorithm, lower case; the numeric object identifiers are left out
static void collect(const char *name, void *arg) {
	std::string s = name ? name : "";
	if (s.empty() || isdigit((unsigned char)s[0]))
		return;
	for (char &ch : s)
		ch = (char)tolower((unsigned char)ch);
	static_cast<std::vector<Value> *>(arg)->push_back(Value::String(s));
}
static Value sortedNames(std::vector<Value> names) {
	std::sort(names.begin(), names.end(), [](const Value &x, const Value &y) { return x.asString() < y.asString(); });
	names.erase(std::unique(names.begin(), names.end(), [](const Value &x, const Value &y) { return x.asString() == y.asString(); }), names.end());
	return Value::List(names);
}

void registerOpenssl(Module &m) {
	m.fn("Digests", {}, "list[str]", "Names of every digest OpenSSL offers here, for Digest, Hmac, Hasher and the key functions.", [](Args &) {
		std::vector<Value> names;
		EVP_MD_do_all_provided(nullptr, [](EVP_MD *md, void *arg) { EVP_MD_names_do_all(md, collect, arg); }, &names);
		return sortedNames(names);
	});
	m.fn("Ciphers", {}, "list[str]", "Names of every cipher OpenSSL offers here, for Encrypt and Decrypt.", [](Args &) {
		std::vector<Value> names;
		EVP_CIPHER_do_all_provided(nullptr, [](EVP_CIPHER *c, void *arg) { EVP_CIPHER_names_do_all(c, collect, arg); }, &names);
		return sortedNames(names);
	});
	m.fn("Digest", {{"algorithm", "str"}, {"data", DATA}}, "str", "Hex digest with any OpenSSL digest: \"sha512\", \"sha384\", \"sha512-256\", \"blake2b512\", \"sha3-256\", ...", [](Args &a) {
		return Value::String(hexOf(digestOf(a, mdArg(a, 0, "Crypto.Digest"), dataArg(a, 1, "Crypto.Digest"), "Crypto.Digest")));
	});
	m.fn("DigestBytes", {{"algorithm", "str"}, {"data", DATA}}, "list[int]", "The digest as bytes.", [](Args &a) {
		return bytesValue(digestOf(a, mdArg(a, 0, "Crypto.DigestBytes"), dataArg(a, 1, "Crypto.DigestBytes"), "Crypto.DigestBytes"));
	});
	m.fn("Hmac", {{"algorithm", "str"}, {"data", DATA}, {"key", DATA}}, "str", "Hex HMAC of data with key, using any OpenSSL digest.", [](Args &a) {
		std::string d = dataArg(a, 1, "Crypto.Hmac"), k = dataArg(a, 2, "Crypto.Hmac");
		unsigned char out[EVP_MAX_MD_SIZE];
		unsigned int n = 0;
		if (!HMAC(mdArg(a, 0, "Crypto.Hmac"), k.data(), (int)k.size(), u(d), d.size(), out, &n))
			fail(a, "Crypto.Hmac", "HMAC failed");
		return Value::String(hexOf(std::string(reinterpret_cast<char *>(out), n)));
	});

	m.fn("RandomBytes", {{"n", "int"}}, "list[int]", "n bytes from the system's cryptographic random source. Use it for keys, salts and nonces.", [](Args &a) {
		std::string b((size_t)lenArg(a, 0, "Crypto.RandomBytes", "n", 0, 1 << 24), '\0');
		if (!b.empty() && RAND_bytes(reinterpret_cast<unsigned char *>(&b[0]), (int)b.size()) != 1)
			fail(a, "Crypto.RandomBytes", "no random data");
		return bytesValue(b);
	});
	m.fn("RandomHex", {{"n", "int"}}, "str", "n random bytes as 2n hex digits, for tokens and ids.", [](Args &a) {
		std::string b((size_t)lenArg(a, 0, "Crypto.RandomHex", "n", 0, 1 << 24), '\0');
		if (!b.empty() && RAND_bytes(reinterpret_cast<unsigned char *>(&b[0]), (int)b.size()) != 1)
			fail(a, "Crypto.RandomHex", "no random data");
		return Value::String(hexOf(b));
	});
	m.fn("RandomInt", {{"low", "int"}, {"high", "int"}}, "int", "A random int from low to high, both included, every value equally likely.", [](Args &a) {
		if (a.i(0) > a.i(1))
			throw ValueError("Crypto.RandomInt: low is greater than high", a.line, a.col);
		unsigned long long span = (unsigned long long)a.i(1) - (unsigned long long)a.i(0) + 1, r = 0; // 0 means the whole 64-bit range
		unsigned long long limit = span ? ~0ULL - (~0ULL % span + 1) % span : ~0ULL;
		do { // reject the top sliver so no value is favoured
			if (RAND_bytes(reinterpret_cast<unsigned char *>(&r), sizeof r) != 1)
				fail(a, "Crypto.RandomInt", "no random data");
		} while (r > limit);
		return Value::Int((long long)((unsigned long long)a.i(0) + (span ? r % span : r)));
	});
	m.fn("GenerateKey", {{"bytes?", "int"}}, "list[int]", "A random secret key (default 32 bytes, for a 256-bit cipher).", [](Args &a) {
		std::string b((size_t)(a.has(0) ? lenArg(a, 0, "Crypto.GenerateKey", "bytes", 1, 1024) : 32), '\0');
		if (RAND_bytes(reinterpret_cast<unsigned char *>(&b[0]), (int)b.size()) != 1)
			fail(a, "Crypto.GenerateKey", "no random data");
		return bytesValue(b);
	});

	m.fn("BytesOf", {{"text", "str"}}, "list[int]", "The bytes of a string (UTF-8).", [](Args &a) { return bytesValue(a.s(0)); });
	m.fn("TextOf", {{"bytes", "list[int]"}}, "str", "The string made of the bytes.", [](Args &a) { return Value::String(bytesOf(a.v(0), "Crypto.TextOf", a.line, a.col)); });
	m.fn("ToHex", {{"data", DATA}}, "str", "Lower-case hex text of bytes.", [](Args &a) { return Value::String(hexOf(dataArg(a, 0, "Crypto.ToHex"))); });
	m.fn("FromHex", {{"hex", "str"}}, "list[int]", "The bytes of hex text.", [](Args &a) {
		std::string h = a.s(0), out;
		auto val = [](char ch) { return ch >= '0' && ch <= '9' ? ch - '0' : ch >= 'a' && ch <= 'f' ? ch - 'a' + 10 : ch >= 'A' && ch <= 'F' ? ch - 'A' + 10 : -1; };
		if (h.size() % 2)
			throw ValueError("Crypto.FromHex: hex text needs an even number of digits", a.line, a.col);
		for (size_t i = 0; i < h.size(); i += 2) {
			if (val(h[i]) < 0 || val(h[i + 1]) < 0)
				throw ValueError("Crypto.FromHex: not a hex digit at position " + std::to_string(val(h[i]) < 0 ? i : i + 1), a.line, a.col);
			out += (char)(val(h[i]) * 16 + val(h[i + 1]));
		}
		return bytesValue(out);
	});
	m.fn("ToBase64", {{"data", DATA}}, "str", "Base64 text of bytes.", [](Args &a) {
		std::string d = dataArg(a, 0, "Crypto.ToBase64"), out(4 * ((d.size() + 2) / 3) + 1, '\0');
		out.resize((size_t)EVP_EncodeBlock(reinterpret_cast<unsigned char *>(&out[0]), u(d), (int)d.size()));
		return Value::String(out);
	});
	m.fn("FromBase64", {{"text", "str"}}, "list[int]", "The bytes of Base64 text.", [](Args &a) {
		std::string t = a.s(0), out(t.size() + 3, '\0');
		if (t.size() % 4)
			throw ValueError("Crypto.FromBase64: Base64 text has a length that is a multiple of 4", a.line, a.col);
		int n = EVP_DecodeBlock(reinterpret_cast<unsigned char *>(&out[0]), u(t), (int)t.size());
		if (n < 0)
			throw ValueError("Crypto.FromBase64: not Base64 text", a.line, a.col);
		size_t pad = t.size() >= 2 && t[t.size() - 2] == '=' ? 2 : !t.empty() && t.back() == '=' ? 1 : 0;
		out.resize((size_t)n - pad);
		return bytesValue(out);
	});
	m.fn("ConstantTimeEqual", {{"a", DATA}, {"b", DATA}}, "bool", "Compare two secrets (a tag, a token) in time that does not depend on where they differ.", [](Args &a) {
		std::string x = dataArg(a, 0, "Crypto.ConstantTimeEqual"), y = dataArg(a, 1, "Crypto.ConstantTimeEqual");
		return Value::Bool(x.size() == y.size() && CRYPTO_memcmp(x.data(), y.data(), x.size()) == 0);
	});

	m.fn("Pbkdf2", {{"password", DATA}, {"salt", DATA}, {"iterations", "int"}, {"length", "int"}, {"digest?", "str"}}, "list[int]", "Derive a key from a password with PBKDF2-HMAC (digest default sha256). Use a random salt and a high iteration count.", [](Args &a) {
		std::string p = dataArg(a, 0, "Crypto.Pbkdf2"), s = dataArg(a, 1, "Crypto.Pbkdf2"), out((size_t)lenArg(a, 3, "Crypto.Pbkdf2", "length", 1, 1 << 20), '\0');
		if (!PKCS5_PBKDF2_HMAC(p.data(), (int)p.size(), u(s), (int)s.size(), (int)lenArg(a, 2, "Crypto.Pbkdf2", "iterations", 1, 1 << 30), mdArg(a, 4, "Crypto.Pbkdf2"), (int)out.size(), reinterpret_cast<unsigned char *>(&out[0])))
			fail(a, "Crypto.Pbkdf2", "derivation failed");
		return bytesValue(out);
	});
	m.fn("Scrypt", {{"password", DATA}, {"salt", DATA}, {"n", "int"}, {"r", "int"}, {"p", "int"}, {"length", "int"}}, "list[int]", "Derive a key from a password with scrypt (memory-hard). n is a power of two, for example 32768 with r 8 and p 1.", [](Args &a) {
		std::string p = dataArg(a, 0, "Crypto.Scrypt"), s = dataArg(a, 1, "Crypto.Scrypt"), out((size_t)lenArg(a, 5, "Crypto.Scrypt", "length", 1, 1 << 20), '\0');
		if (!EVP_PBE_scrypt(p.data(), p.size(), u(s), s.size(), (uint64_t)lenArg(a, 2, "Crypto.Scrypt", "n", 2, 1LL << 30), (uint64_t)lenArg(a, 3, "Crypto.Scrypt", "r", 1, 1 << 16), (uint64_t)lenArg(a, 4, "Crypto.Scrypt", "p", 1, 1 << 16), 0, reinterpret_cast<unsigned char *>(&out[0]), out.size()))
			fail(a, "Crypto.Scrypt", "derivation failed (n must be a power of two; large n needs much memory)");
		return bytesValue(out);
	});
	m.fn("Hkdf", {{"key", DATA}, {"salt", DATA}, {"info", DATA}, {"length", "int"}, {"digest?", "str"}}, "list[int]", "Derive a key from key material that is already random (for example the result of derive) with HKDF. Not for passwords.", [](Args &a) {
		std::string k = dataArg(a, 0, "Crypto.Hkdf"), s = dataArg(a, 1, "Crypto.Hkdf"), info = dataArg(a, 2, "Crypto.Hkdf"), out((size_t)lenArg(a, 3, "Crypto.Hkdf", "length", 1, 1 << 16), '\0');
		const EVP_MD *md = mdArg(a, 4, "Crypto.Hkdf");
		EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_HKDF, nullptr);
		size_t n = out.size();
		bool ok = ctx && EVP_PKEY_derive_init(ctx) > 0 && EVP_PKEY_CTX_set_hkdf_md(ctx, md) > 0 && EVP_PKEY_CTX_set1_hkdf_salt(ctx, u(s), (int)s.size()) > 0 &&
			EVP_PKEY_CTX_set1_hkdf_key(ctx, u(k), (int)k.size()) > 0 && EVP_PKEY_CTX_add1_hkdf_info(ctx, u(info), (int)info.size()) > 0 &&
			EVP_PKEY_derive(ctx, reinterpret_cast<unsigned char *>(&out[0]), &n) > 0;
		EVP_PKEY_CTX_free(ctx);
		if (!ok)
			fail(a, "Crypto.Hkdf", "derivation failed (the length may be too large for the digest)");
		return bytesValue(out);
	});

	const char *cipherDoc = " cipher is an OpenSSL name such as \"aes-256-gcm\", \"chacha20-poly1305\" (authenticated: prefer these), \"aes-256-cbc\" or \"aes-256-ctr\". Never use a nonce twice with one key.";
	m.fn("Encrypt", {{"cipher", "str"}, {"key", DATA}, {"iv", DATA}, {"data", DATA}, {"extra?", DATA}}, "list[int]", std::string("Encrypt data. With an authenticated cipher the 16-byte tag is appended to the result, and extra is data that is authenticated but not encrypted.") + cipherDoc, [](Args &a) { return crypt(a, true); });
	m.fn("Decrypt", {{"cipher", "str"}, {"key", DATA}, {"iv", DATA}, {"data", DATA}, {"extra?", DATA}}, "list[int]", std::string("Decrypt the result of Encrypt. With an authenticated cipher a wrong key, nonce, extra data or a changed message raises ValueError.") + cipherDoc, [](Args &a) { return crypt(a, false); });

	Class &K = m.cls("Key", "A public key, or a key pair (public and private). Made by GenerateKeyPair, LoadPrivateKey or LoadPublicKey.");
	K.resource([](void *p) {
		EVP_PKEY_free(static_cast<Key *>(p)->pkey);
		delete static_cast<Key *>(p);
	});
	Class *kp = &K;
	m.fn("GenerateKeyPair", {{"type", "str"}, {"option?", "int | str"}}, "Key", "A new key pair. type is \"rsa\" (option: bits, default 3072), \"ec\" (option: curve, default \"P-256\"; also \"P-384\", \"P-521\", \"secp256k1\"), \"ed25519\" or \"ed448\" (signatures), \"x25519\" or \"x448\" (key agreement).", [kp](Args &a) {
		std::string t = a.s(0);
		EVP_PKEY *k = nullptr;
		if (t == "rsa") {
			if (a.has(1) && a.v(1).type != ValueType::INT)
				throw TypeError("Crypto.GenerateKeyPair: for \"rsa\" the option is the number of bits", a.line, a.col);
			k = EVP_PKEY_Q_keygen(nullptr, nullptr, "RSA", (size_t)(a.has(1) ? lenArg(a, 1, "Crypto.GenerateKeyPair", "bits", 2048, 16384) : 3072));
		} else if (t == "ec") {
			if (a.has(1) && a.v(1).type != ValueType::STRING)
				throw TypeError("Crypto.GenerateKeyPair: for \"ec\" the option is the curve name", a.line, a.col);
			k = EVP_PKEY_Q_keygen(nullptr, nullptr, "EC", a.has(1) ? a.s(1).c_str() : "P-256");
		} else if (t == "ed25519" || t == "ed448" || t == "x25519" || t == "x448") {
			for (char &ch : t)
				ch = (char)toupper((unsigned char)ch);
			k = EVP_PKEY_Q_keygen(nullptr, nullptr, t.c_str());
		} else
			throw ValueError("Crypto.GenerateKeyPair: unknown type '" + t + "', use \"rsa\", \"ec\", \"ed25519\", \"ed448\", \"x25519\" or \"x448\"", a.line, a.col);
		if (!k)
			fail(a, "Crypto.GenerateKeyPair", "cannot generate the key");
		return kp->make(new Key{k, true});
	});
	m.fn("LoadPrivateKey", {{"pem", "str"}, {"password?", "str"}}, "Key", "A key pair from PEM text (as written by privatePem). password is needed when the PEM is encrypted.", [kp](Args &a) {
		std::string pem = a.s(0), pw = a.has(1) ? a.s(1) : "";
		BIO *bio = BIO_new_mem_buf(pem.data(), (int)pem.size());
		// an empty-password callback: without it OpenSSL would ask on the terminal
		EVP_PKEY *k = PEM_read_bio_PrivateKey(bio, nullptr, [](char *buf, int size, int, void *arg) {
			auto *p = static_cast<std::string *>(arg);
			int n = (int)p->size() < size ? (int)p->size() : size;
			memcpy(buf, p->data(), (size_t)n);
			return n;
		}, &pw);
		BIO_free(bio);
		if (!k)
			fail(a, "Crypto.LoadPrivateKey", "not a private key in PEM form, or the password is wrong");
		return kp->make(new Key{k, true});
	});
	m.fn("LoadPublicKey", {{"pem", "str"}}, "Key", "A public key from PEM text (as written by publicPem).", [kp](Args &a) {
		std::string pem = a.s(0);
		BIO *bio = BIO_new_mem_buf(pem.data(), (int)pem.size());
		EVP_PKEY *k = PEM_read_bio_PUBKEY(bio, nullptr, nullptr, nullptr);
		BIO_free(bio);
		if (!k)
			fail(a, "Crypto.LoadPublicKey", "not a public key in PEM form");
		return kp->make(new Key{k, false});
	});
	auto needPrivate = [](Args &a, Key *k, const char *fn) {
		if (!k->priv)
			throw ValueError(std::string("Crypto.Key.") + fn + ": this is a public key; the private key is needed", a.line, a.col);
	};
	K.method("type", {}, "str", "\"rsa\", \"ec\", \"ed25519\", \"ed448\", \"x25519\" or \"x448\".", [](Args &a) {
		std::string t = EVP_PKEY_get0_type_name(a.handle<Key>()->pkey) ? EVP_PKEY_get0_type_name(a.handle<Key>()->pkey) : "";
		for (char &ch : t)
			ch = (char)tolower((unsigned char)ch);
		return Value::String(t);
	});
	K.method("bits", {}, "int", "Key size in bits.", [](Args &a) { return Value::Int(EVP_PKEY_get_bits(a.handle<Key>()->pkey)); });
	K.method("isPrivate", {}, "bool", "True when the private part is present.", [](Args &a) { return Value::Bool(a.handle<Key>()->priv); });
	K.method("publicPem", {}, "str", "The public key as PEM text. Safe to give away.", [](Args &a) {
		Key *k = a.handle<Key>();
		return Value::String(pemOf(a, "Crypto.Key.publicPem", [k](BIO *b) { return PEM_write_bio_PUBKEY(b, k->pkey); }));
	});
	K.method("privatePem", {{"password?", "str"}}, "str", "The key pair as PEM text (PKCS#8). With a password the text is encrypted with AES-256. Keep it secret.", [needPrivate](Args &a) {
		Key *k = a.handle<Key>();
		needPrivate(a, k, "privatePem");
		std::string pw = a.has(0) ? a.s(0) : "";
		return Value::String(pemOf(a, "Crypto.Key.privatePem", [&](BIO *b) {
			return pw.empty() ? PEM_write_bio_PKCS8PrivateKey(b, k->pkey, nullptr, nullptr, 0, nullptr, nullptr)
									: PEM_write_bio_PKCS8PrivateKey(b, k->pkey, EVP_aes_256_cbc(), pw.data(), (int)pw.size(), nullptr, nullptr);
		}));
	});
	K.method("sign", {{"data", DATA}, {"digest?", "str"}}, "list[int]", "Signature of data with the private key (rsa, ec, ed25519, ed448). digest (default sha256) is not used by ed25519 and ed448.", [needPrivate](Args &a) {
		Key *k = a.handle<Key>();
		needPrivate(a, k, "sign");
		std::string d = dataArg(a, 0, "Crypto.Key.sign");
		EVP_MD_CTX *ctx = EVP_MD_CTX_new();
		size_t n = 0;
		std::string sig;
		bool ok = EVP_DigestSignInit(ctx, nullptr, signMd(a, 1, k, "Crypto.Key.sign"), nullptr, k->pkey) > 0 && EVP_DigestSign(ctx, nullptr, &n, u(d), d.size()) > 0;
		if (ok) {
			sig.resize(n);
			ok = EVP_DigestSign(ctx, reinterpret_cast<unsigned char *>(&sig[0]), &n, u(d), d.size()) > 0;
			sig.resize(n);
		}
		EVP_MD_CTX_free(ctx);
		if (!ok)
			fail(a, "Crypto.Key.sign", "this key type cannot sign");
		return bytesValue(sig);
	});
	K.method("verify", {{"data", DATA}, {"signature", "list[int]"}, {"digest?", "str"}}, "bool", "True when the signature of data was made by this key's private part.", [](Args &a) {
		Key *k = a.handle<Key>();
		std::string d = dataArg(a, 0, "Crypto.Key.verify"), sig = bytesOf(a.v(1), "Crypto.Key.verify", a.line, a.col);
		EVP_MD_CTX *ctx = EVP_MD_CTX_new();
		if (EVP_DigestVerifyInit(ctx, nullptr, signMd(a, 2, k, "Crypto.Key.verify"), nullptr, k->pkey) <= 0) {
			EVP_MD_CTX_free(ctx);
			fail(a, "Crypto.Key.verify", "this key type cannot verify");
		}
		int r = EVP_DigestVerify(ctx, u(sig), sig.size(), u(d), d.size());
		EVP_MD_CTX_free(ctx);
		ERR_clear_error();
		return Value::Bool(r == 1);
	});
	auto rsa = [needPrivate](Args &a, bool enc) {
		const std::string fn = enc ? "Crypto.Key.encrypt" : "Crypto.Key.decrypt";
		Key *k = a.handle<Key>();
		if (!enc)
			needPrivate(a, k, "decrypt");
		if (!EVP_PKEY_is_a(k->pkey, "RSA"))
			throw ValueError(fn + ": only an rsa key encrypts directly; with other keys use derive, then Hkdf, then Encrypt", a.line, a.col);
		std::string d = dataArg(a, 0, fn), out;
		EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new(k->pkey, nullptr);
		size_t n = 0;
		auto step = enc ? EVP_PKEY_encrypt : EVP_PKEY_decrypt;
		bool ok = ctx && (enc ? EVP_PKEY_encrypt_init(ctx) : EVP_PKEY_decrypt_init(ctx)) > 0 && EVP_PKEY_CTX_set_rsa_padding(ctx, RSA_PKCS1_OAEP_PADDING) > 0 &&
			EVP_PKEY_CTX_set_rsa_oaep_md(ctx, EVP_sha256()) > 0 && step(ctx, nullptr, &n, u(d), d.size()) > 0;
		if (ok) {
			out.resize(n);
			ok = step(ctx, reinterpret_cast<unsigned char *>(&out[0]), &n, u(d), d.size()) > 0;
			out.resize(n);
		}
		EVP_PKEY_CTX_free(ctx);
		if (!ok)
			fail(a, fn, enc ? "the data is too long for this key (RSA encrypts a short secret, such as a cipher key)" : "wrong key or changed data");
		return bytesValue(out);
	};
	K.method("encrypt", {{"data", DATA}}, "list[int]", "Encrypt a short secret (such as a cipher key) to this rsa key, with OAEP and SHA-256. Only the private key can read it.", [rsa](Args &a) { return rsa(a, true); });
	K.method("decrypt", {{"data", DATA}}, "list[int]", "Decrypt what encrypt made, with the rsa private key.", [rsa](Args &a) { return rsa(a, false); });
	K.method("derive", {{"peer", "Key"}}, "list[int]", "The secret shared by this private key and the other side's public key (ec, x25519, x448). Both sides get the same bytes; pass them through Hkdf before use as a cipher key.", [needPrivate, kp](Args &a) {
		Key *k = a.handle<Key>(), *peer = a.handle<Key>(0, *kp);
		needPrivate(a, k, "derive");
		EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new(k->pkey, nullptr);
		size_t n = 0;
		std::string out;
		bool ok = ctx && EVP_PKEY_derive_init(ctx) > 0 && EVP_PKEY_derive_set_peer(ctx, peer->pkey) > 0 && EVP_PKEY_derive(ctx, nullptr, &n) > 0;
		if (ok) {
			out.resize(n);
			ok = EVP_PKEY_derive(ctx, reinterpret_cast<unsigned char *>(&out[0]), &n) > 0;
			out.resize(n);
		}
		EVP_PKEY_CTX_free(ctx);
		if (!ok)
			fail(a, "Crypto.Key.derive", "these two keys cannot agree on a secret (both must be ec on one curve, or both x25519, or both x448)");
		return bytesValue(out);
	});
}
