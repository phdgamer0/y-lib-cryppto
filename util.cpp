// Helpers, random bytes, encodings, key derivation.
#include "shared.hpp"
#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/kdf.h>
#include <openssl/rand.h>
#include <algorithm>

// Argon2 arrived in OpenSSL 3.2; with older headers the parameter names are spelled out so the library still builds,
// and Crypto.argon2 reports at run time that this OpenSSL has no Argon2.
#ifndef OSSL_KDF_PARAM_ARGON2_MEMCOST
#define OSSL_KDF_PARAM_ARGON2_MEMCOST "memcost"
#define OSSL_KDF_PARAM_ARGON2_LANES "lanes"
#define OSSL_KDF_PARAM_ARGON2_AD "ad"
#endif
using namespace ymmlib;

const char *DATA = "str | list[int]";

[[noreturn]] void fail(Args &a, const std::string &fn, const std::string &what) {
	char buf[256] = "";
	if (unsigned long e = ERR_get_error())
		ERR_error_string_n(e, buf, sizeof buf);
	ERR_clear_error();
	throw ValueError(fn + ": " + what + (buf[0] ? std::string(" (") + buf + ")" : ""), a.line, a.col);
}
std::string dataArg(Args &a, size_t i, const std::string &fn) {
	return a.v(i).type == ValueType::STRING ? a.s(i) : bytesOf(a.v(i), fn, a.line, a.col);
}
const unsigned char *u(const std::string &s) { return reinterpret_cast<const unsigned char *>(s.data()); }
std::string lowerOf(std::string s) {
	for (char &ch : s)
		ch = (char)tolower((unsigned char)ch);
	return s;
}
std::string hexOf(const std::string &b) {
	std::string o;
	for (unsigned char ch : b) {
		o += "0123456789abcdef"[ch >> 4];
		o += "0123456789abcdef"[ch & 15];
	}
	return o;
}
long long lenArg(Args &a, size_t i, const std::string &fn, const char *what, long long lo, long long hi) {
	long long n = a.i(i);
	if (n < lo || n > hi)
		throw ValueError(fn + ": " + what + " must be from " + std::to_string(lo) + " to " + std::to_string(hi) + ", got " + std::to_string(n), a.line, a.col);
	return n;
}

Params &Params::utf8(const char *k, const std::string &s) {
	auto p = std::make_shared<std::string>(s);
	keep.push_back(p);
	v.push_back(OSSL_PARAM_construct_utf8_string(k, &(*p)[0], p->size()));
	return *this;
}
Params &Params::octets(const char *k, const std::string &s) {
	auto p = std::make_shared<std::string>(s);
	keep.push_back(p);
	v.push_back(OSSL_PARAM_construct_octet_string(k, &(*p)[0], p->size()));
	return *this;
}
Params &Params::uint(const char *k, unsigned x) {
	auto p = std::make_shared<unsigned>(x);
	keep.push_back(p);
	v.push_back(OSSL_PARAM_construct_uint(k, p.get()));
	return *this;
}
Params &Params::size(const char *k, size_t x) {
	auto p = std::make_shared<size_t>(x);
	keep.push_back(p);
	v.push_back(OSSL_PARAM_construct_size_t(k, p.get()));
	return *this;
}
const OSSL_PARAM *Params::get() {
	if (v.empty() || v.back().key)
		v.push_back(OSSL_PARAM_construct_end());
	return v.data();
}

std::string runKdf(Args &a, const std::string &fn, const char *name, Params &p, size_t length) {
	EVP_KDF *kdf = EVP_KDF_fetch(nullptr, name, nullptr);
	if (!kdf)
		fail(a, fn, std::string(name) + " is not available in this OpenSSL");
	EVP_KDF_CTX *ctx = EVP_KDF_CTX_new(kdf);
	EVP_KDF_free(kdf);
	std::string out(length, '\0');
	bool ok = ctx && EVP_KDF_derive(ctx, reinterpret_cast<unsigned char *>(&out[0]), length, p.get()) > 0;
	EVP_KDF_CTX_free(ctx);
	if (!ok)
		fail(a, fn, "derivation failed (a parameter is out of range for this algorithm)");
	return out;
}

static std::string randomString(Args &a, const std::string &fn, size_t n) {
	std::string b(n, '\0');
	if (n && RAND_bytes(reinterpret_cast<unsigned char *>(&b[0]), (int)n) != 1)
		fail(a, fn, "no random data");
	return b;
}

void registerUtil(Module &m) {
	m.fn("version", {}, "str", "The version of the OpenSSL library in use, for example \"OpenSSL 3.5.0 8 Apr 2025\".", [](Args &) { return Value::String(OpenSSL_version(OPENSSL_VERSION)); });

	m.fn("random_bytes", {{"n", "int"}}, "list[int]", "n bytes from the system's cryptographic random source. Use it for keys, salts and nonces.", [](Args &a) {
		return bytesValue(randomString(a, "Crypto.random_bytes", (size_t)lenArg(a, 0, "Crypto.random_bytes", "n", 0, 1 << 24)));
	});
	m.fn("random_hex", {{"n", "int"}}, "str", "n random bytes as 2n hex digits, for tokens and ids.", [](Args &a) {
		return Value::String(hexOf(randomString(a, "Crypto.random_hex", (size_t)lenArg(a, 0, "Crypto.random_hex", "n", 0, 1 << 24))));
	});
	m.fn("random_int", {{"low", "int"}, {"high", "int"}}, "int", "A random int from low to high, both included, every value equally likely.", [](Args &a) {
		if (a.i(0) > a.i(1))
			throw ValueError("Crypto.random_int: low is greater than high", a.line, a.col);
		unsigned long long span = (unsigned long long)a.i(1) - (unsigned long long)a.i(0) + 1, r = 0; // 0 means the whole 64-bit range
		unsigned long long limit = span ? ~0ULL - (~0ULL % span + 1) % span : ~0ULL;
		do { // reject the top sliver so no value is favoured
			if (RAND_bytes(reinterpret_cast<unsigned char *>(&r), sizeof r) != 1)
				fail(a, "Crypto.random_int", "no random data");
		} while (r > limit);
		return Value::Int((long long)((unsigned long long)a.i(0) + (span ? r % span : r)));
	});
	m.fn("generate_key", {{"length?", "int"}}, "list[int]", "A random secret key of length bytes (default 32, for a 256-bit cipher).", [](Args &a) {
		return bytesValue(randomString(a, "Crypto.generate_key", (size_t)(a.has(0) ? lenArg(a, 0, "Crypto.generate_key", "length", 1, 1024) : 32)));
	});

	m.fn("bytes_of", {{"text", "str"}}, "list[int]", "The bytes of a string (UTF-8).", [](Args &a) { return bytesValue(a.s(0)); });
	m.fn("text_of", {{"data", "list[int]"}}, "str", "The string made of the bytes.", [](Args &a) { return Value::String(bytesOf(a.v(0), "Crypto.text_of", a.line, a.col)); });
	m.fn("to_hex", {{"data", DATA}}, "str", "Lower-case hex text of bytes.", [](Args &a) { return Value::String(hexOf(dataArg(a, 0, "Crypto.to_hex"))); });
	m.fn("from_hex", {{"hex", "str"}}, "list[int]", "The bytes of hex text (either case).", [](Args &a) {
		std::string h = a.s(0), out;
		auto val = [](char ch) { return ch >= '0' && ch <= '9' ? ch - '0' : ch >= 'a' && ch <= 'f' ? ch - 'a' + 10 : ch >= 'A' && ch <= 'F' ? ch - 'A' + 10 : -1; };
		if (h.size() % 2)
			throw ValueError("Crypto.from_hex: hex text needs an even number of digits", a.line, a.col);
		for (size_t i = 0; i < h.size(); i += 2) {
			if (val(h[i]) < 0 || val(h[i + 1]) < 0)
				throw ValueError("Crypto.from_hex: not a hex digit at position " + std::to_string(val(h[i]) < 0 ? i : i + 1), a.line, a.col);
			out += (char)(val(h[i]) * 16 + val(h[i + 1]));
		}
		return bytesValue(out);
	});
	m.fn("to_base64", {{"data", DATA}, {"url_safe?", "bool"}}, "str", "Base64 text of bytes, with = padding. url_safe true uses - and _ instead of + and / (RFC 4648 section 5).", [](Args &a) {
		std::string d = dataArg(a, 0, "Crypto.to_base64"), out(4 * ((d.size() + 2) / 3) + 1, '\0');
		out.resize((size_t)EVP_EncodeBlock(reinterpret_cast<unsigned char *>(&out[0]), u(d), (int)d.size()));
		if (a.has(1) && a.b(1))
			for (char &ch : out)
				ch = ch == '+' ? '-' : ch == '/' ? '_' : ch;
		return Value::String(out);
	});
	m.fn("from_base64", {{"text", "str"}, {"url_safe?", "bool"}}, "list[int]", "The bytes of Base64 text. The = padding may be left off.", [](Args &a) {
		std::string t = a.s(0), out;
		if (a.has(1) && a.b(1))
			for (char &ch : t)
				ch = ch == '-' ? '+' : ch == '_' ? '/' : ch;
		size_t end = t.size();
		while (end > 0 && t[end - 1] == '=')
			end--;
		size_t pad = t.size() - end;
		for (size_t i = 0; i < end; i++)
			if (!(isalnum((unsigned char)t[i]) || t[i] == '+' || t[i] == '/'))
				throw ValueError("Crypto.from_base64: not Base64 text", a.line, a.col);
		if (pad > 2 || end % 4 == 1 || (pad && (end + pad) % 4))
			throw ValueError("Crypto.from_base64: the length is not valid Base64", a.line, a.col);
		size_t fill = (4 - end % 4) % 4;
		t = t.substr(0, end) + std::string(fill, '=');
		out.assign(t.size() + 3, '\0');
		int n = EVP_DecodeBlock(reinterpret_cast<unsigned char *>(&out[0]), u(t), (int)t.size());
		if (n < 0)
			throw ValueError("Crypto.from_base64: not Base64 text", a.line, a.col);
		out.resize((size_t)n - fill);
		return bytesValue(out);
	});
	m.fn("constant_time_equal", {{"a", DATA}, {"b", DATA}}, "bool", "Compare two secrets (a tag, a token) in time that does not depend on where they differ.", [](Args &a) {
		std::string x = dataArg(a, 0, "Crypto.constant_time_equal"), y = dataArg(a, 1, "Crypto.constant_time_equal");
		return Value::Bool(x.size() == y.size() && CRYPTO_memcmp(x.data(), y.data(), x.size()) == 0);
	});

	// ---- key derivation
	const std::string pw = "password and salt are a str (taken as its bytes) or bytes.";
	m.fn("pbkdf2", {{"password", DATA}, {"salt", DATA}, {"iterations", "int"}, {"length", "int"}, {"algorithm?", "HashAlgorithm"}}, "list[int]", "Derive a key from a password with PBKDF2-HMAC (algorithm default SHA256). Use a random salt and a high iteration count (hundreds of thousands). " + pw, [](Args &a) {
		std::string p = dataArg(a, 0, "Crypto.pbkdf2"), s = dataArg(a, 1, "Crypto.pbkdf2"), out((size_t)lenArg(a, 3, "Crypto.pbkdf2", "length", 1, 1 << 20), '\0');
		long long iter = lenArg(a, 2, "Crypto.pbkdf2", "iterations", 1, 1 << 30);
		const EVP_MD *md = mdOf(a, "Crypto.pbkdf2", a.has(4) ? a.i(4) : 4);
		if (!PKCS5_PBKDF2_HMAC(p.data(), (int)p.size(), u(s), (int)s.size(), (int)iter, md, (int)out.size(), reinterpret_cast<unsigned char *>(&out[0])))
			fail(a, "Crypto.pbkdf2", "derivation failed");
		return bytesValue(out);
	});
	m.fn("scrypt", {{"password", DATA}, {"salt", DATA}, {"n", "int"}, {"r", "int"}, {"p", "int"}, {"length", "int"}}, "list[int]", "Derive a key from a password with scrypt (memory-hard). n is a power of two, for example 32768 with r 8 and p 1 (about 32 MiB). " + pw, [](Args &a) {
		std::string p = dataArg(a, 0, "Crypto.scrypt"), s = dataArg(a, 1, "Crypto.scrypt"), out((size_t)lenArg(a, 5, "Crypto.scrypt", "length", 1, 1 << 20), '\0');
		uint64_t n = (uint64_t)lenArg(a, 2, "Crypto.scrypt", "n", 2, 1LL << 30), r = (uint64_t)lenArg(a, 3, "Crypto.scrypt", "r", 1, 1 << 16), par = (uint64_t)lenArg(a, 4, "Crypto.scrypt", "p", 1, 1 << 16);
		if (!EVP_PBE_scrypt(p.data(), p.size(), u(s), s.size(), n, r, par, 1ULL << 31, reinterpret_cast<unsigned char *>(&out[0]), out.size()))
			fail(a, "Crypto.scrypt", "derivation failed (n must be a power of two; more than 2 GiB of memory is refused)");
		return bytesValue(out);
	});
	m.enumeration("Argon2Variant", "The flavour of Argon2: D (data-dependent), I (independent) or ID (a mix, the usual choice).", {{"D", 1}, {"I", 2}, {"ID", 3}});
	m.fn("argon2", {{"password", DATA}, {"salt", DATA}, {"length", "int"}, {"variant?", "Argon2Variant"}, {"time_cost?", "int"}, {"memory_kib?", "int"}, {"parallelism?", "int"}, {"secret?", DATA}, {"associated_data?", DATA}}, "list[int]",
		"Derive a key from a password with Argon2 (needs OpenSSL 3.2 or later). variant default ID, time_cost default 3 passes, memory_kib default 65536 (64 MiB), parallelism default 4 lanes. salt is at least 8 bytes. " + pw, [](Args &a) {
			const std::string fn = "Crypto.argon2";
			static const char *names[] = {"", "ARGON2D", "ARGON2I", "ARGON2ID"};
			std::string p = dataArg(a, 0, fn), s = dataArg(a, 1, fn), sec = a.has(7) ? dataArg(a, 7, fn) : "", ad = a.has(8) ? dataArg(a, 8, fn) : "";
			size_t len = (size_t)lenArg(a, 2, fn, "length", 4, 1 << 20);
			if (s.size() < 8)
				throw ValueError(fn + ": the salt must have at least 8 bytes", a.line, a.col);
			Params q;
			q.octets(OSSL_KDF_PARAM_PASSWORD, p).octets(OSSL_KDF_PARAM_SALT, s);
			q.uint(OSSL_KDF_PARAM_ITER, (unsigned)(a.has(4) ? lenArg(a, 4, fn, "time_cost", 1, 1 << 24) : 3));
			q.uint(OSSL_KDF_PARAM_ARGON2_MEMCOST, (unsigned)(a.has(5) ? lenArg(a, 5, fn, "memory_kib", 8, 1 << 24) : 65536));
			q.uint(OSSL_KDF_PARAM_ARGON2_LANES, (unsigned)(a.has(6) ? lenArg(a, 6, fn, "parallelism", 1, 255) : 4));
			if (!sec.empty())
				q.octets(OSSL_KDF_PARAM_SECRET, sec);
			if (!ad.empty())
				q.octets(OSSL_KDF_PARAM_ARGON2_AD, ad);
			return bytesValue(runKdf(a, fn, names[a.has(3) ? a.i(3) : 3], q, len));
		});
	m.enumeration("HkdfMode", "What HKDF does: EXTRACT_AND_EXPAND (the usual), EXTRACT_ONLY (the pseudo-random key) or EXPAND_ONLY.", {{"EXTRACT_AND_EXPAND", 1}, {"EXTRACT_ONLY", 2}, {"EXPAND_ONLY", 3}});
	m.fn("hkdf", {{"key", DATA}, {"salt", DATA}, {"info", DATA}, {"length", "int"}, {"algorithm?", "HashAlgorithm"}, {"mode?", "HkdfMode"}}, "list[int]",
		"Derive a key from key material that is already random (for example the result of Key.derive) with HKDF, RFC 5869. Not for passwords. algorithm default SHA256; with mode EXTRACT_ONLY the result is the pseudo-random key (length is then the digest size).", [](Args &a) {
			const std::string fn = "Crypto.hkdf";
			std::string k = dataArg(a, 0, fn), s = dataArg(a, 1, fn), info = dataArg(a, 2, fn);
			long long mode = a.has(5) ? a.i(5) : 1;
			const EVP_MD *md = mdOf(a, fn, a.has(4) ? a.i(4) : 4);
			size_t len = (size_t)lenArg(a, 3, fn, "length", 1, 1 << 16);
			if (mode == 2)
				len = (size_t)EVP_MD_get_size(md);
			Params q;
			q.utf8(OSSL_KDF_PARAM_DIGEST, EVP_MD_get0_name(md)).octets(OSSL_KDF_PARAM_KEY, k).octets(OSSL_KDF_PARAM_SALT, s).octets(OSSL_KDF_PARAM_INFO, info);
			q.utf8(OSSL_KDF_PARAM_MODE, mode == 2 ? "EXTRACT_ONLY" : mode == 3 ? "EXPAND_ONLY" : "EXTRACT_AND_EXPAND");
			return bytesValue(runKdf(a, fn, "HKDF", q, len));
		});
	m.fn("x963kdf", {{"secret", DATA}, {"info", DATA}, {"length", "int"}, {"algorithm?", "HashAlgorithm"}}, "list[int]", "ANSI X9.63 key derivation from a shared secret (algorithm default SHA256).", [](Args &a) {
		const std::string fn = "Crypto.x963kdf";
		const EVP_MD *md = mdOf(a, fn, a.has(3) ? a.i(3) : 4);
		Params q;
		q.utf8(OSSL_KDF_PARAM_DIGEST, EVP_MD_get0_name(md)).octets(OSSL_KDF_PARAM_KEY, dataArg(a, 0, fn)).octets(OSSL_KDF_PARAM_INFO, dataArg(a, 1, fn));
		return bytesValue(runKdf(a, fn, "X963KDF", q, (size_t)lenArg(a, 2, fn, "length", 1, 1 << 16)));
	});
	m.fn("sskdf", {{"secret", DATA}, {"info", DATA}, {"length", "int"}, {"algorithm?", "HashAlgorithm"}}, "list[int]", "NIST SP 800-56C single-step key derivation from a shared secret, with a hash (algorithm default SHA256).", [](Args &a) {
		const std::string fn = "Crypto.sskdf";
		const EVP_MD *md = mdOf(a, fn, a.has(3) ? a.i(3) : 4);
		Params q;
		q.utf8(OSSL_KDF_PARAM_DIGEST, EVP_MD_get0_name(md)).octets(OSSL_KDF_PARAM_KEY, dataArg(a, 0, fn)).octets(OSSL_KDF_PARAM_INFO, dataArg(a, 1, fn));
		return bytesValue(runKdf(a, fn, "SSKDF", q, (size_t)lenArg(a, 2, fn, "length", 1, 1 << 16)));
	});
}
