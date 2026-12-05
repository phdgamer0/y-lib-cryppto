// Crypto. This file: the hash functions of the bundled hash-library (CRC32, MD5, SHA1, SHA256, SHA3, Keccak,
// HMAC), which take any y-- value. openssl.cpp: everything else, on OpenSSL.
#include "ymmlib.hpp"
#include "crypto_hash.hpp"
#include "hash-library/crc32.h"
#include "hash-library/hmac.h"
#include <fstream>
using namespace ymmlib;
void registerOpenssl(Module &m); // openssl.cpp

// hash-library picks the digest size in the constructor; computeHash<> default-constructs, so each size gets a type
#define SIZED(Name, Base, Bits) \
	struct Name : Base { \
		Name() : Base(Base::Bits) {} \
	};
SIZED(SHA3_224, HL_SHA3, Bits224) SIZED(SHA3_256, HL_SHA3, Bits256) SIZED(SHA3_384, HL_SHA3, Bits384) SIZED(SHA3_512, HL_SHA3, Bits512)
SIZED(Keccak_224, HL_Keccak, Keccak224) SIZED(Keccak_256, HL_Keccak, Keccak256) SIZED(Keccak_384, HL_Keccak, Keccak384) SIZED(Keccak_512, HL_Keccak, Keccak512)

static int bitsArg(Args &a, size_t i, const char *fn) {
	long long b = a.has(i) ? a.i(i) : 256;
	if (b != 224 && b != 256 && b != 384 && b != 512)
		throw ValueError(std::string("Crypto.") + fn + ": bits must be 224, 256, 384 or 512, got " + std::to_string(b), a.line, a.col);
	return (int)b;
}

#include "hasher.hpp"
template <class H> static Hasher *hasherOf() {
	auto h = std::make_shared<H>();
	return new Hasher{[h](const std::string &s) { h->add(s.data(), s.size()); }, [h]() { return h->getHash(); }, [h]() { h->reset(); }};
}
static Hasher *makeHasher(const std::string &alg, int bits) {
	if (alg == "crc32") return hasherOf<CRC32>();
	if (alg == "md5") return hasherOf<HL_MD5>();
	if (alg == "sha1") return hasherOf<HL_SHA1>();
	if (alg == "sha256") return hasherOf<HL_SHA256>();
	if (alg == "sha3") return bits == 224 ? hasherOf<SHA3_224>() : bits == 384 ? hasherOf<SHA3_384>() : bits == 512 ? hasherOf<SHA3_512>() : hasherOf<SHA3_256>();
	if (alg == "keccak") return bits == 224 ? hasherOf<Keccak_224>() : bits == 384 ? hasherOf<Keccak_384>() : bits == 512 ? hasherOf<Keccak_512>() : hasherOf<Keccak_256>();
	return opensslHasher(alg); // any other digest OpenSSL knows, or nullptr
}
static const char *ALGS = "\"crc32\", \"md5\", \"sha1\", \"sha256\", \"sha3\", \"keccak\", or any name from Digests() such as \"sha512\"";

extern "C" void YlangLoadModule(std::shared_ptr<Env> env, const std::vector<std::string> &symbols) {
	Module m(env, symbols, "Crypto", "Hashes, HMAC, random bytes, key derivation, ciphers and key pairs (OpenSSL). Bytes are a list of ints from 0 to 255; where data is asked, a str is taken as its bytes.");
	const char *anyDoc = " A str is hashed as its bytes; a number or bool as its text; a list, tuple or vector as the hashes of its elements in order; a dict or set independent of order; a file object by its content.";
	m.fn("CRC32", {{"data", "any"}}, "str", std::string("CRC32 checksum (8 hex digits).") + anyDoc, [](Args &a) { return Value::String(computeHash<CRC32>(a.v(0))); });
	m.fn("MD5", {{"data", "any"}}, "str", std::string("MD5 digest (32 hex digits). Not safe against collisions.") + anyDoc, [](Args &a) { return Value::String(computeHash<HL_MD5>(a.v(0))); });
	m.fn("SHA1", {{"data", "any"}}, "str", std::string("SHA-1 digest (40 hex digits). Not safe against collisions.") + anyDoc, [](Args &a) { return Value::String(computeHash<HL_SHA1>(a.v(0))); });
	m.fn("SHA256", {{"data", "any"}}, "str", std::string("SHA-256 digest (64 hex digits).") + anyDoc, [](Args &a) { return Value::String(computeHash<HL_SHA256>(a.v(0))); });
	m.fn("DoubleSHA256", {{"data", "any"}}, "str", "SHA-256 of the hex text of the SHA-256 digest.", [](Args &a) { return Value::String(computeHash<DoubleSHA256>(a.v(0))); });
	m.fn("SHA3", {{"data", "any"}, {"bits?", "int"}}, "str", "SHA-3 digest. bits is 224, 256 (default), 384 or 512.", [](Args &a) {
		int b = bitsArg(a, 1, "SHA3");
		return Value::String(b == 224 ? computeHash<SHA3_224>(a.v(0)) : b == 384 ? computeHash<SHA3_384>(a.v(0)) : b == 512 ? computeHash<SHA3_512>(a.v(0)) : computeHash<SHA3_256>(a.v(0)));
	});
	m.fn("Keccak", {{"data", "any"}, {"bits?", "int"}}, "str", "Keccak digest (the padding used before SHA-3 was final, as in Ethereum). bits is 224, 256 (default), 384 or 512.", [](Args &a) {
		int b = bitsArg(a, 1, "Keccak");
		return Value::String(b == 224 ? computeHash<Keccak_224>(a.v(0)) : b == 384 ? computeHash<Keccak_384>(a.v(0)) : b == 512 ? computeHash<Keccak_512>(a.v(0)) : computeHash<Keccak_256>(a.v(0)));
	});
	m.fn("HmacMD5", {{"data", "str"}, {"key", "str"}}, "str", "HMAC of data with key, using MD5.", [](Args &a) { return Value::String(hmac<HL_MD5>(a.s(0), a.s(1))); });
	m.fn("HmacSHA1", {{"data", "str"}, {"key", "str"}}, "str", "HMAC of data with key, using SHA-1.", [](Args &a) { return Value::String(hmac<HL_SHA1>(a.s(0), a.s(1))); });
	m.fn("HmacSHA256", {{"data", "str"}, {"key", "str"}}, "str", "HMAC of data with key, using SHA-256.", [](Args &a) { return Value::String(hmac<HL_SHA256>(a.s(0), a.s(1))); });
	m.fn("HashFile", {{"algorithm", "str"}, {"path", "str"}, {"bits?", "int"}}, "str", std::string("Digest of a file's content, read in blocks. algorithm is ") + ALGS + "; bits applies to sha3 and keccak.", [](Args &a) {
		std::unique_ptr<Hasher> h(makeHasher(a.s(0), bitsArg(a, 2, "HashFile")));
		if (!h)
			throw ValueError("Crypto.HashFile: unknown algorithm '" + a.s(0) + "', use " + ALGS, a.line, a.col);
		std::ifstream in(a.s(1), std::ios::binary);
		if (!in)
			throw FileNotFoundError("Crypto.HashFile: cannot open '" + a.s(1) + "'", a.line, a.col);
		char buf[65536];
		while (in.read(buf, sizeof buf) || in.gcount() > 0)
			h->add(std::string(buf, (size_t)in.gcount()));
		return Value::String(h->hex());
	});

	Class &H = m.cls("Hasher", "A hash computed piece by piece, for data that does not fit in one string.");
	H.resource([](void *p) { delete static_cast<Hasher *>(p); });
	H.ctor({{"algorithm", "str"}, {"bits?", "int"}}, std::string("algorithm is ") + ALGS + "; bits (224, 256, 384, 512) applies to sha3 and keccak.", [](Args &a) -> void * {
		Hasher *h = makeHasher(a.s(0), bitsArg(a, 1, "Hasher"));
		if (!h)
			throw ValueError("Crypto.Hasher: unknown algorithm '" + a.s(0) + "', use " + ALGS, a.line, a.col);
		return h;
	});
	H.method("add", {{"data", "str"}}, "None", "Feed more data.", [](Args &a) { a.handle<Hasher>()->add(a.s(0)); return Value::None(); });
	H.method("addBytes", {{"data", "list[int]"}}, "None", "Feed bytes given as ints from 0 to 255.", [](Args &a) { a.handle<Hasher>()->add(bytesOf(a.v(0), "Crypto.Hasher.addBytes", a.line, a.col)); return Value::None(); });
	H.method("hex", {}, "str", "The digest of everything fed so far.", [](Args &a) { return Value::String(a.handle<Hasher>()->hex()); });
	H.method("reset", {}, "None", "Start again with no data.", [](Args &a) { a.handle<Hasher>()->reset(); return Value::None(); });
	registerOpenssl(m);
	m.finish();
}
