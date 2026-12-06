// Hashes (OpenSSL digests, plus Keccak and CRC32 from the bundled hash-library) and message authentication codes.
#include "shared.hpp"
#include "hash-library/crc32.h"
#include "hash-library/keccak.h"
#include <fstream>
#include <map>
#include <openssl/core_names.h>
using namespace ymmlib;

const std::vector<HashInfo> &hashTable() {
	static const std::vector<HashInfo> t = {
		{"MD5", "MD5", "MD5, 128 bits. Broken against collisions: use it for checksums only."},
		{"SHA1", "SHA1", "SHA-1, 160 bits. Broken against collisions: use it for checksums and old formats only."},
		{"SHA224", "SHA224", "SHA-224."},
		{"SHA256", "SHA256", "SHA-256."},
		{"SHA384", "SHA384", "SHA-384."},
		{"SHA512", "SHA512", "SHA-512."},
		{"SHA512_224", "SHA512-224", "SHA-512/224."},
		{"SHA512_256", "SHA512-256", "SHA-512/256."},
		{"SHA3_224", "SHA3-224", "SHA-3, 224 bits."},
		{"SHA3_256", "SHA3-256", "SHA-3, 256 bits."},
		{"SHA3_384", "SHA3-384", "SHA-3, 384 bits."},
		{"SHA3_512", "SHA3-512", "SHA-3, 512 bits."},
		{"SHAKE128", "SHAKE128", "SHAKE128, an extendable output function: the length of the output is chosen."},
		{"SHAKE256", "SHAKE256", "SHAKE256, an extendable output function: the length of the output is chosen."},
		{"BLAKE2B512", "BLAKE2B512", "BLAKE2b, 512 bits."},
		{"BLAKE2S256", "BLAKE2S256", "BLAKE2s, 256 bits."},
		{"RIPEMD160", "RIPEMD160", "RIPEMD-160."},
		{"SM3", "SM3", "SM3, the Chinese standard digest, 256 bits."},
		{"KECCAK_224", nullptr, "Keccak, 224 bits: the padding used before SHA-3 was final (Ethereum). Not an OpenSSL digest: no hmac."},
		{"KECCAK_256", nullptr, "Keccak, 256 bits: the padding used before SHA-3 was final (Ethereum). Not an OpenSSL digest: no hmac."},
		{"KECCAK_384", nullptr, "Keccak, 384 bits. Not an OpenSSL digest: no hmac."},
		{"KECCAK_512", nullptr, "Keccak, 512 bits. Not an OpenSSL digest: no hmac."},
		{"CRC32", nullptr, "CRC-32 checksum, 4 bytes. Detects accidental changes only. Not an OpenSSL digest: no hmac."},
	};
	return t;
}

static const EVP_MD *fetchMd(int idx) {
	static std::map<int, EVP_MD *> cache; // kept for the life of the library
	auto it = cache.find(idx);
	if (it != cache.end())
		return it->second;
	EVP_MD *md = EVP_MD_fetch(nullptr, hashTable()[idx].ossl, nullptr);
	ERR_clear_error();
	return cache[idx] = md;
}
const EVP_MD *mdOf(Args &a, const std::string &fn, long long alg) {
	const HashInfo &h = hashTable()[(size_t)alg - 1];
	if (!h.ossl)
		throw ValueError(fn + ": " + h.member + " is not an OpenSSL digest, it cannot be used here", a.line, a.col);
	const EVP_MD *md = fetchMd((int)alg - 1);
	if (!md)
		throw ValueError(fn + ": " + h.member + " is not available in this OpenSSL", a.line, a.col);
	return md;
}

namespace {
struct OsslHasher : Hasher {
	EVP_MD_CTX *ctx;
	const EVP_MD *md;
	bool xof;
	size_t len;
	OsslHasher(const EVP_MD *m, size_t l) : ctx(EVP_MD_CTX_new()), md(m), len(l) {
		xof = EVP_MD_get_flags(md) & EVP_MD_FLAG_XOF;
		size = xof ? l : (size_t)EVP_MD_get_size(md);
		block = (size_t)EVP_MD_get_block_size(md);
		EVP_DigestInit_ex(ctx, md, nullptr);
	}
	~OsslHasher() override { EVP_MD_CTX_free(ctx); }
	void add(const std::string &s) override { EVP_DigestUpdate(ctx, s.data(), s.size()); }
	std::string raw() override { // on a copy, so more data can follow
		EVP_MD_CTX *c = EVP_MD_CTX_new();
		EVP_MD_CTX_copy_ex(c, ctx);
		std::string out(size, '\0');
		unsigned n = 0;
		if (xof)
			EVP_DigestFinalXOF(c, reinterpret_cast<unsigned char *>(&out[0]), size);
		else {
			EVP_DigestFinal_ex(c, reinterpret_cast<unsigned char *>(&out[0]), &n);
			out.resize(n);
		}
		EVP_MD_CTX_free(c);
		return out;
	}
	void reset() override { EVP_DigestInit_ex(ctx, md, nullptr); }
	Hasher *clone() override {
		auto *h = new OsslHasher(md, len);
		EVP_MD_CTX_copy_ex(h->ctx, ctx);
		h->name = name;
		h->index = index;
		return h;
	}
};
template <class H> struct HlHasher : Hasher {
	H h;
	explicit HlHasher(H x) : h(x) {}
	void add(const std::string &s) override { h.add(s.data(), s.size()); }
	std::string raw() override {
		H c = h;
		std::string hex = c.getHash(), out;
		for (size_t i = 0; i + 1 < hex.size(); i += 2)
			out += (char)std::stoi(hex.substr(i, 2), nullptr, 16);
		return out;
	}
	void reset() override { h.reset(); }
	Hasher *clone() override {
		auto *c = new HlHasher<H>(h);
		c->name = name;
		c->index = index;
		c->size = size;
		c->block = block;
		return c;
	}
};
} // namespace

Hasher *makeHasher(Args &a, const std::string &fn, int idx, long long length) {
	const HashInfo &info = hashTable()[(size_t)idx];
	Hasher *h;
	if (!info.ossl) {
		if (length >= 0)
			throw ValueError(fn + ": length applies only to SHAKE128 and SHAKE256", a.line, a.col);
		std::string n = info.member;
		if (n == "CRC32") {
			h = new HlHasher<CRC32>(CRC32());
			h->size = 4;
			h->block = 1;
		} else {
			int bits = std::stoi(n.substr(7));
			h = new HlHasher<HL_Keccak>(HL_Keccak(static_cast<HL_Keccak::Bits>(bits)));
			h->size = (size_t)bits / 8;
			h->block = 200 - 2 * h->size;
		}
	} else {
		const EVP_MD *md = mdOf(a, fn, idx + 1);
		bool xof = EVP_MD_get_flags(md) & EVP_MD_FLAG_XOF;
		if (length >= 0 && !xof)
			throw ValueError(fn + ": length applies only to SHAKE128 and SHAKE256", a.line, a.col);
		if (length >= 0 && (length < 1 || length > (1 << 24)))
			throw ValueError(fn + ": length must be from 1 to 16777216, got " + std::to_string(length), a.line, a.col);
		size_t def = EVP_MD_get_size(md) > 0 ? (size_t)EVP_MD_get_size(md) : std::string(info.member) == "SHAKE128" ? 16 : 32; // the security level
		h = new OsslHasher(md, length >= 0 ? (size_t)length : def);
	}
	h->name = info.member;
	h->index = idx;
	return h;
}

// ---- message authentication codes (EVP_MAC)

namespace {
struct MacBox {
	EVP_MAC_CTX *ctx = nullptr, *proto = nullptr; // proto: the keyed context before any data, for reset()
	~MacBox() {
		EVP_MAC_CTX_free(ctx);
		EVP_MAC_CTX_free(proto);
	}
};
MacBox *newMac(Args &a, const std::string &fn, const char *mac, const std::string &key, Params &p) {
	EVP_MAC *m = EVP_MAC_fetch(nullptr, mac, nullptr);
	if (!m)
		fail(a, fn, std::string(mac) + " is not available in this OpenSSL");
	std::unique_ptr<MacBox> b(new MacBox);
	b->ctx = EVP_MAC_CTX_new(m);
	EVP_MAC_free(m);
	static const unsigned char none = 0;
	if (!b->ctx || !EVP_MAC_init(b->ctx, key.empty() ? &none : u(key), key.size(), p.get()))
		fail(a, fn, "cannot start the MAC (a wrong key length, for example)");
	b->proto = EVP_MAC_CTX_dup(b->ctx);
	return b.release();
}
std::string macFinal(Args &a, const std::string &fn, MacBox *b) {
	EVP_MAC_CTX *c = EVP_MAC_CTX_dup(b->ctx);
	size_t n = EVP_MAC_CTX_get_mac_size(c), got = 0;
	std::string out(n, '\0');
	bool ok = c && EVP_MAC_final(c, reinterpret_cast<unsigned char *>(&out[0]), &got, n);
	EVP_MAC_CTX_free(c);
	if (!ok)
		fail(a, fn, "cannot finish the MAC");
	out.resize(got);
	return out;
}
MacBox *hmacBox(Args &a, const std::string &fn, long long alg, const std::string &key) {
	std::string name = hashTable()[(size_t)alg - 1].ossl ? hashTable()[(size_t)alg - 1].ossl : "";
	mdOf(a, fn, alg); // only OpenSSL digests
	Params p;
	p.utf8(OSSL_MAC_PARAM_DIGEST, name);
	return newMac(a, fn, "HMAC", key, p);
}
} // namespace

void registerHash(Module &m) {
	const auto &table = hashTable();
	std::vector<std::pair<std::string, long long>> members;
	std::string list;
	for (size_t i = 0; i < table.size(); i++)
		members.push_back({table[i].member, (long long)i + 1});
	m.enumeration("HashAlgorithm", "A digest algorithm, for Hash, Hmac, digest, hash_file, key derivation and signatures. MD5, SHA1 and CRC32 are not safe against forgery: for old formats and checksums only.", members);

	const std::string anyData = "data is a str (taken as its bytes) or bytes (a list of ints from 0 to 255).";
	for (size_t i = 0; i < table.size(); i++) {
		std::string member = table[i].member, nm = lowerOf(member), fn = "Crypto." + nm;
		bool shake = member.rfind("SHAKE", 0) == 0;
		std::vector<Param> ps = {{"data", DATA}};
		if (shake)
			ps.push_back({"length?", "int"});
		m.fn(nm, ps, "str", std::string(table[i].doc) + " The digest of data as lower-case hex text. " + anyData + (shake ? " length is the number of bytes of output (default 16 for SHAKE128, 32 for SHAKE256)." : ""),
			[i, fn, shake](Args &a) {
				std::unique_ptr<Hasher> h(makeHasher(a, fn, (int)i, shake && a.has(1) ? a.i(1) : -1));
				h->add(dataArg(a, 0, fn));
				return Value::String(hexOf(h->raw()));
			});
	}
	m.fn("digest", {{"algorithm", "HashAlgorithm"}, {"data", DATA}, {"length?", "int"}}, "list[int]", "The digest of data as bytes. " + anyData + " length applies to SHAKE128 and SHAKE256 only.", [](Args &a) {
		std::unique_ptr<Hasher> h(makeHasher(a, "Crypto.digest", (int)a.i(0) - 1, a.has(2) ? a.i(2) : -1));
		h->add(dataArg(a, 1, "Crypto.digest"));
		return bytesValue(h->raw());
	});
	m.fn("hex_digest", {{"algorithm", "HashAlgorithm"}, {"data", DATA}, {"length?", "int"}}, "str", "The digest of data as hex text. " + anyData + " length applies to SHAKE128 and SHAKE256 only.", [](Args &a) {
		std::unique_ptr<Hasher> h(makeHasher(a, "Crypto.hex_digest", (int)a.i(0) - 1, a.has(2) ? a.i(2) : -1));
		h->add(dataArg(a, 1, "Crypto.hex_digest"));
		return Value::String(hexOf(h->raw()));
	});
	m.fn("hash_file", {{"algorithm", "HashAlgorithm"}, {"path", "str"}, {"length?", "int"}}, "str", "Hex digest of a file's content, read in blocks.", [](Args &a) {
		std::unique_ptr<Hasher> h(makeHasher(a, "Crypto.hash_file", (int)a.i(0) - 1, a.has(2) ? a.i(2) : -1));
		std::ifstream in(a.s(1), std::ios::binary);
		if (!in)
			throw FileNotFoundError("Crypto.hash_file: cannot open '" + a.s(1) + "'", a.line, a.col);
		char buf[65536];
		while (in.read(buf, sizeof buf) || in.gcount() > 0)
			h->add(std::string(buf, (size_t)in.gcount()));
		return Value::String(hexOf(h->raw()));
	});

	Class &H = m.cls("Hash", "A hash computed piece by piece, for data that does not fit in one string. Made by Hash(algorithm).");
	H.resource([](void *p) { delete static_cast<Hasher *>(p); });
	H.ctor({{"algorithm", "HashAlgorithm"}, {"length?", "int"}}, "length is the number of output bytes of SHAKE128 and SHAKE256; the other algorithms have a fixed size.", [](Args &a) -> void * {
		return makeHasher(a, "Crypto.Hash", (int)a.i(0) - 1, a.has(1) ? a.i(1) : -1);
	});
	Class *hp = &H;
	H.method("update", {{"data", DATA}}, "Hash", "Feed more data (a str or bytes). Returns the hash itself, so calls chain.", [](Args &a) {
		a.handle<Hasher>()->add(dataArg(a, 0, "Crypto.Hash.update"));
		return a.all[0];
	});
	H.method("digest", {}, "list[int]", "The digest of everything fed so far, as bytes. More data may follow.", [](Args &a) { return bytesValue(a.handle<Hasher>()->raw()); });
	H.method("hex_digest", {}, "str", "The digest of everything fed so far, as hex text.", [](Args &a) { return Value::String(hexOf(a.handle<Hasher>()->raw())); });
	H.method("reset", {}, "None", "Start again with no data.", [](Args &a) { a.handle<Hasher>()->reset(); return Value::None(); });
	H.method("copy", {}, "Hash", "A new hash with the same data so far, to continue two ways from one prefix.", [hp](Args &a) { return hp->make(a.handle<Hasher>()->clone()); });
	H.method("size", {}, "int", "Bytes in the digest.", [](Args &a) { return Value::Int((long long)a.handle<Hasher>()->size); });
	H.method("block_size", {}, "int", "Bytes in one block of the algorithm.", [](Args &a) { return Value::Int((long long)a.handle<Hasher>()->block); });
	H.method("algorithm", {}, "HashAlgorithm", "The algorithm, a member of HashAlgorithm.", [](Args &a) { return Value::Int(a.handle<Hasher>()->index + 1); });

	// MACs: the base class holds the methods, each kind has its own constructor
	Class &M = m.cls("Mac", "A message authentication code computed piece by piece: a keyed digest. Made by Hmac, Cmac, Kmac or Poly1305.");
	M.resource([](void *p) { delete static_cast<MacBox *>(p); });
	M.method("update", {{"data", DATA}}, "Mac", "Feed more data (a str or bytes). Returns the object, so calls chain.", [](Args &a) {
		std::string d = dataArg(a, 0, "Crypto.Mac.update");
		if (!EVP_MAC_update(a.handle<MacBox>()->ctx, u(d), d.size()))
			fail(a, "Crypto.Mac.update", "cannot add data");
		return a.all[0];
	});
	M.method("digest", {}, "list[int]", "The code of everything fed so far, as bytes. More data may follow.", [](Args &a) { return bytesValue(macFinal(a, "Crypto.Mac.digest", a.handle<MacBox>())); });
	M.method("hex_digest", {}, "str", "The code of everything fed so far, as hex text.", [](Args &a) { return Value::String(hexOf(macFinal(a, "Crypto.Mac.hex_digest", a.handle<MacBox>()))); });
	M.method("reset", {}, "None", "Start again with the same key and no data.", [](Args &a) {
		MacBox *b = a.handle<MacBox>();
		EVP_MAC_CTX_free(b->ctx);
		b->ctx = EVP_MAC_CTX_dup(b->proto);
		return Value::None();
	});
	M.method("size", {}, "int", "Bytes in the code.", [](Args &a) { return Value::Int((long long)EVP_MAC_CTX_get_mac_size(a.handle<MacBox>()->ctx)); });

	const std::string keyDoc = "key is a str (taken as its bytes) or bytes.";
	Class &Hm = m.cls("Hmac", "HMAC with any OpenSSL digest. Made by Hmac(algorithm, key). Methods: see Mac.");
	Hm.inherits(M);
	Hm.ctor({{"algorithm", "HashAlgorithm"}, {"key", DATA}}, keyDoc + " algorithm must be an OpenSSL digest (not Keccak or CRC32).", [](Args &a) -> void * {
		return hmacBox(a, "Crypto.Hmac", a.i(0), dataArg(a, 1, "Crypto.Hmac"));
	});
	Class &Cm = m.cls("Cmac", "CMAC with a block cipher (AES, ARIA, Camellia, SM4, 3DES). Made by Cmac(algorithm, key); the key length picks the variant. Methods: see Mac.");
	Cm.inherits(M);
	Cm.ctor({{"algorithm", "CipherAlgorithm"}, {"key", DATA}}, keyDoc, [](Args &a) -> void * {
		if (a.i(0) >= 6)
			throw ValueError("Crypto.Cmac: a stream cipher has no CMAC; use AES, ARIA, CAMELLIA, SM4 or DES_EDE3", a.line, a.col);
		std::string key = dataArg(a, 1, "Crypto.Cmac"), cipher = cipherName(a, "Crypto.Cmac", a.i(0), 2, key.size()); // the CBC variant names the block cipher
		Params p;
		p.utf8(OSSL_MAC_PARAM_CIPHER, cipher);
		return newMac(a, "Crypto.Cmac", "CMAC", key, p);
	});
	m.enumeration("KmacVariant", "The security level of KMAC.", {{"BITS_128", 1}, {"BITS_256", 2}});
	Class &Km = m.cls("Kmac", "KMAC, the keyed SHA-3 based code. Made by Kmac(variant, key, length, custom). Methods: see Mac.");
	Km.inherits(M);
	Km.ctor({{"variant", "KmacVariant"}, {"key", DATA}, {"length?", "int"}, {"custom?", DATA}}, keyDoc + " length is the number of output bytes (default 32 or 64); custom is an optional customization string.", [](Args &a) -> void * {
		std::string key = dataArg(a, 1, "Crypto.Kmac"), custom = a.has(3) ? dataArg(a, 3, "Crypto.Kmac") : "";
		size_t len = (size_t)(a.has(2) ? lenArg(a, 2, "Crypto.Kmac", "length", 1, 1 << 20) : (a.i(0) == 1 ? 32 : 64));
		Params p;
		p.size(OSSL_MAC_PARAM_SIZE, len);
		if (!custom.empty())
			p.octets(OSSL_MAC_PARAM_CUSTOM, custom);
		return newMac(a, "Crypto.Kmac", a.i(0) == 1 ? "KMAC-128" : "KMAC-256", key, p);
	});
	Class &Po = m.cls("Poly1305", "The Poly1305 one-time authenticator. Made by Poly1305(key); the key is 32 bytes and must never be used for two messages. Methods: see Mac.");
	Po.inherits(M);
	Po.ctor({{"key", DATA}}, "key is 32 bytes: a str (taken as its bytes) or bytes.", [](Args &a) -> void * {
		Params p;
		return newMac(a, "Crypto.Poly1305", "POLY1305", dataArg(a, 0, "Crypto.Poly1305"), p);
	});
	m.fn("hmac", {{"algorithm", "HashAlgorithm"}, {"key", DATA}, {"data", DATA}}, "list[int]", "HMAC of data with key, as bytes. " + keyDoc, [](Args &a) {
		std::unique_ptr<MacBox> b(hmacBox(a, "Crypto.hmac", a.i(0), dataArg(a, 1, "Crypto.hmac")));
		std::string d = dataArg(a, 2, "Crypto.hmac");
		EVP_MAC_update(b->ctx, u(d), d.size());
		return bytesValue(macFinal(a, "Crypto.hmac", b.get()));
	});
	m.fn("hex_hmac", {{"algorithm", "HashAlgorithm"}, {"key", DATA}, {"data", DATA}}, "str", "HMAC of data with key, as hex text. " + keyDoc, [](Args &a) {
		std::unique_ptr<MacBox> b(hmacBox(a, "Crypto.hex_hmac", a.i(0), dataArg(a, 1, "Crypto.hex_hmac")));
		std::string d = dataArg(a, 2, "Crypto.hex_hmac");
		EVP_MAC_update(b->ctx, u(d), d.size());
		return Value::String(hexOf(macFinal(a, "Crypto.hex_hmac", b.get())));
	});
}
