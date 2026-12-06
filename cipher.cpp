// Symmetric ciphers: a streaming Cipher object, and encrypt / decrypt for one message.
#include "shared.hpp"
#include <map>
#include <openssl/rand.h>
using namespace ymmlib;

enum { AES = 1, ARIA, CAMELLIA, SM4, DES_EDE3, CHACHA20, CHACHA20_POLY1305 };
enum { ECB = 1, CBC, CFB, CFB8, OFB, CTR, GCM, CCM, OCB, XTS, STREAM };
static const char *MODE_NAMES[] = {"", "ECB", "CBC", "CFB", "CFB8", "OFB", "CTR", "GCM", "CCM", "OCB", "XTS"};

std::string cipherName(Args &a, const std::string &fn, long long alg, long long mode, size_t keyLen) {
	if (alg == CHACHA20 || alg == CHACHA20_POLY1305) {
		if (keyLen != 32)
			throw ValueError(fn + ": ChaCha20 needs a key of 32 bytes, got " + std::to_string(keyLen), a.line, a.col);
		return alg == CHACHA20 ? "ChaCha20" : "ChaCha20-Poly1305";
	}
	if (mode == STREAM)
		throw ValueError(fn + ": the mode STREAM goes only with CHACHA20 and CHACHA20_POLY1305", a.line, a.col);
	std::string m = MODE_NAMES[mode];
	if (alg == SM4) {
		if (keyLen != 16)
			throw ValueError(fn + ": SM4 needs a key of 16 bytes, got " + std::to_string(keyLen), a.line, a.col);
		return "SM4-" + m;
	}
	if (alg == DES_EDE3) {
		if (keyLen != 24)
			throw ValueError(fn + ": DES_EDE3 needs a key of 24 bytes, got " + std::to_string(keyLen), a.line, a.col);
		return mode == ECB ? "DES-EDE3" : "DES-EDE3-" + m;
	}
	size_t bits = mode == XTS ? keyLen * 4 : keyLen * 8;
	if (!(bits == 256 || bits == 128 || (bits == 192 && mode != XTS)))
		throw ValueError(fn + ": the key must have " + (mode == XTS ? "32 or 64" : "16, 24 or 32") + " bytes, got " + std::to_string(keyLen), a.line, a.col);
	static const char *base[] = {"", "AES", "ARIA", "CAMELLIA"};
	return std::string(base[alg]) + "-" + std::to_string(bits) + "-" + m;
}

static const EVP_CIPHER *fetchCipher(Args &a, const std::string &fn, const std::string &name) {
	static std::map<std::string, EVP_CIPHER *> cache; // kept for the life of the library
	auto it = cache.find(name);
	if (it == cache.end()) {
		EVP_CIPHER *c = EVP_CIPHER_fetch(nullptr, name.c_str(), nullptr);
		ERR_clear_error();
		it = cache.emplace(name, c).first;
	}
	if (!it->second)
		throw ValueError(fn + ": this cipher and mode do not go together or are not in this OpenSSL (" + name + ")", a.line, a.col);
	return it->second;
}

namespace {
struct CipherBox {
	EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
	bool enc = true, aead = false, ccm = false, finished = false, tagSet = false;
	std::string tag;
	size_t block = 1;
	~CipherBox() { EVP_CIPHER_CTX_free(ctx); }
};
const size_t TAG = 16;

// ccmTag: for CCM, the tag to check (decrypt); nullptr when encrypting
CipherBox *start(Args &a, const std::string &fn, long long alg, long long mode, bool enc, const std::string &key, const std::string &iv, bool noPad, bool oneShot, const std::string *ccmTag) {
	const EVP_CIPHER *c = fetchCipher(a, fn, cipherName(a, fn, alg, mode, key.size()));
	std::unique_ptr<CipherBox> b(new CipherBox);
	b->enc = enc;
	b->aead = EVP_CIPHER_get_flags(c) & EVP_CIPH_FLAG_AEAD_CIPHER;
	b->ccm = alg < CHACHA20 && mode == CCM;
	b->block = (size_t)EVP_CIPHER_get_block_size(c);
	if (b->ccm && !oneShot)
		throw ValueError(fn + ": CCM needs the whole message at once: use Crypto.encrypt and Crypto.decrypt", a.line, a.col);
	if ((int)key.size() != EVP_CIPHER_get_key_length(c))
		throw ValueError(fn + ": the key must have " + std::to_string(EVP_CIPHER_get_key_length(c)) + " bytes, got " + std::to_string(key.size()), a.line, a.col);
	if (b->aead && iv.empty())
		throw ValueError(fn + ": an authenticated cipher needs a nonce (12 bytes is the usual size)", a.line, a.col);
	if (!b->aead && (int)iv.size() != EVP_CIPHER_get_iv_length(c))
		throw ValueError(fn + ": this cipher needs an iv of " + std::to_string(EVP_CIPHER_get_iv_length(c)) + " bytes, got " + std::to_string(iv.size()), a.line, a.col);
	if (!EVP_CipherInit_ex(b->ctx, c, nullptr, nullptr, nullptr, enc))
		fail(a, fn, "cannot start the cipher");
	if (b->aead && !EVP_CIPHER_CTX_ctrl(b->ctx, EVP_CTRL_AEAD_SET_IVLEN, (int)iv.size(), nullptr)) {
		ERR_clear_error();
		throw ValueError(fn + ": this nonce length is not allowed for this cipher (" + std::to_string(iv.size()) + " bytes)", a.line, a.col);
	}
	if (b->ccm && !EVP_CIPHER_CTX_ctrl(b->ctx, EVP_CTRL_AEAD_SET_TAG, (int)TAG, ccmTag ? const_cast<char *>(ccmTag->data()) : nullptr))
		fail(a, fn, "cannot set the tag length");
	if (!EVP_CipherInit_ex(b->ctx, nullptr, nullptr, u(key), iv.empty() ? nullptr : u(iv), enc))
		fail(a, fn, "cannot set the key and nonce");
	if (noPad)
		EVP_CIPHER_CTX_set_padding(b->ctx, 0);
	return b.release();
}
std::string update(Args &a, const std::string &fn, CipherBox *b, const std::string &in) {
	int n = 0;
	std::string out(in.size() + b->block + 16, '\0');
	if (!EVP_CipherUpdate(b->ctx, reinterpret_cast<unsigned char *>(&out[0]), &n, u(in), (int)in.size())) {
		if (b->ccm && !b->enc) {
			ERR_clear_error();
			throw ValueError(fn + ": the data, the extra data, the nonce or the key is wrong (the tag does not match)", a.line, a.col);
		}
		fail(a, fn, "cipher failed");
	}
	out.resize((size_t)n);
	return out;
}
std::string finish(Args &a, const std::string &fn, CipherBox *b) {
	int m = 0;
	std::string out(b->block + 16, '\0');
	if (!EVP_CipherFinal_ex(b->ctx, reinterpret_cast<unsigned char *>(&out[0]), &m)) {
		ERR_clear_error();
		throw ValueError(fn + (b->aead ? ": the data, the extra data, the nonce or the key is wrong (the tag does not match)" : ": wrong key, iv or padding, or the data is cut off"), a.line, a.col);
	}
	out.resize((size_t)m);
	b->finished = true;
	if (b->aead && b->enc) {
		b->tag.assign(TAG, '\0');
		if (!EVP_CIPHER_CTX_ctrl(b->ctx, EVP_CTRL_AEAD_GET_TAG, (int)TAG, &b->tag[0]))
			fail(a, fn, "cannot read the tag");
	}
	return out;
}
void alive(Args &a, const std::string &fn, CipherBox *b) {
	if (b->finished)
		throw ValueError(fn + ": finish() was called already; make a new Cipher", a.line, a.col);
}
Value oneShot(Args &a, bool enc) {
	const std::string fn = enc ? "Crypto.encrypt" : "Crypto.decrypt";
	std::string key = dataArg(a, 2, fn), iv = a.has(3) ? dataArg(a, 3, fn) : "", in = dataArg(a, 4, fn), aad = a.has(5) ? dataArg(a, 5, fn) : "";
	bool noPad = a.has(6) && a.i(6) == 2;
	bool ccm = a.i(0) < CHACHA20 && a.i(1) == CCM;
	std::string tag;
	bool aeadLike = ccm || (a.i(0) < CHACHA20 && (a.i(1) == GCM || a.i(1) == OCB)) || a.i(0) == CHACHA20_POLY1305;
	if (aeadLike && !enc) {
		if (in.size() < TAG)
			throw ValueError(fn + ": the input is shorter than the 16-byte tag", a.line, a.col);
		tag = in.substr(in.size() - TAG);
		in.resize(in.size() - TAG);
	}
	std::unique_ptr<CipherBox> b(start(a, fn, a.i(0), a.i(1), enc, key, iv, noPad, true, ccm && !enc ? &tag : nullptr));
	if (!b->aead && !aad.empty())
		throw ValueError(fn + ": this cipher is not an authenticated cipher, it takes no extra data", a.line, a.col);
	std::string out;
	int n = 0;
	if (ccm && !EVP_CipherUpdate(b->ctx, nullptr, &n, nullptr, (int)in.size()))
		fail(a, fn, "cannot set the message length");
	if (!aad.empty() && !EVP_CipherUpdate(b->ctx, nullptr, &n, u(aad), (int)aad.size()))
		fail(a, fn, "cannot add the extra data");
	if (b->aead && !enc && !ccm && !EVP_CIPHER_CTX_ctrl(b->ctx, EVP_CTRL_AEAD_SET_TAG, (int)TAG, &tag[0]))
		fail(a, fn, "cannot set the tag");
	out = update(a, fn, b.get(), in);
	if (ccm) {
		if (enc) {
			std::string t(TAG, '\0');
			if (!EVP_CIPHER_CTX_ctrl(b->ctx, EVP_CTRL_AEAD_GET_TAG, (int)TAG, &t[0]))
				fail(a, fn, "cannot read the tag");
			out += t;
		}
	} else {
		out += finish(a, fn, b.get());
		if (b->aead && enc)
			out += b->tag;
	}
	return bytesValue(out);
}
} // namespace

void registerCipher(Module &m) {
	m.enumeration("CipherAlgorithm", "A symmetric cipher. AES, ARIA, CAMELLIA, SM4 and DES_EDE3 need a CipherMode; the key length picks the variant (AES: 16, 24 or 32 bytes). CHACHA20_POLY1305 is authenticated.",
		{{"AES", AES}, {"ARIA", ARIA}, {"CAMELLIA", CAMELLIA}, {"SM4", SM4}, {"DES_EDE3", DES_EDE3}, {"CHACHA20", CHACHA20}, {"CHACHA20_POLY1305", CHACHA20_POLY1305}});
	m.enumeration("CipherMode", "How a block cipher handles messages longer than a block. GCM, CCM and OCB are authenticated (prefer them); ECB is not safe for data. XTS is for disk sectors (key of 32 or 64 bytes). STREAM goes with the CHACHA20 algorithms.",
		{{"ECB", ECB}, {"CBC", CBC}, {"CFB", CFB}, {"CFB8", CFB8}, {"OFB", OFB}, {"CTR", CTR}, {"GCM", GCM}, {"CCM", CCM}, {"OCB", OCB}, {"XTS", XTS}, {"STREAM", STREAM}});
	m.enumeration("CipherDirection", "Whether a Cipher object encrypts or decrypts.", {{"ENCRYPT", 1}, {"DECRYPT", 2}});
	m.enumeration("CipherPadding", "Padding of the last block in ECB and CBC: PKCS7 (the default) or NONE (the data must then fill whole blocks).", {{"PKCS7", 1}, {"NONE", 2}});

	const std::string common = " The nonce or iv: GCM and CCM take 12 bytes (CCM 7 to 13), CBC and CTR 16, ChaCha20-Poly1305 12; ECB none (give None). Never use a nonce twice with one key. Keys and data are a str (taken as its bytes) or bytes.";
	m.fn("encrypt", {{"algorithm", "CipherAlgorithm"}, {"mode", "CipherMode"}, {"key", DATA}, {"iv", std::string(DATA) + " | None"}, {"data", DATA}, {"aad?", DATA}, {"padding?", "CipherPadding"}}, "list[int]",
		"Encrypt a whole message. With an authenticated cipher the 16-byte tag is appended to the result, and aad is data that is authenticated but not encrypted." + common, [](Args &a) { return oneShot(a, true); });
	m.fn("decrypt", {{"algorithm", "CipherAlgorithm"}, {"mode", "CipherMode"}, {"key", DATA}, {"iv", std::string(DATA) + " | None"}, {"data", DATA}, {"aad?", DATA}, {"padding?", "CipherPadding"}}, "list[int]",
		"Decrypt the result of encrypt. With an authenticated cipher a wrong key, nonce, aad or a changed message raises ValueError." + common, [](Args &a) { return oneShot(a, false); });

	Class &C = m.cls("Cipher", "A cipher that works on a message piece by piece. Made by Cipher(algorithm, mode, direction, key, iv): feed update(), end with finish(). An authenticated cipher takes update_aad() first; after encrypting, tag() gives the tag, and before finishing a decryption set_tag() must give it.");
	C.resource([](void *p) { delete static_cast<CipherBox *>(p); });
	C.ctor({{"algorithm", "CipherAlgorithm"}, {"mode", "CipherMode"}, {"direction", "CipherDirection"}, {"key", DATA}, {"iv", std::string(DATA) + " | None"}, {"padding?", "CipherPadding"}}, "iv: see encrypt. Not for CCM (use encrypt and decrypt).", [](Args &a) -> void * {
		return start(a, "Crypto.Cipher", a.i(0), a.i(1), a.i(2) == 1, dataArg(a, 3, "Crypto.Cipher"), a.has(4) ? dataArg(a, 4, "Crypto.Cipher") : "", a.has(5) && a.i(5) == 2, false, nullptr);
	});
	C.method("update", {{"data", DATA}}, "list[int]", "Encrypt or decrypt more data; returns the bytes that are ready (a block cipher holds back an incomplete block until finish).", [](Args &a) {
		CipherBox *b = a.handle<CipherBox>();
		alive(a, "Crypto.Cipher.update", b);
		return bytesValue(update(a, "Crypto.Cipher.update", b, dataArg(a, 0, "Crypto.Cipher.update")));
	});
	C.method("update_aad", {{"data", DATA}}, "None", "Add data that is authenticated but not encrypted (authenticated ciphers only; before the first update).", [](Args &a) {
		CipherBox *b = a.handle<CipherBox>();
		alive(a, "Crypto.Cipher.update_aad", b);
		if (!b->aead)
			throw ValueError("Crypto.Cipher.update_aad: this cipher is not an authenticated cipher", a.line, a.col);
		std::string d = dataArg(a, 0, "Crypto.Cipher.update_aad");
		int n = 0;
		if (!EVP_CipherUpdate(b->ctx, nullptr, &n, u(d), (int)d.size()))
			fail(a, "Crypto.Cipher.update_aad", "cannot add the data");
		return Value::None();
	});
	C.method("set_tag", {{"tag", DATA}}, "None", "Give the 16-byte tag that finish() checks (decryption with an authenticated cipher).", [](Args &a) {
		CipherBox *b = a.handle<CipherBox>();
		alive(a, "Crypto.Cipher.set_tag", b);
		std::string t = dataArg(a, 0, "Crypto.Cipher.set_tag");
		if (!b->aead || b->enc)
			throw ValueError("Crypto.Cipher.set_tag: only a decrypting authenticated cipher takes a tag", a.line, a.col);
		if (t.size() != TAG)
			throw ValueError("Crypto.Cipher.set_tag: the tag must have 16 bytes, got " + std::to_string(t.size()), a.line, a.col);
		if (!EVP_CIPHER_CTX_ctrl(b->ctx, EVP_CTRL_AEAD_SET_TAG, (int)TAG, &t[0]))
			fail(a, "Crypto.Cipher.set_tag", "cannot set the tag");
		b->tagSet = true;
		return Value::None();
	});
	C.method("finish", {}, "list[int]", "End the message: returns the last bytes. Decrypting with an authenticated cipher raises ValueError when the tag does not match; a block cipher with padding raises when the padding is wrong.", [](Args &a) {
		CipherBox *b = a.handle<CipherBox>();
		alive(a, "Crypto.Cipher.finish", b);
		if (b->aead && !b->enc && !b->tagSet)
			throw ValueError("Crypto.Cipher.finish: call set_tag() with the tag before finish()", a.line, a.col);
		return bytesValue(finish(a, "Crypto.Cipher.finish", b));
	});
	C.method("tag", {}, "list[int]", "The 16-byte tag of a finished encryption with an authenticated cipher.", [](Args &a) {
		CipherBox *b = a.handle<CipherBox>();
		if (!b->aead || !b->enc || !b->finished)
			throw ValueError("Crypto.Cipher.tag: the tag exists after finish() of an encrypting authenticated cipher", a.line, a.col);
		return bytesValue(b->tag);
	});
	C.method("block_size", {}, "int", "Bytes in one block (1 for a stream cipher).", [](Args &a) { return Value::Int((long long)a.handle<CipherBox>()->block); });
	C.method("key_length", {}, "int", "Bytes in the key.", [](Args &a) { return Value::Int(EVP_CIPHER_CTX_get_key_length(a.handle<CipherBox>()->ctx)); });
	C.method("iv_length", {}, "int", "Bytes in the iv or nonce.", [](Args &a) { return Value::Int(EVP_CIPHER_CTX_get_iv_length(a.handle<CipherBox>()->ctx)); });
	C.method("is_authenticated", {}, "bool", "True for GCM, OCB and ChaCha20-Poly1305.", [](Args &a) { return Value::Bool(a.handle<CipherBox>()->aead); });
}
