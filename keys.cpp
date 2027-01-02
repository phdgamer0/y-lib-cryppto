// Key pairs: generate, load, save, sign, verify, RSA encryption, key agreement, key encapsulation.
#include "shared.hpp"
#include <openssl/core_names.h>
#include <openssl/pem.h>
#include <openssl/pkcs12.h>
#include <openssl/rsa.h>
#include <openssl/x509.h>
using namespace ymmlib;

enum { KT_RSA = 1, EC, ED25519, ED448, X25519, X448, ML_DSA_44, ML_DSA_65, ML_DSA_87, ML_KEM_512, ML_KEM_768, ML_KEM_1024 };
static const char *TYPE_NAMES[] = {"", "RSA", "EC", "ED25519", "ED448", "X25519", "X448", "ML-DSA-44", "ML-DSA-65", "ML-DSA-87", "ML-KEM-512", "ML-KEM-768", "ML-KEM-1024"};
static const char *CURVES[] = {"", "P-256", "P-384", "P-521", "secp256k1", "brainpoolP256r1", "brainpoolP384r1", "brainpoolP512r1"};
enum { PKCS1 = 1, OAEP, PSS };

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
static int passCallback(char *buf, int size, int, void *arg) { // without a callback OpenSSL would ask on the terminal
	auto *p = static_cast<std::string *>(arg);
	int n = (int)p->size() < size ? (int)p->size() : size;
	memcpy(buf, p->data(), (size_t)n);
	return n;
}
// no digest for the keys that hash inside their signature scheme
static bool noDigest(EVP_PKEY *k) {
	return EVP_PKEY_is_a(k, "ED25519") || EVP_PKEY_is_a(k, "ED448") || EVP_PKEY_is_a(k, "ML-DSA-44") || EVP_PKEY_is_a(k, "ML-DSA-65") || EVP_PKEY_is_a(k, "ML-DSA-87");
}
static long long typeOf(EVP_PKEY *k) {
	for (int i = 1; i <= ML_KEM_1024; i++)
		if (EVP_PKEY_is_a(k, TYPE_NAMES[i]))
			return i;
	return 0;
}
static const EVP_MD *signMd(Args &a, size_t i, Key *k, const std::string &fn) {
	if (noDigest(k->pkey))
		return nullptr;
	return mdOf(a, fn, a.has(i) ? a.i(i) : 4);
}
static EVP_PKEY *publicCopy(EVP_PKEY *k) { // a key with only the public part
	unsigned char *der = nullptr;
	int n = i2d_PUBKEY(k, &der);
	if (n <= 0)
		return nullptr;
	const unsigned char *p = der;
	EVP_PKEY *out = d2i_PUBKEY(nullptr, &p, n);
	OPENSSL_free(der);
	return out;
}

Class *registerKeys(Module &m) {
	m.enumeration("KeyType", "The kind of a key. RSA, EC: sign and verify (RSA also encrypts, EC agrees on secrets). ED25519, ED448, ML_DSA_*: sign and verify. X25519, X448: agree on secrets. ML_KEM_*: encapsulate a secret (post-quantum; OpenSSL 3.5 or later).",
		{{"RSA", KT_RSA}, {"EC", EC}, {"ED25519", ED25519}, {"ED448", ED448}, {"X25519", X25519}, {"X448", X448}, {"ML_DSA_44", ML_DSA_44}, {"ML_DSA_65", ML_DSA_65}, {"ML_DSA_87", ML_DSA_87}, {"ML_KEM_512", ML_KEM_512}, {"ML_KEM_768", ML_KEM_768}, {"ML_KEM_1024", ML_KEM_1024}});
	m.enumeration("EcCurve", "A curve for EC keys.", {{"P256", 1}, {"P384", 2}, {"P521", 3}, {"SECP256K1", 4}, {"BRAINPOOL_P256R1", 5}, {"BRAINPOOL_P384R1", 6}, {"BRAINPOOL_P512R1", 7}});
	m.enumeration("RsaPadding", "How an RSA key signs or encrypts: PKCS1 (signatures: the classic scheme; encryption: old and weak), PSS (signatures: the modern scheme) or OAEP (encryption).", {{"PKCS1", PKCS1}, {"OAEP", OAEP}, {"PSS", PSS}});

	Class &K = m.cls("Key", "A public key, or a key pair (public and private). Made by Key.generate, Key.from_private_pem, Key.from_public_pem and the other from_ functions, or key.public_key().");
	K.resource([](void *p) {
		EVP_PKEY_free(static_cast<Key *>(p)->pkey);
		delete static_cast<Key *>(p);
	});
	Class *kp = &K;
	auto needPrivate = [](Args &a, Key *k, const char *fn) {
		if (!k->priv)
			throw ValueError(std::string("Crypto.Key.") + fn + ": this is a public key; the private key is needed", a.line, a.col);
	};

	K.staticFn("generate", {{"type", "KeyType"}, {"rsa_bits?", "int"}, {"curve?", "EcCurve"}}, "Key", "A new key pair. rsa_bits (default 3072, from 2048) applies to RSA; curve (default P256) to EC.", [kp](Args &a) {
		const std::string fn = "Crypto.Key.generate";
		long long t = a.i(0);
		if (a.has(1) && t != KT_RSA)
			throw ValueError(fn + ": rsa_bits applies to RSA keys only", a.line, a.col);
		if (a.has(2) && t != EC)
			throw ValueError(fn + ": curve applies to EC keys only", a.line, a.col);
		EVP_PKEY *k = t == KT_RSA ? EVP_PKEY_Q_keygen(nullptr, nullptr, "RSA", (size_t)(a.has(1) ? lenArg(a, 1, fn, "rsa_bits", 2048, 16384) : 3072))
				 : t == EC  ? EVP_PKEY_Q_keygen(nullptr, nullptr, "EC", CURVES[a.has(2) ? a.i(2) : 1])
							   : EVP_PKEY_Q_keygen(nullptr, nullptr, TYPE_NAMES[t]);
		if (!k)
			fail(a, fn, std::string("cannot generate the key (") + TYPE_NAMES[t] + " may not be in this OpenSSL)");
		return kp->make(new Key{k, true});
	});
	K.staticFn("from_private_pem", {{"pem", "str"}, {"password?", "str"}}, "Key", "A key pair from PEM text (as written by private_pem). password is needed when the PEM is encrypted.", [kp](Args &a) {
		std::string pem = a.s(0), pw = a.has(1) ? a.s(1) : "";
		BIO *bio = BIO_new_mem_buf(pem.data(), (int)pem.size());
		EVP_PKEY *k = PEM_read_bio_PrivateKey(bio, nullptr, passCallback, &pw);
		BIO_free(bio);
		if (!k)
			fail(a, "Crypto.Key.from_private_pem", "not a private key in PEM form, or the password is wrong");
		return kp->make(new Key{k, true});
	});
	K.staticFn("from_public_pem", {{"pem", "str"}}, "Key", "A public key from PEM text (as written by public_pem).", [kp](Args &a) {
		std::string pem = a.s(0);
		BIO *bio = BIO_new_mem_buf(pem.data(), (int)pem.size());
		EVP_PKEY *k = PEM_read_bio_PUBKEY(bio, nullptr, nullptr, nullptr);
		BIO_free(bio);
		if (!k)
			fail(a, "Crypto.Key.from_public_pem", "not a public key in PEM form");
		return kp->make(new Key{k, false});
	});
	K.staticFn("from_private_der", {{"der", DATA}, {"password?", "str"}}, "Key", "A key pair from DER bytes (PKCS#8, plain or encrypted with password).", [kp](Args &a) {
		std::string der = dataArg(a, 0, "Crypto.Key.from_private_der"), pw = a.has(1) ? a.s(1) : "";
		BIO *bio = BIO_new_mem_buf(der.data(), (int)der.size());
		EVP_PKEY *k = nullptr;
		if (X509_SIG *sig = d2i_PKCS8_bio(bio, nullptr)) { // the encrypted form
			X509_SIG_free(sig);
			BIO_reset(bio);
			PKCS8_PRIV_KEY_INFO *info = nullptr;
			if (X509_SIG *s2 = d2i_PKCS8_bio(bio, nullptr)) {
				info = PKCS8_decrypt(s2, pw.data(), (int)pw.size());
				X509_SIG_free(s2);
			}
			if (info) {
				k = EVP_PKCS82PKEY(info);
				PKCS8_PRIV_KEY_INFO_free(info);
			}
		} else {
			ERR_clear_error();
			BIO_reset(bio);
			k = d2i_PrivateKey_bio(bio, nullptr);
		}
		BIO_free(bio);
		if (!k)
			fail(a, "Crypto.Key.from_private_der", "not a private key in DER form, or the password is wrong");
		return kp->make(new Key{k, true});
	});
	K.staticFn("from_public_der", {{"der", DATA}}, "Key", "A public key from DER bytes (SubjectPublicKeyInfo).", [kp](Args &a) {
		std::string der = dataArg(a, 0, "Crypto.Key.from_public_der");
		const unsigned char *p = u(der);
		EVP_PKEY *k = d2i_PUBKEY(nullptr, &p, (long)der.size());
		if (!k)
			fail(a, "Crypto.Key.from_public_der", "not a public key in DER form");
		return kp->make(new Key{k, false});
	});
	K.staticFn("from_raw_private", {{"type", "KeyType"}, {"raw", DATA}}, "Key", "A key pair from the raw private bytes (ED25519, ED448, X25519, X448: 32 or 57 or 56 bytes; ML_DSA and ML_KEM: the seed).", [kp](Args &a) {
		const std::string fn = "Crypto.Key.from_raw_private";
		std::string raw = dataArg(a, 1, fn);
		EVP_PKEY *k = a.i(0) >= ED25519 && a.i(0) <= X448 ? EVP_PKEY_new_raw_private_key_ex(nullptr, TYPE_NAMES[a.i(0)], nullptr, u(raw), raw.size()) : nullptr;
		if (!k && a.i(0) >= ML_DSA_44) {
			Params p;
			p.octets("seed", raw);
			EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_name(nullptr, TYPE_NAMES[a.i(0)], nullptr);
			if (ctx && EVP_PKEY_fromdata_init(ctx) > 0)
				EVP_PKEY_fromdata(ctx, &k, EVP_PKEY_KEYPAIR, const_cast<OSSL_PARAM *>(p.get()));
			EVP_PKEY_CTX_free(ctx);
		}
		if (!k)
			fail(a, fn, "bad raw key for this type (RSA and EC have no raw form)");
		return kp->make(new Key{k, true});
	});
	K.staticFn("from_raw_public", {{"type", "KeyType"}, {"raw", DATA}}, "Key", "A public key from its raw bytes (ED25519, ED448, X25519, X448, ML_DSA_*, ML_KEM_*).", [kp](Args &a) {
		const std::string fn = "Crypto.Key.from_raw_public";
		std::string raw = dataArg(a, 1, fn);
		EVP_PKEY *k = a.i(0) >= ED25519 ? EVP_PKEY_new_raw_public_key_ex(nullptr, TYPE_NAMES[a.i(0)], nullptr, u(raw), raw.size()) : nullptr;
		if (!k)
			fail(a, fn, "bad raw key for this type (RSA and EC have no raw form)");
		return kp->make(new Key{k, false});
	});

	K.method("type", {}, "KeyType", "The kind of key, a member of KeyType.", [](Args &a) {
		long long t = typeOf(a.handle<Key>()->pkey);
		return t ? Value::Int(t) : Value::None();
	});
	K.method("bits", {}, "int", "Key size in bits.", [](Args &a) { return Value::Int(EVP_PKEY_get_bits(a.handle<Key>()->pkey)); });
	K.method("security_bits", {}, "int", "The security strength in bits (RSA 3072 is 128).", [](Args &a) { return Value::Int(EVP_PKEY_get_security_bits(a.handle<Key>()->pkey)); });
	K.method("curve", {}, "EcCurve | None", "The curve of an EC key (a member of EcCurve), else None.", [](Args &a) {
		EVP_PKEY *k = a.handle<Key>()->pkey;
		char name[80] = "";
		size_t n = 0;
		if (!EVP_PKEY_is_a(k, "EC") || !EVP_PKEY_get_utf8_string_param(k, OSSL_PKEY_PARAM_GROUP_NAME, name, sizeof name, &n))
			return Value::None();
		for (int i = 1; i <= 7; i++)
			if (lowerOf(CURVES[i]) == lowerOf(name) || (i == 1 && std::string(name) == "prime256v1") || (i == 2 && std::string(name) == "secp384r1") || (i == 3 && std::string(name) == "secp521r1"))
				return Value::Int(i);
		return Value::None();
	});
	K.method("is_private", {}, "bool", "True when the private part is present.", [](Args &a) { return Value::Bool(a.handle<Key>()->priv); });
	K.method("matches", {{"other", "Key"}}, "bool", "True when the other key has the same public part.", [kp](Args &a) {
		Key *o = a.handle<Key>(0, *kp);
		return Value::Bool(EVP_PKEY_eq(a.handle<Key>()->pkey, o->pkey) == 1);
	});
	K.method("public_key", {}, "Key", "A new Key with only the public part: safe to hand to others.", [kp](Args &a) {
		EVP_PKEY *c = publicCopy(a.handle<Key>()->pkey);
		if (!c)
			fail(a, "Crypto.Key.public_key", "cannot copy the public part");
		return kp->make(new Key{c, false});
	});
	K.method("public_pem", {}, "str", "The public key as PEM text. Safe to give away.", [](Args &a) {
		Key *k = a.handle<Key>();
		return Value::String(pemOf(a, "Crypto.Key.public_pem", [k](BIO *b) { return PEM_write_bio_PUBKEY(b, k->pkey); }));
	});
	K.method("private_pem", {{"password?", "str"}}, "str", "The key pair as PEM text (PKCS#8). With a password the text is encrypted with AES-256. Keep it secret.", [needPrivate](Args &a) {
		Key *k = a.handle<Key>();
		needPrivate(a, k, "private_pem");
		std::string pw = a.has(0) ? a.s(0) : "";
		return Value::String(pemOf(a, "Crypto.Key.private_pem", [&](BIO *b) {
			return pw.empty() ? PEM_write_bio_PKCS8PrivateKey(b, k->pkey, nullptr, nullptr, 0, nullptr, nullptr)
									: PEM_write_bio_PKCS8PrivateKey(b, k->pkey, EVP_aes_256_cbc(), pw.data(), (int)pw.size(), nullptr, nullptr);
		}));
	});
	K.method("public_der", {}, "list[int]", "The public key as DER bytes (SubjectPublicKeyInfo).", [](Args &a) {
		unsigned char *der = nullptr;
		int n = i2d_PUBKEY(a.handle<Key>()->pkey, &der);
		if (n <= 0)
			fail(a, "Crypto.Key.public_der", "cannot encode the key");
		std::string out(reinterpret_cast<char *>(der), (size_t)n);
		OPENSSL_free(der);
		return bytesValue(out);
	});
	K.method("private_der", {{"password?", "str"}}, "list[int]", "The key pair as DER bytes (PKCS#8), encrypted with AES-256 when a password is given. Keep it secret.", [needPrivate](Args &a) {
		Key *k = a.handle<Key>();
		needPrivate(a, k, "private_der");
		std::string pw = a.has(0) ? a.s(0) : "";
		BIO *bio = BIO_new(BIO_s_mem());
		int ok = pw.empty() ? i2d_PKCS8PrivateKey_bio(bio, k->pkey, nullptr, nullptr, 0, nullptr, nullptr)
								  : i2d_PKCS8PrivateKey_bio(bio, k->pkey, EVP_aes_256_cbc(), pw.data(), (int)pw.size(), nullptr, nullptr);
		char *p = nullptr;
		long n = ok ? BIO_get_mem_data(bio, &p) : 0;
		std::string out(p ? p : "", (size_t)n);
		BIO_free(bio);
		if (!ok)
			fail(a, "Crypto.Key.private_der", "cannot encode the key");
		return bytesValue(out);
	});
	K.method("raw_public", {}, "list[int]", "The raw public key bytes (ED25519, ED448, X25519, X448, ML_DSA_*, ML_KEM_*).", [](Args &a) {
		EVP_PKEY *k = a.handle<Key>()->pkey;
		size_t n = 0;
		if (!EVP_PKEY_get_raw_public_key(k, nullptr, &n))
			fail(a, "Crypto.Key.raw_public", "this key type has no raw form (use public_der)");
		std::string out(n, '\0');
		EVP_PKEY_get_raw_public_key(k, reinterpret_cast<unsigned char *>(&out[0]), &n);
		out.resize(n);
		return bytesValue(out);
	});
	K.method("raw_private", {}, "list[int]", "The raw private key bytes (ED25519, ED448, X25519, X448). Keep it secret.", [needPrivate](Args &a) {
		Key *k = a.handle<Key>();
		needPrivate(a, k, "raw_private");
		size_t n = 0;
		if (!EVP_PKEY_get_raw_private_key(k->pkey, nullptr, &n))
			fail(a, "Crypto.Key.raw_private", "this key type has no raw form (use private_der)");
		std::string out(n, '\0');
		EVP_PKEY_get_raw_private_key(k->pkey, reinterpret_cast<unsigned char *>(&out[0]), &n);
		out.resize(n);
		return bytesValue(out);
	});

	K.method("sign", {{"data", DATA}, {"algorithm?", "HashAlgorithm"}, {"padding?", "RsaPadding"}}, "list[int]", "Signature of data with the private key (RSA, EC, ED25519, ED448, ML_DSA_*). algorithm (default SHA256) is not used by the keys that hash inside. padding PKCS1 (default) or PSS applies to RSA.", [needPrivate](Args &a) {
		Key *k = a.handle<Key>();
		needPrivate(a, k, "sign");
		std::string d = dataArg(a, 0, "Crypto.Key.sign");
		if (a.has(2) && a.i(2) == OAEP)
			throw ValueError("Crypto.Key.sign: OAEP is for encryption; sign with PKCS1 or PSS", a.line, a.col);
		EVP_MD_CTX *ctx = EVP_MD_CTX_new();
		EVP_PKEY_CTX *pc = nullptr;
		size_t n = 0;
		std::string sig;
		bool ok = EVP_DigestSignInit(ctx, &pc, signMd(a, 1, k, "Crypto.Key.sign"), nullptr, k->pkey) > 0;
		if (ok && a.has(2) && a.i(2) == PSS)
			ok = EVP_PKEY_is_a(k->pkey, "RSA") && EVP_PKEY_CTX_set_rsa_padding(pc, RSA_PKCS1_PSS_PADDING) > 0 && EVP_PKEY_CTX_set_rsa_pss_saltlen(pc, RSA_PSS_SALTLEN_DIGEST) > 0;
		ok = ok && EVP_DigestSign(ctx, nullptr, &n, u(d), d.size()) > 0;
		if (ok) {
			sig.resize(n);
			ok = EVP_DigestSign(ctx, reinterpret_cast<unsigned char *>(&sig[0]), &n, u(d), d.size()) > 0;
			sig.resize(n);
		}
		EVP_MD_CTX_free(ctx);
		if (!ok)
			fail(a, "Crypto.Key.sign", "this key cannot sign this way (PSS needs an RSA key; X25519, X448 and ML_KEM keys never sign)");
		return bytesValue(sig);
	});
	K.method("verify", {{"data", DATA}, {"signature", "list[int]"}, {"algorithm?", "HashAlgorithm"}, {"padding?", "RsaPadding"}}, "bool", "True when the signature of data was made by this key's private part. Use the same algorithm and padding as sign.", [](Args &a) {
		Key *k = a.handle<Key>();
		std::string d = dataArg(a, 0, "Crypto.Key.verify"), sig = bytesOf(a.v(1), "Crypto.Key.verify", a.line, a.col);
		if (a.has(3) && a.i(3) == OAEP)
			throw ValueError("Crypto.Key.verify: OAEP is for encryption; verify with PKCS1 or PSS", a.line, a.col);
		EVP_MD_CTX *ctx = EVP_MD_CTX_new();
		EVP_PKEY_CTX *pc = nullptr;
		bool ok = EVP_DigestVerifyInit(ctx, &pc, signMd(a, 2, k, "Crypto.Key.verify"), nullptr, k->pkey) > 0;
		if (ok && a.has(3) && a.i(3) == PSS)
			ok = EVP_PKEY_is_a(k->pkey, "RSA") && EVP_PKEY_CTX_set_rsa_padding(pc, RSA_PKCS1_PSS_PADDING) > 0 && EVP_PKEY_CTX_set_rsa_pss_saltlen(pc, RSA_PSS_SALTLEN_DIGEST) > 0;
		if (!ok) {
			EVP_MD_CTX_free(ctx);
			fail(a, "Crypto.Key.verify", "this key cannot verify this way (PSS needs an RSA key; X25519, X448 and ML_KEM keys never sign)");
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
			throw ValueError(fn + ": only an RSA key encrypts directly; with other keys use derive, then hkdf, then Crypto.encrypt", a.line, a.col);
		long long pad = a.has(1) ? a.i(1) : (long long)OAEP;
		if (pad == PSS)
			throw ValueError(fn + ": PSS is for signatures; use OAEP or PKCS1", a.line, a.col);
		std::string d = dataArg(a, 0, fn), out;
		EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new(k->pkey, nullptr);
		size_t n = 0;
		auto step = enc ? EVP_PKEY_encrypt : EVP_PKEY_decrypt;
		bool ok = ctx && (enc ? EVP_PKEY_encrypt_init(ctx) : EVP_PKEY_decrypt_init(ctx)) > 0 && EVP_PKEY_CTX_set_rsa_padding(ctx, pad == OAEP ? RSA_PKCS1_OAEP_PADDING : RSA_PKCS1_PADDING) > 0;
		if (ok && pad == OAEP) {
			const EVP_MD *md = mdOf(a, fn, a.has(2) ? a.i(2) : 4);
			ok = EVP_PKEY_CTX_set_rsa_oaep_md(ctx, md) > 0 && EVP_PKEY_CTX_set_rsa_mgf1_md(ctx, md) > 0;
		}
		ok = ok && step(ctx, nullptr, &n, u(d), d.size()) > 0;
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
	K.method("encrypt", {{"data", DATA}, {"padding?", "RsaPadding"}, {"algorithm?", "HashAlgorithm"}}, "list[int]", "Encrypt a short secret (such as a cipher key) to this RSA key. padding OAEP (default) or PKCS1; algorithm (default SHA256) is the OAEP digest. Only the private key can read it.", [rsa](Args &a) { return rsa(a, true); });
	K.method("decrypt", {{"data", DATA}, {"padding?", "RsaPadding"}, {"algorithm?", "HashAlgorithm"}}, "list[int]", "Decrypt what encrypt made, with the RSA private key (same padding and algorithm).", [rsa](Args &a) { return rsa(a, false); });
	K.method("derive", {{"peer", "Key"}}, "list[int]", "The secret shared by this private key and the other side's public key (EC, X25519, X448). Both sides get the same bytes; pass them through hkdf before use as a cipher key.", [needPrivate, kp](Args &a) {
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
			fail(a, "Crypto.Key.derive", "these two keys cannot agree on a secret (both must be EC on one curve, or both X25519, or both X448)");
		return bytesValue(out);
	});
	K.method("encapsulate", {}, "tuple[list[int], list[int]]", "With a public ML_KEM key: a tuple (ciphertext, secret). Send the ciphertext; the holder of the private key gets the same secret from decapsulate.", [](Args &a) {
		Key *k = a.handle<Key>();
		EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new(k->pkey, nullptr);
		size_t cl = 0, sl = 0;
		std::string ct, secret;
		bool ok = ctx && EVP_PKEY_encapsulate_init(ctx, nullptr) > 0 && EVP_PKEY_encapsulate(ctx, nullptr, &cl, nullptr, &sl) > 0;
		if (ok) {
			ct.resize(cl);
			secret.resize(sl);
			ok = EVP_PKEY_encapsulate(ctx, reinterpret_cast<unsigned char *>(&ct[0]), &cl, reinterpret_cast<unsigned char *>(&secret[0]), &sl) > 0;
			ct.resize(cl);
			secret.resize(sl);
		}
		EVP_PKEY_CTX_free(ctx);
		if (!ok)
			fail(a, "Crypto.Key.encapsulate", "this key cannot encapsulate (it must be an ML_KEM key)");
		return Value::Tuple({bytesValue(ct), bytesValue(secret)});
	});
	K.method("decapsulate", {{"ciphertext", DATA}}, "list[int]", "With a private ML_KEM key: the secret that the ciphertext from encapsulate holds.", [needPrivate](Args &a) {
		Key *k = a.handle<Key>();
		needPrivate(a, k, "decapsulate");
		std::string ct = dataArg(a, 0, "Crypto.Key.decapsulate"), secret;
		EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new(k->pkey, nullptr);
		size_t sl = 0;
		bool ok = ctx && EVP_PKEY_decapsulate_init(ctx, nullptr) > 0 && EVP_PKEY_decapsulate(ctx, nullptr, &sl, u(ct), ct.size()) > 0;
		if (ok) {
			secret.resize(sl);
			ok = EVP_PKEY_decapsulate(ctx, reinterpret_cast<unsigned char *>(&secret[0]), &sl, u(ct), ct.size()) > 0;
			secret.resize(sl);
		}
		EVP_PKEY_CTX_free(ctx);
		if (!ok)
			fail(a, "Crypto.Key.decapsulate", "cannot decapsulate (the key must be an ML_KEM private key, the ciphertext one of its encapsulations)");
		return bytesValue(secret);
	});
	return kp;
}
