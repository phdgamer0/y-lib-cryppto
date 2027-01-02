// X.509 certificates: create (self-signed or signed by an issuer), read, and check a chain.
#include "shared.hpp"
#include <openssl/bn.h>
#include <openssl/err.h>
#include <openssl/pem.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>
#ifdef _WIN32
#include <ws2tcpip.h>
#define timegm _mkgmtime
#else
#include <arpa/inet.h>
#endif
#include <ctime>
using namespace ymmlib;

// OpenSSL 4.1 renamed it; 3.x has only the old name
#if OPENSSL_VERSION_NUMBER >= 0x40100000L
#define STR_LEN ASN1_STRING_get_length
#else
#define STR_LEN ASN1_STRING_length
#endif

static Value nameDict(const X509_NAME *n) {
	ValueMap out;
	for (int i = 0; i < X509_NAME_entry_count(n); i++) {
		const X509_NAME_ENTRY *e = X509_NAME_get_entry(n, i);
		unsigned char *utf8 = nullptr;
		int len = ASN1_STRING_to_UTF8(&utf8, X509_NAME_ENTRY_get_data(e));
		if (len >= 0)
			out[Value::String(OBJ_nid2sn(OBJ_obj2nid(X509_NAME_ENTRY_get_object(e))))] = Value::String(std::string(reinterpret_cast<char *>(utf8), (size_t)len));
		OPENSSL_free(utf8);
	}
	return Value::Dict(out);
}
static std::string timeText(const ASN1_TIME *t) {
	struct tm tm {};
	char buf[32] = "";
	if (ASN1_TIME_to_tm(t, &tm))
		strftime(buf, sizeof buf, "%Y-%m-%dT%H:%M:%SZ", &tm);
	return buf;
}
static void addExt(Args &a, X509 *x, X509 *issuer, int nid, const std::string &value) {
	X509V3_CTX ctx;
	X509V3_set_ctx(&ctx, issuer, x, nullptr, nullptr, 0);
	X509_EXTENSION *e = X509V3_EXT_conf_nid(nullptr, &ctx, nid, value.c_str());
	if (!e)
		fail(a, "Crypto.Certificate.create", "cannot add the extension '" + value + "'");
	X509_add_ext(x, e, -1);
	X509_EXTENSION_free(e);
}
static STACK_OF(X509) *stackOf(Args &a, size_t i, Class *cp) {
	STACK_OF(X509) *st = sk_X509_new_null();
	if (a.has(i))
		for (const auto &e : static_cast<ListObject *>(a.v(i).ref.get())->elements)
			sk_X509_push(st, static_cast<X509 *>(cp->handleOf(e, a.line, a.col)));
	return st;
}
// "" when the chain is valid, else OpenSSL's reason
static std::string chainProblem(Args &a, Class *cp) {
	X509 *cert = static_cast<X509 *>(cp->handleOf(a.all[0], a.line, a.col));
	std::vector<X509 *> roots; // looked up first: a closed certificate raises before anything is allocated
	for (const auto &e : static_cast<ListObject *>(a.v(0).ref.get())->elements)
		roots.push_back(static_cast<X509 *>(cp->handleOf(e, a.line, a.col)));
	if (a.has(1))
		for (const auto &e : static_cast<ListObject *>(a.v(1).ref.get())->elements)
			cp->handleOf(e, a.line, a.col);
	X509_STORE *store = X509_STORE_new();
	for (X509 *r : roots)
		X509_STORE_add_cert(store, r);
	STACK_OF(X509) *mid = stackOf(a, 1, cp);
	X509_STORE_CTX *ctx = X509_STORE_CTX_new();
	std::string why;
	if (!X509_STORE_CTX_init(ctx, store, cert, mid))
		why = "cannot start the check";
	else if (X509_verify_cert(ctx) != 1)
		why = X509_verify_cert_error_string(X509_STORE_CTX_get_error(ctx));
	X509_STORE_CTX_free(ctx);
	sk_X509_free(mid);
	X509_STORE_free(store);
	ERR_clear_error();
	return why;
}


// the DNS names and IP addresses of a subject alternative name extension
static std::vector<Value> namesOf(GENERAL_NAMES *names) {
	std::vector<Value> out;
	for (int i = 0; names && i < sk_GENERAL_NAME_num(names); i++) {
		const GENERAL_NAME *g = sk_GENERAL_NAME_value(names, i);
		if (g->type == GEN_DNS)
			out.push_back(Value::String(std::string(reinterpret_cast<const char *>(ASN1_STRING_get0_data(g->d.dNSName)), (size_t)STR_LEN(g->d.dNSName))));
		else if (g->type == GEN_IPADD) {
			char buf[INET6_ADDRSTRLEN] = "";
			int len = (int)STR_LEN(g->d.iPAddress);
			inet_ntop(len == 4 ? AF_INET : AF_INET6, ASN1_STRING_get0_data(g->d.iPAddress), buf, sizeof buf);
			out.push_back(Value::String(buf));
		}
	}
	GENERAL_NAMES_free(names);
	return out;
}
static std::string sanOf(Args &a, const std::string &fn, const std::vector<Value> &names) {
	std::string san;
	for (const auto &e : names) {
		std::string s = e.asString();
		unsigned char tmp[16];
		bool ip = inet_pton(AF_INET, s.c_str(), tmp) == 1 || inet_pton(AF_INET6, s.c_str(), tmp) == 1;
		if (s.empty() || s.find(',') != std::string::npos)
			throw ValueError(fn + ": bad alternative name '" + s + "'", a.line, a.col);
		san += std::string(san.empty() ? "" : ",") + (ip ? "IP:" : "DNS:") + s;
	}
	return san;
}
static X509_NAME *nameFrom(Args &a, const std::string &fn, const Value &dict) {
	X509_NAME *name = X509_NAME_new();
	for (const auto &kv : static_cast<DictObject *>(dict.ref.get())->items) {
		if (kv.first.type != ValueType::STRING || kv.second.type != ValueType::STRING) {
			X509_NAME_free(name);
			throw TypeError(fn + ": subject must be a dict from str to str", a.line, a.col);
		}
		std::string val = kv.second.asString();
		if (!X509_NAME_add_entry_by_txt(name, kv.first.asString().c_str(), MBSTRING_UTF8, reinterpret_cast<const unsigned char *>(val.data()), (int)val.size(), -1, 0)) {
			X509_NAME_free(name);
			fail(a, fn, "unknown or bad subject part '" + kv.first.asString() + "' (use CN, O, OU, C, ST, L, emailAddress)");
		}
	}
	if (X509_NAME_entry_count(name) == 0) {
		X509_NAME_free(name);
		throw ValueError(fn + ": subject is empty; give at least {\"CN\": \"name\"}", a.line, a.col);
	}
	return name;
}
static std::string pemOf(const std::function<int(BIO *)> &write) {
	BIO *bio = BIO_new(BIO_s_mem());
	write(bio);
	char *p = nullptr;
	long n = BIO_get_mem_data(bio, &p);
	std::string out(p, (size_t)n);
	BIO_free(bio);
	return out;
}
static std::string derOf(Args &a, const std::string &fn, const std::function<int(unsigned char **)> &write) {
	unsigned char *der = nullptr;
	int n = write(&der);
	if (n <= 0)
		fail(a, fn, "cannot encode");
	std::string out(reinterpret_cast<char *>(der), (size_t)n);
	OPENSSL_free(der);
	return out;
}
static const EVP_MD *certMd(Args &a, const std::string &fn, size_t i, EVP_PKEY *k) {
	if (EVP_PKEY_is_a(k, "ED25519") || EVP_PKEY_is_a(k, "ED448") || EVP_PKEY_is_a(k, "ML-DSA-44") || EVP_PKEY_is_a(k, "ML-DSA-65") || EVP_PKEY_is_a(k, "ML-DSA-87"))
		return nullptr;
	return mdOf(a, fn, a.has(i) ? a.i(i) : 4);
}

// a certificate for pub with the given name, signed by signer; issuer is null for a self-signed one
static X509 *build(Args &a, const std::string &fn, X509_NAME *name, EVP_PKEY *pub, Key *signer, long long days, X509 *issuer, const std::vector<Value> &alt, bool ca, const EVP_MD *md) {
	if (!signer->priv)
		throw ValueError(fn + ": signing_key must hold a private key", a.line, a.col);
	if (days < 1 || days > 36500)
		throw ValueError(fn + ": days must be from 1 to 36500, got " + std::to_string(days), a.line, a.col);
	std::unique_ptr<X509, void (*)(X509 *)> x(X509_new(), X509_free);
	X509_set_version(x.get(), 2); // version 3
	BIGNUM *bn = BN_new();
	BN_rand(bn, 127, BN_RAND_TOP_ANY, BN_RAND_BOTTOM_ANY); // a random positive serial number
	BN_to_ASN1_INTEGER(bn, X509_get_serialNumber(x.get()));
	BN_free(bn);
	X509_gmtime_adj(X509_getm_notBefore(x.get()), 0);
	X509_gmtime_adj(X509_getm_notAfter(x.get()), (long)days * 86400);
	X509_set_pubkey(x.get(), pub);
	X509_set_subject_name(x.get(), name);
	X509_set_issuer_name(x.get(), issuer ? X509_get_subject_name(issuer) : name);
	X509 *ctxIssuer = issuer ? issuer : x.get();
	addExt(a, x.get(), ctxIssuer, NID_basic_constraints, ca ? "critical,CA:TRUE" : "critical,CA:FALSE");
	addExt(a, x.get(), ctxIssuer, NID_key_usage, ca ? "critical,keyCertSign,cRLSign" : "critical,digitalSignature,keyEncipherment,keyAgreement");
	addExt(a, x.get(), ctxIssuer, NID_subject_key_identifier, "hash");
	std::string san = sanOf(a, fn, alt);
	if (!san.empty())
		addExt(a, x.get(), ctxIssuer, NID_subject_alt_name, san);
	if (!X509_sign(x.get(), signer->pkey, md))
		fail(a, fn, "cannot sign (the key type must be RSA, EC, ED25519, ED448 or ML_DSA)");
	return x.release();
}

void registerX509(Module &m, Class *kp) {
	Class &C = m.cls("Certificate", "An X.509 certificate: a public key with a name, a validity period and the signature of an issuer. Made by Certificate.create, Certificate.from_request, Certificate.from_pem or Certificate.from_der.");
	C.resource([](void *p) { X509_free(static_cast<X509 *>(p)); });
	Class *cp = &C;
	Class &R = m.cls("CertificateRequest", "A certificate signing request (CSR): a public key and a name, signed by the key's owner, to send to a certificate authority. Made by CertificateRequest.create or CertificateRequest.from_pem; the authority makes the certificate with Certificate.from_request.");
	R.resource([](void *p) { X509_REQ_free(static_cast<X509_REQ *>(p)); });
	Class *rp = &R;

	C.staticFn("create", {{"subject", "dict[str, str]"}, {"public_key", "Key"}, {"signing_key", "Key"}, {"days", "int"}, {"issuer?", "Certificate"}, {"alt_names?", "list[str]"}, {"is_ca?", "bool"}, {"algorithm?", "HashAlgorithm"}}, "Certificate",
		"A new certificate for public_key. subject is a dict of name parts such as {\"CN\": \"example.org\", \"O\": \"Example\"}. Without issuer it is self-signed (signing_key is then the same key pair). With issuer, signing_key is the issuer's private key. alt_names are the host names and IP addresses a TLS client checks (\"example.org\", \"127.0.0.1\"). is_ca true makes a certificate that may sign others. algorithm is the signature digest (default SHA256; not used by ED25519, ED448, ML_DSA).",
		[cp, kp](Args &a) {
			const std::string fn = "Crypto.Certificate.create";
			Key *pub = a.handle<Key>(1, *kp), *signer = a.handle<Key>(2, *kp);
			X509 *issuer = a.has(4) ? a.handle<X509>(4, *cp) : nullptr;
			X509_NAME *name = nameFrom(a, fn, a.v(0));
			std::vector<Value> alt;
			if (a.has(5))
				alt = static_cast<ListObject *>(a.v(5).ref.get())->elements;
			X509 *x = nullptr;
			try {
				x = build(a, fn, name, pub->pkey, signer, a.i(3), issuer, alt, a.has(6) && a.b(6), certMd(a, fn, 7, signer->pkey));
			} catch (...) {
				X509_NAME_free(name);
				throw;
			}
			X509_NAME_free(name);
			return cp->make(x);
		});
	C.staticFn("from_request", {{"request", "CertificateRequest"}, {"signing_key", "Key"}, {"days", "int"}, {"issuer?", "Certificate"}, {"is_ca?", "bool"}, {"algorithm?", "HashAlgorithm"}}, "Certificate",
		"A certificate made from a signing request (its name, key and alternative names), signed by signing_key. The request's own signature is checked first. Without issuer the certificate is self-signed.", [cp, kp, rp](Args &a) {
			const std::string fn = "Crypto.Certificate.from_request";
			X509_REQ *req = a.handle<X509_REQ>(0, *rp);
			Key *signer = a.handle<Key>(1, *kp);
			X509 *issuer = a.has(3) ? a.handle<X509>(3, *cp) : nullptr;
			EVP_PKEY *pub = X509_REQ_get0_pubkey(req);
			if (!pub || X509_REQ_verify(req, pub) != 1) {
				ERR_clear_error();
				throw ValueError(fn + ": the signature of the request is not valid", a.line, a.col);
			}
			STACK_OF(X509_EXTENSION) *exts = X509_REQ_get_extensions(req);
			std::vector<Value> alt = namesOf(static_cast<GENERAL_NAMES *>(X509V3_get_d2i(exts, NID_subject_alt_name, nullptr, nullptr)));
			sk_X509_EXTENSION_pop_free(exts, X509_EXTENSION_free);
			X509_NAME *name = X509_NAME_dup(X509_REQ_get_subject_name(req));
			X509 *x = nullptr;
			try {
				x = build(a, fn, name, pub, signer, a.i(2), issuer, alt, a.has(4) && a.b(4), certMd(a, fn, 5, signer->pkey));
			} catch (...) {
				X509_NAME_free(name);
				throw;
			}
			X509_NAME_free(name);
			return cp->make(x);
		});
	C.staticFn("from_pem", {{"pem", "str"}}, "Certificate", "A certificate from PEM text.", [cp](Args &a) {
		std::string pem = a.s(0);
		BIO *bio = BIO_new_mem_buf(pem.data(), (int)pem.size());
		X509 *x = PEM_read_bio_X509(bio, nullptr, nullptr, nullptr);
		BIO_free(bio);
		if (!x)
			fail(a, "Crypto.Certificate.from_pem", "not a certificate in PEM form");
		return cp->make(x);
	});
	C.staticFn("from_der", {{"der", DATA}}, "Certificate", "A certificate from DER bytes.", [cp](Args &a) {
		std::string der = dataArg(a, 0, "Crypto.Certificate.from_der");
		const unsigned char *p = u(der);
		X509 *x = d2i_X509(nullptr, &p, (long)der.size());
		if (!x)
			fail(a, "Crypto.Certificate.from_der", "not a certificate in DER form");
		return cp->make(x);
	});
	C.method("verify_chain", {{"roots", "list[Certificate]"}, {"intermediates?", "list[Certificate]"}}, "bool", "True when this certificate leads to one of the trusted roots (through the intermediates), every signature is right and every certificate is inside its validity period.", [cp](Args &a) {
		return Value::Bool(chainProblem(a, cp).empty());
	});
	C.method("chain_error", {{"roots", "list[Certificate]"}, {"intermediates?", "list[Certificate]"}}, "str", "Why verify_chain says no, or \"\" when the chain is valid.", [cp](Args &a) {
		return Value::String(chainProblem(a, cp));
	});
	C.method("matches_host", {{"host", "str"}}, "bool", "True when the certificate is valid for the host name or IP address (alternative names, then the common name; wildcards as TLS clients apply them).", [](Args &a) {
		X509 *x = a.handle<X509>();
		std::string h = a.s(0);
		unsigned char tmp[16];
		bool ip = inet_pton(AF_INET, h.c_str(), tmp) == 1 || inet_pton(AF_INET6, h.c_str(), tmp) == 1;
		return Value::Bool((ip ? X509_check_ip_asc(x, h.c_str(), 0) : X509_check_host(x, h.c_str(), h.size(), 0, nullptr)) == 1);
	});
	C.method("pem", {}, "str", "The certificate as PEM text. Public: safe to give away.", [](Args &a) {
		X509 *x = a.handle<X509>();
		return Value::String(pemOf([x](BIO *b) { return PEM_write_bio_X509(b, x); }));
	});
	C.method("der", {}, "list[int]", "The certificate as DER bytes.", [](Args &a) {
		X509 *x = a.handle<X509>();
		return bytesValue(derOf(a, "Crypto.Certificate.der", [x](unsigned char **p) { return i2d_X509(x, p); }));
	});
	C.method("subject", {}, "dict[str, str]", "The name the certificate is for, as a dict such as {\"CN\": \"example.org\"}.", [](Args &a) { return nameDict(X509_get_subject_name(a.handle<X509>())); });
	C.method("issuer", {}, "dict[str, str]", "The name of who signed it.", [](Args &a) { return nameDict(X509_get_issuer_name(a.handle<X509>())); });
	C.method("serial", {}, "str", "The serial number in hex.", [](Args &a) {
		BIGNUM *bn = ASN1_INTEGER_to_BN(X509_get0_serialNumber(a.handle<X509>()), nullptr);
		char *h = BN_bn2hex(bn);
		std::string out = h ? h : "";
		OPENSSL_free(h);
		BN_free(bn);
		return Value::String(lowerOf(out));
	});
	C.method("version", {}, "int", "The X.509 version (3 for current certificates).", [](Args &a) { return Value::Int(X509_get_version(a.handle<X509>()) + 1); });
	C.method("not_before", {}, "str", "Start of validity, UTC, as 2026-01-31T12:00:00Z.", [](Args &a) { return Value::String(timeText(X509_get0_notBefore(a.handle<X509>()))); });
	C.method("not_after", {}, "str", "End of validity, UTC.", [](Args &a) { return Value::String(timeText(X509_get0_notAfter(a.handle<X509>()))); });
	C.method("valid_now", {}, "bool", "True when the present time is inside the validity period.", [](Args &a) {
		X509 *x = a.handle<X509>();
		auto secs = [](const ASN1_TIME *t) { // the comparison functions of OpenSSL are deprecated since 4.0
			struct tm tm {};
			ASN1_TIME_to_tm(t, &tm);
			return timegm(&tm);
		};
		time_t now = time(nullptr);
		return Value::Bool(secs(X509_get0_notBefore(x)) <= now && now <= secs(X509_get0_notAfter(x)));
	});
	C.method("is_ca", {}, "bool", "True when the certificate may sign other certificates.", [](Args &a) { return Value::Bool(X509_check_ca(a.handle<X509>()) > 0); });
	C.method("alt_names", {}, "list[str]", "The host names and IP addresses the certificate is valid for.", [](Args &a) {
		return Value::List(namesOf(static_cast<GENERAL_NAMES *>(X509_get_ext_d2i(a.handle<X509>(), NID_subject_alt_name, nullptr, nullptr))));
	});
	C.method("fingerprint", {{"algorithm?", "HashAlgorithm"}}, "str", "Hex digest of the whole certificate (default SHA256), to compare two certificates by eye.", [](Args &a) {
		unsigned char out[EVP_MAX_MD_SIZE];
		unsigned int n = 0;
		if (!X509_digest(a.handle<X509>(), mdOf(a, "Crypto.Certificate.fingerprint", a.has(0) ? a.i(0) : 4), out, &n))
			fail(a, "Crypto.Certificate.fingerprint", "digest failed");
		return Value::String(hexOf(std::string(reinterpret_cast<char *>(out), n)));
	});
	C.method("signature_algorithm", {}, "str", "The name of the signature algorithm, for example \"ecdsa-with-SHA256\".", [](Args &a) {
		int nid = X509_get_signature_nid(a.handle<X509>());
		return Value::String(nid == NID_undef ? "" : OBJ_nid2sn(nid));
	});
	C.method("public_key", {}, "Key", "The public key inside the certificate.", [kp](Args &a) {
		EVP_PKEY *k = X509_get_pubkey(a.handle<X509>());
		if (!k)
			fail(a, "Crypto.Certificate.public_key", "the certificate holds no usable key");
		return kp->make(new Key{k, false});
	});
	C.method("signed_by", {{"issuer", "Certificate | Key"}}, "bool", "True when the signature on this certificate was made by the given issuer certificate's key, or by the given key.", [cp, kp](Args &a) {
		X509 *x = a.handle<X509>();
		bool isCert = false;
		for (auto *k : static_cast<InstanceObject *>(a.v(0).ref.get())->klass->mro)
			isCert = isCert || k->name == "Certificate";
		EVP_PKEY *k = isCert ? X509_get_pubkey(a.handle<X509>(0, *cp)) : a.handle<Key>(0, *kp)->pkey;
		int r = k ? X509_verify(x, k) : 0;
		if (isCert)
			EVP_PKEY_free(k);
		ERR_clear_error();
		return Value::Bool(r == 1);
	});

	R.staticFn("create", {{"subject", "dict[str, str]"}, {"key", "Key"}, {"alt_names?", "list[str]"}, {"algorithm?", "HashAlgorithm"}}, "CertificateRequest", "A signing request for key's public part, signed with its private part. subject is a dict such as {\"CN\": \"example.org\"}; alt_names are host names and IP addresses.", [rp, kp](Args &a) {
		const std::string fn = "Crypto.CertificateRequest.create";
		Key *k = a.handle<Key>(1, *kp);
		if (!k->priv)
			throw ValueError(fn + ": key must hold a private key", a.line, a.col);
		X509_NAME *name = nameFrom(a, fn, a.v(0));
		std::unique_ptr<X509_REQ, void (*)(X509_REQ *)> req(X509_REQ_new(), X509_REQ_free);
		X509_REQ_set_version(req.get(), 0);
		X509_REQ_set_subject_name(req.get(), name);
		X509_NAME_free(name);
		X509_REQ_set_pubkey(req.get(), k->pkey);
		std::string san = a.has(2) ? sanOf(a, fn, static_cast<ListObject *>(a.v(2).ref.get())->elements) : "";
		if (!san.empty()) {
			X509_EXTENSION *e = X509V3_EXT_conf_nid(nullptr, nullptr, NID_subject_alt_name, san.c_str());
			STACK_OF(X509_EXTENSION) *st = sk_X509_EXTENSION_new_null();
			sk_X509_EXTENSION_push(st, e);
			X509_REQ_add_extensions(req.get(), st);
			sk_X509_EXTENSION_pop_free(st, X509_EXTENSION_free);
		}
		if (!X509_REQ_sign(req.get(), k->pkey, certMd(a, fn, 3, k->pkey)))
			fail(a, fn, "cannot sign");
		return rp->make(req.release());
	});
	R.staticFn("from_pem", {{"pem", "str"}}, "CertificateRequest", "A signing request from PEM text.", [rp](Args &a) {
		std::string pem = a.s(0);
		BIO *bio = BIO_new_mem_buf(pem.data(), (int)pem.size());
		X509_REQ *r = PEM_read_bio_X509_REQ(bio, nullptr, nullptr, nullptr);
		BIO_free(bio);
		if (!r)
			fail(a, "Crypto.CertificateRequest.from_pem", "not a certificate request in PEM form");
		return rp->make(r);
	});
	R.method("pem", {}, "str", "The request as PEM text.", [](Args &a) {
		X509_REQ *r = a.handle<X509_REQ>();
		return Value::String(pemOf([r](BIO *b) { return PEM_write_bio_X509_REQ(b, r); }));
	});
	R.method("der", {}, "list[int]", "The request as DER bytes.", [](Args &a) {
		X509_REQ *r = a.handle<X509_REQ>();
		return bytesValue(derOf(a, "Crypto.CertificateRequest.der", [r](unsigned char **p) { return i2d_X509_REQ(r, p); }));
	});
	R.method("subject", {}, "dict[str, str]", "The name the request asks a certificate for.", [](Args &a) { return nameDict(X509_REQ_get_subject_name(a.handle<X509_REQ>())); });
	R.method("alt_names", {}, "list[str]", "The host names and IP addresses the request asks for.", [](Args &a) {
		STACK_OF(X509_EXTENSION) *exts = X509_REQ_get_extensions(a.handle<X509_REQ>());
		auto out = namesOf(static_cast<GENERAL_NAMES *>(X509V3_get_d2i(exts, NID_subject_alt_name, nullptr, nullptr)));
		sk_X509_EXTENSION_pop_free(exts, X509_EXTENSION_free);
		return Value::List(out);
	});
	R.method("public_key", {}, "Key", "The public key in the request.", [kp](Args &a) {
		EVP_PKEY *k = X509_REQ_get_pubkey(a.handle<X509_REQ>());
		if (!k)
			fail(a, "Crypto.CertificateRequest.public_key", "the request holds no usable key");
		return kp->make(new Key{k, false});
	});
	R.method("verify", {}, "bool", "True when the request's signature is valid for its own public key (the sender holds the private key).", [](Args &a) {
		X509_REQ *r = a.handle<X509_REQ>();
		EVP_PKEY *k = X509_REQ_get0_pubkey(r);
		int ok = k ? X509_REQ_verify(r, k) : 0;
		ERR_clear_error();
		return Value::Bool(ok == 1);
	});
}
