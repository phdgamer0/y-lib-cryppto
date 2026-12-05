// X.509 certificates: create (self-signed or signed by an issuer), read, and check a chain.
#include "shared.hpp"
#include <openssl/bn.h>
#include <openssl/err.h>
#include <openssl/pem.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>
#include <arpa/inet.h>
#include <ctime>
using namespace ymmlib;

// OpenSSL 4.1 renamed it; 3.x has only the old name
#if OPENSSL_VERSION_NUMBER >= 0x40100000L
#define STR_LEN ASN1_STRING_get_length
#else
#define STR_LEN ASN1_STRING_length
#endif

static Value nameDict(const X509_NAME *n) {
	std::unordered_map<Value, Value, ValueHash, ValueEqual> out;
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
		fail(a, "Crypto.CreateCertificate", "cannot add the extension '" + value + "'");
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
	X509 *cert = static_cast<X509 *>(cp->handleOf(a.v(0), a.line, a.col));
	X509_STORE *store = X509_STORE_new();
	for (const auto &e : static_cast<ListObject *>(a.v(1).ref.get())->elements)
		X509_STORE_add_cert(store, static_cast<X509 *>(cp->handleOf(e, a.line, a.col)));
	STACK_OF(X509) *mid = stackOf(a, 2, cp);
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

void registerX509(Module &m, Class *kp) {
	Class &C = m.cls("Certificate", "An X.509 certificate: a public key with a name, a validity period and the signature of an issuer. Made by CreateCertificate or LoadCertificate.");
	C.resource([](void *p) { X509_free(static_cast<X509 *>(p)); });
	Class *cp = &C;

	m.fn("CreateCertificate", {{"subject", "dict"}, {"publicKey", "Key"}, {"signingKey", "Key"}, {"days", "int"}, {"issuer?", "Certificate"}, {"altNames?", "list[str]"}, {"ca?", "bool"}}, "Certificate",
		"A new certificate for publicKey. subject is a dict of name parts such as {\"CN\": \"example.org\", \"O\": \"Example\"}. Without issuer it is self-signed (signingKey is then the same key pair). With issuer, signingKey is the issuer's private key. altNames are the host names and IP addresses a TLS client checks (\"example.org\", \"127.0.0.1\"). ca true makes a certificate that may sign others.",
		[cp, kp](Args &a) {
			const std::string fn = "Crypto.CreateCertificate";
			Key *pub = a.handle<Key>(1, *kp), *signer = a.handle<Key>(2, *kp);
			X509 *issuer = a.has(4) ? a.handle<X509>(4, *cp) : nullptr;
			if (!signer->priv)
				throw ValueError(fn + ": signingKey must hold a private key", a.line, a.col);
			if (a.i(3) < 1 || a.i(3) > 36500)
				throw ValueError(fn + ": days must be from 1 to 36500, got " + std::to_string(a.i(3)), a.line, a.col);
			std::unique_ptr<X509, void (*)(X509 *)> x(X509_new(), X509_free);
			X509_set_version(x.get(), 2); // version 3
			BIGNUM *bn = BN_new();
			BN_rand(bn, 127, BN_RAND_TOP_ANY, BN_RAND_BOTTOM_ANY); // a random positive serial number
			BN_to_ASN1_INTEGER(bn, X509_get_serialNumber(x.get()));
			BN_free(bn);
			X509_gmtime_adj(X509_getm_notBefore(x.get()), 0);
			X509_gmtime_adj(X509_getm_notAfter(x.get()), (long)a.i(3) * 86400);
			X509_set_pubkey(x.get(), pub->pkey);
			X509_NAME *name = X509_NAME_new();
			for (const auto &kv : static_cast<DictObject *>(a.v(0).ref.get())->items) {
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
			X509_set_subject_name(x.get(), name);
			X509_set_issuer_name(x.get(), issuer ? X509_get_subject_name(issuer) : name);
			X509_NAME_free(name);
			bool ca = a.has(6) && a.b(6);
			addExt(a, x.get(), issuer ? issuer : x.get(), NID_basic_constraints, ca ? "critical,CA:TRUE" : "critical,CA:FALSE");
			addExt(a, x.get(), issuer ? issuer : x.get(), NID_key_usage, ca ? "critical,keyCertSign,cRLSign" : "critical,digitalSignature,keyEncipherment,keyAgreement");
			addExt(a, x.get(), issuer ? issuer : x.get(), NID_subject_key_identifier, "hash");
			if (a.has(5)) {
				std::string san;
				for (const auto &e : static_cast<ListObject *>(a.v(5).ref.get())->elements) {
					std::string s = e.asString();
					unsigned char tmp[16];
					bool ip = inet_pton(AF_INET, s.c_str(), tmp) == 1 || inet_pton(AF_INET6, s.c_str(), tmp) == 1;
					if (s.empty() || s.find(',') != std::string::npos)
						throw ValueError(fn + ": bad alternative name '" + s + "'", a.line, a.col);
					san += std::string(san.empty() ? "" : ",") + (ip ? "IP:" : "DNS:") + s;
				}
				if (!san.empty())
					addExt(a, x.get(), issuer ? issuer : x.get(), NID_subject_alt_name, san);
			}
			bool ed = EVP_PKEY_is_a(signer->pkey, "ED25519") || EVP_PKEY_is_a(signer->pkey, "ED448");
			if (!X509_sign(x.get(), signer->pkey, ed ? nullptr : EVP_sha256()))
				fail(a, fn, "cannot sign (the key type must be rsa, ec, ed25519 or ed448)");
			return cp->make(x.release());
		});
	m.fn("LoadCertificate", {{"pem", "str"}}, "Certificate", "A certificate from PEM text.", [cp](Args &a) {
		std::string pem = a.s(0);
		BIO *bio = BIO_new_mem_buf(pem.data(), (int)pem.size());
		X509 *x = PEM_read_bio_X509(bio, nullptr, nullptr, nullptr);
		BIO_free(bio);
		if (!x)
			fail(a, "Crypto.LoadCertificate", "not a certificate in PEM form");
		return cp->make(x);
	});
	m.fn("VerifyChain", {{"certificate", "Certificate"}, {"roots", "list[Certificate]"}, {"intermediates?", "list[Certificate]"}}, "bool", "True when the certificate leads to one of the trusted roots (through the intermediates), every signature is right and every certificate is inside its validity period.", [cp](Args &a) {
		return Value::Bool(chainProblem(a, cp).empty());
	});
	m.fn("ChainError", {{"certificate", "Certificate"}, {"roots", "list[Certificate]"}, {"intermediates?", "list[Certificate]"}}, "str", "Why VerifyChain says no, or \"\" when the chain is valid.", [cp](Args &a) {
		return Value::String(chainProblem(a, cp));
	});

	C.method("pem", {}, "str", "The certificate as PEM text. Public: safe to give away.", [](Args &a) {
		BIO *bio = BIO_new(BIO_s_mem());
		PEM_write_bio_X509(bio, a.handle<X509>());
		char *p = nullptr;
		long n = BIO_get_mem_data(bio, &p);
		std::string out(p, (size_t)n);
		BIO_free(bio);
		return Value::String(out);
	});
	C.method("subject", {}, "dict", "The name the certificate is for, as a dict such as {\"CN\": \"example.org\"}.", [](Args &a) { return nameDict(X509_get_subject_name(a.handle<X509>())); });
	C.method("issuer", {}, "dict", "The name of who signed it.", [](Args &a) { return nameDict(X509_get_issuer_name(a.handle<X509>())); });
	C.method("serial", {}, "str", "The serial number in hex.", [](Args &a) {
		BIGNUM *bn = ASN1_INTEGER_to_BN(X509_get0_serialNumber(a.handle<X509>()), nullptr);
		char *h = BN_bn2hex(bn);
		std::string out = h ? h : "";
		OPENSSL_free(h);
		BN_free(bn);
		for (char &ch : out)
			ch = (char)tolower((unsigned char)ch);
		return Value::String(out);
	});
	C.method("notBefore", {}, "str", "Start of validity, UTC, as 2026-01-31T12:00:00Z.", [](Args &a) { return Value::String(timeText(X509_get0_notBefore(a.handle<X509>()))); });
	C.method("notAfter", {}, "str", "End of validity, UTC.", [](Args &a) { return Value::String(timeText(X509_get0_notAfter(a.handle<X509>()))); });
	C.method("validNow", {}, "bool", "True when the present time is inside the validity period.", [](Args &a) {
		X509 *x = a.handle<X509>();
		auto secs = [](const ASN1_TIME *t) { // the comparison functions of OpenSSL are deprecated since 4.0
			struct tm tm {};
			ASN1_TIME_to_tm(t, &tm);
			return timegm(&tm);
		};
		time_t now = time(nullptr);
		return Value::Bool(secs(X509_get0_notBefore(x)) <= now && now <= secs(X509_get0_notAfter(x)));
	});
	C.method("isCa", {}, "bool", "True when the certificate may sign other certificates.", [](Args &a) { return Value::Bool(X509_check_ca(a.handle<X509>()) > 0); });
	C.method("altNames", {}, "list[str]", "The host names and IP addresses the certificate is valid for.", [](Args &a) {
		std::vector<Value> out;
		auto *names = static_cast<GENERAL_NAMES *>(X509_get_ext_d2i(a.handle<X509>(), NID_subject_alt_name, nullptr, nullptr));
		for (int i = 0; names && i < sk_GENERAL_NAME_num(names); i++) {
			const GENERAL_NAME *g = sk_GENERAL_NAME_value(names, i);
			if (g->type == GEN_DNS)
				out.push_back(Value::String(std::string(reinterpret_cast<const char *>(ASN1_STRING_get0_data(g->d.dNSName)), (size_t)STR_LEN(g->d.dNSName))));
			else if (g->type == GEN_IPADD) {
				char buf[INET6_ADDRSTRLEN] = "";
				int len = STR_LEN(g->d.iPAddress);
				inet_ntop(len == 4 ? AF_INET : AF_INET6, ASN1_STRING_get0_data(g->d.iPAddress), buf, sizeof buf);
				out.push_back(Value::String(buf));
			}
		}
		GENERAL_NAMES_free(names);
		return Value::List(out);
	});
	C.method("fingerprint", {{"digest?", "str"}}, "str", "Hex digest of the whole certificate (default sha256), to compare two certificates by eye.", [](Args &a) {
		unsigned char out[EVP_MAX_MD_SIZE];
		unsigned int n = 0;
		if (!X509_digest(a.handle<X509>(), mdArg(a, 0, "Crypto.Certificate.fingerprint"), out, &n))
			fail(a, "Crypto.Certificate.fingerprint", "digest failed");
		return Value::String(hexOf(std::string(reinterpret_cast<char *>(out), n)));
	});
	C.method("publicKey", {}, "Key", "The public key inside the certificate.", [kp](Args &a) {
		EVP_PKEY *k = X509_get_pubkey(a.handle<X509>());
		if (!k)
			fail(a, "Crypto.Certificate.publicKey", "the certificate holds no usable key");
		return kp->make(new Key{k, false});
	});
	C.method("signedBy", {{"issuer", "Certificate | Key"}}, "bool", "True when the signature on this certificate was made by the given issuer certificate's key, or by the given key.", [cp, kp](Args &a) {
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
}
