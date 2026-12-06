// shared between the files of the Crypto library
#pragma once
#include "ymmlib.hpp"
#include <memory>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <string>
#include <vector>

extern const char *DATA; // "str | list[int]": a str is taken as its bytes

// one row per HashAlgorithm member; the enum value is the row number + 1
struct HashInfo {
	const char *member, *ossl, *doc; // ossl is nullptr for the two algorithms that do not come from OpenSSL
};
const std::vector<HashInfo> &hashTable();

// an incremental hash of any algorithm, behind one interface
struct Hasher {
	std::string name;
	int index = 0;
	size_t size = 0, block = 0;
	virtual ~Hasher() = default;
	virtual void add(const std::string &s) = 0;
	virtual std::string raw() = 0; // the digest of everything added so far; more data may follow
	virtual void reset() = 0;
	virtual Hasher *clone() = 0;
};
Hasher *makeHasher(ymmlib::Args &a, const std::string &fn, int index, long long length); // length -1: the default

[[noreturn]] void fail(ymmlib::Args &a, const std::string &fn, const std::string &what); // ValueError with OpenSSL's own reason
std::string dataArg(ymmlib::Args &a, size_t i, const std::string &fn);                  // a str or list[int] argument as bytes
std::string hexOf(const std::string &bytes);
long long lenArg(ymmlib::Args &a, size_t i, const std::string &fn, const char *what, long long lo, long long hi);
const EVP_MD *mdOf(ymmlib::Args &a, const std::string &fn, long long algorithm); // an OpenSSL digest, or a ValueError
const unsigned char *u(const std::string &s);
std::string lowerOf(std::string s);
std::string cipherName(ymmlib::Args &a, const std::string &fn, long long algorithm, long long mode, size_t keyLen);

// OpenSSL parameter lists whose values live as long as the object
struct Params {
	std::vector<OSSL_PARAM> v;
	std::vector<std::shared_ptr<void>> keep;
	Params &utf8(const char *k, const std::string &s);
	Params &octets(const char *k, const std::string &s);
	Params &uint(const char *k, unsigned v);
	Params &size(const char *k, size_t v);
	const OSSL_PARAM *get();
};
std::string runKdf(ymmlib::Args &a, const std::string &fn, const char *kdf, Params &p, size_t length);

void registerHash(ymmlib::Module &m);
void registerUtil(ymmlib::Module &m);
void registerCipher(ymmlib::Module &m);
ymmlib::Class *registerKeys(ymmlib::Module &m); // returns the Key class
void registerX509(ymmlib::Module &m, ymmlib::Class *keyClass);

struct Key { // what a Crypto.Key object owns
	EVP_PKEY *pkey;
	bool priv;
};
