// shared between module.cpp, openssl.cpp and x509.cpp
#pragma once
#include "ymmlib.hpp"
#include <functional>
#include <openssl/evp.h>
#include <string>

// an incremental hash of any algorithm, behind one interface
struct Hasher {
	std::function<void(const std::string &)> add;
	std::function<std::string()> hex;
	std::function<void()> reset;
};
Hasher *opensslHasher(const std::string &name); // openssl.cpp; nullptr when OpenSSL has no such digest

struct Key { // what a Crypto.Key object owns
	EVP_PKEY *pkey;
	bool priv;
};
// helpers of openssl.cpp
[[noreturn]] void fail(ymmlib::Args &a, const std::string &fn, const std::string &what); // ValueError with OpenSSL's own reason
std::string dataArg(ymmlib::Args &a, size_t i, const std::string &fn);                  // a str or list[int] argument as bytes
std::string hexOf(const std::string &bytes);
const EVP_MD *mdArg(ymmlib::Args &a, size_t i, const std::string &fn, const char *def = "sha256");
ymmlib::Class *registerOpenssl(ymmlib::Module &m);            // returns the Key class
void registerX509(ymmlib::Module &m, ymmlib::Class *keyClass); // x509.cpp
