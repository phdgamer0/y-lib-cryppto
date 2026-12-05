// an incremental hash of any algorithm, behind one interface
#pragma once
#include <functional>
#include <string>
struct Hasher {
	std::function<void(const std::string &)> add;
	std::function<std::string()> hex;
	std::function<void()> reset;
};
Hasher *opensslHasher(const std::string &name); // openssl.cpp; nullptr when OpenSSL has no such digest
