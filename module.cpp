// Crypto: hashes, MACs, random bytes, key derivation, ciphers, key pairs and X.509 on OpenSSL (3.0 or later).
#include "shared.hpp"
using namespace ymmlib;

extern "C" void YlangLoadModule(std::shared_ptr<Env> env, const std::vector<std::string> &symbols) {
	Module m(env, symbols, "Crypto", "Hashes, MACs, random bytes, key derivation, ciphers, key pairs and certificates (OpenSSL). Bytes are a list of ints from 0 to 255; where data is asked, a str is taken as its bytes.");
	registerHash(m);
	registerUtil(m);
	registerCipher(m);
	registerX509(m, registerKeys(m));
	m.finish();
}
