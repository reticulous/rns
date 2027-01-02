// HMAC.h and HKDF.cpp against their RFCs' test vectors: RFC 4231 (HMAC-SHA256
// and -SHA512) and RFC 5869 (HKDF-SHA256). SHA-2 comes from the system's
// libcrypto through stubs_md/mbedtls/md.h, so a pass means these two files do
// HMAC and HKDF right, whatever hashes them underneath.
#include "Cryptography/HMAC.h"
#include "Cryptography/HKDF.h"

#include <cstdio>
#include <string>

using RNS::Bytes;
using RNS::Cryptography::HMAC;

static int failures = 0;

static Bytes hex(const char* h) { Bytes b; b.assignHex(h); return b; }

static void expect(const char* name, const Bytes& got, const char* want) {
	std::string g = got.toHex();
	if (g != want) {
		printf("FAIL %s\n  got  %s\n  want %s\n", name, g.c_str(), want);
		failures++;
	}
}

static Bytes hmac(const Bytes& key, const Bytes& msg, HMAC::Digest d) {
	HMAC h(key, {Bytes::NONE}, d);
	h.update(msg);
	return h.digest();
}

int main() {
	// RFC 4231 test case 1
	Bytes k1 = hex("0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b");
	Bytes m1("Hi There");
	expect("rfc4231 1 sha256", hmac(k1, m1, HMAC::DIGEST_SHA256),
	       "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7");
	expect("rfc4231 1 sha512", hmac(k1, m1, HMAC::DIGEST_SHA512),
	       "87aa7cdea5ef619d4ff0b4241a1d6cb02379f4e2ce4ec2787ad0b30545e17cde"
	       "daa833b7d6b8a702038b274eaea3f4e4be9d914eeb61f1702e696c203a126854");
	// RFC 4231 test case 2: a key shorter than the block, text with spaces
	expect("rfc4231 2 sha256", hmac(Bytes("Jefe"), Bytes("what do ya want for nothing?"), HMAC::DIGEST_SHA256),
	       "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843");
	// RFC 4231 test case 6: a key longer than the block, hashed first
	Bytes k6(131);
	uint8_t* p6 = k6.writable(131);
	for (int i = 0; i < 131; i++) p6[i] = 0xaa;
	Bytes m6("Test Using Larger Than Block-Size Key - Hash Key First");
	expect("rfc4231 6 sha256", hmac(k6, m6, HMAC::DIGEST_SHA256),
	       "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54");
	// digest() restarts under the same key: a second message digests alone
	{
		HMAC h(k1);
		h.update(Bytes("throwaway"));
		h.digest();
		h.update(m1);
		expect("restart after digest", h.digest(),
		       "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7");
	}

	// RFC 5869 test case 1
	expect("rfc5869 1", RNS::Cryptography::hkdf(42,
	           hex("0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b"),
	           hex("000102030405060708090a0b0c"),
	           hex("f0f1f2f3f4f5f6f7f8f9")),
	       "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865");
	// RFC 5869 test case 3: no salt, no info
	expect("rfc5869 3", RNS::Cryptography::hkdf(42,
	           hex("0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b")),
	       "8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d9d201395faa4b61a96c8");

	if (failures) { printf("crypto: %d failed\n", failures); return 1; }
	printf("crypto: all tests passed\n");
	return 0;
}
