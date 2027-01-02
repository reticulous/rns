/*
 * Copyright (c) 2023 Chad Attermann
 * Apache-2.0. Full license in LICENSE.upstream at component root.
 *
 * Spangap fork: HKDF-SHA256 (RFC 5869) over this library's HMAC (HMAC.h)
 * instead of rweather/Crypto; Mbed TLS 4.x has no public HKDF:
 *
 *   PRK  = HMAC(salt, IKM)                  salt absent → HashLen zero bytes
 *   T(i) = HMAC(PRK, T(i-1) | info | i)     T(0) empty, i = 1, 2, …
 *   OKM  = the first `length` bytes of T(1) | T(2) | …
 *
 * The `context` arg in the public API maps to HKDF's `info` parameter.
 */

#include "HKDF.h"
#include "HMAC.h"

#include <cstring>
#include <stdexcept>

using namespace RNS;

const Bytes RNS::Cryptography::hkdf(size_t length, const Bytes& derive_from, const Bytes& salt /*= {Bytes::NONE}*/, const Bytes& context /*= {Bytes::NONE}*/) {

	constexpr size_t HASH_LEN = 32;

	if (length == 0) {
		throw std::invalid_argument("Invalid output key length");
	}
	if (!derive_from) {
		throw std::invalid_argument("Cannot derive key from empty input material");
	}
	if (length > 255 * HASH_LEN) {
		throw std::invalid_argument("HKDF output too long");
	}

	static const uint8_t zeros[HASH_LEN] = {};
	Bytes prk;
	{
		HMAC extract(salt ? salt : Bytes(zeros, HASH_LEN));
		extract.update(derive_from);
		prk = extract.digest();
	}

	Bytes derived;
	uint8_t* out = derived.writable(length);
	Bytes t;
	size_t done = 0;
	for (uint8_t i = 1; done < length; ++i) {
		HMAC expand(prk);
		expand.update(t);
		if (context) expand.update(context);
		expand.update(Bytes(&i, 1));
		t = expand.digest();
		size_t n = length - done < HASH_LEN ? length - done : HASH_LEN;
		std::memcpy(out + done, t.data(), n);
		done += n;
	}
	return derived;
}
