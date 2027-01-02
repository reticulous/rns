/*
 * Copyright (c) 2023 Chad Attermann
 * Apache-2.0. Full license in LICENSE.upstream at component root.
 *
 * Spangap fork: SHA-256/512 through Mbed TLS's message-digest layer instead of
 * rweather/Crypto. md.h is the hash interface Mbed TLS keeps public from 3.6
 * (ESP-IDF 5.x) through 4.x (ESP-IDF 6.x), where it runs on PSA Crypto and so
 * reaches the chip's SHA accelerator either way.
 */

#include "Hashes.h"

#include "../Bytes.h"

#include "mbedtls/md.h"

#include <stdexcept>

using namespace RNS;

static void digest(mbedtls_md_type_t type, const Bytes& data, uint8_t* out) {
	const mbedtls_md_info_t* md = mbedtls_md_info_from_type(type);
	if (!md || mbedtls_md(md, data.data(), data.size(), out) != 0) {
		throw std::runtime_error("mbedtls_md failed");
	}
}

const Bytes RNS::Cryptography::sha256(const Bytes& data) {
	Bytes hash;
	digest(MBEDTLS_MD_SHA256, data, hash.writable(32));
	return hash;
}

const Bytes RNS::Cryptography::sha512(const Bytes& data) {
	Bytes hash;
	digest(MBEDTLS_MD_SHA512, data, hash.writable(64));
	return hash;
}
