/*
 * Copyright (c) 2023 Chad Attermann
 * Apache-2.0. Full license in LICENSE.upstream at component root.
 *
 * Spangap fork: HMAC (RFC 2104) over Mbed TLS's message-digest hashing instead
 * of rweather/Crypto:
 *
 *   HMAC(K, m) = H((K' ^ opad) | H((K' ^ ipad) | m))
 *   K' = K zero-padded to the block size, or H(K) first if it is longer
 *
 * md.h's hashing is public from Mbed TLS 3.6 (ESP-IDF 5.x) through 4.x (ESP-IDF
 * 6.x); its mbedtls_md_hmac_* is private in 4.x. Public API
 * (RNS::Cryptography::HMAC + the free `digest()` helper) is preserved
 * bit-for-bit so callers (Fernet, Token) don't need to change.
 */

#pragma once

#include "../Bytes.h"

#include "mbedtls/md.h"

#include <cstring>
#include <stdexcept>
#include <memory>

namespace RNS { namespace Cryptography {

	class HMAC {

	public:
		enum Digest {
			DIGEST_NONE,
			DIGEST_SHA256,
			DIGEST_SHA512,
		};

		using Ptr = std::shared_ptr<HMAC>;

	public:
		HMAC(const Bytes& key, const Bytes& msg = {Bytes::NONE}, Digest digest = DIGEST_SHA256) {
			if (digest == DIGEST_NONE) {
				throw std::invalid_argument("Cannot derive key from empty input material");
			}

			switch (digest) {
			case DIGEST_SHA256:
				_md = mbedtls_md_info_from_type(MBEDTLS_MD_SHA256);
				_digest_size = 32;
				_block_size = 64;
				break;
			case DIGEST_SHA512:
				_md = mbedtls_md_info_from_type(MBEDTLS_MD_SHA512);
				_digest_size = 64;
				_block_size = 128;
				break;
			default:
				throw std::invalid_argument("Unknown or unsupported digest");
			}
			if (!_md) {
				throw std::runtime_error("digest not available");
			}

			uint8_t k[128] = {};
			if (key.size() > _block_size) {
				if (mbedtls_md(_md, key.data(), key.size(), k) != 0) {
					throw std::runtime_error("HMAC key hash failed");
				}
			} else if (key.size()) {
				std::memcpy(k, key.data(), key.size());
			}
			for (size_t i = 0; i < _block_size; i++) {
				_ipad[i] = k[i] ^ 0x36;
				_opad[i] = k[i] ^ 0x5c;
			}
			std::memset(k, 0, sizeof(k));

			mbedtls_md_init(&_inner);
			if (mbedtls_md_setup(&_inner, _md, /*hmac=*/0) != 0) {
				mbedtls_md_free(&_inner);
				throw std::runtime_error("mbedtls_md_setup failed");
			}
			restart();

			if (msg) {
				update(msg);
			}
		}

		~HMAC() {
			mbedtls_md_free(&_inner);
			std::memset(_ipad, 0, sizeof(_ipad));
			std::memset(_opad, 0, sizeof(_opad));
		}

		HMAC(const HMAC&) = delete;
		HMAC& operator=(const HMAC&) = delete;

		void update(const Bytes& msg) {
			if (msg.size()) mbedtls_md_update(&_inner, msg.data(), msg.size());
		}

		// Upstream's digest() lets callers continue updating after
		// finalization: the state restarts under the same key once the digest
		// is produced, so subsequent update() calls behave as before.
		Bytes digest() {
			uint8_t inner[64];
			mbedtls_md_finish(&_inner, inner);
			mbedtls_md_context_t outer;
			mbedtls_md_init(&outer);
			Bytes result;
			uint8_t* out = result.writable(_digest_size);
			if (mbedtls_md_setup(&outer, _md, 0) != 0 || mbedtls_md_starts(&outer) != 0 ||
			    mbedtls_md_update(&outer, _opad, _block_size) != 0 ||
			    mbedtls_md_update(&outer, inner, _digest_size) != 0 ||
			    mbedtls_md_finish(&outer, out) != 0) {
				mbedtls_md_free(&outer);
				throw std::runtime_error("HMAC finish failed");
			}
			mbedtls_md_free(&outer);
			restart();
			return result;
		}

		static inline Ptr generate(const Bytes& key, const Bytes& msg = {Bytes::NONE}, Digest digest = DIGEST_SHA256) {
			return Ptr(new HMAC(key, msg, digest));
		}

	private:
		void restart() {
			if (mbedtls_md_starts(&_inner) != 0 || mbedtls_md_update(&_inner, _ipad, _block_size) != 0) {
				throw std::runtime_error("HMAC start failed");
			}
		}

		const mbedtls_md_info_t* _md = nullptr;
		mbedtls_md_context_t _inner;
		uint8_t _ipad[128];
		uint8_t _opad[128];
		size_t _digest_size = 0;
		size_t _block_size = 0;
	};

	inline const Bytes digest(const Bytes& key, const Bytes& msg, HMAC::Digest digest = HMAC::DIGEST_SHA256) {
		HMAC hmac(key, msg, digest);
		hmac.update(msg);
		return hmac.digest();
	}

} }
