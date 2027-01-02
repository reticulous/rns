/*
 * Copyright (c) 2023 Chad Attermann
 * Apache-2.0. Full license in LICENSE.upstream at component root.
 *
 * Spangap fork: AES-128/256-CBC through PSA Crypto instead of rweather/Crypto's
 * CBC<AES128>/CBC<AES256> template. PSA is the cipher interface Mbed TLS keeps
 * public from 3.6 (ESP-IDF 5.x) through 4.x (ESP-IDF 6.x), and its drivers
 * reach the chip's AES accelerator where the build enables it. Each call
 * imports the key as a volatile key, runs one multi-part CBC operation with the
 * caller's IV, and destroys the key.
 *
 * CBC.h / CBC.cpp from upstream are no longer needed and stay out of the
 * MICRORET_SRCS list — leave them on disk only as deletable scaffolding.
 */

#pragma once

#include "../Bytes.h"

#include "psa/crypto.h"

#include <stdexcept>
#include <cstring>
#include <memory>

namespace RNS { namespace Cryptography {

	namespace detail {

		enum Direction { ENCRYPT, DECRYPT };

		// Common helper for AES-CBC enc/dec. `keybits` is 128 or 256.
		// Plaintext / ciphertext lengths must be a multiple of 16 (PKCS7 padding
		// is the caller's responsibility — see PKCS7.h). `in` and `out` may be
		// the same buffer.
		inline void aes_cbc(Direction mode, const uint8_t* in, uint8_t* out, size_t len,
		                    const Bytes& key, const Bytes& iv, unsigned int keybits) {
			if (len == 0 || (len % 16) != 0) {
				throw std::invalid_argument("AES-CBC input must be a non-empty multiple of 16 bytes");
			}
			if (key.size() * 8 != keybits) {
				throw std::invalid_argument("AES-CBC key has wrong size for requested mode");
			}
			if (iv.size() != 16) {
				throw std::invalid_argument("AES-CBC IV must be 16 bytes");
			}
			if (psa_crypto_init() != PSA_SUCCESS) {
				throw std::runtime_error("psa_crypto_init failed");
			}

			psa_key_attributes_t attr = PSA_KEY_ATTRIBUTES_INIT;
			psa_set_key_type(&attr, PSA_KEY_TYPE_AES);
			psa_set_key_bits(&attr, keybits);
			psa_set_key_usage_flags(&attr, mode == ENCRYPT ? PSA_KEY_USAGE_ENCRYPT : PSA_KEY_USAGE_DECRYPT);
			psa_set_key_algorithm(&attr, PSA_ALG_CBC_NO_PADDING);
			psa_key_id_t kid = 0;
			if (psa_import_key(&attr, key.data(), key.size(), &kid) != PSA_SUCCESS) {
				throw std::runtime_error("AES key import failed");
			}

			// PSA output buffers must not overlap the input; in-place calls go
			// through a copy of the input.
			std::unique_ptr<uint8_t[]> copy;
			if (in == out) {
				copy.reset(new uint8_t[len]);
				std::memcpy(copy.get(), in, len);
				in = copy.get();
			}

			psa_cipher_operation_t op = PSA_CIPHER_OPERATION_INIT;
			size_t n = 0, tail = 0;
			psa_status_t st = mode == ENCRYPT
				? psa_cipher_encrypt_setup(&op, kid, PSA_ALG_CBC_NO_PADDING)
				: psa_cipher_decrypt_setup(&op, kid, PSA_ALG_CBC_NO_PADDING);
			if (st == PSA_SUCCESS) st = psa_cipher_set_iv(&op, iv.data(), 16);
			if (st == PSA_SUCCESS) st = psa_cipher_update(&op, in, len, out, len, &n);
			if (st == PSA_SUCCESS) st = psa_cipher_finish(&op, out + n, len - n, &tail);
			if (st != PSA_SUCCESS) psa_cipher_abort(&op);
			psa_destroy_key(kid);
			if (st != PSA_SUCCESS || n + tail != len) {
				throw std::runtime_error("AES-CBC failed");
			}
		}

	} // namespace detail

	class AES_128_CBC {

	public:
		static inline const Bytes encrypt(const Bytes& plaintext, const Bytes& key, const Bytes& iv) {
			Bytes ciphertext;
			detail::aes_cbc(detail::ENCRYPT, plaintext.data(),
			                ciphertext.writable(plaintext.size()), plaintext.size(),
			                key, iv, 128);
			return ciphertext;
		}

		static inline const Bytes decrypt(const Bytes& ciphertext, const Bytes& key, const Bytes& iv) {
			Bytes plaintext;
			detail::aes_cbc(detail::DECRYPT, ciphertext.data(),
			                plaintext.writable(ciphertext.size()), ciphertext.size(),
			                key, iv, 128);
			return plaintext;
		}

		static inline void inplace_encrypt(Bytes& plaintext, const Bytes& key, const Bytes& iv) {
			detail::aes_cbc(detail::ENCRYPT, plaintext.data(),
			                (uint8_t*)plaintext.data(), plaintext.size(),
			                key, iv, 128);
		}

		static inline void inplace_decrypt(Bytes& ciphertext, const Bytes& key, const Bytes& iv) {
			detail::aes_cbc(detail::DECRYPT, ciphertext.data(),
			                (uint8_t*)ciphertext.data(), ciphertext.size(),
			                key, iv, 128);
		}

	};

	class AES_256_CBC {

	public:
		static inline const Bytes encrypt(const Bytes& plaintext, const Bytes& key, const Bytes& iv) {
			Bytes ciphertext;
			detail::aes_cbc(detail::ENCRYPT, plaintext.data(),
			                ciphertext.writable(plaintext.size()), plaintext.size(),
			                key, iv, 256);
			return ciphertext;
		}

		static inline const Bytes decrypt(const Bytes& ciphertext, const Bytes& key, const Bytes& iv) {
			Bytes plaintext;
			detail::aes_cbc(detail::DECRYPT, ciphertext.data(),
			                plaintext.writable(ciphertext.size()), ciphertext.size(),
			                key, iv, 256);
			return plaintext;
		}

		static inline void inplace_encrypt(Bytes& plaintext, const Bytes& key, const Bytes& iv) {
			detail::aes_cbc(detail::ENCRYPT, plaintext.data(),
			                (uint8_t*)plaintext.data(), plaintext.size(),
			                key, iv, 256);
		}

		static inline void inplace_decrypt(Bytes& ciphertext, const Bytes& key, const Bytes& iv) {
			detail::aes_cbc(detail::DECRYPT, ciphertext.data(),
			                (uint8_t*)ciphertext.data(), ciphertext.size(),
			                key, iv, 256);
		}

	};

} }
