/*
 * SHA-512 backend for ed25519-donna, routed through Mbed TLS's message-digest
 * layer (public from Mbed TLS 3.6 through 4.x).
 *
 * ed25519-donna requires the four symbols below when ED25519_CUSTOMHASH is
 * defined (see ed25519-hash.h).
 */

#pragma once

#include "mbedtls/md.h"

typedef mbedtls_md_context_t ed25519_hash_context;

static inline void ed25519_hash_init(ed25519_hash_context *ctx) {
	mbedtls_md_init(ctx);
	mbedtls_md_setup(ctx, mbedtls_md_info_from_type(MBEDTLS_MD_SHA512), /*hmac=*/0);
	mbedtls_md_starts(ctx);
}

static inline void ed25519_hash_update(ed25519_hash_context *ctx, const uint8_t *in, size_t inlen) {
	mbedtls_md_update(ctx, in, inlen);
}

static inline void ed25519_hash_final(ed25519_hash_context *ctx, uint8_t *hash) {
	mbedtls_md_finish(ctx, hash);
	mbedtls_md_free(ctx);
}

static inline void ed25519_hash(uint8_t *hash, const uint8_t *in, size_t inlen) {
	mbedtls_md(mbedtls_md_info_from_type(MBEDTLS_MD_SHA512), in, inlen, hash);
}
