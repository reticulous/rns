#pragma once
/* donna's SHA-512 backend; only Ed25519 signing reaches it, and the tests sign
 * nothing. */
#include <stddef.h>
#include <stdint.h>

typedef struct { int unused; } mbedtls_sha512_context;

static inline void mbedtls_sha512_init(mbedtls_sha512_context* c) { (void)c; }
static inline int  mbedtls_sha512_starts(mbedtls_sha512_context* c, int is384) { (void)c; (void)is384; return 0; }
static inline int  mbedtls_sha512_update(mbedtls_sha512_context* c, const unsigned char* p, size_t n) { (void)c; (void)p; (void)n; return 0; }
static inline int  mbedtls_sha512_finish(mbedtls_sha512_context* c, unsigned char* o) { (void)c; (void)o; return 0; }
static inline void mbedtls_sha512_free(mbedtls_sha512_context* c) { (void)c; }
static inline int  mbedtls_sha512(const unsigned char* p, size_t n, unsigned char* o, int is384) { (void)p; (void)n; (void)o; (void)is384; return 0; }
