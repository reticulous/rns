#pragma once
/* donna's SHA-512 backend; only Ed25519 signing reaches it, and the tests sign
 * nothing. */
#include <stddef.h>
#include <stdint.h>

typedef enum { MBEDTLS_MD_SHA512 = 10 } mbedtls_md_type_t;
typedef struct { int unused; } mbedtls_md_info_t;
typedef struct { int unused; } mbedtls_md_context_t;

static inline const mbedtls_md_info_t* mbedtls_md_info_from_type(mbedtls_md_type_t t) { (void)t; return 0; }
static inline void mbedtls_md_init(mbedtls_md_context_t* c) { (void)c; }
static inline int  mbedtls_md_setup(mbedtls_md_context_t* c, const mbedtls_md_info_t* i, int h) { (void)c; (void)i; (void)h; return 0; }
static inline int  mbedtls_md_starts(mbedtls_md_context_t* c) { (void)c; return 0; }
static inline int  mbedtls_md_update(mbedtls_md_context_t* c, const unsigned char* p, size_t n) { (void)c; (void)p; (void)n; return 0; }
static inline int  mbedtls_md_finish(mbedtls_md_context_t* c, unsigned char* o) { (void)c; (void)o; return 0; }
static inline void mbedtls_md_free(mbedtls_md_context_t* c) { (void)c; }
static inline int  mbedtls_md(const mbedtls_md_info_t* i, const unsigned char* p, size_t n, unsigned char* o) { (void)i; (void)p; (void)n; (void)o; return 0; }
