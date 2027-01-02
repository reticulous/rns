#pragma once
/* Mbed TLS's message-digest hashing, over the system's libcrypto, so the host
 * tests run HMAC.h and HKDF.cpp on real SHA-2. Only what those two call. */
#include <stddef.h>
#include <stdint.h>

extern "C" {
typedef struct evp_md_st EVP_MD;
typedef struct evp_md_ctx_st EVP_MD_CTX;
const EVP_MD* EVP_sha256(void);
const EVP_MD* EVP_sha512(void);
EVP_MD_CTX* EVP_MD_CTX_new(void);
void EVP_MD_CTX_free(EVP_MD_CTX*);
int EVP_DigestInit_ex(EVP_MD_CTX*, const EVP_MD*, void*);
int EVP_DigestUpdate(EVP_MD_CTX*, const void*, size_t);
int EVP_DigestFinal_ex(EVP_MD_CTX*, unsigned char*, unsigned int*);
int EVP_Digest(const void*, size_t, unsigned char*, unsigned int*, const EVP_MD*, void*);
}

typedef enum { MBEDTLS_MD_SHA256 = 9, MBEDTLS_MD_SHA512 = 11 } mbedtls_md_type_t;
typedef struct { const EVP_MD* md; } mbedtls_md_info_t;
typedef struct { const EVP_MD* md; EVP_MD_CTX* ctx; } mbedtls_md_context_t;

static inline const mbedtls_md_info_t* mbedtls_md_info_from_type(mbedtls_md_type_t t) {
    static mbedtls_md_info_t s256 = { EVP_sha256() }, s512 = { EVP_sha512() };
    return t == MBEDTLS_MD_SHA256 ? &s256 : t == MBEDTLS_MD_SHA512 ? &s512 : nullptr;
}
static inline void mbedtls_md_init(mbedtls_md_context_t* c) { c->md = nullptr; c->ctx = nullptr; }
static inline int mbedtls_md_setup(mbedtls_md_context_t* c, const mbedtls_md_info_t* i, int) {
    c->md = i->md; c->ctx = EVP_MD_CTX_new(); return c->ctx ? 0 : -1;
}
static inline int mbedtls_md_starts(mbedtls_md_context_t* c) { return EVP_DigestInit_ex(c->ctx, c->md, nullptr) == 1 ? 0 : -1; }
static inline int mbedtls_md_update(mbedtls_md_context_t* c, const unsigned char* p, size_t n) { return EVP_DigestUpdate(c->ctx, p, n) == 1 ? 0 : -1; }
static inline int mbedtls_md_finish(mbedtls_md_context_t* c, unsigned char* o) { unsigned n; return EVP_DigestFinal_ex(c->ctx, o, &n) == 1 ? 0 : -1; }
static inline void mbedtls_md_free(mbedtls_md_context_t* c) { if (c->ctx) EVP_MD_CTX_free(c->ctx); c->ctx = nullptr; }
static inline int mbedtls_md(const mbedtls_md_info_t* i, const unsigned char* p, size_t n, unsigned char* o) {
    unsigned len; return EVP_Digest(p, n, o, &len, i->md, nullptr) == 1 ? 0 : -1;
}
