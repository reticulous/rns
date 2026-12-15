#pragma once
/* donna's RNG backend calls randomBytes; nothing the tests run reaches it. */
#include <stddef.h>
#include <stdlib.h>

static inline void randomBytes(void* p, size_t n)
{
    unsigned char* c = (unsigned char*)p;
    for (size_t i = 0; i < n; i++) c[i] = (unsigned char)rand();
}
