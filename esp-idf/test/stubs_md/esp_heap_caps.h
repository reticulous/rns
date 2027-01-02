#pragma once
/* The host has one heap; µR's PSRAM allocator lands in it. */
#include <stdlib.h>
#define MALLOC_CAP_SPIRAM 0
static inline void* heap_caps_malloc(size_t n, unsigned caps) { (void)caps; return malloc(n); }
static inline void  heap_caps_free(void* p) { free(p); }
