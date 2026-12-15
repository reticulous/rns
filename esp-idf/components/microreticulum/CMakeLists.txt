# microReticulum vendored fork.
#
# Source is vendored under src/, microStore headers under
# include/microStore/. The bulk of the µR cpp files wait on per-module
# porting (crypto, JSON, msgpack swaps) and are added to MICRORET_SRCS one
# at a time. The donna/ subdirectory is fully wired and compiles — it
# provides the foreign crypto primitives we re-vendored:
#
#   - ed25519-donna (Andrew M. <liquidsun@gmail.com>, public domain) for
#     Ed25519 sign/verify/key derivation.
#   - x25519.c from Mike Hamburg / strobe (MIT) for X25519 ECDH —
#     re-vendored rather than depending on spangap-core's PRIV_INCLUDE'd
#     copy under src/esp_wireguard/.
#   - SHA-512 backed by mbedTLS, RNG by spangap-core's randomBytes — see
#     donna/ed25519-hash-custom.h and donna/ed25519-randombytes-custom.h.
#
# Public include path: src/ + include/. Headers reference each other as
# `#include "Xxx.h"` (sibling) and `#include <microStore/Xxx.h>` (vendored
# subdir). Both work via INCLUDE_DIRS below.

set(MICRORET_SRCS
    # Foreign crypto primitives, re-vendored:
    "src/donna/ed25519.c"
    "src/donna/x25519.c"

    # Cryptography wrappers (all rewritten against mbedTLS + donna):
    "src/Cryptography/Hashes.cpp"
    "src/Cryptography/HKDF.cpp"
    "src/Cryptography/Fernet.cpp"
    "src/Cryptography/Token.cpp"
    "src/Cryptography/X25519.cpp"
    "src/Cryptography/Ed25519.cpp"
    "src/Cryptography/Stamps.cpp"
    # AES.h, HMAC.h, Random.h, PKCS7.h are header-only.
    # CBC.cpp/h dropped — AES.h calls mbedtls_aes_crypt_cbc directly.

    # Core µR — ArduinoJson surfaces stripped from the headers. Persistence
    # is stubbed (see Utilities/Persistence.h header note).
    "src/Bytes.cpp"
    "src/Log.cpp"
    "src/Utilities/Crc.cpp"
    "src/Utilities/Memory.cpp"
    "src/Utilities/OS.cpp"
    "src/Utilities/Persistence.cpp"
    # tlsf.c is mR's bundled allocator (used only on Arduino-NRF52). On a chip
    # we use the platform's tlsf via heap_caps; mR's RNS_HEAP_ALLOCATOR path
    # uses ::operator new/delete, so this file is unused there. Building it
    # collides with ESP-IDF's heap component (both export tlsf_*), so it is
    # added below only on the host, whose heap wraps libc and exports none.
    # The arena store behind Identity::recall and Transport's routing — three
    # pools in one block, seqlocked for cross-task readers (src/Directory.h).
    "src/Directory.cpp"
    "src/Identity.cpp"
    "src/Destination.cpp"
    "src/Interface.cpp"
    "src/Packet.cpp"
    "src/Resource.cpp"
    "src/Channel.cpp"
    "src/Transport.cpp"
    "src/Reticulum.cpp"

    # Link.cpp builds
    # against the hand-rolled src/MsgPack.h shim, which covers the narrow
    # Packer.serialize / Packer.to_array / Unpacker.feed / Unpacker.deserialize
    # / Unpacker.from_array / bin_t<uint8_t> surface upstream's Link.cpp
    # uses from hideakitai/MsgPack. No msgpack-c vendor dep, no upstream
    # patches to Link.cpp. Link_stub.cpp is gone.
    "src/Link.cpp"
)

# The host's heap_caps_* wrap libc and export no tlsf, so the pool-stats
# walkers in Memory.cpp have nothing to call. mR's own bundled allocator is
# what supplies them there.
if(IDF_TARGET STREQUAL "linux")
    list(APPEND MICRORET_SRCS "src/Utilities/tlsf.c")
endif()

idf_component_register(
    SRCS ${MICRORET_SRCS}
    INCLUDE_DIRS
        "src"
        "include"
    REQUIRES
        # mbedTLS — for the Cryptography/ rewrite (AES-CBC, HMAC, HKDF, SHA,
        # RNG via mbedtls_ctr_drbg or esp_fill_random) AND for the SHA-512
        # backend wired into ed25519-donna in donna/ed25519-hash-custom.h.
        mbedtls
        # esp_hw_support — for esp_fill_random (RNG backend for ed25519-donna).
        esp_hw_support
        # cJSON ships as ESP-IDF's `json` component — replaces ArduinoJson.
        json
        # spangap-core — for log macros (info/warn/err/...) once Log.cpp is
        # rerouted into the build.
        spangap-core
        # bzip2 — Resource.cpp (de)compresses bz2 Resource payloads
        # (NomadNet/Reticulum compress with bz2; every client speaks it).
        bzip2
)

# Explicitly do NOT define RNS_USE_FS or RNS_PERSIST_PATHS. Routing state lives
# in the arena store (src/Directory.h), which the embedder persists as a raw
# image through its own platform hooks; µR's OS::read_file/write_file stay
# no-op'd (see src/Utilities/OS.h).
#
# ed25519-donna config (see donna/ed25519-donna.h):
#   ED25519_CUSTOMHASH    — use donna/ed25519-hash-custom.h (mbedTLS SHA-512)
#                           instead of the reference SHA-512 or OpenSSL.
#   ED25519_CUSTOMRANDOM  — use donna/ed25519-randombytes-custom.h
#                           (esp_fill_random) instead of OpenSSL RAND_bytes.
#   ED25519_FORCE_32BIT   — ESP32-S3 has no native uint128; pick the 32-bit
#                           limb implementation (curve25519-donna-32bit.h
#                           and modm-donna-32bit.h).
#   ED25519_NO_INLINE_ASM — there's no SSE2 / x86 asm path on Xtensa,
#                           skip the architecture detection entirely.
target_compile_definitions(${COMPONENT_LIB} PRIVATE
    ED25519_CUSTOMHASH
    ED25519_CUSTOMRANDOM
    ED25519_FORCE_32BIT
    ED25519_NO_INLINE_ASM
)

# Vendored upstream sources have a sprinkling of code-quality warnings
# (missing switch arms in Transport, format-truncation false positives
# in fixed-size path buffers, etc.). We don't want to maintain warning
# patches against upstream — disable the specific -Werror= categories
# that fire across multiple files. Plain `-Wno-error` doesn't work here
# because IDF appends its `-Werror=switch` etc. after our flags, and
# right-most wins.
target_compile_options(${COMPONENT_LIB} PRIVATE
    -Wno-error=switch
    -Wno-error=format-truncation
    -Wno-error=stringop-truncation
    -Wno-error=maybe-uninitialized
)

# Two more categories that only the 64-bit host sees in the same upstream
# code: `%d` against a size_t in the allocator's diagnostics, and a memset
# over a stats struct the host's headers give a constructor.
if(IDF_TARGET STREQUAL "linux")
    target_compile_options(${COMPONENT_LIB} PRIVATE
        -Wno-error=format=
        -Wno-error=class-memaccess
    )
endif()
# The ESP32-P4's heap headers give that stats struct a constructor as well.
if(IDF_TARGET STREQUAL "esp32p4")
    target_compile_options(${COMPONENT_LIB} PRIVATE -Wno-error=class-memaccess)
endif()

# ed25519-donna's reference impl raises noisy warnings on modern GCC that
# aren't real bugs (unused functions in the table headers, casts in the
# basepoint table, etc.). Silence them just for the donna sources so the
# rest of the component keeps the project's strict warning posture.
set_source_files_properties(
    src/donna/ed25519.c
    src/donna/x25519.c
    PROPERTIES COMPILE_OPTIONS
    "-Wno-unused-function;-Wno-unused-const-variable;-Wno-sign-compare;-Wno-implicit-fallthrough;-Wno-stringop-overread"
)

# The stamp searches are hot loops over SHA-256 and field arithmetic; the
# project-wide size optimisation costs them more than the bytes it saves.
set_source_files_properties(
    src/Cryptography/Stamps.cpp
    PROPERTIES COMPILE_OPTIONS
    "-O2"
)
