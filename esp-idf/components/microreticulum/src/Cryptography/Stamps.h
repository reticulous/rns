/*
 * Spangap fork: Reticulum stamps — proof of work on announces, path requests
 * and link requests, wire-compatible with upstream RNS/Stamps.py.
 *
 * A stamp is good for a cost when SHA-256(material ‖ stamp), read as a
 * big-endian number, is at most the cost's target: about 2^(256 − cost), on a
 * grid of 1/256 bit. Costs travel and compare as fixed point (`cost_fp`,
 * cost × 256); doubles appear only at the edges. Checking costs one hash;
 * making a stamp costs about 2^cost, which is why the searches here are
 * resumable and bounded per call — the embedder runs them off its main task
 * (rns/INTERNALS.md §1.1.4).
 *
 * Self-contained: its own SHA-256, no Bytes, no platform. A check never takes
 * the hardware SHA lock and the host tests compile it alone.
 */
#pragma once

#include <stddef.h>
#include <stdint.h>

#include "../donna/ed25519.h"

namespace RNS { namespace Cryptography { namespace Stamps {

	static constexpr size_t   STAMP_LEN        = 14;
	static constexpr uint8_t  EXT_MARKER       = 0xC1;
	static constexpr size_t   EXT_HEADER_LEN   = 2;
	static constexpr size_t   LR_COST_LEN      = 2;
	static constexpr size_t   ANNOUNCE_EXT_LEN = EXT_HEADER_LEN + STAMP_LEN + LR_COST_LEN;
	static constexpr size_t   PR_EXT_LEN       = EXT_HEADER_LEN + STAMP_LEN;
	static constexpr uint8_t  PR_EXT_STAMPED   = 0x00;
	static constexpr uint8_t  PR_EXT_RELAYED   = 0xFF;
	static constexpr size_t   MATERIAL_MAX     = 128;

	static constexpr uint32_t COST_FP_BITS     = 8;
	static constexpr uint32_t COST_FP          = 1u << COST_FP_BITS;
	static constexpr uint32_t STAMP_COST_CAP   = 100;
	static constexpr uint32_t LINK_COST_CAP    = 40;

	/* Upstream's defaults. An announce stamp is made to exactly what receivers
	 * require; it is made once per destination and kept. */
	static constexpr double   DESTINATION_COST  = 23.5;
	static constexpr double   PR_COST           = 15.8;
	static constexpr double   PR_VALUE          = 15.8;
	static constexpr double   LR_COST           = 12.5;
	static constexpr double   LR_STAMP_TIMEOUT  = 15.0;
	static constexpr double   PR_STAMP_TIMEOUT  = 15.0;

	/* Quantised to the 1/256 grid and clamped to [0, cap]. */
	uint32_t cost_fp(double cost, uint32_t cap = STAMP_COST_CAP);
	inline double cost_of(uint32_t fp) { return (double)fp / COST_FP; }

	/* The largest big-endian digest that meets a cost; all ones for cost 0. */
	void     target(uint32_t cost_fp, uint8_t out[32]);
	bool     meets(const uint8_t digest[32], uint32_t cost_fp);
	/* What a digest is worth, floored onto the grid — upstream's stamp_value. */
	uint32_t value_fp(const uint8_t digest[32]);

	void     digest(const uint8_t* material, size_t mlen, const uint8_t* stamp, size_t slen, uint8_t out[32]);
	bool     valid(const uint8_t* material, size_t mlen, const uint8_t* stamp, size_t slen, uint32_t cost_fp);
	uint32_t value(const uint8_t* material, size_t mlen, const uint8_t* stamp, size_t slen);

	/* The 18 bytes an announce's app_data ends with when it is stamped:
	 * marker, flags, stamp, then the announced link cost as fractional byte and
	 * integer byte (the integer's top bit reserved). Parsing is structural —
	 * it says the extension is there, not that the stamp is any good. */
	struct AnnounceExt {
		uint8_t  flags;
		uint8_t  stamp[STAMP_LEN];
		uint32_t lr_cost_fp;
	};
	bool parse_announce_ext(const uint8_t* app_data, size_t n, AnnounceExt& out);
	void build_announce_ext(const uint8_t stamp[STAMP_LEN], uint32_t lr_cost_fp, uint8_t out[ANNOUNCE_EXT_LEN]);

	/* A nonce for a material. The whole 64-byte blocks of the material are
	 * hashed once at start(); each attempt finishes from that midstate, so a
	 * 90-byte announce material costs one compression per attempt. The nonce
	 * is the seed's first six bytes and an eight-byte counter started from
	 * its last eight. step() returns true when stamp() is good. */
	class HashSearch {
	public:
		void start(const uint8_t* material, size_t mlen, uint32_t cost_fp, const uint8_t seed[STAMP_LEN]);
		bool step(uint32_t attempts);
		inline const uint8_t* stamp() const { return _stamp; }
		inline uint64_t attempts() const { return _attempts; }

	private:
		uint32_t _mid[8];
		uint8_t  _tail[64 + STAMP_LEN];
		size_t   _tail_len;
		uint64_t _total;
		uint8_t  _target[32];
		uint8_t  _stamp[STAMP_LEN];
		uint64_t _counter;
		uint64_t _attempts;
	};

	/* An X25519 key pair whose public key is a good stamp for a material —
	 * a link request's stamp is its ephemeral key. Walks consecutive keys
	 * (x25519_walk in donna) from the seed rather than drawing fresh ones.
	 * Plain data: safe to copy between buffers mid-search. */
	class KeySearch {
	public:
		void start(const uint8_t* material, size_t mlen, uint32_t cost_fp, const uint8_t seed[32]);
		bool step(uint32_t candidates);
		inline const uint8_t* private_key() const { return _prv; }
		inline const uint8_t* public_key() const { return _pub; }
		inline uint64_t attempts() const { return _attempts; }

	private:
		x25519_walk _walk;
		uint8_t  _material[MATERIAL_MAX];
		size_t   _mlen;
		uint8_t  _target[32];
		uint8_t  _k[32];
		uint8_t  _prv[32];
		uint8_t  _pub[32];
		uint64_t _attempts;
	};

} } }
