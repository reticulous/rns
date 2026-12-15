#include "Stamps.h"

#include <math.h>
#include <string.h>

#include <algorithm>

namespace RNS { namespace Cryptography { namespace Stamps {

/* Upstream's TAB from RNS/Stamps.py, verbatim: the normalised 34-bit mantissas
 * of 2^(k/256) for k in 0..255. Authoritative — upstream asserts its digest at
 * load. Never recompute it: a value off by one in the last bit moves the
 * pass/fail line of some stamp, and only stock nodes decide where that is. */
static const uint64_t TAB[256] = {
	0x200000000ULL, 0x201635F4BULL, 0x202C7B53FULL, 0x2042D0287ULL,
	0x2059347CEULL, 0x206FA85C2ULL, 0x20862BD0DULL, 0x209CBEE5EULL,
	0x20B361A62ULL, 0x20CA141C7ULL, 0x20E0D653BULL, 0x20F7A856EULL,
	0x210E8A30EULL, 0x21257BECCULL, 0x213C7D958ULL, 0x21538F363ULL,
	0x216AB0D9FULL, 0x2181E28BCULL, 0x21992456EULL, 0x21B076467ULL,
	0x21C7D865AULL, 0x21DF4ABFBULL, 0x21F6CD5FFULL, 0x220E6051AULL,
	0x222603A02ULL, 0x223DB756BULL, 0x22557B80DULL, 0x226D5029EULL,
	0x2285355D5ULL, 0x229D2B269ULL, 0x22B531914ULL, 0x22CD48A8EULL,
	0x22E57078FULL, 0x22FDA90D2ULL, 0x2315F2711ULL, 0x232E4CB06ULL,
	0x2346B7D6DULL, 0x235F33F02ULL, 0x2377C1080ULL, 0x23905F2A5ULL,
	0x23A90E62DULL, 0x23C1CEBD6ULL, 0x23DAA045FULL, 0x23F383087ULL,
	0x240C7710CULL, 0x24257C6AFULL, 0x243E9322FULL, 0x2457BB44FULL,
	0x2470F4DCEULL, 0x248A3FF70ULL, 0x24A39C9F6ULL, 0x24BD0AE23ULL,
	0x24D68ACBCULL, 0x24F01C683ULL, 0x2509BFC3EULL, 0x252374EB2ULL,
	0x253D3BEA3ULL, 0x255714CDAULL, 0x2570FFA1BULL, 0x258AFC72EULL,
	0x25A50B4DCULL, 0x25BF2C3ECULL, 0x25D95F527ULL, 0x25F3A4957ULL,
	0x260DFC146ULL, 0x262865DBDULL, 0x2642E1F89ULL, 0x265D70775ULL,
	0x26781164CULL, 0x2692C4CDCULL, 0x26AD8ABF2ULL, 0x26C86345BULL,
	0x26E34E6E7ULL, 0x26FE4C463ULL, 0x27195CDA0ULL, 0x27348036EULL,
	0x274FB669CULL, 0x276AFF7FDULL, 0x27865B862ULL, 0x27A1CA89DULL,
	0x27BD4C982ULL, 0x27D8E1BE3ULL, 0x27F48A095ULL, 0x28104586CULL,
	0x282C1443EULL, 0x2847F64E1ULL, 0x2863EBB2AULL, 0x287FF47F0ULL,
	0x289C10C0CULL, 0x28B840854ULL, 0x28D483DA3ULL, 0x28F0DACD1ULL,
	0x290D456B8ULL, 0x2929C3C32ULL, 0x294655E1AULL, 0x2962FBD4DULL,
	0x297FB5AA6ULL, 0x299C83702ULL, 0x29B96533FULL, 0x29D65B03BULL,
	0x29F364ED3ULL, 0x2A1082FE8ULL, 0x2A2DB5459ULL, 0x2A4AFBD07ULL,
	0x2A6856AD3ULL, 0x2A85C5E9EULL, 0x2AA34994BULL, 0x2AC0E1BBDULL,
	0x2ADE8E6D6ULL, 0x2AFC4FB7CULL, 0x2B1A25A92ULL, 0x2B38104FFULL,
	0x2B560FBA9ULL, 0x2B7423F75ULL, 0x2B924D14BULL, 0x2BB08B213ULL,
	0x2BCEDE2B5ULL, 0x2BED4641BULL, 0x2C0BC372EULL, 0x2C2A55CD9ULL,
	0x2C48FD607ULL, 0x2C67BA3A3ULL, 0x2C868C699ULL, 0x2CA573FD7ULL,
	0x2CC47104AULL, 0x2CE3838E1ULL, 0x2D02ABA89ULL, 0x2D21E9633ULL,
	0x2D413CCCFULL, 0x2D60A5F4EULL, 0x2D8024EA1ULL, 0x2D9FB9BBAULL,
	0x2DBF6478CULL, 0x2DDF2530BULL, 0x2DFEFBF2AULL, 0x2E1EE8CDEULL,
	0x2E3EEBD1DULL, 0x2E5F050DDULL, 0x2E7F34914ULL, 0x2E9F7A6BAULL,
	0x2EBFD6AC8ULL, 0x2EE049635ULL, 0x2F00D29FBULL, 0x2F2172715ULL,
	0x2F4228E7DULL, 0x2F62F612EULL, 0x2F83DA026ULL, 0x2FA4D4C5FULL,
	0x2FC5E66D9ULL, 0x2FE70F092ULL, 0x30084EA87ULL, 0x3029A55BAULL,
	0x304B13329ULL, 0x306C983D7ULL, 0x308E348C4ULL, 0x30AFE82F3ULL,
	0x30D1B3368ULL, 0x30F395B26ULL, 0x31158FB31ULL, 0x3137A148FULL,
	0x3159CA845ULL, 0x317C0B75AULL, 0x319E642D6ULL, 0x31C0D4BC1ULL,
	0x31E35D322ULL, 0x3205FDA05ULL, 0x3228B6172ULL, 0x324B86A75ULL,
	0x326E6F619ULL, 0x32917056BULL, 0x32B489979ULL, 0x32D7BB34EULL,
	0x32FB053FBULL, 0x331E67C8FULL, 0x3341E2E19ULL, 0x3365769AAULL,
	0x338923054ULL, 0x33ACE8329ULL, 0x33D0C633CULL, 0x33F4BD1A0ULL,
	0x3418CCF6BULL, 0x343CF5DB1ULL, 0x346137D89ULL, 0x348593008ULL,
	0x34AA07647ULL, 0x34CE9515EULL, 0x34F33C266ULL, 0x3517FCA78ULL,
	0x353CD6AAFULL, 0x3561CA426ULL, 0x3586D77FAULL, 0x35ABFE747ULL,
	0x35D13F32BULL, 0x35F699CC4ULL, 0x361C0E531ULL, 0x36419CD93ULL,
	0x366745709ULL, 0x368D082B6ULL, 0x36B2E51BCULL, 0x36D8DC53EULL,
	0x36FEEDE5FULL, 0x372519E44ULL, 0x374B60614ULL, 0x3771C16F3ULL,
	0x37983D209ULL, 0x37BED387EULL, 0x37E584B7AULL, 0x380C50C28ULL,
	0x383337BB0ULL, 0x385A39B3FULL, 0x388156BFFULL, 0x38A88EF1FULL,
	0x38CFE25CAULL, 0x38F751131ULL, 0x391EDB280ULL, 0x394680AEAULL,
	0x396E41B9DULL, 0x39961E5CDULL, 0x39BE16AABULL, 0x39E62AB6BULL,
	0x3A0E5A940ULL, 0x3A36A6561ULL, 0x3A5F0E101ULL, 0x3A8791D59ULL,
	0x3AB031B9FULL, 0x3AD8EDD0CULL, 0x3B01C62D9ULL, 0x3B2ABAE3FULL,
	0x3B53CC07BULL, 0x3B7CF9AC7ULL, 0x3BA643E60ULL, 0x3BCFAAC83ULL,
	0x3BF92E66FULL, 0x3C22CED63ULL, 0x3C4C8C29EULL, 0x3C7666762ULL,
	0x3CA05DCF1ULL, 0x3CCA7248CULL, 0x3CF4A3F78ULL, 0x3D1EF2EF9ULL,
	0x3D495F454ULL, 0x3D73E90CFULL, 0x3D9E905B1ULL, 0x3DC955443ULL,
	0x3DF437DCCULL, 0x3E1F38396ULL, 0x3E4A566EDULL, 0x3E759291BULL,
	0x3EA0ECB6DULL, 0x3ECC64F31ULL, 0x3EF7FB5B3ULL, 0x3F23B0044ULL,
	0x3F4F83033ULL, 0x3F7B746D2ULL, 0x3FA784571ULL, 0x3FD3B2D65ULL,
};

static const uint32_t K256[64] = {
	0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
	0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
	0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
	0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
	0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
	0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
	0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
	0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
};

static const uint32_t IV256[8] = {
	0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
};

static inline uint32_t rotr(uint32_t x, int n) { return (x >> n) | (x << (32 - n)); }

static void compress(uint32_t h[8], const uint8_t blk[64]) {
	uint32_t w[64];
	for (int i = 0; i < 16; ++i)
		w[i] = ((uint32_t)blk[i*4] << 24) | ((uint32_t)blk[i*4+1] << 16) |
		       ((uint32_t)blk[i*4+2] << 8) | (uint32_t)blk[i*4+3];
	for (int i = 16; i < 64; ++i) {
		uint32_t s0 = rotr(w[i-15], 7) ^ rotr(w[i-15], 18) ^ (w[i-15] >> 3);
		uint32_t s1 = rotr(w[i-2], 17) ^ rotr(w[i-2], 19) ^ (w[i-2] >> 10);
		w[i] = w[i-16] + s0 + w[i-7] + s1;
	}
	uint32_t a = h[0], b = h[1], c = h[2], d = h[3], e = h[4], f = h[5], g = h[6], hh = h[7];
	for (int i = 0; i < 64; ++i) {
		uint32_t t1 = hh + (rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25)) + ((e & f) ^ (~e & g)) + K256[i] + w[i];
		uint32_t t2 = (rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22)) + ((a & b) ^ (a & c) ^ (b & c));
		hh = g; g = f; f = e; e = d + t1; d = c; c = b; b = a; a = t1 + t2;
	}
	h[0] += a; h[1] += b; h[2] += c; h[3] += d; h[4] += e; h[5] += f; h[6] += g; h[7] += hh;
}

/* Pads and compresses the last `tail_len` (< 64) bytes of a message whose first
 * `prefix_len` bytes are already in `h`, and writes the digest. */
static void finish(uint32_t h[8], uint64_t prefix_len, const uint8_t* tail, size_t tail_len, uint8_t out[32]) {
	uint8_t blk[128];
	memcpy(blk, tail, tail_len);
	blk[tail_len] = 0x80;
	size_t blocks = (tail_len + 9 <= 64) ? 1 : 2;
	memset(blk + tail_len + 1, 0, blocks * 64 - tail_len - 1);
	uint64_t bits = (prefix_len + tail_len) * 8;
	for (int i = 0; i < 8; ++i) blk[blocks * 64 - 1 - i] = (uint8_t)(bits >> (8 * i));
	compress(h, blk);
	if (blocks == 2) compress(h, blk + 64);
	for (int i = 0; i < 8; ++i) {
		out[i*4]   = (uint8_t)(h[i] >> 24);
		out[i*4+1] = (uint8_t)(h[i] >> 16);
		out[i*4+2] = (uint8_t)(h[i] >> 8);
		out[i*4+3] = (uint8_t)(h[i]);
	}
}

void digest(const uint8_t* material, size_t mlen, const uint8_t* stamp, size_t slen, uint8_t out[32]) {
	uint32_t h[8];
	memcpy(h, IV256, sizeof(h));
	uint8_t blk[64];
	size_t fill = 0;
	uint64_t done = 0;
	const uint8_t* parts[2] = {material, stamp};
	size_t lens[2] = {mlen, slen};
	for (int p = 0; p < 2; ++p) {
		const uint8_t* s = parts[p];
		size_t n = lens[p];
		while (n) {
			size_t take = std::min(n, (size_t)64 - fill);
			memcpy(blk + fill, s, take);
			fill += take; s += take; n -= take;
			if (fill == 64) { compress(h, blk); fill = 0; done += 64; }
		}
	}
	finish(h, done, blk, fill, out);
}

uint32_t cost_fp(double cost, uint32_t cap) {
	double v = floor(cost * COST_FP + 0.5);
	if (!(v > 0)) return 0;
	if (v > (double)(cap * COST_FP)) return cap * COST_FP;
	return (uint32_t)v;
}

/* upstream target_from_fp: TAB[f] << i >> 33, where i and f are the integer and
 * fractional parts of 256 − cost. For any cost above zero that is a 34-bit
 * value placed at bit i − 33, which always fits 256 bits. */
void target(uint32_t fp, uint8_t out[32]) {
	if (fp == 0) { memset(out, 0xFF, 32); return; }
	if (fp > STAMP_COST_CAP * COST_FP) fp = STAMP_COST_CAP * COST_FP;
	uint32_t r = 256 * COST_FP - fp;
	uint32_t i = r >> COST_FP_BITS;
	uint64_t m = TAB[r & (COST_FP - 1)];
	memset(out, 0, 32);
	uint32_t shift = i - 33;
	for (uint32_t b = 0; b < 34; ++b) {
		if (!((m >> b) & 1)) continue;
		uint32_t pos = shift + b;
		out[31 - pos / 8] |= (uint8_t)(1u << (pos % 8));
	}
}

bool meets(const uint8_t d[32], uint32_t fp) {
	if (fp == 0) return true;
	uint8_t t[32];
	target(fp, t);
	return memcmp(d, t, 32) <= 0;
}

/* upstream stamp_value: one more than the leading-zero count, less how many
 * grid points the digest's 34-bit normalised mantissa reaches into TAB — the
 * count overshoots by design, so the value is floored, never flattered. */
uint32_t value_fp(const uint8_t d[32]) {
	int lz = 0;
	while (lz < 256 && !((d[lz / 8] >> (7 - lz % 8)) & 1)) ++lz;
	if (lz == 256) return 256 * COST_FP;
	int bl = 256 - lz;
	uint64_t mn = 0;
	for (int b = 0; b < 34; ++b) {
		int pos = bl - 1 - b;
		uint64_t bit = pos >= 0 ? ((d[31 - pos / 8] >> (pos % 8)) & 1) : 0;
		mn = (mn << 1) | bit;
	}
	uint32_t climb = (uint32_t)(std::upper_bound(TAB, TAB + 256, mn) - TAB);
	return ((uint32_t)(lz + 1) << COST_FP_BITS) - climb;
}

bool valid(const uint8_t* material, size_t mlen, const uint8_t* stamp, size_t slen, uint32_t fp) {
	uint8_t d[32];
	digest(material, mlen, stamp, slen, d);
	return meets(d, fp);
}

uint32_t value(const uint8_t* material, size_t mlen, const uint8_t* stamp, size_t slen) {
	uint8_t d[32];
	digest(material, mlen, stamp, slen, d);
	return value_fp(d);
}

bool parse_announce_ext(const uint8_t* app_data, size_t n, AnnounceExt& out) {
	if (!app_data || n < ANNOUNCE_EXT_LEN) return false;
	const uint8_t* p = app_data + n - ANNOUNCE_EXT_LEN;
	if (p[0] != EXT_MARKER) return false;
	uint8_t anchor = p[ANNOUNCE_EXT_LEN - 1];
	if (anchor & 0x80) return false;
	uint32_t fp = ((uint32_t)anchor << COST_FP_BITS) | p[ANNOUNCE_EXT_LEN - 2];
	if (fp > STAMP_COST_CAP * COST_FP) return false;
	out.flags = p[1];
	memcpy(out.stamp, p + EXT_HEADER_LEN, STAMP_LEN);
	out.lr_cost_fp = fp;
	return true;
}

void build_announce_ext(const uint8_t stamp[STAMP_LEN], uint32_t lr_cost_fp, uint8_t out[ANNOUNCE_EXT_LEN]) {
	out[0] = EXT_MARKER;
	out[1] = 0x00;
	memcpy(out + EXT_HEADER_LEN, stamp, STAMP_LEN);
	out[ANNOUNCE_EXT_LEN - 2] = (uint8_t)(lr_cost_fp & 0xFF);
	out[ANNOUNCE_EXT_LEN - 1] = (uint8_t)((lr_cost_fp >> COST_FP_BITS) & 0x7F);
}

void HashSearch::start(const uint8_t* material, size_t mlen, uint32_t fp, const uint8_t seed[STAMP_LEN]) {
	if (mlen > MATERIAL_MAX) mlen = MATERIAL_MAX;
	memcpy(_mid, IV256, sizeof(_mid));
	size_t full = (mlen / 64) * 64;
	for (size_t o = 0; o < full; o += 64) compress(_mid, material + o);
	_total = full;
	_tail_len = mlen - full;
	memcpy(_tail, material + full, _tail_len);
	target(fp, _target);
	memcpy(_stamp, seed, STAMP_LEN);
	_counter = 0;
	for (int i = 0; i < 8; ++i) _counter = (_counter << 8) | seed[STAMP_LEN - 8 + i];
	_attempts = 0;
}

bool HashSearch::step(uint32_t attempts) {
	uint8_t* nonce = _tail + _tail_len;
	memcpy(nonce, _stamp, STAMP_LEN - 8);
	for (uint32_t n = 0; n < attempts; ++n) {
		for (int i = 0; i < 8; ++i) nonce[STAMP_LEN - 1 - i] = (uint8_t)(_counter >> (8 * i));
		uint32_t h[8];
		memcpy(h, _mid, sizeof(h));
		uint8_t d[32];
		finish(h, _total, _tail, _tail_len + STAMP_LEN, d);
		++_attempts;
		if (memcmp(d, _target, 32) <= 0) {
			memcpy(_stamp, nonce, STAMP_LEN);
			return true;
		}
		++_counter;
	}
	return false;
}

static void add_le(uint8_t k[32], uint64_t add) {
	for (int i = 0; i < 32 && add; ++i) {
		uint64_t s = (uint64_t)k[i] + (add & 0xFF);
		k[i] = (uint8_t)s;
		add = (add >> 8) + (s >> 8);
	}
}

/* The scalar is clamped as X25519 clamps it, with bit 253 cleared as well so
 * that walking up in steps of 8 can never carry into bit 254: every key the
 * walk visits is then a scalar X25519 uses as it stands, and the public key the
 * peer recomputes from it is the one that was hashed. */
void KeySearch::start(const uint8_t* material, size_t mlen, uint32_t fp, const uint8_t seed[32]) {
	if (mlen > MATERIAL_MAX) mlen = MATERIAL_MAX;
	memcpy(_material, material, mlen);
	_mlen = mlen;
	target(fp, _target);
	memcpy(_k, seed, 32);
	_k[0] &= 248;
	_k[31] &= 63;
	_k[31] |= 64;
	x25519_walk_start(&_walk, _k);
	_attempts = 0;
}

bool KeySearch::step(uint32_t candidates) {
	static constexpr size_t BATCH = 16;
	uint8_t u[BATCH][32];
	while (candidates) {
		size_t m = std::min((size_t)candidates, BATCH);
		x25519_walk_next(&_walk, u, m);
		for (size_t j = 0; j < m; ++j) {
			++_attempts;
			uint8_t d[32];
			digest(_material, _mlen, u[j], 32, d);
			if (memcmp(d, _target, 32) <= 0) {
				memcpy(_prv, _k, 32);
				add_le(_prv, 8 * (uint64_t)j);
				memcpy(_pub, u[j], 32);
				add_le(_k, 8 * (uint64_t)m);
				return true;
			}
		}
		add_le(_k, 8 * (uint64_t)m);
		candidates -= (uint32_t)m;
	}
	return false;
}

} } }
