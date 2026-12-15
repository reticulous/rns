/* Host tests for Cryptography/Stamps.{h,cpp} and donna's x25519 key walk.
 *
 * Every expected value below was produced by upstream Reticulum's RNS/Stamps.py
 * (rns 1.6.2): stamp values and pass/fail against a cost for raw digests, a
 * stamp a stock node made for a 90-byte announce material, and a link-request
 * key a stock node ground. The searches are then checked by what they find, not
 * by how: whatever they return must validate. */
#include "Cryptography/Stamps.h"
#include "donna/x25519.h"

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <vector>

using namespace RNS::Cryptography::Stamps;

namespace {

struct DigestVec { const char* hex; double cost; uint32_t value_fp; int meets; };

static const DigestVec DIGESTS[] = {
	{"00000f9008127a5d9f51ef221492394803166192905b964bb176a9291a5a46dc", 12.50, 5130, 1},
	{"00000005e5cbd9747bce98b0949785b686aa945bbcacb5edc6936ebfa8e62430", 15.80, 7536, 1},
	{"00280899c3227778789dd429cc81919496d782fd6d1e278e269aed897cdc65af", 23.50, 2733, 0},
	{"000000177328e5894af4083af7d6de198d38b5b5feddcaeca2a8be4f2dae8b31", 39.71, 7026, 0},
	{"00000022604f2a813562bd46a0ba5c21bd67d2ef67b15d3b815708411881fc4e", 0.00, 6885, 1},
	{"0000000027187b0a840cacc09dae31102f3d0ba1dd93d060d2a7c8c68a519401", 12.50, 8886, 1},
	{"0000000000978415eff3df8af8710d6e9e5c11087005df2caf19427d80eb996f", 23.50, 10433, 1},
	{"000001b5cd40d03a3f057238062bdebc4dcebf69c750b09b216d9d582cb99714", 0.12, 5945, 1},
	{"00000001afdb30ff36fda40129ef9c41ae743ee5c49fe02a6caf68ebd4bba7b4", 12.50, 7998, 1},
	{"0000000001e3d4b0b0e9c0c73ef230b1dc41162420860f2610b5efabebeae656", 15.80, 10004, 1},
	{"0000000041581970120fe1eaa5d2b35ce0bb9e9f30e4d2bed53d22f32a585d85", 8.00, 8696, 1},
	{"059e73f9ad4578c94915df166786579e6de0f815bcb4241d785347da151e6835", 25.00, 1410, 0},
	{"00000006748c8a0911a581d3d3e7d55bf7b837db43383d4cd7dcc156a59aff76", 12.50, 7503, 1},
	{"000000b8d48244314af7eb92fcc05b5381a8578dc303b6a9585c7c83167525f9", 12.50, 6264, 1},
	{"0000000005da1f795a9047fb5fc1f4f10ad4b00c08b0865345607bbaad76a017", 25.00, 9587, 1},
	{"23ae88369b17032b8bb3594620194f21ad6ccf645bfbf925169522cf31b2e709", 35.67, 727, 0},
	{"011735bcd119b28c26285cb16a5877d01954cf47be46cbd44bc10c6be3c19cd3", 8.00, 2015, 0},
	{"0000000000a631add8d8a0c40ad1e00799e74a268b8d2787adea050ff5091256", 8.00, 10399, 1},
	{"00000005c290543a55b0dd8c3b504a12f501f813e0ed9d56cb0a56cbf06bca0c", 12.50, 7545, 1},
	{"00000000029351e8436acb930af1657b8607605f7d4c3eb2b57f4573eb01d0e8", 8.00, 9890, 1},
	{"0000003c1fdbf2a38af77df1c922f06de881349cd6e0fc174dc23fb0becc0f1e", 15.80, 6679, 1},
	{"0000000001730ca6247e0a850f49a953e621536d8f10a534a119aab72babe9cb", 0.00, 10102, 1},
	{"168475f7c6a515964723777552d99c0a216d2e0a4112f73d87306195fbdaf875", 25.00, 897, 0},
	{"0004ee0405b9410541e8fa746263954508a442607aa65b5540224865614e06a0", 8.00, 3506, 1},
};

/* A stamp of value 12.55 a stock node made for bytes 0..89 as announce material. */
static const char* ANNOUNCE_MATERIAL = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f50515253545556575859";
static const char* ANNOUNCE_STAMP    = "ac1a42c24137663c4fff2cea428c";
static const uint32_t ANNOUNCE_VALUE_FP = 3214;   /* 12.5546875 */

/* A link-request key of value 8.08 a stock node ground for bytes 100..147. */
static const char* KEY_MATERIAL = "6465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f808182838485868788898a8b8c8d8e8f90919293";
static const char* KEY_PRIVATE  = "6080513bbee560097b0fef3dd741ad171d97e9d672c0bca27a685b2f20be976d";
static const char* KEY_PUBLIC   = "dba4d6b48929a86eafa8031143c52ea991237aaca5005d57a5eda5450598bb44";
static const uint32_t KEY_VALUE_FP = 2069;        /* 8.08203125 */

/* Upstream's trailing cost bytes for 12.5: fractional part, then integer. */
static const uint8_t EXT_COST_12_5_TAIL[2] = {0x80, 0x0c};

int failures = 0;

void check(bool ok, const char* what)
{
	if (!ok) { std::printf("FAIL: %s\n", what); failures++; }
}

std::vector<uint8_t> unhex(const char* h)
{
	std::vector<uint8_t> out;
	for (size_t i = 0; h[i] && h[i + 1]; i += 2) {
		char b[3] = {h[i], h[i + 1], 0};
		out.push_back((uint8_t)std::strtoul(b, nullptr, 16));
	}
	return out;
}

void testDigests()
{
	for (const DigestVec& v : DIGESTS) {
		std::vector<uint8_t> d = unhex(v.hex);
		check(value_fp(d.data()) == v.value_fp, v.hex);
		check(meets(d.data(), cost_fp(v.cost)) == (v.meets != 0), v.hex);
	}
}

void testUpstreamStamps()
{
	std::vector<uint8_t> am = unhex(ANNOUNCE_MATERIAL), as = unhex(ANNOUNCE_STAMP);
	check(valid(am.data(), am.size(), as.data(), as.size(), cost_fp(12.0)), "upstream announce stamp valid at 12");
	check(!valid(am.data(), am.size(), as.data(), as.size(), cost_fp(12.6)), "upstream announce stamp short of 12.6");
	check(value(am.data(), am.size(), as.data(), as.size()) == ANNOUNCE_VALUE_FP, "upstream announce stamp value");

	std::vector<uint8_t> km = unhex(KEY_MATERIAL), kp = unhex(KEY_PRIVATE), ku = unhex(KEY_PUBLIC);
	uint8_t pub[32];
	x25519_base(pub, kp.data(), 1);
	check(std::memcmp(pub, ku.data(), 32) == 0, "upstream key public half");
	check(value(km.data(), km.size(), ku.data(), 32) == KEY_VALUE_FP, "upstream key stamp value");
}

void testAnnounceExt()
{
	std::vector<uint8_t> as = unhex(ANNOUNCE_STAMP);
	uint8_t ext[ANNOUNCE_EXT_LEN];
	build_announce_ext(as.data(), cost_fp(12.5), ext);
	check(ext[0] == EXT_MARKER && ext[1] == 0x00, "extension header");
	check(std::memcmp(ext + ANNOUNCE_EXT_LEN - 2, EXT_COST_12_5_TAIL, 2) == 0, "extension cost bytes");

	std::vector<uint8_t> app = {0x92, 0xc4, 0x03, 'R', 'o', 'p', 0x00};
	app.insert(app.end(), ext, ext + sizeof(ext));
	AnnounceExt parsed;
	check(parse_announce_ext(app.data(), app.size(), parsed), "extension parses behind app_data");
	check(parsed.lr_cost_fp == cost_fp(12.5) && std::memcmp(parsed.stamp, as.data(), STAMP_LEN) == 0, "extension round trip");

	app.back() |= 0x80;
	check(!parse_announce_ext(app.data(), app.size(), parsed), "reserved anchor bit refused");
	uint8_t plain[] = {0x92, 0xc4, 0x03, 'R', 'o', 'p', 0x00};
	check(!parse_announce_ext(plain, sizeof(plain), parsed), "no extension on plain app_data");
}

void testHashSearch()
{
	std::vector<uint8_t> am = unhex(ANNOUNCE_MATERIAL);
	const size_t lens[] = {32, 90, 128};
	for (size_t len : lens) {
		uint8_t seed[STAMP_LEN];
		for (size_t i = 0; i < STAMP_LEN; i++) seed[i] = (uint8_t)(i * 7 + len);
		HashSearch s;
		s.start(am.data(), len, cost_fp(11.5), seed);
		while (!s.step(4096)) {}
		check(valid(am.data(), len, s.stamp(), STAMP_LEN, cost_fp(11.5)), "hash search finds a valid stamp");
	}
}

void testKeyWalk()
{
	uint8_t k[32];
	for (int i = 0; i < 32; i++) k[i] = (uint8_t)(i * 13 + 5);
	k[0] &= 248; k[31] &= 63; k[31] |= 64;
	x25519_walk w;
	x25519_walk_start(&w, k);
	uint8_t u[40][32];
	x25519_walk_next(&w, u, 40);
	bool same = true;
	for (int i = 0; i < 40; i++) {
		uint8_t ref[32];
		x25519_base(ref, k, 1);
		same = same && std::memcmp(ref, u[i], 32) == 0;
		int carry = 8;
		for (int j = 0; j < 32 && carry; j++) { int t = k[j] + carry; k[j] = (uint8_t)t; carry = t >> 8; }
	}
	check(same, "walk matches a fresh scalar multiplication at every step");
}

/* A search is copied between slots mid-flight; its state must not depend on
 * where it lands. Every step here moves it to a buffer of different alignment. */
void testKeySearchRelocates()
{
	std::vector<uint8_t> km = unhex(KEY_MATERIAL);
	for (int trial = 0; trial < 8; trial++) {
		uint8_t seed[32];
		for (int i = 0; i < 32; i++) seed[i] = (uint8_t)(i * 11 + trial);
		alignas(16) unsigned char a[sizeof(KeySearch) + 16], b[sizeof(KeySearch) + 16];
		KeySearch* s = (KeySearch*)(a + 8);
		s->start(km.data(), km.size(), cost_fp(8.0), seed);
		bool found = false;
		for (int hop = 0; !found; hop++) {
			KeySearch* d = (KeySearch*)((hop & 1) ? (a + 8) : b);
			std::memcpy((void*)d, (void*)s, sizeof(KeySearch));
			s = d;
			found = s->step(16);
		}
		uint8_t pub[32];
		x25519_base(pub, s->private_key(), 1);
		check(std::memcmp(pub, s->public_key(), 32) == 0, "relocated key search: public half matches");
		check(valid(km.data(), km.size(), s->public_key(), 32, cost_fp(8.0)), "relocated key search: key is stamped");
	}
}

} // namespace

int main()
{
	testDigests();
	testUpstreamStamps();
	testAnnounceExt();
	testHashSearch();
	testKeyWalk();
	testKeySearchRelocates();
	if (failures) {
		std::printf("%d failure(s)\n", failures);
		return 1;
	}
	std::printf("stamps: all tests passed\n");
	return 0;
}
