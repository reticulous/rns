/**
 * rnsd_stamps — searching for stamps off the rnsd task (rns/INTERNALS.md §1.1.4).
 *
 *   rnsd   → worker  submit(): a job in the table, the worker notified
 *   worker           searches in 20 ms slices, urgent jobs first
 *   worker → rnsd    RNSD_PORT_STAMP aux Result → onResult() on the rnsd task
 *
 * Jobs are keyed by kind and material, so asking twice for the same stamp
 * joins the search already running.
 */
#include "rnsd_stamps.h"
#include "rnsd.h"

#include "spangap.h"
#include "compat.h"
#include "mem.h"
#include "pm.h"
#include "random.h"
#include "ports.h"

#include "Identity.h"
#include "Utilities/OS.h"
#include "Cryptography/Stamps.h"
#include "Cryptography/Ed25519.h"
#include "donna/x25519.h"

#include "freertos/semphr.h"
#include "esp_timer.h"
#include "soc/soc_caps.h"

#if defined(SOC_SHA_SUPPORT_RESUME) && SOC_SHA_SUPPORT_RESUME && !CONFIG_IDF_TARGET_LINUX
#define RNSD_STAMPS_HW 1
#include "sha/sha_core.h"
#include "hal/sha_ll.h"
#else
#define RNSD_STAMPS_HW 0
#endif

#include <cstring>
#include <new>
#include <string>

namespace St = RNS::Cryptography::Stamps;

namespace {

constexpr int      JOBS_MAX      = 16;
constexpr int      LR_SLOTS_MAX  = 8;
constexpr int64_t  SLICE_US      = 20000;
constexpr int64_t  REST_EVERY_US = 100000;
constexpr double   LR_KEEP_S     = 60.0;

enum : uint8_t { JOB_FREE, JOB_QUEUED, JOB_DONE };
enum : uint8_t { KIND_DEST, KIND_PR, KIND_KEY };

struct Job {
    uint8_t  state;
    uint8_t  kind;
    bool     started;
    bool     ok;
    bool     hw;
    uint8_t  mlen;
    alignas(4) uint8_t material[St::MATERIAL_MAX];
    uint32_t cost_fp;
    int64_t  deadline_us;
    int64_t  started_us;
    int64_t  reported_us;
    uint32_t seq;
    uint8_t  seed[32];
    uint8_t  out[32];
    uint8_t  pub[32];
    uint8_t  target[32];
    uint32_t target_hi;
    uint8_t  hw_full;
    uint8_t  hw_blocks;
    uint8_t  hw_nonce;
    uint64_t hw_counter;
    uint64_t hw_attempts;
    alignas(4) uint8_t hw_mid[32];
    alignas(4) uint8_t hw_tail[128];
    union {
        St::HashSearch hash;
        St::KeySearch  key;
    };
};

struct Result {
    uint8_t kind;
    uint8_t ok;
    uint8_t mlen;
    uint8_t material[St::MATERIAL_MAX];
    uint8_t out[32];
};

enum : uint8_t { LR_FREE, LR_PENDING, LR_READY, LR_FAILED };

struct LrSlot {
    uint8_t    state;
    uint8_t    dest[RNSD_DEST_HASH_LEN];
    uint8_t    sig_pub[32];
    RNS::Bytes sig_prv;
    RNS::Bytes prv;
    double     at;
};

Job*              s_jobs;
SemaphoreHandle_t s_mux;
TaskHandle_t      s_worker;
TaskHandle_t      s_rnsd;
uint32_t          s_seq;
LrSlot            s_lr[LR_SLOTS_MAX];
rnsd_stamp_stats_t s_stats;

void (*s_dest_ready)(const RNS::Bytes&);
void (*s_keys_ready)(const RNS::Bytes&);

bool urgent(uint8_t kind) { return kind != KIND_DEST; }

std::string destStampKey(const uint8_t* dest)
{
    return std::string("secrets.rnsd.stamps.") + RNS::Bytes(dest, RNSD_DEST_HASH_LEN).toHex();
}

enum submit_t { SUBMIT_FAILED, SUBMIT_NEW, SUBMIT_RUNNING };

/* A full table gives an urgent job the slot of the newest announce job: that
 * announce is asked for again on its next beat. */
submit_t submit(uint8_t kind, const RNS::Bytes& material, uint32_t cost_fp, double timeout_s)
{
    if (!s_jobs || material.size() == 0 || material.size() > St::MATERIAL_MAX) return SUBMIT_FAILED;
    xSemaphoreTake(s_mux, portMAX_DELAY);
    Job* slot = nullptr;
    Job* victim = nullptr;
    for (int i = 0; i < JOBS_MAX; i++) {
        Job& j = s_jobs[i];
        if (j.state == JOB_FREE) { if (!slot) slot = &j; continue; }
        if (j.kind == kind && j.mlen == material.size() &&
            memcmp(j.material, material.data(), material.size()) == 0) {
            xSemaphoreGive(s_mux);
            return SUBMIT_RUNNING;
        }
        if (j.state == JOB_QUEUED && j.kind == KIND_DEST && (!victim || j.seq > victim->seq)) victim = &j;
    }
    if (!slot && urgent(kind)) slot = victim;
    if (!slot) {
        xSemaphoreGive(s_mux);
        return SUBMIT_FAILED;
    }
    memset((void*)slot, 0, sizeof(*slot));
    slot->kind = kind;
    slot->mlen = (uint8_t)material.size();
    memcpy(slot->material, material.data(), material.size());
    slot->cost_fp = cost_fp;
    slot->deadline_us = timeout_s > 0 ? esp_timer_get_time() + (int64_t)(timeout_s * 1e6) : 0;
    slot->seq = ++s_seq;
    randomBytes(slot->seed, sizeof(slot->seed));
    slot->state = JOB_QUEUED;
    s_stats.queued++;
    xSemaphoreGive(s_mux);
    xTaskNotifyGive(s_worker);
    return SUBMIT_NEW;
}

Job* pick()
{
    Job* best = nullptr;
    for (int i = 0; i < JOBS_MAX; i++) {
        Job& j = s_jobs[i];
        if (j.state == JOB_FREE) continue;
        if (!best) { best = &j; continue; }
        if (j.state == JOB_DONE && best->state != JOB_DONE) { best = &j; continue; }
        if (best->state == JOB_DONE && j.state != JOB_DONE) continue;
        if (urgent(j.kind) != urgent(best->kind)) {
            if (urgent(j.kind)) best = &j;
            continue;
        }
        if (j.seq < best->seq) best = &j;
    }
    return best;
}

#if RNSD_STAMPS_HW
/* The SHA engine, driven through its registers. The CPU feeding it is the
 * bottleneck, not the engine, so the loop is about register traffic: the
 * midstate over the material's whole blocks is written back rather than
 * recomputed, and only the digest's first word is read unless it could be a
 * hit. Any disagreement with software, at the self-check or on a hit, turns
 * the engine off for good. */
bool s_hw_ok = true;

/* One attempt, the engine held and in SHA-256 mode; the digest is left in it. */
inline void hwHash(Job& j)
{
    if (j.hw_full) {
        sha_ll_write_digest(SHA2_256, j.hw_mid, 8);
        sha_ll_fill_text_block(j.hw_tail, 16);
        sha_ll_continue_block(SHA2_256);
    }
    else {
        sha_ll_fill_text_block(j.hw_tail, 16);
        sha_ll_start_block(SHA2_256);
    }
    if (j.hw_blocks == 2) {
        while (sha_ll_busy()) {}
        sha_ll_fill_text_block(j.hw_tail + 64, 16);
        sha_ll_continue_block(SHA2_256);
    }
    while (sha_ll_busy()) {}
}

inline void hwNonce(Job& j, uint64_t c)
{
    uint8_t* nonce = j.hw_tail + j.hw_nonce;
    for (int i = 0; i < 8; ++i) nonce[St::STAMP_LEN - 1 - i] = (uint8_t)(c >> (8 * i));
}

/* Lays out the padded tail block(s) once, computes the midstate, and checks 64
 * engine digests against software before the job may use the engine. */
void hwStart(Job& j)
{
    j.hw_full = (uint8_t)((j.mlen / 64) * 64);
    size_t tail_len = j.mlen - j.hw_full;
    j.hw_blocks = (tail_len + St::STAMP_LEN + 9 <= 64) ? 1 : 2;
    memset(j.hw_tail, 0, sizeof(j.hw_tail));
    memcpy(j.hw_tail, j.material + j.hw_full, tail_len);
    j.hw_nonce = (uint8_t)tail_len;
    memcpy(j.hw_tail + tail_len, j.seed, St::STAMP_LEN - 8);
    j.hw_tail[tail_len + St::STAMP_LEN] = 0x80;
    uint64_t bits = (uint64_t)(j.mlen + St::STAMP_LEN) * 8;
    for (int i = 0; i < 8; ++i) j.hw_tail[j.hw_blocks * 64 - 1 - i] = (uint8_t)(bits >> (8 * i));
    j.hw_counter = 0;
    for (int i = 0; i < 8; ++i) j.hw_counter = (j.hw_counter << 8) | j.seed[St::STAMP_LEN - 8 + i];
    j.hw_attempts = 0;
    j.hw = true;

    int mismatches = 0;
    esp_sha_acquire_hardware();
    sha_ll_set_mode(SHA2_256);
    for (size_t o = 0; o < j.hw_full; o += 64) {
        sha_ll_fill_text_block(j.material + o, 16);
        if (o) sha_ll_continue_block(SHA2_256);
        else   sha_ll_start_block(SHA2_256);
        while (sha_ll_busy()) {}
    }
    if (j.hw_full) sha_ll_read_digest(SHA2_256, j.hw_mid, 8);
    for (int k = 0; k < 64; ++k) {
        hwNonce(j, j.hw_counter + 0x100000000ULL + k);
        hwHash(j);
        alignas(4) uint8_t hw[32];
        uint8_t sw[32];
        sha_ll_read_digest(SHA2_256, hw, 8);
        St::digest(j.material, j.mlen, j.hw_tail + j.hw_nonce, St::STAMP_LEN, sw);
        if (memcmp(hw, sw, 32) != 0) mismatches++;
    }
    esp_sha_release_hardware();
    if (mismatches) {
        warn("hardware SHA disagrees with software on %d of 64 test hashes; stamping in software from now on", mismatches);
        s_hw_ok = false;
        j.hw = false;
    }
}

/* Up to `attempts` hashes under one hold of the engine — a millisecond or so,
 * short enough not to stall TLS or link crypto waiting on the same lock. */
bool hwStep(Job& j, uint32_t attempts)
{
    bool found = false;
    esp_sha_acquire_hardware();
    sha_ll_set_mode(SHA2_256);
    for (uint32_t n = 0; n < attempts; ++n) {
        hwNonce(j, j.hw_counter);
        hwHash(j);
        ++j.hw_attempts;
        uint32_t h0;
        sha_ll_read_digest(SHA2_256, &h0, 1);
        uint32_t hi = __builtin_bswap32(h0);
        if (hi <= j.target_hi) {
            alignas(4) uint8_t d[32];
            sha_ll_read_digest(SHA2_256, d, 8);
            if (memcmp(d, j.target, 32) <= 0) { found = true; break; }
        }
        ++j.hw_counter;
    }
    esp_sha_release_hardware();
    if (!found) return false;
    const uint8_t* nonce = j.hw_tail + j.hw_nonce;
    if (!St::valid(j.material, j.mlen, nonce, St::STAMP_LEN, j.cost_fp)) {
        warn("hardware SHA disagrees with software on a stamp; stamping in software from now on");
        s_hw_ok = false;
        j.hw = false;
        return false;
    }
    memcpy(j.out, nonce, St::STAMP_LEN);
    return true;
}
#endif

uint64_t attemptsOf(const Job& j)
{
    return j.hw ? j.hw_attempts : j.kind == KIND_KEY ? j.key.attempts() : j.hash.attempts();
}

bool work(Job& j)
{
    int64_t now_us = esp_timer_get_time();
    if (!j.started) {
        if (j.kind == KIND_KEY) j.key.start(j.material, j.mlen, j.cost_fp, j.seed);
        else                    j.hash.start(j.material, j.mlen, j.cost_fp, j.seed);
        St::target(j.cost_fp, j.target);
        j.target_hi = ((uint32_t)j.target[0] << 24) | ((uint32_t)j.target[1] << 16) |
                      ((uint32_t)j.target[2] << 8) | j.target[3];
#if RNSD_STAMPS_HW
        if (j.kind != KIND_KEY && s_hw_ok) hwStart(j);
#endif
        j.started = true;
        j.started_us = j.reported_us = now_us;
    }
    if (now_us - j.reported_us >= 60000000) {
        uint64_t n = attemptsOf(j);
        double s = (now_us - j.started_us) / 1e6;
        dbg("stamp job kind %u cost %.2f: %llu attempts in %.0f s, %.0f/s", (unsigned)j.kind,
             St::cost_of(j.cost_fp), (unsigned long long)n, s, n / s);
        j.reported_us = now_us;
    }
    int64_t until = now_us + SLICE_US;
    while (esp_timer_get_time() < until) {
        bool found;
#if RNSD_STAMPS_HW
        if (j.hw) found = hwStep(j, 1024);
        else
#endif
        found = j.kind == KIND_KEY ? j.key.step(64) : j.hash.step(1024);
        if (found) {
            if (j.kind == KIND_KEY) {
                uint8_t chk[32];
                x25519_base(chk, j.key.private_key(), 1);
                if (memcmp(chk, j.key.public_key(), 32) != 0) {
                    warn("link request key search produced a key whose public half does not match");
                    j.ok = false;
                    return true;
                }
                memcpy(j.out, j.key.private_key(), 32);
                memcpy(j.pub, j.key.public_key(), 32);
            }
            else if (!j.hw) memcpy(j.out, j.hash.stamp(), St::STAMP_LEN);
            j.ok = true;
            uint64_t n = attemptsOf(j);
            double s = (esp_timer_get_time() - j.started_us) / 1e6;
            dbg("stamp job kind %u cost %.2f done: %llu attempts in %.1f s, %.0f/s", (unsigned)j.kind,
                 St::cost_of(j.cost_fp), (unsigned long long)n, s, s > 0 ? n / s : 0.0);
            return true;
        }
        if (j.deadline_us && esp_timer_get_time() > j.deadline_us) {
            j.ok = false;
            return true;
        }
    }
    return false;
}

/* Announce stamps run at the IDLE task's priority — only spare cycles, since
 * nothing waits on them but the announce itself — and path-request and link
 * keys at the ecosystem's, resting a tick every 100 ms. Results go back from
 * here rather than from work(), so a full rnsd inbox only delays them. */
void workerMain(void*)
{
    const UBaseType_t ownPrio = uxTaskPriorityGet(nullptr);
    UBaseType_t prio = ownPrio;
    bool boosted = false;
    int64_t restedAt = esp_timer_get_time();
    for (;;) {
        xSemaphoreTake(s_mux, portMAX_DELAY);
        Job* j = pick();
        xSemaphoreGive(s_mux);
        if (!j) {
            if (boosted) { pmBoostEnd(); boosted = false; }
            ulTaskNotifyTake(pdTRUE, portMAX_DELAY);
            continue;
        }
        if (j->state == JOB_DONE) {
            Result r;
            memset(&r, 0, sizeof(r));
            r.kind = j->kind;
            r.ok   = j->ok;
            r.mlen = j->mlen;
            memcpy(r.material, j->material, j->mlen);
            memcpy(r.out, j->out, sizeof(r.out));
            if (itsSendAuxByTaskHandle(s_rnsd, RNSD_PORT_STAMP, &r, sizeof(r), pdMS_TO_TICKS(100))) {
                xSemaphoreTake(s_mux, portMAX_DELAY);
                j->state = JOB_FREE;
                xSemaphoreGive(s_mux);
            }
            else vTaskDelay(pdMS_TO_TICKS(50));
            continue;
        }
        if (!boosted) { pmBoost(); boosted = true; }
        bool fg = urgent(j->kind);
        UBaseType_t want = fg ? ownPrio : tskIDLE_PRIORITY;
        if (want != prio) {
            vTaskPrioritySet(nullptr, want);
            prio = want;
        }
        if (work(*j)) {
            xSemaphoreTake(s_mux, portMAX_DELAY);
            j->state = JOB_DONE;
            xSemaphoreGive(s_mux);
        }
        if (fg && esp_timer_get_time() - restedAt >= REST_EVERY_US) {
            vTaskDelay(1);
            restedAt = esp_timer_get_time();
        }
    }
}

LrSlot* lrFind(const uint8_t* dest, const uint8_t* sig_pub)
{
    for (LrSlot& s : s_lr) {
        if (s.state == LR_FREE) continue;
        if (memcmp(s.dest, dest, RNSD_DEST_HASH_LEN) != 0) continue;
        if (sig_pub && memcmp(s.sig_pub, sig_pub, 32) != 0) continue;
        return &s;
    }
    return nullptr;
}

void lrFree(LrSlot& s)
{
    s.state = LR_FREE;
    s.prv = RNS::Bytes();
    s.sig_prv = RNS::Bytes();
}

void onResult(TaskHandle_t, const void* data, size_t len)
{
    if (len != sizeof(Result)) return;
    Result r;
    memcpy(&r, data, sizeof(r));
    RNS::Bytes material(r.material, r.mlen);
    if (r.ok) s_stats.made++;
    else      s_stats.failed++;

    switch (r.kind) {
    case KIND_DEST: {
        if (!r.ok || r.mlen < RNSD_DEST_HASH_LEN) return;
        RNS::Bytes dest(r.material, RNSD_DEST_HASH_LEN);
        RNS::Bytes stamp(r.out, St::STAMP_LEN);
        storageSet(destStampKey(r.material).c_str(), stamp.toHex().c_str());
        info("announce stamp for %s made, value %.2f", dest.toHex().c_str(),
             St::cost_of(St::value(r.material, r.mlen, r.out, St::STAMP_LEN)));
        RNS::Transport::destination_stamp_ready(dest, stamp);
        if (s_dest_ready) s_dest_ready(dest);
        break;
    }
    case KIND_PR:
        RNS::Transport::path_request_stamp_ready(material, r.ok ? RNS::Bytes(r.out, St::STAMP_LEN) : RNS::Bytes());
        break;
    case KIND_KEY: {
        if (r.mlen != RNSD_DEST_HASH_LEN + 32) return;
        LrSlot* s = lrFind(r.material, r.material + RNSD_DEST_HASH_LEN);
        if (!s || s->state != LR_PENDING) return;
        RNS::Bytes dest(r.material, RNSD_DEST_HASH_LEN);
        if (r.ok) {
            s->prv = RNS::Bytes(r.out, 32);
            s->state = LR_READY;
        }
        else {
            s->state = LR_FAILED;
            warn("link request stamp for %s not made in time", dest.toHex().c_str());
        }
        s->at = RNS::Utilities::OS::time();
        if (s_keys_ready) s_keys_ready(dest);
        break;
    }
    }
}

} // namespace

void rnsdStampsStart(TaskHandle_t rnsd_task,
                     void (*dest_ready)(const RNS::Bytes&),
                     void (*keys_ready)(const RNS::Bytes&))
{
    if (s_worker) return;
    s_rnsd = rnsd_task;
    s_dest_ready = dest_ready;
    s_keys_ready = keys_ready;
    s_jobs = (Job*)gp_alloc(JOBS_MAX * sizeof(Job));
    s_mux = xSemaphoreCreateMutex();
    if (!s_jobs || !s_mux) {
        err("stamp worker: out of memory");
        return;
    }
    memset((void*)s_jobs, 0, JOBS_MAX * sizeof(Job));
    itsOnAux(RNSD_PORT_STAMP, onResult);
    s_worker = spawnTask(workerMain, "rnsd_stamp", 8192, nullptr, 1, tskNO_AFFINITY, STACK_PSRAM);
    if (!s_worker) err("stamp worker: task spawn failed");
}

RNS::Bytes rnsdStampRequest(RNS::Transport::StampKind kind, const RNS::Bytes& material, double cost)
{
    if (kind == RNS::Transport::STAMP_DESTINATION) {
        if (material.size() < RNSD_DEST_HASH_LEN) return {};
        std::string hex = storageGetStr(destStampKey(material.data()).c_str(), "");
        if (hex.size() == St::STAMP_LEN * 2) {
            RNS::Bytes stamp;
            stamp.assignHex((const uint8_t*)hex.data(), hex.size());
            if (stamp.size() == St::STAMP_LEN &&
                St::valid(material.data(), material.size(), stamp.data(), stamp.size(), St::cost_fp(cost)))
                return stamp;
        }
        if (submit(KIND_DEST, material, St::cost_fp(cost), 0) == SUBMIT_NEW)
            info("making announce stamp for %s", RNS::Bytes(material.data(), RNSD_DEST_HASH_LEN).toHex().c_str());
        return {};
    }
    if (submit(KIND_PR, material, St::cost_fp(cost), St::PR_STAMP_TIMEOUT) == SUBMIT_FAILED)
        RNS::Transport::path_request_stamp_ready(material, RNS::Bytes());
    return {};
}

/* The Ed25519 key is drawn first because the stamp covers it; the search is
 * then over X25519 keys alone. With no cost announced (no retained announce, or
 * one without the extension), upstream's default applies. */
rnsd_lr_keys_t rnsdLinkKeys(const RNS::Bytes& dest_hash, RNS::Bytes& prv, RNS::Bytes& sig_prv)
{
    prv = RNS::Bytes();
    sig_prv = RNS::Bytes();
    if (!RNS::Transport::stamps_generate() || !s_jobs || dest_hash.size() != RNSD_DEST_HASH_LEN)
        return RNSD_LR_KEYS_READY;
    double cost = RNS::Identity::recall_link_cost(dest_hash);
    if (cost < 0) cost = St::LR_COST;
    uint32_t fp = St::cost_fp(cost, St::LINK_COST_CAP);
    if (fp == 0) return RNSD_LR_KEYS_READY;

    double now = RNS::Utilities::OS::time();
    for (LrSlot& s : s_lr)
        if (s.state != LR_FREE && s.state != LR_PENDING && now - s.at > LR_KEEP_S) lrFree(s);

    if (LrSlot* s = lrFind(dest_hash.data(), nullptr)) {
        if (s->state == LR_PENDING) return RNSD_LR_KEYS_PENDING;
        rnsd_lr_keys_t res = RNSD_LR_KEYS_FAILED;
        if (s->state == LR_READY) {
            prv = s->prv;
            sig_prv = s->sig_prv;
            res = RNSD_LR_KEYS_READY;
        }
        lrFree(*s);
        return res;
    }

    LrSlot* slot = nullptr;
    for (LrSlot& s : s_lr) if (s.state == LR_FREE) { slot = &s; break; }
    if (!slot) {
        for (LrSlot& s : s_lr) if (s.state != LR_PENDING && (!slot || s.at < slot->at)) slot = &s;
        if (!slot) return RNSD_LR_KEYS_PENDING;
        lrFree(*slot);
    }

    auto sig = RNS::Cryptography::Ed25519PrivateKey::generate();
    RNS::Bytes sig_pub = sig->public_key()->public_bytes();
    RNS::Bytes material = dest_hash + sig_pub;
    if (submit(KIND_KEY, material, fp, St::LR_STAMP_TIMEOUT) == SUBMIT_FAILED) return RNSD_LR_KEYS_FAILED;
    slot->state = LR_PENDING;
    memcpy(slot->dest, dest_hash.data(), RNSD_DEST_HASH_LEN);
    memcpy(slot->sig_pub, sig_pub.data(), 32);
    slot->sig_prv = sig->private_bytes();
    slot->at = now;
    dbg("link request stamp for %s, cost %.2f", dest_hash.toHex().c_str(), St::cost_of(fp));
    return RNSD_LR_KEYS_PENDING;
}

void rnsdStampStats(rnsd_stamp_stats_t* out)
{
    if (out) *out = s_stats;
}
