#pragma once
/**
 * rnsd_stamps — the stamp worker, private half (rns/INTERNALS.md §1.1.4).
 *
 * Every stamp search runs on one worker task, never on the rnsd task; results
 * come back as RNSD_PORT_STAMP aux frames and are applied on the rnsd task.
 * Path-request and link-key searches run at the ecosystem's priority, announce
 * stamps at the IDLE task's.
 */
#include "Bytes.h"
#include "Transport.h"

#include "freertos/FreeRTOS.h"
#include "freertos/task.h"

#include <cstdint>

enum rnsd_lr_keys_t : uint8_t {
    RNSD_LR_KEYS_READY,     /* keys in hand, or none needed (empty: let the Link draw its own) */
    RNSD_LR_KEYS_PENDING,   /* being searched for; keys_ready fires when they land */
    RNSD_LR_KEYS_FAILED,    /* not found within the search timeout */
};

struct rnsd_stamp_stats_t {
    uint32_t queued;
    uint32_t made;
    uint32_t failed;
};

/** Start the worker and register the result port. On the rnsd task, before
 *  Transport starts. `dest_ready` fires when a hosted destination's announce
 *  stamp is made (it is set on the destination already); `keys_ready` when a
 *  link-request key search for a destination ends, either way. Both run on
 *  the rnsd task. */
void rnsdStampsStart(TaskHandle_t rnsd_task,
                     void (*dest_ready)(const RNS::Bytes& dest_hash),
                     void (*keys_ready)(const RNS::Bytes& dest_hash));

/** µR's stamp requester (Transport::set_stamp_requester). An announce stamp is
 *  answered from storage when one is kept and still good; otherwise a search
 *  is queued and the answer is empty. */
RNS::Bytes rnsdStampRequest(RNS::Transport::StampKind kind, const RNS::Bytes& material, double cost);

/** Keys for one outbound link request to `dest_hash`, stamped to the cost the
 *  destination announced. Each pair is handed out once. */
rnsd_lr_keys_t rnsdLinkKeys(const RNS::Bytes& dest_hash, RNS::Bytes& prv, RNS::Bytes& sig_prv);

void rnsdStampStats(rnsd_stamp_stats_t* out);
