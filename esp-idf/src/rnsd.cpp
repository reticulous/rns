/**
 * rnsd — RNS protocol task.
 *
 * Identity load/generate, RNSD_PORT_IFACE server, iface table, basic
 * stats, CLI, and path-table integration with mR's Transport machinery
 * (interfaces deliver real packets through to Transport::inbound).
 */
#include "rnsd.h"
#include "rnsd_peers.h"
#include "rnsd_stamps.h"
#include "mem.h"
#include "spangap.h"
#include "compat.h"       /* millis() — the announce beat's clock */
#include "ports.h"
#include "auth.h"

#include "esp_random.h"   /* announce-beat jitter */

/* mR's Log.h declares free functions `info`, `warn`, `error`, `debug`, ...
 * inside namespace RNS. spangap's log.h defines `info`/`warn`/`err`/etc. as
 * preprocessor macros (ESP_LOGI shims). The macros corrupt the function
 * declarations on parse. Save + suppress around the mR include, then
 * restore.
 *
 * Also: mR's Log.h does `#define msg (msg)` (a wart from its Arduino-side
 * format-string mangling). Undefine after include so it doesn't poison
 * later parameter names. */
#pragma push_macro("info")
#pragma push_macro("warn")
#pragma push_macro("err")
#pragma push_macro("dbg")
#pragma push_macro("verb")
#undef info
#undef warn
#undef err
#undef dbg
#undef verb

#include "Identity.h"
#include "Bytes.h"
#include "Interface.h"
#include "Transport.h"
#include "Reticulum.h"
#include "Destination.h"
#include "Link.h"
#include "Channel.h"
#include "Compression.h"
#include "Resource.h"
#include "MsgPack.h"      /* the remote-management answers, packed by hand */
#include "Cryptography/HKDF.h"   /* the stock discovery stamp */
#include "Directory.h"    /* rdirForEach — the path table /path answers from */
#include "Persistence/DestinationEntry.h"
#include "Utilities/OS.h"
#include "Utilities/Memory.h"

#undef msg
#pragma pop_macro("info")
#pragma pop_macro("warn")
#pragma pop_macro("err")
#pragma pop_macro("dbg")
#pragma pop_macro("verb")

#include "freertos/FreeRTOS.h"
#include "freertos/task.h"

#include <cctype>
#include <cstring>
#include <strings.h>
#include <cstdlib>
#include <string>
#include <memory>
#include <vector>
#include <map>
#include <mutex>
#include <algorithm>
#include <new>

#include "esp_heap_caps.h"
#ifdef CONFIG_HEAP_TASK_TRACKING
#include "esp_heap_task_info.h"
#endif

#include "cJSON.h"

static const char* TAG = "rnsd";

static std::string formatAnnounceAppData(const RNS::Bytes& app_data);

#define RNSD_VERSION 2

/* Up to N concurrent registered interfaces. A per-peer interface straddle
 * registers one each, so this caps the total across every transport — lora +
 * auto + espnow + N tcp + N ble. The table is PSRAM and a packet port's
 * per-direction caps are lazy windows rather than reserved rings, so the idle
 * cost of a spare slot is a struct. */
#define RNSD_MAX_IFACES 32

/* mR Interface impl wrapping the ITS handle to a transport task. mR's
 * Transport calls `send_outgoing(Bytes)` when it wants to push a packet
 * out our way; we relay over the ITS handle. Inbound packets arrive via
 * the ITS server-port recv callback; we wrap the bytes into Interface
 * and call `iface.handle_incoming(...)`, which routes through
 * InterfaceImpl::handle_incoming → Transport::inbound. */
/* Map an rnsd-facing rns_iface_mode (ports.h) to mR's Type::Interface::modes.
 * The two enums deliberately do NOT share a bit layout — ports.h must not
 * include mR headers — so a raw static_cast is wrong (e.g. rnsd GATEWAY
 * 0x02 is not any mR mode, and would silently disable DISCOVER_PATHS_FOR
 * and misfire the roaming anti-loop check). */
static RNS::Type::Interface::modes mapIfaceMode(uint8_t m) {
    switch (m) {
        case RNS_IFACE_MODE_FULL:         return RNS::Type::Interface::MODE_FULL;
        case RNS_IFACE_MODE_GATEWAY:      return RNS::Type::Interface::MODE_GATEWAY;
        case RNS_IFACE_MODE_ACCESS_POINT: return RNS::Type::Interface::MODE_ACCESS_POINT;
        case RNS_IFACE_MODE_ROAMING:      return RNS::Type::Interface::MODE_ROAMING;
        case RNS_IFACE_MODE_BOUNDARY:     return RNS::Type::Interface::MODE_BOUNDARY;
        default:                          return RNS::Type::Interface::MODE_FULL;
    }
}

class TaskInterface : public RNS::InterfaceImpl {
public:
    TaskInterface(const rnsd_iface_t& info, int handle) : _handle(handle) {
        _name = info.name;
        _online = true;
        _IN  = info.in  != 0;
        _OUT = info.out != 0;
        _HW_MTU = info.mtu;
        _FIXED_MTU = true;
        _AUTOCONFIGURE_MTU = false;
        _bitrate = info.bitrate;
        _mode = mapIfaceMode(info.mode);
        // announce_cap arrives as a percentage (0 => use the RNS default);
        // mR's throttle wants it as a fraction of bandwidth.
        uint8_t cap_pct = info.announce_cap ? info.announce_cap
                                            : RNS::Type::Reticulum::ANNOUNCE_CAP;
        _announce_cap = info.announce_cap_permille
                            ? (float)info.announce_cap_permille / 1000.0f
                            : (float)cap_pct / 100.0f;
        _point_to_point = info.point_to_point != 0;
        _community_radius = info.community_radius;
        _path_answer_spread = info.path_answer_spread;
    }
protected:
    void send_outgoing(const RNS::Bytes& data) override;
private:
    int _handle;
    uint32_t _fullUntilMs = 0;   /* a send just timed out: don't wait again until */
};

struct iface_t {
    bool used;
    int  handle;            /* ITS server handle for this connection */
    rnsd_iface_t info;
    uint64_t rx_packets;
    uint64_t tx_packets;
    uint64_t rx_bytes;
    uint64_t tx_bytes;
    /* mR Interface wrapper — holds shared_ptr<TaskInterface>. Empty
     * (Type::NONE) when slot is unused. */
    RNS::Interface mr_iface{RNS::Type::NONE};
};

/* Allocated from PSRAM in rnsdInit() to keep ~1.7 KiB out of DRAM. Hot
 * path (rx counter bump) pays ~50 ns vs ~1 ns DRAM per access — fine at
 * our packet rates. RNS::Interface has a non-trivial ctor, so we use
 * placement-new on each slot. */
static iface_t* s_ifaces = nullptr;

/* The peer the packet currently being processed came from, valid only for the
 * duration of one handle_incoming — see the strip in onTransportRecv. Null when
 * the medium cannot say. `s_noOrigin` is the all-zero key a point-to-point
 * interface's single node is filed under. */
static const uint8_t  s_noOrigin[RNSD_NODE_KEY_LEN] = {};
static uint8_t        s_rxOriginBuf[RNSD_NODE_KEY_LEN];
static const uint8_t* s_rxOrigin = nullptr;

static TaskHandle_t s_task = nullptr;
static std::unique_ptr<RNS::Identity> s_identity;
static std::unique_ptr<RNS::Reticulum> s_reticulum;

/* Stats — diff-published to ephemeral storage at 1 Hz. */
static struct {
    uint64_t packets_in;
    uint64_t packets_out;
    uint64_t bytes_in;
    uint64_t bytes_out;
    uint32_t busy_yields;   /* main-loop turns handed to IDLE under saturation */
} s_stats;

static TickType_t s_lastPublishTick = 0;

/* Adaptive main-loop cadence. The rnsd task wakes every s_tickPeriodMs to run
 * the housekeeping block (stats, Transport::jobs(), link/channel/receipt ticks,
 * periodic announce). A LoRa-only node can sit silent for minutes, so holding a
 * fixed 1 s wake burns battery for no work. When nothing is in flight the period
 * backs off exponentially — doubling each idle tick from s_tickMinMs up to
 * s_tickMaxMs — and snaps back to the floor the moment there's work: any inbound
 * packet, or any open/pending link. Inbound LoRa frames reach the task over ITS
 * and wake itsPoll() immediately regardless of the deadline, so the long sleep
 * only adds housekeeping slack, never inbound latency. Both bounds are the
 * s.rnsd.tick_{min,max}_ms knobs. */
static uint32_t s_tickPeriodMs   = 1000;
static uint32_t s_tickMinMs      = 1000;
static uint32_t s_tickMaxMs      = 60000;
static uint64_t s_tickPrevPktsIn = 0;

/* Take the cadence back to its floor now, rather than at the end of the next
 * housekeeping block. Taking on work with a deadline — a delivery-proof
 * receipt — has to shorten the very next sleep: the block that would notice
 * the deadline may otherwise be a backed-off minute away, which is longer than
 * the deadline itself. nextDeadline() recomputes the wait from this on every
 * pass of the loop, so a call from the rnsd task lands on its next sleep. */
static void tickSnapToFloor(void) { s_tickPeriodMs = s_tickMinMs; }

/* ─────────────── RNSD_PORT_DEST state ───────────────
 *
 * Per-connection state for the bidirectional destination API. Apps
 * open via rnsdDestOpen() (rnsd.h), which sends an rnsd_dest_connect_t
 * — defined privately here since no consumer constructs one. rnsd:
 *   - loads the identity, registers a SINGLE-IN Destination on that
 *     aspect (mR's Destination ctor auto-registers with Transport),
 *   - sets a packet callback that fans inbound plaintexts to the
 *     matching handle as 0x04 IN_PACKET frames,
 *   - parses 0x01 OUT_PACKET frames; if a path is known sends
 *     immediately and emits 0x02 OUT_RESULT status=sent; if no path,
 *     emits 0x05 OUT_STATUS REQUESTING_PATH, requests the path, and
 *     parks the send for the periodic walker to retry.
 *
 * A small pending table per conn (RNSD_OUR_DEST_MAX_PENDING slots) lets
 * sends to different peers search for routes concurrently. When every slot
 * is occupied a further send is backpressured with OUT_STATUS QUEUE_FULL —
 * not accepted, not dropped — and the app holds it for resend. */

/* Connect payload for RNSD_PORT_DEST — rnsd-private. Consumers go
 * through rnsdDestOpen(), which fills this from typed args. Fixed size
 * (≤ ITS_MAX_MSG_DATA) so it fits in the itsConnect aux slot. */
typedef struct {
    char    aspect[32];          /* "lxmf.delivery", "rnprobe", … */
    char    identity_key[40];    /* storage path of 128-hex private key; empty → default */
    uint8_t dest_type;           /* 0=SINGLE, 1=PLAIN, 2=GROUP */
} rnsd_dest_connect_t;
static_assert(sizeof(rnsd_dest_connect_t) <= ITS_MAX_MSG_DATA,
              "rnsd_dest_connect_t must fit ITS_MAX_MSG_DATA");

/* RNSD_PORT_LINK connect payload — rnsd-private (mirrors
 * rnsd_dest_connect_t; consumers go through rnsdLinkOpen() in rnsd.h,
 * which fills it from typed args). */
typedef struct {
    uint8_t  dest_hash[RNSD_DEST_HASH_LEN];  /* target destination hash */
    char     aspect[32];                     /* "lxmf.delivery" */
    char     identity_key[40];               /* our id privkey path; "" → default */
    char     tag[24];                        /* caller tag, keys rnsd.links.<tag>.* */
    uint32_t path_timeout_ms;                /* 0 → s.rnsd.link.path_timeout_s */
    uint32_t link_timeout_ms;                /* 0 → ref-impl outbound budget; else THE estab timeout */
} rnsd_link_connect_t;
static_assert(sizeof(rnsd_link_connect_t) <= ITS_MAX_MSG_DATA,
              "rnsd_link_connect_t must fit ITS_MAX_MSG_DATA");

/* RNSD_PORT_CHANNEL connect payload — rnsd-private (mirrors
 * rnsd_link_connect_t; consumers go through rnsdChannelOpen() in rnsd.h). */
typedef struct {
    uint8_t  dest_hash[RNSD_DEST_HASH_LEN];  /* target destination hash */
    char     aspect[32];                     /* "rnsh" */
    char     identity_key[40];               /* our id privkey path; "" → default */
    char     tag[24];                        /* caller tag, keys rnsd.chan.<tag>.* */
    uint32_t path_timeout_ms;                /* 0 → s.rnsd.link.path_timeout_s */
    uint32_t link_timeout_ms;                /* 0 → ref-impl outbound budget */
} rnsd_channel_connect_t;
static_assert(sizeof(rnsd_channel_connect_t) <= ITS_MAX_MSG_DATA,
              "rnsd_channel_connect_t must fit ITS_MAX_MSG_DATA");

/* Hosted IN destinations. rnsh, lxmproxy.server and netgraph.discovery are
 * standing hosts on a fully-loaded node, and lxmf hosts one lxmf.delivery per
 * identity slot. An lxmproxy SERVER hosts one more lxmf.delivery per account it
 * serves — the whole point of it is that a hosted account is an ordinary lxmf
 * identity — so the ceiling is lxmf's full identity count plus the node's own
 * destinations, not the handful an application-only node needs. Each slot is a
 * few hundred bytes of PSRAM. */
#define RNSD_MAX_OUR_DESTS    12
/* Per-conn pending path-search slots. Each holds one parked OUT_PACKET (its
 * full LXM wire, ~≤500B) whose path hasn't resolved yet, so multiple sends to
 * different peers can search for routes concurrently instead of evicting one
 * another. When all slots are full a new send is backpressured (OUT_STATUS
 * QUEUE_FULL) rather than dropped — the app holds it and resends. The bytes
 * vectors are PSRAM (operator new → gp_alloc), so the table costs no internal
 * DRAM; it is kept small to bound how many path-request broadcasts a single
 * conn can have in rotation on a slow shared air interface. */
#define RNSD_OUR_DEST_MAX_PENDING  4
/* Generous — costs only a slot struct + (lazily, PSRAM) ITS buffers each.
 * When the table is full a new open evicts the longest-idle link rather than
 * failing (linkAlloc), so this is a soft concurrency ceiling, never a hard
 * refusal. */
#define RNSD_MAX_LINK_CONNS       32

/* Length-checked inbound buffer for the IN destination dispatcher. RNS
 * MTU is 500 — 600 covers framing slack. */
#define RNSD_OUR_DEST_INBOUND_MAX  600

struct our_dest_pending_t {
    bool                 used;
    uint16_t             send_id;
    std::vector<uint8_t> bytes;          /* full LXM wire (incl. 16B target hash prefix) */
    double               first_seen_at;  /* mR time stamp */
    double               last_request_path_at;
    int                  attempts;       /* RETRY frames emitted so far */
};

struct our_dest_t {
    bool                       used;
    int                        handle;
    rnsd_dest_connect_t     req;

    /* Listener identity + IN destination — built in onOurDestConnect.
     * Empty (Type::NONE) on failure; that conn drops all OUT/IN traffic
     * silently with err() logged. */
    RNS::Identity              listener_identity{RNS::Type::NONE};
    RNS::Destination           listener_dest{RNS::Type::NONE};
    RNS::Bytes                 listener_hash;          /* for inbound dispatch lookup */

    /* RNSD_DEST_LINK_LISTEN. Zero = not listening for Links.
     * link_listener_task is itsRemoteTask(handle) cached at register
     * time so inbound Links back-connect without a name lookup. */
    TaskHandle_t               link_listener_task = nullptr;
    uint16_t                   link_inbox_port    = 0;

    /* RNSD_DEST_SET_ACCEPT. False makes every inbound packet and every
     * Resource advertisement for this destination drop WITHOUT a proof, which
     * is what leaves a message on the sender's side for their own retry loop
     * to hold. Not persisted: a re-registration accepts again. */
    bool                       accept_inbound = true;

    /* The last RNSD_DEST_ANNOUNCE, kept so a newly registered interface can
     * be given every hosted announce without waiting for each client's own
     * periodic cycle (half an hour for lxmf). want_announce marks a dest
     * that has announced at least once — a deliberately quiet dest stays
     * quiet on replay too. */
    RNS::Bytes                 last_announce_data;
    bool                       want_announce = false;

    our_dest_pending_t          pending[RNSD_OUR_DEST_MAX_PENDING];  /* concurrent path searches */
};

static our_dest_t* s_our_dests = nullptr;

/* Delivery-proof dial (s.rnsd.prove_incoming), cached from the live-mirror in
 * rnsdTaskMain. Consumer destinations are PROVE_NONE at the RNS layer; the
 * delivery proof is emitted on successful hand-off to the consumer task
 * (onOurDestInbound / onLinkPacketCb), mirroring upstream LXMF which calls
 * packet.prove() inside its delivery callback rather than auto-proving on
 * receipt. This couples "delivered" to "actually handed to the app", so a
 * black-holed message (unwired link callback, dropped ITS send) is NEVER
 * acked — the sender retries instead of seeing a phantom checkmark. This flag
 * gates whether that hand-off prove happens at all. */
static bool s_prove_incoming = true;

/* Ratchet dial (s.rnsd.ratchets, default on). Off makes every hosted
 * destination announce and decrypt exactly as it did before ratchets: senders
 * encrypt to our identity key, with no forward secrecy outside a Link. Kept as
 * a dial because a ratchet we advertise is one every compliant sender will use,
 * and turning it off is the only way back if that ever needs to happen. */
static bool s_ratchets_enabled = true;

/* Path-request retry cadence: exponential backoff, not a fixed interval.
 * A parked send fires its first request immediately; ourDestRetryDelay()
 * gives the gap before each *subsequent* request, indexed by how many
 * retries have already gone out (pending.attempts). Steady state caps at
 * 30 min so a long-unreachable peer keeps a slow heartbeat without
 * flooding the mesh. After RNSD_OUR_DEST_PATH_GIVEUP_S with no path the
 * send is failed (OUT_RESULT status=FAILED) and unparked. */
static double ourDestRetryDelay(int attempts) {
    static const double S[] = { 5, 30, 60, 120, 240, 480, 960 };
    if (attempts < 0) attempts = 0;
    if (attempts >= (int)(sizeof(S) / sizeof(S[0]))) return 1800.0;
    return S[attempts];
}
#define RNSD_OUR_DEST_PATH_GIVEUP_S   (6.0 * 3600.0)

/* A link or channel waiting for a path asks again this often inside its budget. */
#define RNSD_PATH_REASK_S             30.0

/* After this much work without an idle poll, the task's main loop lets its
 * core's IDLE task run once. */
#define RNSD_BUSY_YIELD_US            100000

/* ─────────────── Identity ─────────────── */

static const char* mode_name(uint8_t mode)
{
    switch (mode) {
        case RNS_IFACE_MODE_FULL:         return "full";
        case RNS_IFACE_MODE_GATEWAY:      return "gateway";
        case RNS_IFACE_MODE_ACCESS_POINT: return "access_point";
        case RNS_IFACE_MODE_ROAMING:      return "roaming";
        case RNS_IFACE_MODE_BOUNDARY:     return "boundary";
    }
    return "?";
}

/** Load identity from secrets.rnsd.identity (128 hex chars). If absent or
 *  malformed, generate fresh keys and persist. */
static void loadOrCreateIdentity(void)
{
    char hex[160] = {};
    storageGetStr("secrets.rnsd.identity", hex, sizeof(hex), "");

    if (strlen(hex) == 128) {
        RNS::Bytes prv;
        prv.assignHex((const uint8_t*)hex, 128);
        if (prv.size() == 64) {
            auto id = std::make_unique<RNS::Identity>(false);
            if (id->load_private_key(prv)) {
                s_identity = std::move(id);
                info("loaded identity %s", s_identity->hexhash().c_str());
                return;
            }
        }
        warn("stored identity malformed — regenerating");
    }

    s_identity = std::make_unique<RNS::Identity>(true);
    info("generated identity %s", s_identity->hexhash().c_str());

    std::string hexPrv = s_identity->get_private_key().toHex();
    storageSet("secrets.rnsd.identity", hexPrv.c_str());
}

/** Hand the node identity to Transport as its transport identity — the address
 *  this node wears as a relay, stamped on every announce it forwards and named
 *  as the next hop by every neighbour routing through it.
 *
 *  One identity, deliberately. The address a path request carries is then the
 *  identity whose management announce says how far this node is from a
 *  gateway, so a relay can compare the asker's distance with its own; and a
 *  neighbour's relay address is an identity it announces, so the radio's own
 *  tables join the two without a second key to learn. It must survive a reboot
 *  for the same reason the identity must: the address is in other nodes'
 *  routing tables, and a node that came back as somebody else would blackhole
 *  every path through it until each neighbour's next announce rebuilt them.
 *  µR would mint one per boot, so this runs before Transport starts. */
static void adoptTransportIdentity(void)
{
    if (!s_identity) return;
    RNS::Identity id(*s_identity);
    RNS::Transport::identity(id);
}

/* ─────────────── iface table ─────────────── */

static iface_t* ifaceFindByHandle(int handle)
{
    for (int j = 0; j < RNSD_MAX_IFACES; j++)
        if (s_ifaces[j].used && s_ifaces[j].handle == handle) return &s_ifaces[j];
    return nullptr;
}

static iface_t* ifaceAlloc(void)
{
    for (int j = 0; j < RNSD_MAX_IFACES; j++)
        if (!s_ifaces[j].used) return &s_ifaces[j];
    return nullptr;
}

static iface_t* ifaceFindByName(const char* name)
{
    for (int j = 0; j < RNSD_MAX_IFACES; j++)
        if (s_ifaces[j].used && strcmp(s_ifaces[j].info.name, name) == 0)
            return &s_ifaces[j];
    return nullptr;
}

/* Count registered interfaces. Announces are pointless (and misleading in the
 * log) with zero interfaces — nothing is on air — so senders gate on this. */
static int ifaceCount(void)
{
    int n = 0;
    for (int j = 0; j < RNSD_MAX_IFACES; j++) if (s_ifaces[j].used) n++;
    return n;
}

/* One-line wire-header summary for the per-iface tx/rx dbg lines below.
 * The lora driver logs every tx it performs; tcp/espnow logged nothing per
 * packet, which made loss of link-addressed packets between us and the
 * first hop undiagnosable. This decodes the raw Reticulum header at the
 * single chokepoint every interface passes through. */
static const char* wirePktType(uint8_t t)
{
    switch (t) { case 0: return "data"; case 1: return "announce";
                 case 2: return "lreq"; default: return "proof"; }
}
static const char* wireDestType(uint8_t t)
{
    switch (t) { case 0: return "single"; case 1: return "group";
                 case 2: return "plain"; default: return "link"; }
}
static void logWire(const char* iface, const char* dir, const uint8_t* p, size_t n)
{
    if (n < 2) return;
    const uint8_t flags = p[0];
    if (flags & 0x80) {   /* IFAC bit: access code precedes the header — skip decode */
        dbg("%s %s ifac-framed %zuB", iface, dir, n);
        return;
    }
    const uint8_t htype = (flags >> 6) & 0x01;
    const uint8_t dtype = (flags >> 2) & 0x03;
    const uint8_t ptype = flags & 0x03;
    const size_t  addr  = 2 + (htype ? 16 : 0);   /* dest hash offset (past transport_id) */
    char hash[33] = "?";
    char ctx[4] = "?";
    if (n >= addr + 16) {
        for (int j = 0; j < 16; ++j) sprintf(&hash[j * 2], "%02x", p[addr + j]);
        if (n >= addr + 17) snprintf(ctx, sizeof(ctx), "%02x", p[addr + 16]);
    }
    if (dir[0] == 'r') {
        /* Announces and path requests (PLAIN-destination broadcasts) arrive
         * by the hundreds from busy TCP peers — that's everyone else's
         * traffic. Demote the inbound flood to verbose so debug level shows
         * only packets that can involve this node (single/group/link-
         * addressed, proofs, lreqs). Our own tx of these stays at debug. */
        if (ptype == 1 /*announce*/ || dtype == 2 /*plain*/) {
            /* The neighborhood stays at debug, above the verbose flood: it
             * matters more than the wider mesh's endlessly repeated announces.
             * This is the WIRE hop count, before Transport::inbound steps it —
             * so 0 is the node at the other end of the link announcing its own
             * destination, and 1 is one relay further out. Both are local; the
             * firehose a busy TCP peer relays is 1 and up, but demoting 0 would
             * hide exactly the announce that proves a direct peer was heard. */
            if (p[1] <= 1) {
                dbg("%s rx %s %s %s ctx=%s hops=%u %zuB",
                    iface, wirePktType(ptype), wireDestType(dtype), hash, ctx,
                    (unsigned)p[1], n);
            } else {
                verb("%s rx %s %s %s ctx=%s hops=%u %zuB",
                     iface, wirePktType(ptype), wireDestType(dtype), hash, ctx,
                     (unsigned)p[1], n);
            }
        }
        else {
            dbg("%s rx %s %s %s ctx=%s hops=%u %zuB",
                iface, wirePktType(ptype), wireDestType(dtype), hash, ctx,
                (unsigned)p[1], n);
        }
        return;
    }
    /* tx: no hop count — it's 0 on everything we originate. */
    dbg("%s tx %s %s %s ctx=%s %zuB",
        iface, wirePktType(ptype), wireDestType(dtype), hash, ctx, n);
}

void TaskInterface::send_outgoing(const RNS::Bytes& data)
{
    if (_handle < 0) return;
    /* An interface that refused a send within the last second is still full:
     * a burst toward it drops at once rather than parking this task 100 ms a
     * packet — through an announce burst that would hold rnsd for a second
     * and overflow its own inbound. */
    uint32_t now = millis();
    bool full = (int32_t)(_fullUntilMs - now) > 0;
    size_t s = itsSend(_handle, data.data(), data.size(), full ? 0 : pdMS_TO_TICKS(100));
    if (s == 0) {
        if (!full) _fullUntilMs = now + 1000;
        warn("iface %s: ITS send dropped (%zu B)", _name.c_str(), data.size());
        return;
    }
    _fullUntilMs = 0;
    logWire(_name.c_str(), "tx", data.data(), data.size());
    _txb += data.size();
    if (iface_t* i = ifaceFindByHandle(_handle)) {
        i->tx_packets++;
        i->tx_bytes += data.size();
    }
    s_stats.packets_out++;
    s_stats.bytes_out += data.size();
}

/* Monotonic counter bumped on every iface up-transition. Consumers
 * (e.g. lxmf) subscribe to this single key to learn "an iface just
 * came online" without having to subscribe broadly under
 * `rnsd.ifaces.` (which would also fire on every 1 Hz stats update).
 * Wraps after 4 billion events; subscribers compare by inequality
 * (or just react), never by absolute value. */
static int s_iface_event_seq = 0;

/* ─────────────── probe responder ───────────────
 *
 * When `s.rnsd.respond_to_probes != 0` we host an IN/SINGLE
 * destination at aspect `rnstransport.probe` with accepts_links(false)
 * + PROVE_ALL — same shape as upstream rnsd. mR auto-proves every DATA
 * packet that reaches the destination, so `rnprobe` from a peer
 * round-trips at the protocol level (no application code involved).
 *
 * It is announced only where `s.rnsd.announce_probe` is set: answering needs
 * no announce (a prober that lacks the key asks for the path, and the node
 * answers that like any request for a destination it hosts), and the management
 * announce is what tells a community a node is there. State lives here, above
 * the announce replay that reads it; rnsdProbeDestUp/Down are further down. */
static RNS::Destination s_probe_dest{RNS::Type::NONE};

/* ─────────────── remote management ───────────────
 *
 * Declared up here beside the probe because the hosted-destination snapshot and
 * the per-interface announce replay both reach for it, and both run well before
 * the handlers below are defined. `s_rm_announce_data` is whatever the consumer
 * asked us to carry in the announce — a community membership signature, or
 * nothing at all. Upstream announces this destination with no app_data and
 * stock clients ignore whatever is there, so carrying something breaks nobody. */
static RNS::Destination s_rm_dest{RNS::Type::NONE};
static RNS::Bytes       s_rm_announce_data;
/* The management announce alone, aired early because this node's gateway
 * distance moved: its neighbours' distances follow from it, and on LoRa's
 * half-hour beat a change would take hours to cross a community. 0 = none. */
static volatile TickType_t s_rm_early_due_tick = 0;

/* Hosted-destination announce replay, PINNED per interface via
 * attached_interface: an event on one interface must never cause announces on
 * another (a BLE peer cycling every few seconds would otherwise spend LoRa
 * airtime each time). due=0 means none pending; the bitmask holds the iface
 * slots awaiting their replay. Armed by publishIfaceUp, by an interface's own
 * beat (RNSD_IFACE_AUX_ANNOUNCE), and by the coalesced application announce
 * below; fired from the tick. */
static TickType_t       s_dest_replay_due_tick = 0;
static uint32_t         s_dest_replay_pending  = 0;
static_assert(RNSD_MAX_IFACES <= 32, "replay bitmask holds one bit per iface slot");
/* The per-interface announce replay fires soon: it spends only the new
 * link's own airtime, and a freshly linked peer that hears NOTHING may hang
 * up in seconds — Columba's central gives a silent link ~5 s. Long enough to
 * coalesce a registration burst, short enough to beat every peer's patience. */
#define RNSD_REPLAY_DEBOUNCE_MS   1500

/* An application setting a new stored announce is coalesced for a minute and
 * then aired on EVERY interface. Boot is what this is for: lxmf, rnsh and lxmproxy
 * all announce within a few seconds of the ecosystem coming up, and each one
 * arriving separately would put four sweeps on a LoRa segment where one says
 * exactly the same thing. A minute is long enough to gather a boot and any
 * settings change an operator makes in one sitting, short enough that nobody
 * watching a name change waits on it. due=0 means nothing pending. */
static TickType_t       s_dest_announce_due_tick = 0;
#define RNSD_ANNOUNCE_COALESCE_MS 60000

/* Arm the replay for `slots`, no later than `delay_ms` from now. Several
 * arrivals inside one debounce window merge — the bits accumulate and the
 * earliest deadline wins — which is what turns a registration burst, or a
 * scan that discovers three LAN peers at once, into one pass. */
static void armDestReplay(uint32_t slots, uint32_t delay_ms)
{
    if (!slots) return;
    s_dest_replay_pending |= slots;
    TickType_t due = xTaskGetTickCount() + pdMS_TO_TICKS(delay_ms);
    if (!due) due = 1;                     /* 0 is the "nothing pending" value */
    if (!s_dest_replay_due_tick || (int32_t)(s_dest_replay_due_tick - due) > 0)
        s_dest_replay_due_tick = due;
}

/* Every registered slot, for the calls whose scope is "the whole node". */
static uint32_t ifaceSlotMask(void)
{
    uint32_t m = 0;
    for (int j = 0; j < RNSD_MAX_IFACES; j++) if (s_ifaces[j].used) m |= (1u << j);
    return m;
}

/* Slots whose registered name starts with `prefix` ("" = all). The prefix is
 * the interface straddle's handle on its own registrations however many there
 * are of them — see rnsd_iface_announce_t. */
static uint32_t ifaceSlotMaskByPrefix(const char* prefix)
{
    if (!prefix || !prefix[0]) return ifaceSlotMask();
    size_t n = strlen(prefix);
    uint32_t m = 0;
    for (int j = 0; j < RNSD_MAX_IFACES; j++)
        if (s_ifaces[j].used && strncmp(s_ifaces[j].info.name, prefix, n) == 0)
            m |= (1u << j);
    return m;
}

static void publishIfaceUp(const iface_t& i)
{
    char key[80];
    storageBegin();
    snprintf(key, sizeof(key), "rnsd.ifaces.%s.up", i.info.name);          storageSet(key, 1);
    snprintf(key, sizeof(key), "rnsd.ifaces.%s.mtu", i.info.name);         storageSet(key, (int)i.info.mtu);
    snprintf(key, sizeof(key), "rnsd.ifaces.%s.bitrate", i.info.name);     storageSet(key, (int)i.info.bitrate);
    snprintf(key, sizeof(key), "rnsd.ifaces.%s.mode", i.info.name);        storageSet(key, mode_name(i.info.mode));
    snprintf(key, sizeof(key), "rnsd.ifaces.%s.announce_cap", i.info.name); storageSet(key, (int)(i.info.announce_cap ? i.info.announce_cap : RNS_IFACE_ANNOUNCE_CAP_DEFAULT));
    storageSet("rnsd.iface_event_seq", ++s_iface_event_seq);
    storageEnd();
    /* A point-to-point interface IS one node, and it is reachable the moment it
     * registers — so it is a row in the neighbourhood from now, under whatever
     * address the straddle gave, rather than from its first announce. A
     * multi-peer interface declares its peers itself, with RNSD_IFACE_AUX_PEER.
     *
     * Not gated on the community radius. Whether we serve a peer's mesh is a
     * policy; that there is somebody at the other end of the wire is a fact, and
     * an uplink an operator dialled is exactly the peer they most want named
     * back at them. The radius decides only whether its DESTINATIONS are
     * tracked, which the listing says out loud. */
    if (i.info.point_to_point && !i.info.rx_origin)
        rnsdNodeDeclare(i.info.name, nullptr, i.info.peer_label, true);
    /* The hosted destinations AND the probe reach the new interface through
     * the pinned replay — never through a broadcast announce, which would
     * spend every other interface's airtime on this one's reconnect. They have
     * to: announced before this interface existed, they are invisible on it
     * until its own beat comes round — half an hour, which on a freshly linked
     * BLE peer reads as a node that never speaks. */
    int slot = (int)(&i - s_ifaces);
    if (slot >= 0 && slot < RNSD_MAX_IFACES)
        armDestReplay(1u << slot, RNSD_REPLAY_DEBOUNCE_MS);
}

/* ─────────────── route invalidation ───────────────
 *
 * A ROUTE IS ONLY TRUE WHILE THE WAY TO IT EXISTS. "To reach X, send via Y over
 * Z" stops being true the moment Z goes away or Y stops answering, and neither
 * event touches the path table: the entry sits there for its full TTL — hours
 * to a week — while every packet aimed down it goes nowhere.
 *
 * On a connection-oriented medium we do not have to guess. `auto` and `ble`
 * know exactly who they are connected to, and a detach is a fact arriving on
 * time. That is the moment to drop the paths that depended on it, and it is
 * strictly better than any horizon: certain, immediate, and it costs nothing on
 * a link that never drops. LoRa gets nothing from this — it is connectionless,
 * there is no detach to hear, and time is the only evidence there.
 *
 * Both of these run on the rnsd task, which is the directory's only writer. */

/** Drop every route whose receiving interface no longer exists.
 *
 *  Matched by asking Transport to resolve the stored interface hash: an
 *  interface that has gone resolves to nothing. That is the general form and
 *  needs no name matching, so it also catches an interface removed by any route
 *  other than the one below. */
static size_t rnsdDropRoutesOnDeadIfaces(void)
{
    struct Ctx { uint8_t dead[32][RDIR_DEST_LEN]; int n; } c{ {}, 0 };
    rdirForEach([](const rdir_entry_t* e, void* vp) {
        Ctx* c = (Ctx*)vp;
        if (!e->has_route || c->n >= 32) return;
        bool live = false;
        try {
            RNS::Interface i = RNS::Transport::find_interface_from_hash_prefix(e->route.iface_hash);
            live = (bool)i;
        } catch (const std::exception&) { live = false; }
        if (!live) std::memcpy(c->dead[c->n++], e->dest, RDIR_DEST_LEN);
    }, &c);

    size_t n = 0;
    for (int i = 0; i < c.n; i++) if (rdirClearRoute(c.dead[i])) n++;
    return n;
}

/** Drop the routes that depended on a node which has just detached: the routes
 *  TO the destinations it hosted, and the routes THROUGH it.
 *
 *  `received_from` is the forwarding node's transport identity hash, so a route
 *  through the departed node is found by matching that against the identity
 *  behind any destination it hosted. Both directions matter — a neighbour
 *  leaving takes its own addresses and everything it was relaying with it. */
static size_t rnsdDropRoutesVia(const uint8_t (*dests)[RDIR_DEST_LEN], int ndest)
{
    if (ndest <= 0) return 0;

    /* The identities behind those destinations — what a route through this node
     * would name as its next hop. */
    uint8_t ids[8][RNSD_IDENT_HASH_LEN];
    int nid = 0;
    for (int i = 0; i < ndest && nid < 8; i++) {
        rdir_entry_t e;
        if (!rdirPeekEntry(dests[i], &e) || !e.has_pubkey) continue;
        if (rnsdIdentityHashFromPubkey(e.pubkey, ids[nid])) nid++;
    }

    struct Ctx {
        const uint8_t (*dests)[RDIR_DEST_LEN]; int ndest;
        uint8_t (*ids)[RNSD_IDENT_HASH_LEN];   int nid;
        uint8_t dead[48][RDIR_DEST_LEN];       int n;
    } c{ dests, ndest, ids, nid, {}, 0 };

    rdirForEach([](const rdir_entry_t* e, void* vp) {
        Ctx* c = (Ctx*)vp;
        if (!e->has_route || c->n >= 48) return;
        for (int i = 0; i < c->ndest; i++)
            if (std::memcmp(e->dest, c->dests[i], RDIR_DEST_LEN) == 0) {
                std::memcpy(c->dead[c->n++], e->dest, RDIR_DEST_LEN);
                return;
            }
        for (int i = 0; i < c->nid; i++)
            if (std::memcmp(e->route.received_from, c->ids[i], RNSD_IDENT_HASH_LEN) == 0) {
                std::memcpy(c->dead[c->n++], e->dest, RDIR_DEST_LEN);
                return;
            }
    }, &c);

    size_t n = 0;
    for (int i = 0; i < c.n; i++) if (rdirClearRoute(c.dead[i])) n++;
    return n;
}

static void publishIfaceDown(const iface_t& i)
{
    char key[80];
    snprintf(key, sizeof(key), "rnsd.ifaces.%s.up", i.info.name); storageSet(key, 0);
    /* Its neighbourhood goes with it. A BLE peer and a TCP connection are each
     * their own interface, so this is the only thing that ever says a peer has
     * left — nothing announces a departure. */
    rnsdPeersIfaceGone(i.info.name);
    /* And the routes that were reached over it. Keys stay: a destination's key
     * is true wherever it is, and only the way there has gone. */
    size_t dropped = rnsdDropRoutesOnDeadIfaces();
    if (dropped) info("iface %s down: dropped %u route%s learned over it",
                      i.info.name, (unsigned)dropped, dropped == 1 ? "" : "s");
}

/* The registered interface table, for rnsd_peers' printer and publisher. Read
 * from the CLI task as well as rnsd's own, on the same terms as `rnstatus`:
 * the table is written only on the rnsd task and a slot is claimed before it is
 * filled, so a reader sees a consistent name or an unused slot. */
void rnsdIfaceWalk(void (*cb)(const char* name, uint8_t radius, void* ctx), void* ctx)
{
    if (!s_ifaces || !cb) return;
    for (int j = 0; j < RNSD_MAX_IFACES; j++) {
        const iface_t& i = s_ifaces[j];
        if (!i.used) continue;
        cb(i.info.name, i.info.community_radius, ctx);
    }
}

uint8_t rnsdIfaceRadius(const char* name)
{
    if (!s_ifaces || !name) return 0;
    for (int j = 0; j < RNSD_MAX_IFACES; j++) {
        const iface_t& i = s_ifaces[j];
        if (i.used && strcmp(i.info.name, name) == 0) return i.info.community_radius;
    }
    return 0;
}

/* An uplink is the same thing netgraph's `up` line names: a radius-0
 * point-to-point interface whose far end rnsd has named. Holding one makes this
 * node a gateway. */
static void gatewayUplinkRecompute(void)
{
    bool up = false;
    for (int j = 0; j < RNSD_MAX_IFACES && s_ifaces; j++) {
        const iface_t& i = s_ifaces[j];
        if (!i.used) continue;
        if (i.info.community_radius == 0 && i.info.point_to_point && !i.info.rx_origin &&
            i.info.peer_label[0])
            up = true;
    }
    rnsdGatewaySetUplink(up);
}

/* ─────────────── ITS callbacks ─────────────── */

static int onTransportConnect(int handle, const void* data, size_t len)
{
    if (len < sizeof(rnsd_iface_t)) {
        err("register: payload too small (%zu)", len);
        return -1;
    }
    /* One name, one interface. Transport keys _interfaces on a hash of the
     * name alone (Interface::get_hash), and its insert keeps the entry already
     * there — so a second interface of the same name never reaches Transport
     * and silently transmits nothing, while rnsd's own table shows two. Refuse
     * the duplicate here, where it can be said out loud. */
    char rname[sizeof(rnsd_iface_t::name)];
    safeStrncpy(rname, ((const rnsd_iface_t*)data)->name, sizeof(rname));
    if (iface_t* dup = ifaceFindByName(rname)) {
        err("register: iface=%s already registered (slot %d) — refusing duplicate",
            rname, (int)(dup - s_ifaces));
        return -1;
    }
    iface_t* slot = ifaceAlloc();
    if (!slot) {
        err("register: iface table full (%d)", RNSD_MAX_IFACES);
        return -1;
    }
    slot->used = true;
    slot->handle = handle;
    memcpy(&slot->info, data, sizeof(rnsd_iface_t));
    slot->info.name[sizeof(slot->info.name) - 1] = '\0';
    slot->info.ifac_netname[sizeof(slot->info.ifac_netname) - 1] = '\0';
    slot->info.ifac_netkey[sizeof(slot->info.ifac_netkey) - 1] = '\0';
    slot->rx_packets = slot->tx_packets = slot->rx_bytes = slot->tx_bytes = 0;
    bool hasIfac = slot->info.ifac_netname[0] != '\0' || slot->info.ifac_netkey[0] != '\0';
    info("register: iface=%s mtu=%u bitrate=%u mode=%s in=%u out=%u community=%u ifac=%s",
         slot->info.name, (unsigned)slot->info.mtu, (unsigned)slot->info.bitrate,
         mode_name(slot->info.mode), slot->info.in, slot->info.out,
         slot->info.community_radius, hasIfac ? "on" : "off");

    /* Wrap in mR Interface and register with Transport so announces /
     * paths route through us. Transport stores its own copy of Interface
     * (sharing the shared_ptr<TaskInterface>); we keep one too. */
    std::shared_ptr<RNS::InterfaceImpl> impl =
        std::make_shared<TaskInterface>(slot->info, handle);
    slot->mr_iface = RNS::Interface(impl);
    /* Apply IFAC (Interface Access Codes) before registering, so the very
     * first packet on this iface is access-coded. No-op when both strings
     * are empty (open interface). */
    if (hasIfac) {
        try {
            RNS::Transport::derive_ifac(slot->mr_iface, slot->info.ifac_netname,
                                        slot->info.ifac_netkey,
                                        slot->info.ifac_size ? slot->info.ifac_size : RNS_IFAC_SIZE_PACKET);
        } catch (const std::exception& e) {
            err("Transport::derive_ifac threw: %s", e.what());
        }
    }
    try {
        RNS::Transport::register_interface(slot->mr_iface);
    } catch (const std::exception& e) {
        err("Transport::register_interface threw: %s", e.what());
    }

    publishIfaceUp(*slot);
    gatewayUplinkRecompute();
    return (int)(slot - s_ifaces);
}

static void onTransportDisconnect(int ref)
{
    if (ref < 0 || ref >= RNSD_MAX_IFACES) return;
    iface_t& i = s_ifaces[ref];
    if (!i.used) return;
    info("deregister: iface=%s rx=%llu/%llu tx=%llu/%llu",
         i.info.name, (unsigned long long)i.rx_packets, (unsigned long long)i.rx_bytes,
         (unsigned long long)i.tx_packets, (unsigned long long)i.tx_bytes);
    if (i.mr_iface) {
        try { RNS::Transport::deregister_interface(i.mr_iface); }
        catch (const std::exception& e) { warn("deregister_interface threw: %s", e.what()); }
        i.mr_iface = RNS::Interface(RNS::Type::NONE);
    }
    publishIfaceDown(i);
    i.used = false;
    i.handle = -1;
    gatewayUplinkRecompute();
}

static void onTransportRecv(int handle, size_t /*bytesAvail*/)
{
    iface_t* i = ifaceFindByHandle(handle);
    if (!i) return;
    /* Drain one packet per dispatch; itsPoll re-dispatches on the next tick if more.
     * Plain static — only the rnsd task dispatches this callback, so no
     * concurrency. Avoid `thread_local` (lazy libgcc TLS init has been seen
     * to corrupt FreeRTOS scheduler state at boot). */
    PSRAM_BSS static uint8_t pktbuf[600];   /* > RNS MTU 500 */
    size_t n = itsRecv(handle, pktbuf, sizeof(pktbuf), 0);
    if (n == 0) return;

    /* Radio ifaces (rx_signal) prefix each frame with int16 rssi | int16 snr*10
     * (BE, INT16_MIN rssi = absent). Strip it and attach it to the interface so
     * Transport::inbound copies it onto the decoded packet — and mR onto the
     * Link, so it reaches Link/Resource callbacks too, not just this packet. */
    const uint8_t* pkt = pktbuf;
    /* Which peer under this interface sent it. Stashed for the length of the
     * inbound call rather than threaded through mR: Transport::inbound and every
     * handler it calls run synchronously on this task, in this call stack, so
     * "the packet being processed" is a well-defined thing here and nowhere
     * else. A point-to-point interface sets no prefix — its single peer is the
     * interface — and a shared medium has none to give. */
    s_rxOrigin = nullptr;
    if (i->info.rx_origin) {
        if (n >= RNSD_NODE_KEY_LEN) {
            std::memcpy(s_rxOriginBuf, pktbuf, RNSD_NODE_KEY_LEN);
            /* All-zero is "the sender is unknown", which a shared radio has to
             * be able to say: it can name the transmitter of an announce it
             * parsed and not of a packet it merely relayed. The frame still
             * carries the field, so the strip stays a fixed offset. */
            bool known = false;
            for (size_t k = 0; k < RNSD_NODE_KEY_LEN; k++) known |= s_rxOriginBuf[k] != 0;
            s_rxOrigin = known ? s_rxOriginBuf : nullptr;
            pkt += RNSD_NODE_KEY_LEN; n -= RNSD_NODE_KEY_LEN;
        } else {
            warn("%s: rx_origin frame shorter than its key (%zu B)", i->info.name, n);
            return;
        }
    } else if (i->info.point_to_point) {
        s_rxOrigin = s_noOrigin;   /* the interface IS the node */
    }
    /* After the origin key, where an interface carries both: the prefixes are
     * stripped in the order they are written. */
    if (i->info.rx_signal && i->mr_iface) {
        if (n >= 4) {
            int16_t rssi = (int16_t)(((uint16_t)pkt[0] << 8) | pkt[1]);
            int16_t snr  = (int16_t)(((uint16_t)pkt[2] << 8) | pkt[3]);
            bool none = (rssi == INT16_MIN);
            i->mr_iface.r_stat_rssi(none ? RNS::Type::NaN<float> : (float)rssi);
            i->mr_iface.r_stat_snr (none ? RNS::Type::NaN<float> : snr / 10.0f);
            pkt += 4; n -= 4;
        } else {
            i->mr_iface.r_stat_rssi(RNS::Type::NaN<float>);
            i->mr_iface.r_stat_snr (RNS::Type::NaN<float>);
        }
    }

    i->rx_packets++;
    i->rx_bytes += n;
    s_stats.packets_in++;
    s_stats.bytes_in += n;
    logWire(i->info.name, "rx", pkt, n);

    /* Hand to mR Transport via the Interface — InterfaceImpl::handle_incoming
     * routes through to Transport::inbound(data, iface), which decodes the
     * packet, updates the path table on announces, and forwards as needed. */
    if (i->mr_iface) {
        RNS::Bytes data(pkt, n);
        /* Nothing a peer puts on the wire may take the task down. Every
         * parser inside is meant to reject bad input by return value or by a
         * caught exception; this is the backstop for the one that does not. */
        try {
            i->mr_iface.handle_incoming(data);
        } catch (const std::exception& e) {
            err("rnsd: inbound packet on %s threw: %s", i->info.name, e.what());
        } catch (...) {
            err("rnsd: inbound packet on %s threw a non-std exception", i->info.name);
        }
    }
    /* The stash is valid for exactly that call. Transport::inbound is also
     * reached by a cache replay, which has no arriving frame behind it and must
     * not inherit the last one's peer. */
    s_rxOrigin = nullptr;
}

/* Out-of-band aux frames on RNSD_PORT_IFACE. Runs on the rnsd task (itsOnAux
 * dispatches on the registering task), which is where the replay bookkeeping
 * lives — so the interface straddle's side of this is a bare fire-and-forget
 * from whatever task noticed a peer, a deadline or a button. */
static void onIfaceAux(TaskHandle_t /*sender*/, const void* data, size_t len)
{
    if (len < 1) return;
    uint8_t op = ((const uint8_t*)data)[0];
    if (op == RNSD_IFACE_AUX_PEER) {
        if (len < sizeof(rnsd_iface_peer_t)) { err("iface aux: PEER too short (%zu)", len); return; }
        rnsd_iface_peer_t p;
        memcpy(&p, data, sizeof(p));
        p.iface[sizeof(p.iface) - 1] = '\0';
        p.label[sizeof(p.label) - 1] = '\0';
        if (!p.up) {
            /* Collect what this node hosted BEFORE the declaration drops its
             * peer rows — afterwards there is nothing left to say which
             * destinations were its, and the routes to and through it would sit
             * in the table until they expired. A connection-oriented medium
             * telling us a peer detached is the only certain evidence of a
             * departure there is; nothing announces one.
             *
             * ONE node's peers, never the interface's: on a shared radio every
             * neighbour is a peer of the same interface, and taking them all
             * would drop this node's routes to and through every neighbour it
             * has each time any one of them detaches — which on a mesh is the
             * difference between being able to forward a packet to the node
             * next door and not. `rnsd_peer_t::node` is the index the peer was
             * filed under, so the departing node's index is the filter. */
            int gone = rnsdNodeIndex(p.iface, p.key);
            uint8_t dests[8][RDIR_DEST_LEN];
            struct Ctx { int node; uint8_t (*d)[RDIR_DEST_LEN]; int n; }
                c{ gone, dests, 0 };
            if (gone >= 0 && !p.moved) {
                rnsdPeersForEach(p.iface, [](const rnsd_peer_t* pe, void* vp) {
                    Ctx* c = (Ctx*)vp;
                    if (c->n >= 8 || pe->node != c->node) return;
                    std::memcpy(c->d[c->n++], pe->dest, RDIR_DEST_LEN);
                }, &c);
            }

            rnsdNodeDeclare(p.iface, p.key, p.label, false);

            size_t dropped = rnsdDropRoutesVia(dests, c.n);
            if (dropped) info("peer left %s: dropped %u route%s to or through it",
                              p.iface, (unsigned)dropped, dropped == 1 ? "" : "s");
            return;
        }
        rnsdNodeDeclare(p.iface, p.key, p.label, true);
        return;
    }
    if (op != RNSD_IFACE_AUX_ANNOUNCE) { warn("iface aux: unknown op 0x%02x", op); return; }
    if (len < sizeof(rnsd_iface_announce_t)) { err("iface aux: ANNOUNCE too short (%zu)", len); return; }
    rnsd_iface_announce_t m;
    memcpy(&m, data, sizeof(m));
    m.prefix[sizeof(m.prefix) - 1] = '\0';
    uint32_t slots = ifaceSlotMaskByPrefix(m.prefix);
    if (!slots) {
        /* Not an error: an interface whose beat fires while it happens to have
         * no registration — every BLE peer gone, the LAN down — asks for
         * nothing and gets nothing. It will announce on its next registration. */
        verb("iface aux: announce on '%s' matched no interface", m.prefix);
        return;
    }
    armDestReplay(slots, RNSD_REPLAY_DEBOUNCE_MS);
}

/* ─────────────── hosted-destination snapshot ───────────────
 *
 * Which addresses this node announces from, as flat bytes behind a lock, so any
 * task can ask without touching an mR object the rnsd task owns. Rebuilt in
 * full whenever the set changes — it is at most a handful of rows and the
 * change points are rare (a destination opening or closing, the probe dial). */

static rnsd_hosted_dest_t s_hosted[RNSD_MAX_OUR_DESTS + 1];
static int                s_hosted_n = 0;
static std::mutex         s_hosted_mtx;

static void hostedDestsRefresh(void)
{
    rnsd_hosted_dest_t snap[RNSD_MAX_OUR_DESTS + 2];
    int n = 0;
    for (int j = 0; j < RNSD_MAX_OUR_DESTS && s_our_dests; j++) {
        our_dest_t& c = s_our_dests[j];
        if (!c.used || !c.listener_hash) continue;
        std::memcpy(snap[n].dest, c.listener_hash.data(), RNSD_DEST_HASH_LEN);
        safeStrncpy(snap[n].aspect, c.req.aspect, sizeof(snap[n].aspect));
        n++;
    }
    if (s_probe_dest) {
        std::memcpy(snap[n].dest, s_probe_dest.hash().data(), RNSD_DEST_HASH_LEN);
        safeStrncpy(snap[n].aspect, "rnstransport.probe", sizeof(snap[n].aspect));
        n++;
    }
    /* The management destination rides the ordinary hosted-announce beat, which
     * is what advertises the service — discovery costs nothing because every
     * node offering it is already announcing on the stock two-hour cadence. */
    if (s_rm_dest) {
        std::memcpy(snap[n].dest, s_rm_dest.hash().data(), RNSD_DEST_HASH_LEN);
        safeStrncpy(snap[n].aspect, "rnstransport.remote.management", sizeof(snap[n].aspect));
        n++;
    }
    std::lock_guard<std::mutex> lk(s_hosted_mtx);
    std::memcpy(s_hosted, snap, sizeof(rnsd_hosted_dest_t) * (size_t)n);
    s_hosted_n = n;
}

bool rnsdHostsDest(const uint8_t dest[RNSD_DEST_HASH_LEN])
{
    if (!dest) return false;
    std::lock_guard<std::mutex> lk(s_hosted_mtx);
    for (int i = 0; i < s_hosted_n; i++)
        if (std::memcmp(s_hosted[i].dest, dest, RNSD_DEST_HASH_LEN) == 0) return true;
    return false;
}

int rnsdHostedDestsForEach(void (*cb)(const rnsd_hosted_dest_t*, void*), void* ctx)
{
    rnsd_hosted_dest_t snap[RNSD_MAX_OUR_DESTS + 1];
    int n;
    {
        std::lock_guard<std::mutex> lk(s_hosted_mtx);
        n = s_hosted_n;
        std::memcpy(snap, s_hosted, sizeof(rnsd_hosted_dest_t) * (size_t)n);
    }
    if (cb) for (int i = 0; i < n; i++) cb(&snap[i], ctx);
    return n;
}

/* ─────────────── RNSD_PORT_DEST handlers ─────────────── */

static our_dest_t* ourDestFindByHandle(int handle)
{
    for (int j = 0; j < RNSD_MAX_OUR_DESTS; j++)
        if (s_our_dests[j].used && s_our_dests[j].handle == handle) return &s_our_dests[j];
    return nullptr;
}

static our_dest_t* ourDestFindByDestHash(const RNS::Bytes& h)
{
    for (int j = 0; j < RNSD_MAX_OUR_DESTS; j++) {
        our_dest_t& c = s_our_dests[j];
        if (c.used && c.listener_hash == h) return &c;
    }
    return nullptr;
}

static our_dest_t* ourDestAlloc(void)
{
    for (int j = 0; j < RNSD_MAX_OUR_DESTS; j++)
        if (!s_our_dests[j].used) {
            /* A recycled slot must not inherit its predecessor's announce —
             * nor its accept gate. The gate says "this store is full right
             * now", which is a fact about the consumer that closed it, and a
             * fresh registration has made no such claim: inheriting it would
             * silently black-hole a brand-new destination's inbound. */
            s_our_dests[j].want_announce      = false;
            s_our_dests[j].last_announce_data = RNS::Bytes();
            s_our_dests[j].accept_inbound     = true;
            return &s_our_dests[j];
        }
    return nullptr;
}

/* Replay every hosted destination's last announce onto each newly registered
 * interface — the debounced follow-up to publishIfaceUp, PINNED per interface
 * via attached_interface so no other interface spends airtime on it. Runs on
 * the rnsd task, the same context the RNSD_DEST_ANNOUNCE handler announces
 * from. */
static void replayOurDestAnnounces(void)
{
    uint32_t pending = s_dest_replay_pending;
    s_dest_replay_pending = 0;
    if (!s_our_dests || !pending) return;

    for (int s = 0; s < RNSD_MAX_IFACES; s++) {
        if (!(pending & (1u << s))) continue;
        iface_t& ifc = s_ifaces[s];
        if (!ifc.used || !ifc.mr_iface) continue;   /* gone again already */
        int n = 0;
        for (int j = 0; j < RNSD_MAX_OUR_DESTS; j++) {
            our_dest_t& c = s_our_dests[j];
            if (!c.used || !c.listener_dest || !c.want_announce) continue;
            try {
                c.listener_dest.announce(c.last_announce_data,
                                         /*path_response=*/false, ifc.mr_iface);
                n++;
            } catch (const std::exception& e) {
                err("announce replay for %s threw: %s",
                    c.listener_hash.toHex().c_str(), e.what());
            }
        }
        /* The probe answers whether or not it is announced; announcing it is
         * opt-in, since the management announce is what says a node is here. */
        if (s_probe_dest && storageGetInt("s.rnsd.announce_probe", 0)) {
            try {
                s_probe_dest.announce({}, /*path_response=*/false, ifc.mr_iface);
                n++;
            } catch (const std::exception& e) {
                err("probe announce replay threw: %s", e.what());
            }
        }
        if (s_rm_dest) {
            try {
                /* app_data is whatever the community layer put there — a
                 * membership signature, or nothing. Stock clients ignore it
                 * either way, which is what makes it safe to carry. */
                s_rm_dest.announce(s_rm_announce_data, /*path_response=*/false, ifc.mr_iface);
                n++;
            } catch (const std::exception& e) {
                err("remote-management announce replay threw: %s", e.what());
            }
        }
        if (n) info("replayed %d hosted announce%s onto %s",
                    n, n == 1 ? "" : "s", ifc.info.name);
    }
}

/* Frame helpers. Headers are small; we stack-allocate. */

/* Human-readable OUT_STATUS.type (RNSD_DEST_AUX_* in ports.h). Static
 * fallback buffer is fine: callers all run on the rnsd/CLI task and the
 * value is consumed by the log/print call immediately. */
static const char* destAuxName(uint8_t type)
{
    switch (type) {
        case RNSD_DEST_AUX_REQUESTING_PATH:   return "requesting_path";
        case RNSD_DEST_AUX_PATH_KNOWN:        return "path_known";
        case RNSD_DEST_AUX_EGRESS_QUEUED:     return "egress_queued";
        case RNSD_DEST_AUX_LINK_ESTABLISHING: return "link_establishing";
        case RNSD_DEST_AUX_RESOURCE_PROGRESS: return "resource_progress";
        case RNSD_DEST_AUX_RETRY:             return "retry";
        case RNSD_DEST_AUX_PATH_LOST:         return "path_lost";
        case RNSD_DEST_AUX_QUEUE_FULL:        return "queue_full";
        default: {
            static char b[24];
            snprintf(b, sizeof(b), "unknown(0x%02x)", (unsigned)type);
            return b;
        }
    }
}

/* Human-readable RNSD_DEST_AUX_RETRY reason byte. */
static const char* destRetryReasonName(uint8_t reason)
{
    switch (reason) {
        case RNSD_DEST_RETRY_REASON_PATH_TIMEOUT: return "path timeout";
        default: {
            static char b[24];
            snprintf(b, sizeof(b), "unknown(0x%02x)", (unsigned)reason);
            return b;
        }
    }
}

/* OUT_RESULT: send_id(2) | status(1) | rtt_ms(4 BE) | hops(1), with an OPTIONAL
 * routing-telemetry trailer first_hop(16) | iface_len(1) | iface[iface_len]
 * appended when the outgoing path is known (the SENT result). `first_hop` is the
 * RNS next-hop transport-node hash (nullptr / all-zero = no transit node);
 * `iface` is the raw mR interface name. Consumers read fixed offsets and ignore
 * the trailer if absent, so this stays backward-compatible with rnprobe. */
/* "Interface[name]" → "name"; defined in the path-table block below. */
static std::string ifaceShortName(const std::string& mrToString);

/* Encode an mR float RSSI(dBm)/SNR(dB) pair into the wire int16s used by the
 * inbound telemetry frames: rssi = INT16_MIN when the metric is absent (NaN),
 * snr carried as dB*10. Shared by the opportunistic, Link, and Resource paths. */
static void rnsdSignalToInt16(float rssi_f, float snr_f, int16_t& rssi, int16_t& snr)
{
    auto rnd = [](float x) { return (int16_t)(x < 0 ? x - 0.5f : x + 0.5f); };
    if (RNS::Type::isNan(rssi_f)) { rssi = INT16_MIN; snr = 0; return; }
    rssi = rnd(rssi_f);
    snr  = RNS::Type::isNan(snr_f) ? 0 : rnd(snr_f * 10.0f);
}
static inline void rnsdPacketSignal(const RNS::Packet& p, int16_t& rssi, int16_t& snr)
{
    rnsdSignalToInt16(p.rssi(), p.snr(), rssi, snr);
}

/* "Network infrastructure signal level": the received signal quality for the
 * transport node that last relayed a packet to us. Published as rnsd.gw.rssi
 * (dBm, int) and rnsd.gw.snr (dB, one decimal) as text — for a packet that (a) arrived on a
 * signal-capable interface (rssi present) and (b) transited at least one
 * transport node. Fed centrally (onInboundPacketFilter, for anything addressed
 * to one of our destinations or links — data, link setup, resource, at every
 * stage) plus the delivery-proof path — not per protocol callback. Transport::
 * inbound increments hops on every receive, so packet.hops() is 1 for a
 * directly-received packet (0 transport relays) and >1 once relayed — hence the
 * `<= 1` guard, not `== 0`. Kept as the last qualifying sample; not cleared when
 * a direct packet arrives. */
static void rnsdPublishGwSignalRaw(uint8_t hops, float rssi_f, float snr_f)
{
    if (hops <= 1) return;                          /* directly received ⇒ not a relayed/gateway sample */
    int16_t rssi, snr;
    rnsdSignalToInt16(rssi_f, snr_f, rssi, snr);
    if (rssi == INT16_MIN) return;                 /* non-radio iface / no metric */
    char rbuf[16], sbuf[16];
    std::snprintf(rbuf, sizeof(rbuf), "%d", (int)rssi);
    int sa = snr < 0 ? -snr : snr;                 /* sign kept separately so −0.x keeps its − */
    std::snprintf(sbuf, sizeof(sbuf), "%s%d.%d", snr < 0 ? "-" : "", sa / 10, sa % 10);
    storageBegin();
    storageSet("rnsd.gw.rssi", rbuf);
    storageSet("rnsd.gw.snr",  sbuf);
    storageSet("rnsd.gw.timestamp", (int)RNS::Utilities::OS::time());   /* unix s; UIs fade the bars out over 30 min from here */
    storageEnd();
}
static void rnsdPublishGwSignal(const RNS::Packet& packet)
{
    rnsdPublishGwSignalRaw(packet.hops(), packet.rssi(), packet.snr());
}

/* OUT_RESULT: opcode | send_id(2) | status(1) | rtt_ms(4 BE) | hops(1). */
static void ourDestSendOutResult(our_dest_t& c, uint16_t send_id,
                                 uint8_t status, uint32_t rtt_ms, uint8_t hops)
{
    uint8_t f[9];
    f[0] = RNSD_DEST_OUT_RESULT;
    f[1] = (uint8_t)(send_id >> 8);
    f[2] = (uint8_t)(send_id & 0xFF);
    f[3] = status;
    f[4] = (uint8_t)((rtt_ms >> 24) & 0xFF);
    f[5] = (uint8_t)((rtt_ms >> 16) & 0xFF);
    f[6] = (uint8_t)((rtt_ms >>  8) & 0xFF);
    f[7] = (uint8_t)( rtt_ms        & 0xFF);
    f[8] = hops;
    if (itsSend(c.handle, f, sizeof(f), pdMS_TO_TICKS(100)) == 0)
        warn("our-dest: OUT_RESULT send dropped (send_id=%u)", (unsigned)send_id);
}

static void ourDestSendOutStatusBare(our_dest_t& c, uint16_t send_id, uint8_t type)
{
    uint8_t f[4];
    f[0] = RNSD_DEST_OUT_STATUS;
    f[1] = (uint8_t)(send_id >> 8);
    f[2] = (uint8_t)(send_id & 0xFF);
    f[3] = type;
    if (itsSend(c.handle, f, sizeof(f), pdMS_TO_TICKS(100)) == 0)
        warn("our-dest: OUT_STATUS send dropped (send_id=%u type=%s)",
             (unsigned)send_id, destAuxName(type));
}

static void ourDestSendOutStatusRetry(our_dest_t& c, uint16_t send_id,
                                      uint8_t attempt, uint8_t reason)
{
    uint8_t f[6];
    f[0] = RNSD_DEST_OUT_STATUS;
    f[1] = (uint8_t)(send_id >> 8);
    f[2] = (uint8_t)(send_id & 0xFF);
    f[3] = RNSD_DEST_AUX_RETRY;
    f[4] = attempt;
    f[5] = reason;
    if (itsSend(c.handle, f, sizeof(f), pdMS_TO_TICKS(100)) == 0)
        warn("our-dest: OUT_STATUS RETRY send dropped");
}

static void ourDestClearPendingSlot(our_dest_pending_t& p)
{
    p.used = false;
    p.bytes.clear();
}

/* First free pending slot in this conn, or nullptr if the table is full. */
static our_dest_pending_t* ourDestPendingFindFree(our_dest_t& c)
{
    for (auto& p : c.pending)
        if (!p.used) return &p;
    return nullptr;
}

/* Parked send matching send_id in this conn, or nullptr. */
static our_dest_pending_t* ourDestPendingFind(our_dest_t& c, uint16_t send_id)
{
    for (auto& p : c.pending)
        if (p.used && p.send_id == send_id) return &p;
    return nullptr;
}

/* ─────────────── opportunistic delivery-proof tracking ───────────────
 *
 * After an opportunistic OUT_PACKET egresses we keep the mR PacketReceipt
 * (correlated to send_id) and emit a SECOND OUT_RESULT when the delivery
 * proof lands (DELIVERED) or the receipt times out (PROOF_TIMEOUT) — the
 * immediate SENT result still goes out first, unchanged. Upstream peers
 * prove opportunistic packets (their prove_incoming dial), so "no native
 * ack" never held; this closes that loop.
 *
 * Delivery is mR-native: proof validation in Transport::inbound fires the
 * receipt's delivery callback synchronously on this (rnsd) task — the same
 * context onOurDestInbound already runs ITS sends from. Timeouts are NOT
 * mR-native: PacketReceipt::check_timeout() flips status to FAILED/CULLED
 * but never invokes the timeout callback (the upstream thread spawn is
 * unported), so the 1 Hz ourDestReceiptTick() polls receipt status (our
 * slot holds a copy of the shared receipt object) plus a wall-clock
 * backstop deadline.
 *
 * mR callbacks carry no userdata: onOurDestReceiptDelivery resolves the
 * slot by receipt (packet) hash — the registry-match trick the link table
 * uses (linkFindByReqMrid). A slot settles exactly once: every settle path
 * nulls the receipt's delivery callback and frees the slot *before*
 * emitting, and the callback no-ops when no slot matches its hash, so a
 * proof validating after eviction/timeout cannot double-emit or fire into
 * a recycled slot. */

#define RNSD_MAX_PENDING_RECEIPTS 8

struct our_dest_receipt_t {
    bool               used;
    int                conn_idx;     /* index into s_our_dests */
    int                conn_handle;  /* guards conn-slot reuse */
    uint16_t           send_id;
    uint8_t            hops;
    double             sent_at;      /* OS::time() at egress — names the wait in the log */
    double             deadline;     /* OS::time() backstop */
    RNS::PacketReceipt receipt{RNS::Type::NONE};
};

static our_dest_receipt_t* s_our_dest_receipts = nullptr;

/* Seconds rnsd waits for a delivery proof, and the timeout it stamps on the µR
 * receipt so both agree. µR's own default is a per-hop airtime estimate — one
 * MTU transmission plus 6 s — which models neither the peer's turnaround nor
 * the CSMA backoff its proof waits through. When that expires first, µR's
 * Transport::jobs culls the receipt from the list Transport::inbound validates
 * proofs against, and a proof arriving afterwards matches nothing: the send
 * reports PROOF_TIMEOUT with the proof plainly visible in the interface log.
 * Whoever holds the receipt therefore sets its timeout to the window they
 * actually wait out. */
static int rnsdProofWindowS(void)
{
    int s = storageGetInt("s.rnsd.proof_timeout_s", 60);
    if (s < 1)     s = 1;
    if (s > 32767) s = 32767;   /* PacketReceipt::set_timeout takes int16_t */
    return s;
}

static void ourDestReceiptFree(our_dest_receipt_t& r)
{
    /* Null the callback first: Transport's _receipts list can keep the
     * underlying receipt object alive past this slot, and a proof that
     * validates later must not fire into a recycled slot. */
    if (r.receipt) {
        try { r.receipt.set_delivery_callback(nullptr); } catch (...) {}
    }
    r.receipt = RNS::PacketReceipt{RNS::Type::NONE};
    r.used = false;
}

/* Free the slot, then emit the second OUT_RESULT iff the conn slot still
 * belongs to the consumer that sent (guards conn-slot reuse). */
static void ourDestReceiptSettle(our_dest_receipt_t& r, uint8_t status,
                                 uint32_t rtt_ms)
{
    int      conn_idx    = r.conn_idx;
    int      conn_handle = r.conn_handle;
    uint16_t send_id     = r.send_id;
    uint8_t  hops        = r.hops;
    ourDestReceiptFree(r);
    our_dest_t& c = s_our_dests[conn_idx];
    if (c.used && c.handle == conn_handle)
        ourDestSendOutResult(c, send_id, status, rtt_ms, hops);
}

/* mR delivery callback — runs on the rnsd task during Transport proof
 * validation. No userdata; resolve by packet hash. */
static void onOurDestReceiptDelivery(const RNS::PacketReceipt& receipt)
{
    if (!s_our_dest_receipts || !receipt) return;
    for (int j = 0; j < RNSD_MAX_PENDING_RECEIPTS; j++) {
        our_dest_receipt_t& r = s_our_dest_receipts[j];
        if (!r.used || !r.receipt) continue;
        if (!(r.receipt.hash() == receipt.hash())) continue;
        uint32_t rtt_ms = (uint32_t)(r.receipt.get_rtt() * 1000.0);
        info("our-dest: send_id=%u delivery proven (rtt=%u ms)",
             (unsigned)r.send_id, (unsigned)rtt_ms);
        /* The delivery proof is itself a packet addressed to us; when it was
         * relayed back over a radio interface it carries the gateway signal, so
         * feed it to the gw indicator too (validate_proof_packet stamped its
         * rssi/snr/hops onto the receipt). This lands the gw reading on the proof,
         * a beat before the echo reply arrives. */
        rnsdPublishGwSignalRaw(receipt.hops(), receipt.rssi(), receipt.snr());
        ourDestReceiptSettle(r, RNSD_DEST_STATUS_DELIVERED, rtt_ms);
        return;
    }
}

static void ourDestReceiptTrack(our_dest_t& c, uint16_t send_id,
                                RNS::PacketReceipt& receipt, uint8_t hops)
{
    if (!s_our_dest_receipts || !receipt) return;
    our_dest_receipt_t* slot = nullptr;
    for (int j = 0; j < RNSD_MAX_PENDING_RECEIPTS; j++)
        if (!s_our_dest_receipts[j].used) { slot = &s_our_dest_receipts[j]; break; }
    if (!slot) {
        /* Bounded table: evict the oldest (nearest deadline), settling it
         * as PROOF_TIMEOUT so the consumer's outbox resolves instead of
         * waiting on a result that will never come. */
        for (int j = 0; j < RNSD_MAX_PENDING_RECEIPTS; j++)
            if (!slot || s_our_dest_receipts[j].deadline < slot->deadline)
                slot = &s_our_dest_receipts[j];
        warn("our-dest: receipt table full — evicting send_id=%u",
             (unsigned)slot->send_id);
        ourDestReceiptSettle(*slot, RNSD_DEST_STATUS_PROOF_TIMEOUT, 0);
    }
    const int window  = rnsdProofWindowS();
    slot->used        = true;
    slot->conn_idx    = (int)(&c - s_our_dests);
    slot->conn_handle = c.handle;
    slot->send_id     = send_id;
    slot->hops        = hops;
    slot->sent_at     = RNS::Utilities::OS::time();
    slot->deadline    = slot->sent_at + window;
    slot->receipt     = receipt;
    receipt.set_timeout((int16_t)window);
    receipt.set_delivery_callback(onOurDestReceiptDelivery);
    tickSnapToFloor();
}

/* 1 Hz from the rnsd loop, beside ourDestTickPending. */
static void ourDestReceiptTick(void)
{
    if (!s_our_dest_receipts) return;
    double now = RNS::Utilities::OS::time();
    for (int j = 0; j < RNSD_MAX_PENDING_RECEIPTS; j++) {
        our_dest_receipt_t& r = s_our_dest_receipts[j];
        if (!r.used) continue;
        RNS::Type::PacketReceipt::Status st = r.receipt
            ? r.receipt.status() : RNS::Type::PacketReceipt::FAILED;
        if (st == RNS::Type::PacketReceipt::DELIVERED) {
            /* Normally settled by the delivery callback; backstop in case
             * a proof validated without it firing. */
            ourDestReceiptSettle(r, RNSD_DEST_STATUS_DELIVERED,
                                 (uint32_t)(r.receipt.get_rtt() * 1000.0));
        } else if (st != RNS::Type::PacketReceipt::SENT || now >= r.deadline) {
            /* FAILED/CULLED — mR's own receipt timeout (Transport's sweep
             * flips status but never fires timeout callbacks) — or our
             * wall-clock backstop. Not a failure: the packet may well have
             * arrived; the peer just didn't prove it (in time). The waited
             * time is named because a proof landing just past it is the
             * signature of a window that is too short for the link. */
            info("our-dest: send_id=%u no delivery proof after %.1fs",
                 (unsigned)r.send_id, now - r.sent_at);
            ourDestReceiptSettle(r, RNSD_DEST_STATUS_PROOF_TIMEOUT, 0);
        }
    }
}

/* True while any opportunistic send is still waiting on its delivery proof.
 * The deadline is wall clock, but ourDestReceiptTick is what enforces it, so
 * the housekeeping cadence has to stay at its floor until the receipt is
 * settled. Backed off to s.rnsd.tick_max_ms the tick can miss the deadline by
 * longer than the window itself, and the consumer — whose own backstop is the
 * shorter one — has taken the send back by the time the result arrives. */
static bool ourDestReceiptsPending(void)
{
    if (!s_our_dest_receipts) return false;
    for (int j = 0; j < RNSD_MAX_PENDING_RECEIPTS; j++)
        if (s_our_dest_receipts[j].used) return true;
    return false;
}

/* Consumer conn closed — drop its pending receipts (nulls callbacks). */
static void ourDestReceiptPurgeConn(int conn_idx)
{
    if (!s_our_dest_receipts) return;
    for (int j = 0; j < RNSD_MAX_PENDING_RECEIPTS; j++) {
        our_dest_receipt_t& r = s_our_dest_receipts[j];
        if (r.used && r.conn_idx == conn_idx) ourDestReceiptFree(r);
    }
}

/* Debug: when `rnsd.debug.log_msg_content` (ephemeral, toggle live via
 * CLI/storage) is set, dump a stable FNV-1a/32 hash + printable preview
 * of a message payload. The on-send and after-decryption payloads are
 * the same byte span (sender strips the 16-byte dest, receiver gets it
 * back as the RNS plaintext), so the fnv= values match for one message
 * — lets us pair a send with its decrypted echo and tell it apart from
 * unrelated traffic. rnsd stays content-agnostic: just bytes. */
static void rnsdDbgMsgContent(const char* dir, const uint8_t* p, size_t n)
{
    if (storageGetInt("rnsd.debug.log_msg_content", 0) == 0) return;
    uint32_t h = 2166136261u;
    for (size_t i = 0; i < n; i++) { h ^= p[i]; h *= 16777619u; }
    std::string prev;
    size_t lim = n < 96 ? n : 96;
    prev.reserve(lim);
    for (size_t i = 0; i < lim; i++) {
        uint8_t b = p[i];
        prev += (b >= 0x20 && b < 0x7F) ? (char)b : '.';
    }
    info("debug.msg %s len=%zu fnv=%08x \"%s\"%s",
         dir, n, (unsigned)h, prev.c_str(), n > lim ? "..." : "");
}

/* Try to send `bytes` (LXM wire) on c's connection. The first 16 bytes are
 * the target dest_hash. Returns:
 *   1  — sent: OUT_STATUS EGRESS_QUEUED + OUT_RESULT status=sent emitted
 *   0  — pending: REQUESTING_PATH emitted, send is parked
 *  -1  — terminal failure: OUT_RESULT emitted. status=too_large when the
 *        payload exceeds the single-packet encrypted MDU, else status=evicted
 *        (recall/Destination/send threw) */
static int ourDestTrySend(our_dest_t& c, uint16_t send_id,
                          const uint8_t* bytes, size_t n)
{
    if (n < 16) {
        err("our-dest: OUT_PACKET too short (%zu)", n);
        ourDestSendOutResult(c, send_id, RNSD_DEST_STATUS_EVICTED, 0, 0);
        return -1;
    }

    RNS::Bytes dh(bytes, 16);

    if (!RNS::Transport::has_path(dh)) {
        info("our-dest: send_id=%u requesting path for %s (no entry)",
             (unsigned)send_id, dh.toHex().c_str());
        try { RNS::Transport::request_path(dh); }
        catch (const std::exception& e) { warn("our-dest: request_path threw: %s", e.what()); }
        ourDestSendOutStatusBare(c, send_id, RNSD_DEST_AUX_REQUESTING_PATH);
        return 0;
    }

    RNS::Identity target = RNS::Identity::recall(dh);
    if (!target) {
        info("our-dest: send_id=%u requesting path for %s (have path, no identity)",
             (unsigned)send_id, dh.toHex().c_str());
        try { RNS::Transport::request_path(dh); }
        catch (const std::exception& e) { warn("our-dest: request_path threw: %s", e.what()); }
        ourDestSendOutStatusBare(c, send_id, RNSD_DEST_AUX_REQUESTING_PATH);
        return 0;
    }

    /* Construct OUT destination on the same aspect as the listener. mR's
     * Destination ctor splits the aspect string at the first dot into
     * `app_name` + remaining aspects. */
    std::string aspect = c.req.aspect;
    std::string app_name = aspect, aspects;
    auto dot = aspect.find('.');
    if (dot != std::string::npos) {
        app_name = aspect.substr(0, dot);
        aspects  = aspect.substr(dot + 1);
    }
    RNS::Type::Destination::types dtype = RNS::Type::Destination::SINGLE;
    if      (c.req.dest_type == 1) dtype = RNS::Type::Destination::PLAIN;
    else if (c.req.dest_type == 2) dtype = RNS::Type::Destination::GROUP;

    try {
        RNS::Destination out_dest(target, RNS::Type::Destination::OUT, dtype,
                                  app_name.c_str(), aspects.c_str());
        /* Opportunistic LXMF wire on the network strips the leading 16-byte
         * destination hash; the recipient prepends `packet.destination.hash`
         * back before parsing the LXM wire. See LXMF reference
         * LXMessage.__packed_packet() / LXMRouter.delivery_packet(). The
         * incoming `bytes` here is the full wire `dest || src || sig ||
         * packed` (n >= 16 already gated above); send `bytes + 16` as the
         * RNS Packet payload. */
        RNS::Bytes payload(bytes + 16, n - 16);
        /* Pre-flight the single-packet ceiling so an oversized opportunistic
         * payload reports honestly instead of throwing in Packet::pack() and
         * surfacing as a spurious EVICTED. The encrypted-MDU bound is the
         * plaintext limit for a SINGLE-destination encrypted packet; a wire
         * past it must ride a Link/Resource, which the LXMF client selects.
         * The client gates on the same bound, so this is a backstop for any
         * future caller. */
        if (payload.size() > RNS::Type::Packet::ENCRYPTED_MDU) {
            err("our-dest: payload %zuB exceeds encrypted MDU %uB — needs a Link",
                payload.size(), (unsigned)RNS::Type::Packet::ENCRYPTED_MDU);
            ourDestSendOutResult(c, send_id, RNSD_DEST_STATUS_TOO_LARGE, 0, 0);
            return -1;
        }
        RNS::Packet pkt(out_dest, payload);
        uint8_t hops = (uint8_t)RNS::Transport::hops_to(dh);
        RNS::PacketReceipt receipt = pkt.send();
        if (!receipt) {
            warn("our-dest: pkt.send() returned no receipt");
            ourDestSendOutResult(c, send_id, RNSD_DEST_STATUS_EVICTED, 0, 0);
            return -1;
        }
        ourDestSendOutStatusBare(c, send_id, RNSD_DEST_AUX_EGRESS_QUEUED);
        RNS::Interface oif = RNS::Transport::next_hop_interface(dh);
        /* Egress accepted → SENT immediately (the UI's fast grey check).
         * Upstream peers prove opportunistic packets, so keep the receipt
         * and follow up with a second OUT_RESULT — DELIVERED when the
         * proof lands, PROOF_TIMEOUT otherwise. */
        ourDestSendOutResult(c, send_id, RNSD_DEST_STATUS_SENT, 0, hops);
        ourDestReceiptTrack(c, send_id, receipt, hops);
        info("our-dest: send_id=%u sent to %s via %s (hops=%u, %zuB payload)",
             (unsigned)send_id, dh.toHex().c_str(),
             oif ? oif.toString().c_str() : "<none>",
             (unsigned)hops, n);
        rnsdDbgMsgContent("send", bytes + 16, n - 16);
        return 1;
    } catch (const std::exception& e) {
        err("our-dest: send threw: %s", e.what());
        ourDestSendOutResult(c, send_id, RNSD_DEST_STATUS_EVICTED, 0, 0);
        return -1;
    }
}

/* mR's packet callback for incoming LXM-style packets on any listener
 * destination. We don't get a user-data slot, so the dispatcher walks
 * the conn table comparing destination hashes. */
/* Inbound-Link established callback, set on every listening IN
 * destination. Defined in the consumer-API block below (needs
 * s_link_conns etc.). */
static void onIncomingLinkEstablished(RNS::Link& link);
/* Inbound-Channel established callback — the channel counterpart of
 * onIncomingLinkEstablished, set on destinations registered via
 * RNSD_DEST_CHANNEL_LISTEN. Defined in the channel bridge block below. */
static void onIncomingChannelEstablished(RNS::Link& link);

static void onOurDestInbound(const RNS::Bytes& plaintext, const RNS::Packet& packet)
{
    our_dest_t* c = ourDestFindByDestHash(packet.destination().hash());
    if (!c) {
        info("our-dest inbound: no conn for dest %s (%zuB plaintext)",
             packet.destination().hash().toHex().c_str(), plaintext.size());
        return;
    }
    if (!c->accept_inbound) {
        /* The gate is shut (RNSD_DEST_SET_ACCEPT). Drop without proving: the
         * sender's receipt stays open and their retry loop keeps the message,
         * which is the only "mailbox full" LXMF has. */
        info("our-dest inbound: dest %s not accepting — dropped unproved (%zuB)",
             packet.destination().hash().toHex().c_str(), plaintext.size());
        return;
    }
    /* Opportunistic LXMF wire on the network omits the leading 16-byte
     * destination hash; reconstruct the full LXM wire by prepending our
     * own destination hash (the IN destination that received this packet)
     * before handing off to the consumer. Symmetric with the strip done
     * in ourDestTrySend. See LXMF LXMRouter.delivery_packet().
     * IN_PACKET: opcode | dest(16) | plaintext. */
    if (1 + 16 + plaintext.size() > RNSD_OUR_DEST_INBOUND_MAX) {
        warn("our-dest inbound: oversize plaintext %zu B (dropping)", plaintext.size());
        return;
    }
    std::string ifn = packet.receiving_interface()
                    ? ifaceShortName(packet.receiving_interface().toString()) : std::string();
    info("our-dest inbound: %zuB for dest %s → handle=%d (hops=%u via %s)",
         plaintext.size(), packet.destination().hash().toHex().c_str(), c->handle,
         (unsigned)packet.hops(), ifn.empty() ? "?" : ifn.c_str());
    rnsdDbgMsgContent("recv", plaintext.data(), plaintext.size());
    uint8_t f[RNSD_OUR_DEST_INBOUND_MAX];
    size_t  o = 0;
    f[o++] = RNSD_DEST_IN_PACKET;
    memcpy(f + o, packet.destination().hash().data(), 16);   o += 16;
    memcpy(f + o, plaintext.data(), plaintext.size());       o += plaintext.size();
    if (itsSend(c->handle, f, o, pdMS_TO_TICKS(100)) == 0) {
        /* Hand-off failed: do NOT prove. The sender keeps its receipt and
         * retries rather than settling DELIVERED on a message we dropped. */
        warn("our-dest inbound: ITS send dropped (%zu B) — NOT proved, sender will retry",
             plaintext.size());
    }
    else if (s_prove_incoming) {
        /* Delivered to the consumer task → emit the delivery proof now, exactly
         * where upstream LXMF proves (inside delivery_packet). */
        const_cast<RNS::Packet&>(packet).prove();
    }
}

/* ── hosted-destination ratchets ──
 *
 * mR keeps a destination's ratchet private keys in RAM and calls back here to
 * persist them, because it has no storage of its own. They live under
 * `secrets.rnsd.ratchets.<dest_hex>` as `<rotated_at> <hex>` — the epoch
 * seconds of the last rotation, a space, then the privates newest-first — on
 * the same shelf as the identity keys, never leaving the device. Both halves
 * are loaded before the destination goes up: the keys so mail already in
 * flight to a pre-reboot ratchet still opens, the time so a reboot does not
 * count as a rotation — without it every boot would retire a ratchet and a
 * node that boots often would keep a window of days rather than weeks.
 * See Type::Destination::RATCHET_COUNT for what the retained window costs in
 * both directions. */

static std::string ourDestRatchetKey(const RNS::Bytes& dest_hash)
{
    return std::string("secrets.rnsd.ratchets.") + dest_hash.toHex();
}

static std::vector<RNS::Bytes> ourDestRatchetsLoad(const RNS::Bytes& dest_hash,
                                                   double& rotated_at)
{
    std::vector<RNS::Bytes> privs;
    rotated_at = 0;
    std::string rec = storageGetStr(ourDestRatchetKey(dest_hash).c_str(), "");
    if (rec.empty()) return privs;
    const size_t chars = RNSD_RATCHET_LEN * 2;
    size_t sp = rec.find(' ');
    /* Say WHICH way it is malformed. The total length alone cannot separate the
     * two failures, and they have different causes: a missing header means
     * something stored a bare hex payload (this record has three writers — the
     * two on the proxy handover path store what arrived on the wire verbatim),
     * while a header plus a remainder that is not a whole number of keys means
     * the record was truncated somewhere between the write and here. Both
     * discard the whole retained set, so whichever it is, it costs every peer
     * that encrypted to a retained ratchet until it hears a fresh announce. */
    if (sp == std::string::npos) {
        warn("ratchets for %s have no '<rotated_at> ' header (%zu chars, %zu keys' "
             "worth) — a bare payload was stored; starting a fresh set",
             dest_hash.toHex().c_str(), rec.size(), rec.size() / chars);
        return privs;
    }
    if ((rec.size() - sp - 1) % chars != 0) {
        warn("ratchets for %s are truncated: %zu chars after the header is %zu "
             "whole keys plus %zu — starting a fresh set",
             dest_hash.toHex().c_str(), rec.size() - sp - 1,
             (rec.size() - sp - 1) / chars, (rec.size() - sp - 1) % chars);
        return privs;
    }
    rotated_at = (double)strtoull(rec.c_str(), nullptr, 10);
    for (size_t i = sp + 1; i + chars <= rec.size(); i += chars) {
        RNS::Bytes prv;
        prv.assignHex((const uint8_t*)rec.data() + i, chars);
        if (prv.size() == RNSD_RATCHET_LEN) privs.push_back(prv);
    }
    return privs;
}

static void ourDestRatchetsPersist(const RNS::Bytes& dest_hash,
                                   const std::vector<RNS::Bytes>& privs,
                                   double rotated_at)
{
    /* A rotation made on the pre-sync epoch has no time worth keeping: uptime
     * seconds read as 1970 and would only make the next boot rotate again.
     * 0 tells the loaded set to rotate on the first announce with a real clock
     * and to hold for one interval of uptime without one. */
    if (!storageGetInt("sys.time.valid", 0)) rotated_at = 0;
    char head[24];
    snprintf(head, sizeof(head), "%llu ", (unsigned long long)rotated_at);
    std::string rec(head);
    rec.reserve(rec.size() + privs.size() * RNSD_RATCHET_LEN * 2);
    for (const RNS::Bytes& prv : privs) rec += prv.toHex();
    storageSet(ourDestRatchetKey(dest_hash).c_str(), rec.c_str());
}

/* The retained ratchet privates of a destination we host, for trial-decrypting
 * a payload handed to us out of band (rnsdDecryptSelf). Empty for anything we
 * do not host or that has ratchets off. */
static std::vector<RNS::Bytes> ourDestRatchets(const uint8_t dest_hash[RNSD_DEST_HASH_LEN])
{
    if (!s_our_dests || !dest_hash) return {};
    RNS::Bytes want(dest_hash, RNSD_DEST_HASH_LEN);
    for (int j = 0; j < RNSD_MAX_OUR_DESTS; j++) {
        our_dest_t& c = s_our_dests[j];
        if (!c.used || !c.listener_dest || c.listener_hash != want) continue;
        return c.listener_dest.ratchets();
    }
    return {};
}

static int onOurDestConnect(int handle, const void* data, size_t len)
{
    if (len != sizeof(rnsd_dest_connect_t)) {
        err("our-dest connect: bad payload len %zu (want %zu)",
            len, sizeof(rnsd_dest_connect_t));
        return -1;
    }
    our_dest_t* slot = ourDestAlloc();
    if (!slot) { err("our-dest connect: no slots"); return -1; }

    slot->used   = true;
    slot->handle = handle;
    memcpy(&slot->req, data, sizeof(rnsd_dest_connect_t));
    slot->req.aspect[sizeof(slot->req.aspect) - 1] = '\0';
    slot->req.identity_key[sizeof(slot->req.identity_key) - 1] = '\0';
    slot->listener_identity = RNS::Identity(RNS::Type::NONE);
    slot->listener_dest     = RNS::Destination(RNS::Type::NONE);
    slot->listener_hash     = RNS::Bytes();
    for (auto& p : slot->pending) p = our_dest_pending_t{};

    /* Load listener identity. */
    const char* key = slot->req.identity_key[0] ? slot->req.identity_key : "secrets.rnsd.identity";
    char hex[160] = {};
    storageGetStr(key, hex, sizeof(hex), "");
    if (strlen(hex) != 128) {
        err("our-dest connect: no identity at %s — accepting outbound-only mode", key);
        info("our-dest conn %d open: aspect=%s outbound-only",
             (int)(slot - s_our_dests), slot->req.aspect);
        return (int)(slot - s_our_dests);
    }
    RNS::Bytes prv;
    prv.assignHex((const uint8_t*)hex, 128);
    if (prv.size() != 64) {
        err("our-dest connect: bad identity hex at %s", key);
        return (int)(slot - s_our_dests);
    }
    RNS::Identity id(false);
    if (!id.load_private_key(prv)) {
        err("our-dest connect: identity load failed for %s", key);
        return (int)(slot - s_our_dests);
    }

    /* Split aspect into app_name + remaining. */
    std::string aspect = slot->req.aspect;
    std::string app_name = aspect, aspects;
    auto dot = aspect.find('.');
    if (dot != std::string::npos) {
        app_name = aspect.substr(0, dot);
        aspects  = aspect.substr(dot + 1);
    }
    RNS::Type::Destination::types dtype = RNS::Type::Destination::SINGLE;
    if      (slot->req.dest_type == 1) dtype = RNS::Type::Destination::PLAIN;
    else if (slot->req.dest_type == 2) dtype = RNS::Type::Destination::GROUP;

    /* A destination this node ALREADY hosts: the consumer gets the connection
     * outbound-only rather than a registration that cannot happen. One IN
     * registration per destination hash is Transport's rule — a second throws —
     * and it is the right rule: two consumers on one hash would each think the
     * inbound callback and the proving were theirs.
     *
     * `rnprobe` is the ordinary case and it is not a mistake. A probe names the
     * TARGET's hash on the frame it sends, but the connection it opens is one of
     * OURS: no identity key means rnsd's own identity, and the aspect has to be
     * the target's (the outbound destination is built on it) — so probing a
     * peer's `rnstransport.probe` opens ours, which every node answering probes
     * already hosts. Sending needs none of it: `ourDestTrySend` recalls the
     * target's identity and builds an OUT destination of its own. */
    {
        RNS::Bytes want;
        try { want = RNS::Destination::hash(id, app_name.c_str(), aspects.c_str()); }
        catch (const std::exception&) { want = RNS::Bytes(); }
        if (want.size() == RNSD_DEST_HASH_LEN && rnsdHostsDest(want.data())) {
            info("our-dest conn %d open: aspect=%s outbound-only "
                 "(%s is already hosted here)",
                 (int)(slot - s_our_dests), slot->req.aspect, want.toHex().c_str());
            return (int)(slot - s_our_dests);
        }
    }

    try {
        RNS::Destination d(id, RNS::Type::Destination::IN, dtype,
                           app_name.c_str(), aspects.c_str());
        /* mR defaults Destination::_accept_link_requests to true. Until
         * the RNSD_DEST_LINK_LISTEN aux flips it back on per-consumer,
         * every IN destination must explicitly refuse Link requests —
         * otherwise inbound LRs spawn Link objects with no callbacks
         * attached. */
        d.accepts_links(false);
        d.set_packet_callback(onOurDestInbound);
        /* Consumer destinations never auto-prove at the RNS layer. Upstream
         * LXMF leaves its delivery destination at PROVE_NONE and calls
         * packet.prove() itself, as the first line of its delivery callback —
         * so a proof is emitted only once the packet has reached the app. We
         * mirror that across the rnsd/consumer task split: the hand-off
         * callbacks (onOurDestInbound for opportunistic, onLinkPacketCb for
         * Links) prove ONLY after the ITS send to the consumer succeeds. A
         * message that never reaches the consumer (unwired half-open link,
         * dropped ITS send) is therefore never acked, and the sender retries
         * instead of settling DELIVERED on a black-holed message. Whether the
         * hand-off prove happens at all is the s.rnsd.prove_incoming dial,
         * cached in s_prove_incoming (live-mirrored in rnsdTaskMain). */
        d.set_proof_strategy(RNS::Type::Destination::PROVE_NONE);
        /* Forward secrecy for opportunistic traffic and for store-and-forward
         * payloads left with a third party. Announcing a ratchet is only safe
         * because decrypt() tries our retained privates first and the identity
         * key after, so senders that heard no ratchet still reach us. */
        if (s_ratchets_enabled && dtype == RNS::Type::Destination::SINGLE) {
            RNS::Bytes dest_hash = d.hash();
            double rotated_at = 0;
            std::vector<RNS::Bytes> privs = ourDestRatchetsLoad(dest_hash, rotated_at);
            d.enable_ratchets(privs, rotated_at,
                              [dest_hash](const std::vector<RNS::Bytes>& set, double at) {
                                  ourDestRatchetsPersist(dest_hash, set, at);
                              });
        }
        slot->listener_identity = id;
        slot->listener_dest     = d;
        slot->listener_hash     = d.hash();
        info("our-dest conn %d open: aspect=%s identity=%s dest=%s",
             (int)(slot - s_our_dests), slot->req.aspect,
             id.hexhash().c_str(), d.hash().toHex().c_str());
        /* Observability: surface hosted destinations to storage so the
         * browser / CLI can see what we host (and so tests can resolve
         * a dest hash without log access). */
        {
            int idx = (int)(slot - s_our_dests);
            char k[64];
            snprintf(k, sizeof(k), "rnsd.dest.%d.aspect", idx);
            storageSet(k, slot->req.aspect);
            snprintf(k, sizeof(k), "rnsd.dest.%d.dest", idx);
            storageSet(k, d.hash().toHex().c_str());
        }
        hostedDestsRefresh();
    } catch (const std::exception& e) {
        err("our-dest connect: Destination ctor threw: %s", e.what());
    }

    return (int)(slot - s_our_dests);
}

static void onOurDestDisconnect(int ref)
{
    if (ref < 0 || ref >= RNSD_MAX_OUR_DESTS) return;
    our_dest_t& c = s_our_dests[ref];
    if (!c.used) return;
    info("our-dest conn %d close (dest=%s)", ref,
         c.listener_hash ? c.listener_hash.toHex().c_str() : "-");
    ourDestReceiptPurgeConn(ref);
    if (c.listener_dest) {
        try { RNS::Transport::deregister_destination(c.listener_dest); }
        catch (const std::exception& e) { warn("deregister_destination threw: %s", e.what()); }
    }
    {
        char p[48];
        snprintf(p, sizeof(p), "rnsd.dest.%d", ref);
        storageDeleteTree(p);
    }
    c.used   = false;
    c.handle = -1;
    c.link_listener_task = nullptr;
    c.link_inbox_port    = 0;
    c.listener_identity = RNS::Identity(RNS::Type::NONE);
    c.listener_dest     = RNS::Destination(RNS::Type::NONE);
    c.listener_hash     = RNS::Bytes();
    for (auto& p : c.pending) p = our_dest_pending_t{};
    hostedDestsRefresh();
}

static void onOurDestRecv(int handle, size_t /*bytesAvail*/)
{
    our_dest_t* c = ourDestFindByHandle(handle);
    if (!c) return;
    PSRAM_BSS static uint8_t buf[1 + RNSD_OUR_DEST_INBOUND_MAX];
    size_t n = itsRecv(handle, buf, sizeof(buf), 0);
    if (n == 0) return;

    uint8_t op = buf[0];
    switch (op) {
        case RNSD_DEST_OUT_PACKET: {
            if (n < 3 + 16) {
                err("our-dest: OUT_PACKET too short (%zu)", n);
                return;
            }
            uint16_t send_id = ((uint16_t)buf[1] << 8) | (uint16_t)buf[2];
            const uint8_t* lxm = buf + 3;
            size_t lxm_n = n - 3;
            int r = ourDestTrySend(*c, send_id, lxm, lxm_n);
            if (r == 0) {
                /* Park for the periodic walker — one free slot per parked
                 * send, so concurrent sends to different peers each get
                 * their own path search. */
                our_dest_pending_t* slot = ourDestPendingFindFree(*c);
                if (!slot) {
                    /* Table full: backpressure instead of evicting an
                     * in-flight search. The app holds this send (stage
                     * stays "queued") and resends once a slot frees. */
                    warn("our-dest: pending table full (%d in flight), holding send_id=%u",
                         RNSD_OUR_DEST_MAX_PENDING, (unsigned)send_id);
                    ourDestSendOutStatusBare(*c, send_id, RNSD_DEST_AUX_QUEUE_FULL);
                    break;
                }
                slot->used    = true;
                slot->send_id = send_id;
                slot->bytes.assign(lxm, lxm + lxm_n);
                slot->first_seen_at        = RNS::Utilities::OS::time();
                slot->last_request_path_at = slot->first_seen_at;
                slot->attempts             = 0;
            }
            break;
        }
        case RNSD_DEST_OUT_CANCEL: {
            if (n < 3) { err("our-dest: OUT_CANCEL too short (%zu)", n); return; }
            uint16_t send_id = ((uint16_t)buf[1] << 8) | (uint16_t)buf[2];
            our_dest_pending_t* p = ourDestPendingFind(*c, send_id);
            if (p) {
                ourDestClearPendingSlot(*p);
                ourDestSendOutResult(*c, send_id, RNSD_DEST_STATUS_CANCELLED, 0, 0);
            } else {
                /* Not parked — already terminal. Send a synthetic
                 * cancelled so the client's state machine resolves. */
                ourDestSendOutResult(*c, send_id, RNSD_DEST_STATUS_CANCELLED, 0, 0);
            }
            break;
        }
        case RNSD_DEST_ANNOUNCE: {
            if (!c->listener_dest) {
                warn("our-dest: ANNOUNCE on outbound-only conn (no listener)");
                break;
            }
            RNS::Bytes app_data;
            if (n > 1) app_data.assign(buf + 1, n - 1);
            /* The opcode SETS this destination's stored announce; it does not
             * schedule anything. The bytes are what every replay from here on
             * carries — a later interface registration, an interface's own
             * beat, the coalesced sweep below — and caching them first is also
             * what saves an announce made before any interface exists from
             * being lost outright. */
            c->last_announce_data = app_data;
            c->want_announce      = true;
            if (ifaceCount() == 0) {
                info("announce stored for %s aspect=%s — aired when an "
                     "interface registers", c->listener_hash.toHex().c_str(),
                     c->req.aspect);
                break;
            }
            info("announce set for %s aspect=%s app_data %s",
                 c->listener_hash.toHex().c_str(), c->req.aspect,
                 formatAnnounceAppData(app_data).c_str());
            /* Coalesce: a minute from the FIRST setter, not from the last, so
             * a stream of them cannot push the sweep out indefinitely. */
            if (!s_dest_announce_due_tick) {
                s_dest_announce_due_tick = xTaskGetTickCount() +
                    pdMS_TO_TICKS(RNSD_ANNOUNCE_COALESCE_MS);
                if (!s_dest_announce_due_tick) s_dest_announce_due_tick = 1;
            }
            break;
        }
        case RNSD_DEST_LINK_LISTEN: {
            if (!c->listener_dest) {
                warn("our-dest: LINK_LISTEN on outbound-only conn");
                break;
            }
            if (n < 3) { err("our-dest: LINK_LISTEN too short (%zu)", n); break; }
            uint16_t port = ((uint16_t)buf[1] << 8) | (uint16_t)buf[2];
            if (port == 0) { warn("our-dest: LINK_LISTEN port 0"); break; }
            c->link_listener_task = itsRemoteTask(handle);
            c->link_inbox_port    = port;
            try {
                c->listener_dest.set_link_established_callback(
                    onIncomingLinkEstablished);
                c->listener_dest.accepts_links(true);
            } catch (const std::exception& e) {
                err("our-dest: LINK_LISTEN wiring threw: %s", e.what());
                break;
            }
            info("our-dest conn %d: listening for inbound Links → port %u",
                 (int)(c - s_our_dests), (unsigned)port);
            break;
        }
        case RNSD_DEST_CHANNEL_LISTEN: {
            if (!c->listener_dest) {
                warn("our-dest: CHANNEL_LISTEN on outbound-only conn");
                break;
            }
            if (n < 3) { err("our-dest: CHANNEL_LISTEN too short (%zu)", n); break; }
            uint16_t port = ((uint16_t)buf[1] << 8) | (uint16_t)buf[2];
            if (port == 0) { warn("our-dest: CHANNEL_LISTEN port 0"); break; }
            c->link_listener_task = itsRemoteTask(handle);
            c->link_inbox_port    = port;
            try {
                /* Reuse the same listener fields; the channel established
                 * callback (vs the link one) is what makes inbound Links
                 * forward as Channels. */
                c->listener_dest.set_link_established_callback(
                    onIncomingChannelEstablished);
                c->listener_dest.accepts_links(true);
            } catch (const std::exception& e) {
                err("our-dest: CHANNEL_LISTEN wiring threw: %s", e.what());
                break;
            }
            info("our-dest conn %d: listening for inbound Channels → port %u",
                 (int)(c - s_our_dests), (unsigned)port);
            break;
        }
        case RNSD_DEST_SET_ACCEPT: {
            if (n < 2) { err("our-dest: SET_ACCEPT too short (%zu)", n); break; }
            c->accept_inbound = (buf[1] != 0);
            info("our-dest conn %d: inbound %s", (int)(c - s_our_dests),
                 c->accept_inbound ? "accepting" : "GATED (dropping unproved)");
            break;
        }
        default:
            warn("our-dest: unknown opcode 0x%02x", (unsigned)op);
            break;
    }
}

/* Periodic walker: retry pending sends as paths land. Called from the
 * rnsd main loop at 1 Hz. */
static void ourDestTickPending(void)
{
    double now = RNS::Utilities::OS::time();
    for (int j = 0; j < RNSD_MAX_OUR_DESTS; j++) {
        our_dest_t& c = s_our_dests[j];
        if (!c.used) continue;

        for (our_dest_pending_t& p : c.pending) {
            if (!p.used) continue;

            RNS::Bytes dh(p.bytes.data(), 16);

            if (RNS::Transport::has_path(dh) && RNS::Identity::recall(dh)) {
                uint16_t send_id = p.send_id;
                RNS::Interface oif = RNS::Transport::next_hop_interface(dh);
                info("our-dest: send_id=%u path found for %s via %s (hops=%u, after %u request%s)",
                     (unsigned)send_id, dh.toHex().c_str(),
                     oif ? oif.toString().c_str() : "<none>",
                     (unsigned)RNS::Transport::hops_to(dh),
                     (unsigned)p.attempts,
                     p.attempts == 1 ? "" : "s");
                std::vector<uint8_t> bytes = p.bytes;
                ourDestClearPendingSlot(p);
                ourDestTrySend(c, send_id, bytes.data(), bytes.size());
                continue;
            }

            if (now - p.first_seen_at >= RNSD_OUR_DEST_PATH_GIVEUP_S) {
                uint16_t send_id = p.send_id;
                info("our-dest: send_id=%u giving up path search for %s after %.0fs",
                     (unsigned)send_id, dh.toHex().c_str(),
                     now - p.first_seen_at);
                ourDestClearPendingSlot(p);
                ourDestSendOutResult(c, send_id, RNSD_DEST_STATUS_FAILED, 0, 0);
                continue;
            }

            if (now - p.last_request_path_at >= ourDestRetryDelay(p.attempts)) {
                info("our-dest: send_id=%u retrying path request for %s (attempt %u)",
                     (unsigned)p.send_id, dh.toHex().c_str(),
                     (unsigned)(p.attempts + 1));
                try { RNS::Transport::request_path(dh); }
                catch (const std::exception& e) { warn("our-dest: request_path threw: %s", e.what()); }
                p.attempts++;
                ourDestSendOutStatusRetry(c, p.send_id,
                                          (uint8_t)std::min(p.attempts, 255),
                                          RNSD_DEST_RETRY_REASON_PATH_TIMEOUT);
                p.last_request_path_at = now;
            }
        }
    }
}

/* ─────────────── announce dbg logger ─────────────── */

/* Strip C0 controls (0x00–0x1F) and DEL (0x7F); pass everything else
 * through, including UTF-8 multibyte sequences. Single-byte C0 bytes
 * are never UTF-8 continuation bytes so this preserves valid UTF-8
 * intact while keeping ESC out of xterm.js's parser. */
/* Announce app_data is whatever a stranger put on the air, and every path from
 * it to the console goes through here. Printable ASCII survives; everything
 * else becomes '.'.
 *
 * The bar is deliberately "printable ASCII", not "not a control code". A lone
 * 0x0E is Shift Out: it switches a terminal to the DEC line-drawing charset
 * and every subsequent line — ours, other tasks', the timestamps — renders as
 * box glyphs until something sends 0x0F. One byte from one announce corrupts
 * the whole log stream. High bytes are dropped in the same sweep: we cannot
 * cheaply prove a byte sequence is valid UTF-8, and a lone one renders as
 * garbage anyway. */
static std::string logSafe(const uint8_t* p, size_t n) {
    std::string out;
    out.reserve(n);
    for (size_t i = 0; i < n; i++) {
        uint8_t b = p[i];
        out += (b < 0x20 || b >= 0x7F) ? '.' : (char)b;
    }
    return out;
}

static std::string appDataPrintable(const RNS::Bytes& app_data) {
    return logSafe(app_data.data(), app_data.size());
}

/* Tiny msgpack pretty-printer — bounded recursion, bounded output size.
 * Returns true iff one valid msgpack value was decoded starting at *i.
 * Handles fixint, fixstr/str8/16/32, fixarray/array16/32, fixmap/map16/32,
 * nil, bool, int8/16/32/64, uint8/16/32/64, bin8/16/32, float32/64. Bails
 * on ext / fixext (not used by LXMF/Nomad announce data). */
static bool mpDecode(const uint8_t* d, size_t n, size_t& i,
                     std::string& out, int depth)
{
    if (depth > 8)        { out += "..."; return false; }
    if (i >= n)           return false;
    if (out.size() > 800) return false;   /* hard size cap — no ellipsis */

    auto needN = [&](size_t k) { return i + k <= n; };
    auto putStr = [&](size_t L) {
        if (!needN(L)) return false;
        out += '"';
        for (size_t k = 0; k < L; k++) {
            uint8_t b = d[i+k];
            out += (b < 0x20 || b >= 0x7F) ? '.' : (char)b;
        }
        out += '"';
        i += L;
        return true;
    };
    auto putBin = [&](size_t L) {
        if (!needN(L)) return false;
        out += "b\"";
        for (size_t k = 0; k < L; k++) {
            char c[4]; snprintf(c, sizeof(c), "%02x", d[i+k]);
            out += c;
        }
        out += '"';
        i += L;
        return true;
    };
    auto readBe = [&](int bytes, uint64_t& v) {
        if (!needN((size_t)bytes)) return false;
        v = 0; for (int j = 0; j < bytes; j++) v = (v << 8) | d[i+j];
        i += bytes; return true;
    };

    uint8_t b = d[i++];
    if (b <= 0x7F)               { out += std::to_string(b); return true; }
    if (b >= 0xE0)               { out += std::to_string((int)(int8_t)b); return true; }
    if (b >= 0xA0 && b <= 0xBF)  return putStr(b & 0x1F);
    if (b >= 0x90 && b <= 0x9F) {
        size_t cnt = b & 0x0F;
        out += '[';
        for (size_t k = 0; k < cnt; k++) {
            if (k) out += ", ";
            if (!mpDecode(d, n, i, out, depth+1)) return false;
        }
        out += ']'; return true;
    }
    if (b >= 0x80 && b <= 0x8F) {
        size_t cnt = b & 0x0F;
        out += '{';
        for (size_t k = 0; k < cnt; k++) {
            if (k) out += ", ";
            if (!mpDecode(d, n, i, out, depth+1)) return false;
            out += ": ";
            if (!mpDecode(d, n, i, out, depth+1)) return false;
        }
        out += '}'; return true;
    }
    uint64_t v;
    switch (b) {
        case 0xC0: out += "nil";   return true;
        case 0xC2: out += "false"; return true;
        case 0xC3: out += "true";  return true;
        case 0xC4: if (!readBe(1, v)) return false; return putBin((size_t)v);
        case 0xC5: if (!readBe(2, v)) return false; return putBin((size_t)v);
        case 0xC6: if (!readBe(4, v)) return false; return putBin((size_t)v);
        case 0xCC: if (!readBe(1, v)) return false; out += std::to_string(v); return true;
        case 0xCD: if (!readBe(2, v)) return false; out += std::to_string(v); return true;
        case 0xCE: if (!readBe(4, v)) return false; out += std::to_string(v); return true;
        case 0xCF: if (!readBe(8, v)) return false; out += std::to_string(v); return true;
        case 0xD0: if (!readBe(1, v)) return false; out += std::to_string((int)(int8_t)v); return true;
        case 0xD1: if (!readBe(2, v)) return false; out += std::to_string((int)(int16_t)v); return true;
        case 0xD2: if (!readBe(4, v)) return false; out += std::to_string((int)(int32_t)v); return true;
        case 0xD3: if (!readBe(8, v)) return false; out += std::to_string((long long)(int64_t)v); return true;
        case 0xD9: if (!readBe(1, v)) return false; return putStr((size_t)v);
        case 0xDA: if (!readBe(2, v)) return false; return putStr((size_t)v);
        case 0xDB: if (!readBe(4, v)) return false; return putStr((size_t)v);
        case 0xDC: if (!readBe(2, v)) return false; { size_t cnt=(size_t)v; out+='['; for (size_t k=0;k<cnt;k++){if(k)out+=", ";if(!mpDecode(d,n,i,out,depth+1))return false;} out+=']';return true;}
        case 0xDD: if (!readBe(4, v)) return false; { size_t cnt=(size_t)v; out+='['; for (size_t k=0;k<cnt;k++){if(k)out+=", ";if(!mpDecode(d,n,i,out,depth+1))return false;} out+=']';return true;}
        case 0xDE: if (!readBe(2, v)) return false; { size_t cnt=(size_t)v; out+='{'; for (size_t k=0;k<cnt;k++){if(k)out+=", ";if(!mpDecode(d,n,i,out,depth+1))return false;out+=": ";if(!mpDecode(d,n,i,out,depth+1))return false;} out+='}';return true;}
        case 0xDF: if (!readBe(4, v)) return false; { size_t cnt=(size_t)v; out+='{'; for (size_t k=0;k<cnt;k++){if(k)out+=", ";if(!mpDecode(d,n,i,out,depth+1))return false;out+=": ";if(!mpDecode(d,n,i,out,depth+1))return false;} out+='}';return true;}
        case 0xCA: { if (!readBe(4, v)) return false; float f; uint32_t bits=(uint32_t)v; memcpy(&f,&bits,4); char buf[24]; snprintf(buf,sizeof(buf),"%g",(double)f); out+=buf; return true; }
        case 0xCB: { if (!readBe(8, v)) return false; double f; memcpy(&f,&v,8); char buf[32]; snprintf(buf,sizeof(buf),"%g",f); out+=buf; return true; }

        /* fixext1/2/4/8/16: 1 type byte + N data bytes. */
        case 0xD4: case 0xD5: case 0xD6: case 0xD7: case 0xD8: {
            size_t L = (size_t)1 << (b - 0xD4);
            if (!needN(1 + L)) return false;
            uint8_t etype = d[i]; i++;
            char hdr[24]; snprintf(hdr, sizeof(hdr), "ext(%d,%zuB)=", (int)(int8_t)etype, L);
            out += hdr;
            return putBin(L);
        }
        /* ext8/16/32: len + type + data. */
        case 0xC7: case 0xC8: case 0xC9: {
            int lb = (b == 0xC7) ? 1 : (b == 0xC8 ? 2 : 4);
            if (!readBe(lb, v)) return false;
            size_t L = (size_t)v;
            if (!needN(1 + L)) return false;
            uint8_t etype = d[i]; i++;
            char hdr[24]; snprintf(hdr, sizeof(hdr), "ext(%d,%zuB)=", (int)(int8_t)etype, L);
            out += hdr;
            return putBin(L);
        }
        default:   return false;   /* reserved / unused — bail */
    }
}

/* Returns a msgpack pretty-string iff bytes [start, end) parse fully as one
 * msgpack value. */
static std::string appDataMsgPackRange(const RNS::Bytes& app_data,
                                        size_t start, size_t end) {
    if (end > app_data.size() || end <= start) return "";
    std::string out;
    size_t i = start;
    if (!mpDecode(app_data.data(), end, i, out, 0)) return "";
    if (i != end) return "";
    return out;
}

static std::string appDataMsgPackAt(const RNS::Bytes& app_data, size_t start) {
    return appDataMsgPackRange(app_data, start, app_data.size());
}

static std::string appDataMsgPack(const RNS::Bytes& app_data) {
    return appDataMsgPackAt(app_data, 0);
}

/* Render an announce app_data blob into a human-readable suffix for a
 * single log line. Recognises (in order):
 *   - empty                                      → "(0B)"
 *   - pure msgpack                               → "(NB) mp=…"
 *   - version byte || msgpack || trailing ratchet→ "(NB) v=XX mp=… ratchet=…"
 *   - otherwise                                  → "(NB)=\"<printable>\""
 *
 * An announce's own ratchet is a field ahead of the signature, not part of
 * app_data, and is logged separately — the trailing-ratchet shape above is one
 * client's app_data dialect, not that field.
 *
 * Used by both incoming announces (AnnounceDebugLogger) and outgoing
 * announces (our-dest ANNOUNCE / probe dest) so they format the
 * same way. Returns a self-contained suffix; callers prepend whatever
 * destination/identity/hops context they have. */
static std::string formatAnnounceAppData(const RNS::Bytes& app_data)
{
    char buf[64];
    if (app_data.size() == 0) return "(0B)";

    std::string out;
    out.reserve(64 + app_data.size() * 2);
    snprintf(buf, sizeof(buf), "(%zuB) ", app_data.size());
    out += buf;

    std::string mp = appDataMsgPack(app_data);
    if (!mp.empty()) {
        out += "mp=" + mp;
        return out;
    }
    if (app_data.size() >= 33 &&
        !(mp = appDataMsgPackRange(app_data, 1, app_data.size() - 32)).empty()) {
        uint8_t prefix = app_data.data()[0];
        RNS::Bytes ratchet(app_data.data() + app_data.size() - 32, 32);
        snprintf(buf, sizeof(buf), "v=%02x ", prefix);
        out += buf;
        out += "mp=" + mp + " ratchet=" + ratchet.toHex();
        return out;
    }
    out += "=\"" + appDataPrintable(app_data) + "\"";
    return out;
}

/* Logs every announce mR sees at dbg-level. No persistence — that's the
 * application layer's job (LXMF, etc.) and would scale badly on busy
 * networks. See feedback notes on TCP-relay announce volume. */
class AnnounceDebugLogger : public RNS::AnnounceHandler {
public:
    AnnounceDebugLogger() : RNS::AnnounceHandler(nullptr) {}
    void received_announce(const RNS::Bytes& destination_hash,
                           const RNS::Identity& announced_identity,
                           const RNS::Bytes& app_data,
                           const RNS::Bytes& name_hash,
                           const RNS::Bytes& ratchet,
                           uint8_t hops,
                           const RNS::Interface& receiving_interface) override {
        (void)name_hash;
        (void)receiving_interface;
        /* Announces are everyone else's traffic and busy TCP peers deliver
         * hundreds of them, so all output here is verb() — debug level
         * stays readable. Gate against the verbose level up front so the
         * msgpack walker / shape detectors in formatAnnounceAppData (a few
         * hundred µs per announce — measurable on a busy testnet) aren't
         * paid when the output would be suppressed anyway. */
        esp_log_level_t lvl = esp_log_level_get(TAG);
        if (lvl < ESP_LOG_VERBOSE) return;

        std::string body = formatAnnounceAppData(app_data);
        verb("announce dest=%s id=%s hops=%u ratchet=%s app_data %s",
             destination_hash.toHex().c_str(),
             announced_identity.hexhash().c_str(), (unsigned)hops,
             ratchet ? RNS::Identity::ratchet_id(ratchet).toHex().c_str() : "-",
             body.c_str());
        if (app_data.size() > 0)
            verb("announce hex %s", app_data.toHex().c_str());
    }
};

static std::shared_ptr<AnnounceDebugLogger> s_announce_logger;

/* ─────────────── announce fan-out (RNSD_PORT_ANNOUNCES) ───────────────
 *
 * One internal AnnounceHandler with empty aspect filter catches every
 * announce mR sees on rnsd's task. For each connected subscriber, we
 * apply that subscriber's aspect filter and forward the event over its
 * ITS handle as one packet:
 *
 *     hops(1) | dest_hash(16) | identity_hash(16) | pubkey(64) |
 *     ratchet(32) | app_data(N)
 *
 * The ratchet is the announce's own field — all-zero when the destination
 * advertises none — and never part of app_data. A subscriber that wants
 * forward secrecy on what it sends this peer hands the dest hash to
 * rnsdEncryptFor, which looks the ratchet up for itself; the field is here
 * so a subscriber can also show or record it without a call back into rnsd.
 *
 * Drop-on-full (itsSend timeout=0) — slow consumers lose announces,
 * never block the rnsd task. Same fan-out shape as spangap-core's
 * log :1 consumers (log.cpp logSlots[]). */

#define RNSD_MAX_ANNOUNCE_SUBS 8

struct announce_sub_t {
    bool used;
    int  handle;
    char aspect[32];           /* "" = every announce */
    bool has_filter;
    uint8_t name_hash[RDIR_NAME_HASH_LEN];   /* aspect compiled, once */
};

/* hops(1) | dest(16) | identity_hash(16) | pubkey(64) | ratchet(32) | app_data(N) */
#define RNSD_ANNOUNCE_FRAME_MAX (1 + 16 + 16 + RNSD_PUBKEY_LEN + RNSD_RATCHET_LEN + 1024)
static announce_sub_t s_announce_subs[RNSD_MAX_ANNOUNCE_SUBS];

static announce_sub_t* announceSubAlloc(void) {
    for (auto& s : s_announce_subs) if (!s.used) return &s;
    return nullptr;
}

class AnnounceFanout : public RNS::AnnounceHandler {
public:
    AnnounceFanout() : RNS::AnnounceHandler(nullptr) {}
    void received_announce(const RNS::Bytes& dest_hash,
                           const RNS::Identity& announced_identity,
                           const RNS::Bytes& app_data,
                           const RNS::Bytes& name_hash,
                           const RNS::Bytes& ratchet,
                           uint8_t hops,
                           const RNS::Interface& receiving_interface) override
    {
        /* The neighbourhood, before the fan-out: every announce passes here
         * already, and this one handler is what gives every interface — LoRa,
         * TCP, Bluetooth, the LAN, whatever is added next — the same direct-peer
         * table without any of them writing code for it. The table itself
         * decides what is worth keeping; the signal is the receiving
         * interface's own last-packet sample, which is still this packet's on
         * this call stack (Transport::inbound stamped the packet from it a few
         * frames up). */
        if (receiving_interface && name_hash.size() == RNSD_NAME_HASH_LEN) {
            float rssi = receiving_interface.r_stat_rssi();
            float snr  = receiving_interface.r_stat_snr();
            bool  sig  = !RNS::Type::isNan(rssi) || !RNS::Type::isNan(snr);
            rnsdPeersObserve(receiving_interface.name().c_str(),
                             receiving_interface.community_radius(), hops,
                             s_rxOrigin,
                             dest_hash.data(), name_hash.data(),
                             app_data.size() ? app_data.data() : nullptr,
                             app_data.size(), sig,
                             RNS::Type::isNan(rssi) ? 0 : (int16_t)rssi,
                             RNS::Type::isNan(snr)  ? 0 : (int16_t)(snr * 10.0f));
            /* Heard directly: whatever the gateway table holds for this
             * identity is still fresh. */
            if (hops == 1 && receiving_interface.community_radius() > 0 && announced_identity)
                rnsdGatewayHeard(announced_identity.hash().data());
        }

        /* Build the frame once. RNS announce app_data is bounded by mR's
         * configuration; our outbound ITS buffer is 4096, well above any
         * normal announce.
         *
         * The public key is in the frame because without it a subscriber
         * cannot cache anything actionable: it would have to call back into a
         * node-global identity map to send, which is the structural reason
         * that map had to be large in the first place. */
        size_t app_n = app_data.size();
        if (app_n > 1024) {
            warn("announce fanout: oversize app_data %zu B — dropping", app_n);
            return;
        }
        RNS::Bytes pubkey = announced_identity ? announced_identity.get_public_key() : RNS::Bytes();
        if (pubkey.size() != RNSD_PUBKEY_LEN) {
            warn("announce fanout: %s has no usable public key — dropping",
                 dest_hash.toHex().c_str());
            return;
        }
        uint8_t frame[RNSD_ANNOUNCE_FRAME_MAX];
        size_t o = 0;
        /* The announce's own hop count, not a routing lookup: a subscriber
         * hears every announce, but a route exists only for the ones this node
         * retains, so hops_to() would report PATHFINDER_M ("unreachable") for
         * everything arriving on a forward-without-keeping interface. */
        frame[o++] = hops;
        std::memcpy(frame + o, dest_hash.data(), 16);                 o += 16;
        std::memcpy(frame + o, announced_identity.hash().data(), 16); o += 16;
        std::memcpy(frame + o, pubkey.data(), RNSD_PUBKEY_LEN);       o += RNSD_PUBKEY_LEN;
        /* All-zero = this destination advertises no ratchet. */
        if (ratchet.size() == RNSD_RATCHET_LEN)
            std::memcpy(frame + o, ratchet.data(), RNSD_RATCHET_LEN);
        else
            std::memset(frame + o, 0, RNSD_RATCHET_LEN);
        o += RNSD_RATCHET_LEN;
        if (app_n > 0) std::memcpy(frame + o, app_data.data(), app_n);
        size_t frame_n = o + app_n;

        for (auto& sub : s_announce_subs) {
            if (!sub.used || sub.handle < 0) continue;

            /* Server-side aspect filter — empty = pass all. The announce's own
             * name hash is compared against one precomputed at subscribe time:
             * validate_announce has already proven the destination hash is
             * full_hash(name_hash ‖ identity)[:16], so this is exactly
             * equivalent to re-deriving the destination hash per subscriber,
             * and it is a ten-byte compare rather than a SHA-256. That cost is
             * why this callback used to need a yield at the end. */
            if (sub.has_filter) {
                if (name_hash.size() != RDIR_NAME_HASH_LEN) continue;
                if (std::memcmp(sub.name_hash, name_hash.data(), RDIR_NAME_HASH_LEN) != 0) continue;
            }

            /* Drop on full — never block the rnsd task. */
            if (itsSend(sub.handle, frame, frame_n, 0) == 0)
                verb("announce fanout: drop to handle=%d aspect=%s",
                     sub.handle, sub.aspect);
        }
    }
};

static std::shared_ptr<AnnounceFanout> s_announce_fanout;

/* ─────────────── interface discovery (stock) ───────────────
 *
 *   stock node → air   ANNOUNCE rnstransport.discovery.interface
 *                      app_data = flags(1) ‖ msgpack{0x00: type, 0xFE: transport id, …} ‖ stamp(32)
 *
 * Upstream Reticulum advertises its interfaces on this aspect. One heard
 * directly for a wired type — the node sits on a TCP server, a backbone or I2P —
 * says its transport identity has a way out of any radio community, so the
 * gateway table counts it at distance 0 whether or not it runs this firmware.
 * The stamp is upstream's proof of work (LXMF's stamp scheme over the packed
 * dict); one below upstream's default value of 16 is ignored as upstream does.
 * An encrypted one belongs to a network identity we do not hold. */
#define RNSD_DISCOVERY_STAMP_LEN   32
#define RNSD_DISCOVERY_STAMP_VALUE 16
#define RNSD_DISCOVERY_EXPAND      20

static int discoveryStampValue(const RNS::Bytes& packed, const RNS::Bytes& stamp)
{
    RNS::Bytes infohash = RNS::Identity::full_hash(packed);
    RNS::Bytes workblock;
    for (uint8_t n = 0; n < RNSD_DISCOVERY_EXPAND; n++) {
        RNS::Bytes salt_src = infohash;
        salt_src.append(n);                 /* msgpack of a small int is the byte */
        workblock.append(RNS::Cryptography::hkdf(256, infohash, RNS::Identity::full_hash(salt_src)));
    }
    workblock.append(stamp);
    RNS::Bytes h = RNS::Identity::full_hash(workblock);
    int value = 0;
    for (size_t i = 0; i < h.size(); i++) {
        uint8_t b = h.data()[i];
        if (b == 0) { value += 8; continue; }
        while (!(b & 0x80)) { value++; b <<= 1; }
        break;
    }
    return value;
}

class DiscoveryListener : public RNS::AnnounceHandler {
public:
    DiscoveryListener() : RNS::AnnounceHandler("rnstransport.discovery.interface") {}
    void received_announce(const RNS::Bytes& /*dest_hash*/,
                           const RNS::Identity& /*announced_identity*/,
                           const RNS::Bytes& app_data,
                           const RNS::Bytes& /*name_hash*/,
                           const RNS::Bytes& /*ratchet*/,
                           uint8_t hops,
                           const RNS::Interface& receiving_interface) override
    {
        if (hops != 1 || !receiving_interface || receiving_interface.community_radius() == 0) return;
        if (app_data.size() <= 1 + RNSD_DISCOVERY_STAMP_LEN) return;
        if (app_data.data()[0] & 0x02) return;              /* encrypted */
        const uint8_t* p = app_data.data() + 1;
        size_t n = app_data.size() - 1 - RNSD_DISCOVERY_STAMP_LEN;
        std::string type;
        RNS::Bytes tid;
        try {
            size_t count = 0, off = MsgPack::detail::unpack_map_header(p, n, count);
            for (size_t k = 0; k < count && off < n; k++) {
                uint64_t key = 0;
                if ((p[off] & 0x80) == 0 || p[off] == 0xcc) off += MsgPack::detail::unpack_uint(p + off, n - off, key);
                else { off += MsgPack::detail::skip_value(p + off, n - off);
                       off += MsgPack::detail::skip_value(p + off, n - off); continue; }
                if (key == 0x00) off += MsgPack::detail::unpack_str(p + off, n - off, type);
                else if (key == 0xFE) {
                    MsgPack::bin_t<uint8_t> b;
                    off += MsgPack::detail::unpack_bin(p + off, n - off, b);
                    tid = RNS::Bytes(b.data(), b.size());
                }
                else off += MsgPack::detail::skip_value(p + off, n - off);
            }
        } catch (const std::exception& e) {
            verb("discovery announce: unreadable (%s)", e.what());
            return;
        }
        if (tid.size() != RNSD_IDENT_HASH_LEN) return;
        if (type != "TCPServerInterface" && type != "BackboneInterface" &&
            type != "I2PInterface" && type != "TCPClientInterface") return;

        /* Validate each distinct advertisement once. */
        RNS::Bytes packed(p, n);
        RNS::Bytes fh = RNS::Identity::full_hash(RNS::Bytes(app_data.data() + 1, app_data.size() - 1));
        for (auto& c : s_valid) if (c == fh) { rnsdGatewayDiscoveryNote(tid.data()); return; }
        int value = discoveryStampValue(packed,
            RNS::Bytes(app_data.data() + app_data.size() - RNSD_DISCOVERY_STAMP_LEN, RNSD_DISCOVERY_STAMP_LEN));
        if (value < RNSD_DISCOVERY_STAMP_VALUE) {
            verb("discovery announce from %s: stamp value %d, ignored", tid.toHex().c_str(), value);
            return;
        }
        s_valid[s_validNext] = fh;
        s_validNext = (s_validNext + 1) % (sizeof(s_valid) / sizeof(s_valid[0]));
        info("discovery announce: %s offers a %s, counted as a gateway", tid.toHex().c_str(), type.c_str());
        rnsdGatewayDiscoveryNote(tid.data());
    }
private:
    RNS::Bytes s_valid[8];
    size_t     s_validNext = 0;
};

static std::shared_ptr<DiscoveryListener> s_discovery_listener;

static void rnsdProbeDestUp(void)
{
    if (s_probe_dest) return;
    if (!s_identity)  return;
    try {
        s_probe_dest = RNS::Destination(*s_identity,
            RNS::Type::Destination::IN, RNS::Type::Destination::SINGLE,
            "rnstransport", "probe");
        /* Opportunistic SINGLE only — no Link establishment. mR auto-
         * proves every incoming DATA packet so `rnprobe` round-trips
         * without needing any callback or app-level handler. */
        s_probe_dest.accepts_links(false);
        s_probe_dest.set_proof_strategy(RNS::Type::Destination::PROVE_ALL);
        info("probe dest up: %s (auto-proves incoming packets)",
             s_probe_dest.hash().toHex().c_str());
        hostedDestsRefresh();
        /* Where the probe is announced it rides every replay alongside the
         * hosted destinations, so turning it on mid-run needs only the sweep
         * an application announce would get. */
        if (storageGetInt("s.rnsd.announce_probe", 0) && !s_dest_announce_due_tick) {
            s_dest_announce_due_tick = xTaskGetTickCount() +
                pdMS_TO_TICKS(RNSD_ANNOUNCE_COALESCE_MS);
            if (!s_dest_announce_due_tick) s_dest_announce_due_tick = 1;
        }
    } catch (const std::exception& e) {
        err("probe dest construct threw: %s", e.what());
    }
}

static void rnsdProbeDestDown(void)
{
    if (!s_probe_dest) return;
    try { RNS::Transport::deregister_destination(s_probe_dest); }
    catch (const std::exception& e) { warn("deregister_destination threw: %s", e.what()); }
    s_probe_dest = RNS::Destination(RNS::Type::NONE);
    hostedDestsRefresh();
    info("probe dest down");
}

/* ─────────────── remote management (rnstransport.remote.management) ───────────────
 *
 * Reticulum's own management service, served from this node at the stock
 * address so an unmodified `rnstatus -R <hash>` works against us. Upstream's
 * shapes exactly: `/path` answers a list of
 * {hash, timestamp, via, hops, expires, interface}, `/status` answers
 * [stats-dict, link-count].
 *
 * The handlers run INLINE on the rnsd task, inside Link::handle_request —
 * µR's response generator returns its answer synchronously and there is
 * nowhere to defer to. That is why they live here rather than in the consumer
 * that turns the service on: the answers are Transport's own tables, so there
 * is nothing to marshal anywhere.
 *
 * WHICH /status KEYS ARE MANDATORY is not a matter of taste. Upstream's
 * rnstatus guards most keys with an `in` check but not all, and an unguarded
 * miss raises instead of degrading — so the required set is derived
 * mechanically: the keys rnstatus.py subscripts, minus the keys it guards.
 * Per interface that is name, status, mode, clients, rxb, txb, txdrp,
 * txbuffered, txstalled. The guards also CROSS: sending `bitrate` makes `mtu`
 * mandatory; `rxs`/`txs` pull in `arxs`/`atxs`. Ship a family whole or not at
 * all. Zero is a fine value for a counter we do not keep; omitting a key
 * upstream does not guard is not. */
static std::vector<RNS::Bytes> s_rm_allow;

/** The path table, as upstream's get_path_table() returns it. `max_hops` and
 *  `dest` filter on OUR side, never on the caller's word. */
static RNS::Bytes rmPathAnswer(const uint8_t* want_dest, bool have_want, int max_hops)
{
    struct Ctx {
        std::vector<uint8_t> rows;
        int                  n = 0;
        const uint8_t*       want;
        bool                 have_want;
        int                  max_hops;
    } c{ {}, 0, want_dest, have_want, max_hops };

    rdirForEach([](const rdir_entry_t* e, void* vp) {
        Ctx* c = (Ctx*)vp;
        if (!e->has_route) return;
        if (c->max_hops >= 0 && e->route.hops > c->max_hops) return;
        if (c->have_want && std::memcmp(e->dest, c->want, RDIR_DEST_LEN) != 0) return;
        /* A busy transport node's table is large and the answer rides one
         * Link; the caller asked for a bounded view and gets one. */
        if (c->n >= 128) return;

        std::string iface;
        try {
            RNS::Interface i = RNS::Transport::find_interface_from_hash_prefix(e->route.iface_hash);
            if (i) iface = ifaceShortName(i.toString());
        } catch (const std::exception&) {}

        auto& b = c->rows;
        MsgPack::detail::pack_map_header(b, 6);
        MsgPack::detail::pack_fixstr(b, "hash", 4);
        MsgPack::detail::pack_bin(b, e->dest, RDIR_DEST_LEN);
        MsgPack::detail::pack_fixstr(b, "timestamp", 9);
        MsgPack::detail::pack_double(b, (double)e->route.timestamp);
        MsgPack::detail::pack_fixstr(b, "via", 3);
        MsgPack::detail::pack_bin(b, e->route.received_from, RDIR_DEST_LEN);
        MsgPack::detail::pack_fixstr(b, "hops", 4);
        MsgPack::detail::pack_uint(b, e->route.hops);
        MsgPack::detail::pack_fixstr(b, "expires", 7);
        MsgPack::detail::pack_double(b, (double)e->route.expires);
        MsgPack::detail::pack_fixstr(b, "interface", 9);
        MsgPack::detail::pack_str(b, iface.c_str(), iface.size());
        c->n++;
    }, &c);

    std::vector<uint8_t> out;
    MsgPack::detail::pack_array_header(out, (size_t)c.n);
    out.insert(out.end(), c.rows.begin(), c.rows.end());
    return RNS::Bytes(out.data(), out.size());
}

static RNS::Bytes rmPathHandler(const RNS::Bytes& /*path*/, const RNS::Bytes& data,
                                const RNS::Bytes& /*request_id*/, const RNS::Bytes& /*link_id*/,
                                const RNS::Identity& remote, double /*requested_at*/)
{
    if (!remote) return {RNS::Bytes::NONE};
    try {
        std::string command;
        uint8_t     want[RDIR_DEST_LEN];
        bool        have_want = false;
        int         max_hops  = -1;

        MsgPack::ArrayReader a(data.data(), data.size());
        if (a.next()) {
            size_t k = MsgPack::detail::unpack_str(a.value_ptr(), a.value_len(), command);
            a.advance(k);
        }
        if (a.next()) {
            if (a.value_ptr()[0] == 0xc0) a.skip_value();       /* nil → every destination */
            else {
                MsgPack::bin_t<uint8_t> d;
                a.advance(MsgPack::detail::unpack_bin(a.value_ptr(), a.value_len(), d));
                if (d.size() == RDIR_DEST_LEN) {
                    std::memcpy(want, d.data(), RDIR_DEST_LEN);
                    have_want = true;
                }
            }
        }
        if (a.next()) {
            if (a.value_ptr()[0] == 0xc0) a.skip_value();       /* nil → no hop limit */
            else {
                double h = 0;
                a.advance(MsgPack::detail::unpack_number(a.value_ptr(), a.value_len(), h));
                max_hops = (int)h;
            }
        }

        if (command == "table")
            return rmPathAnswer(have_want ? want : nullptr, have_want, max_hops);

        if (command == "rates") {
            /* We keep no announce-rate table, and an empty list is the honest
             * answer. Know that a stock client MISREPORTS it: rnpath treats any
             * falsy response as "The remote request failed. Likely
             * authentication failure." — and an upstream node with an empty
             * rates table trips the same line, so there is nothing better to
             * answer and nothing to fix on our side. */
            std::vector<uint8_t> out;
            MsgPack::detail::pack_array_header(out, 0);
            return RNS::Bytes(out.data(), out.size());
        }
    } catch (const std::exception& e) {
        warn("remote /path: %s", e.what());
    }
    return {RNS::Bytes::NONE};
}

/** One interface's stats dict, carrying the keys upstream's rnstatus does not
 *  guard plus the families it does, whole. */
static void rmPackIface(std::vector<uint8_t>& b, const iface_t& i)
{
    const char* name = i.info.name;
    /* name, status, mode, clients, rxb, txb, txdrp, txbuffered, txstalled are
     * unguarded upstream. bitrate drags in mtu; rxs/txs drag in arxs/atxs. */
    MsgPack::detail::pack_map_header(b, 15);

    MsgPack::detail::pack_fixstr(b, "name", 4);
    MsgPack::detail::pack_str(b, name, std::strlen(name));
    MsgPack::detail::pack_fixstr(b, "short_name", 10);
    MsgPack::detail::pack_str(b, name, std::strlen(name));
    MsgPack::detail::pack_fixstr(b, "type", 4);
    MsgPack::detail::pack_str(b, "TaskInterface", 13);
    MsgPack::detail::pack_fixstr(b, "status", 6);
    MsgPack::detail::pack_bool(b, true);
    MsgPack::detail::pack_fixstr(b, "mode", 4);
    MsgPack::detail::pack_uint(b, i.info.mode);
    /* nil, not 0: upstream writes nil for an interface with no client concept,
     * and rnstatus prints the two differently. */
    MsgPack::detail::pack_fixstr(b, "clients", 7);
    MsgPack::detail::pack_nil(b);
    MsgPack::detail::pack_fixstr(b, "bitrate", 7);
    MsgPack::detail::pack_uint(b, i.info.bitrate);
    MsgPack::detail::pack_fixstr(b, "mtu", 3);
    MsgPack::detail::pack_uint(b, i.info.mtu);
    MsgPack::detail::pack_fixstr(b, "rxb", 3);
    MsgPack::detail::pack_uint(b, i.rx_bytes);
    MsgPack::detail::pack_fixstr(b, "txb", 3);
    MsgPack::detail::pack_uint(b, i.tx_bytes);
    MsgPack::detail::pack_fixstr(b, "txdrp", 5);
    MsgPack::detail::pack_uint(b, 0);
    MsgPack::detail::pack_fixstr(b, "txbuffered", 10);
    MsgPack::detail::pack_uint(b, 0);
    MsgPack::detail::pack_fixstr(b, "txstalled", 9);
    MsgPack::detail::pack_uint(b, 0);
    MsgPack::detail::pack_fixstr(b, "peers", 5);
    MsgPack::detail::pack_nil(b);
    MsgPack::detail::pack_fixstr(b, "ifac_signature", 14);
    MsgPack::detail::pack_nil(b);
}

static RNS::Bytes rmStatusHandler(const RNS::Bytes& /*path*/, const RNS::Bytes& data,
                                  const RNS::Bytes& /*request_id*/, const RNS::Bytes& /*link_id*/,
                                  const RNS::Identity& remote, double /*requested_at*/)
{
    if (!remote) return {RNS::Bytes::NONE};
    try {
        bool want_links = false;
        MsgPack::ArrayReader a(data.data(), data.size());
        if (a.next()) {
            if (a.value_ptr()[0] == 0xc3) { want_links = true; a.skip_value(); }
            else a.skip_value();
        }
        /* Profiling is never answered — we keep none, and upstream guards it. */

        int nifs = 0;
        for (int j = 0; j < RNSD_MAX_IFACES; j++) if (s_ifaces[j].used) nifs++;

        std::vector<uint8_t> b;
        MsgPack::detail::pack_array_header(b, want_links ? 2 : 1);

        /* stats: `interfaces` always, then the -t and -q families whole. The
         * queue counters are unguarded upstream, so they ship as zeros rather
         * than being left out. */
        MsgPack::detail::pack_map_header(b, 20);
        MsgPack::detail::pack_fixstr(b, "interfaces", 10);
        MsgPack::detail::pack_array_header(b, (size_t)nifs);
        for (int j = 0; j < RNSD_MAX_IFACES; j++)
            if (s_ifaces[j].used) rmPackIface(b, s_ifaces[j]);

        auto num = [&](const char* k, uint64_t v) {
            MsgPack::detail::pack_str(b, k, std::strlen(k));
            MsgPack::detail::pack_uint(b, v);
        };
        num("rxb", s_stats.bytes_in);
        num("txb", s_stats.bytes_out);
        num("rxs", 0);        num("txs", 0);
        num("arxs", 0);       num("atxs", 0);
        num("rxpps", 0);      num("txpps", 0);
        num("rxqt", 0);       num("rxqd", 0);
        num("rxqa", 0);       num("rxqp", 0);
        num("rxqil", 0);      num("rxqtd", 0);
        num("rxqdd", 0);      num("rxqad", 0);
        num("rxqpd", 0);      num("rxqild", 0);
        MsgPack::detail::pack_fixstr(b, "txq", 3);
        MsgPack::detail::pack_nil(b);

        if (want_links)
            MsgPack::detail::pack_uint(b, RNS::Transport::active_links_count());

        return RNS::Bytes(b.data(), b.size());
    } catch (const std::exception& e) {
        warn("remote /status: %s", e.what());
    }
    return {RNS::Bytes::NONE};
}

static void rmRegisterHandlers(void)
{
    if (!s_rm_dest) return;
    /* ALLOW_LIST, always. An unidentified link is refused outright by µR, and
     * an identity that is not on the list is refused with it. The list is per
     * handler, so /path and /status could be granted separately if they ever
     * needed to be — one is a map of everywhere we can reach, the other is
     * counters. */
    s_rm_dest.register_request_handler(
        RNS::Bytes((const uint8_t*)"/path", 5), rmPathHandler,
        RNS::Type::Destination::ALLOW_LIST, s_rm_allow);
    s_rm_dest.register_request_handler(
        RNS::Bytes((const uint8_t*)"/status", 7), rmStatusHandler,
        RNS::Type::Destination::ALLOW_LIST, s_rm_allow);
}

bool rnsdRemoteManagementStart(void)
{
    if (s_rm_dest) return true;
    if (!s_identity) { warn("remote management: no identity"); return false; }
    try {
        s_rm_dest = RNS::Destination(*s_identity,
            RNS::Type::Destination::IN, RNS::Type::Destination::SINGLE,
            "rnstransport", "remote.management");
        s_rm_dest.accepts_links(true);
        rmRegisterHandlers();
        info("remote management up: %s (%zu identit%s allowed)",
             s_rm_dest.hash().toHex().c_str(), s_rm_allow.size(),
             s_rm_allow.size() == 1 ? "y" : "ies");
        hostedDestsRefresh();
        /* Announced on the stock beat with the hosted destinations, which is
         * how a crawl finds who is askable without deriving a single hash. */
        if (!s_dest_announce_due_tick) {
            s_dest_announce_due_tick = xTaskGetTickCount() +
                pdMS_TO_TICKS(RNSD_ANNOUNCE_COALESCE_MS);
            if (!s_dest_announce_due_tick) s_dest_announce_due_tick = 1;
        }
        return true;
    } catch (const std::exception& e) {
        err("remote management construct threw: %s", e.what());
        s_rm_dest = RNS::Destination(RNS::Type::NONE);
        return false;
    }
}

void rnsdRemoteManagementStop(void)
{
    if (!s_rm_dest) return;
    try { RNS::Transport::deregister_destination(s_rm_dest); }
    catch (const std::exception& e) { warn("deregister_destination threw: %s", e.what()); }
    s_rm_dest = RNS::Destination(RNS::Type::NONE);
    hostedDestsRefresh();
    info("remote management down");
}

void rnsdRemoteManagementAllow(const uint8_t (*hashes)[RNSD_IDENT_HASH_LEN], int n)
{
    s_rm_allow.clear();
    for (int i = 0; i < n && hashes; i++)
        s_rm_allow.push_back(RNS::Bytes(hashes[i], RNSD_IDENT_HASH_LEN));
    /* The handlers hold a COPY of the list, so re-registering is what makes a
     * change take effect. Registering the same path twice replaces. */
    rmRegisterHandlers();
    info("remote management: %d identit%s allowed", n, n == 1 ? "y" : "ies");
}

bool rnsdRemoteManagementServing(void)
{
    return (bool)s_rm_dest;
}

static rnsd_remote_ask_t s_remote_asker = nullptr;

void rnsdSetRemoteAsker(rnsd_remote_ask_t cb) { s_remote_asker = cb; }

/** Shared by `rnpath -R` and `rnstatus -R`. Both switches take the same
 *  argument and mean the same thing, so they parse and fail in one place. */
static bool cliRemoteAsk(const std::string& hex)
{
    if (hex.size() != RNSD_IDENT_HASH_LEN * 2) {
        cliPrintf("-R: expected a %d-hex identity hash\n", (int)(RNSD_IDENT_HASH_LEN * 2));
        return false;
    }
    if (!s_remote_asker) {
        cliPrintf("-R: remote management is not available on this build\n");
        return false;
    }
    RNS::Bytes h;
    h.assignHex((const uint8_t*)hex.c_str(), hex.size());
    if (h.size() != RNSD_IDENT_HASH_LEN) { cliPrintf("-R: bad hex\n"); return false; }
    s_remote_asker(h.data());
    /* The answer goes to the log rather than here: a node on LoRa may take a
     * minute, and a verb that waited would be a verb that blocks. */
    cliPrintf("asking %s — watch the log\n", hex.c_str());
    return true;
}

void rnsdManagementReair(void)
{
    TickType_t due = xTaskGetTickCount() + pdMS_TO_TICKS(2000 + esp_random() % 6000);
    if (!due) due = 1;
    s_rm_early_due_tick = due;
    if (s_task) xTaskNotifyGive(s_task);
}

void rnsdRemoteManagementAnnounceData(const uint8_t* data, size_t n)
{
    s_rm_announce_data = (data && n) ? RNS::Bytes(data, n) : RNS::Bytes();
    if (!s_rm_dest) return;
    /* A moved gateway distance goes out on its own within seconds, jittered so
     * neighbours that learned the same news together do not answer together. */
    if (rnsdGatewayAnnounceOwed()) {
        rnsdManagementReair();
        return;
    }
    /* Air it once now rather than waiting out the beat: the thing this carries
     * is membership, and a node that has just been given the community key
     * should be findable as a member without a two-hour wait. */
    if (!s_dest_announce_due_tick) {
        s_dest_announce_due_tick = xTaskGetTickCount() +
            pdMS_TO_TICKS(RNSD_ANNOUNCE_COALESCE_MS);
        if (!s_dest_announce_due_tick) s_dest_announce_due_tick = 1;
    }
}

static void onRespondToProbesChange(const char* /*key*/, const char* val)
{
    bool enabled = val && std::atoi(val) != 0;
    if (enabled) rnsdProbeDestUp();
    else         rnsdProbeDestDown();
}

static int onAnnouncesConnect(int handle, const void* data, size_t len)
{
    if (len != sizeof(rnsd_announces_connect_t)) {
        err("announces connect: bad payload len %zu (want %zu)",
            len, sizeof(rnsd_announces_connect_t));
        return -1;
    }
    announce_sub_t* slot = announceSubAlloc();
    if (!slot) { err("announces connect: no slots"); return -1; }
    auto* req = (const rnsd_announces_connect_t*)data;
    slot->used   = true;
    slot->handle = handle;
    std::memcpy(slot->aspect, req->aspect, sizeof(slot->aspect));
    slot->aspect[sizeof(slot->aspect) - 1] = '\0';
    /* Compile the aspect to its name hash once, here, rather than hashing per
     * announce per subscriber on the fan-out path. */
    slot->has_filter = false;
    if (slot->aspect[0]) {
        std::string a(slot->aspect);
        auto dot = a.find('.');
        std::string app = (dot == std::string::npos) ? a : a.substr(0, dot);
        std::string asp = (dot == std::string::npos) ? std::string() : a.substr(dot + 1);
        try {
            RNS::Bytes nh = RNS::Destination::name_hash(app.c_str(), asp.c_str());
            if (nh.size() == RDIR_NAME_HASH_LEN) {
                std::memcpy(slot->name_hash, nh.data(), RDIR_NAME_HASH_LEN);
                slot->has_filter = true;
            }
        } catch (const std::exception& e) {
            warn("announces connect: aspect hash threw: %s", e.what());
        }
        if (!slot->has_filter) {
            err("announces connect: unusable aspect filter '%s'", slot->aspect);
            slot->used = false;
            return -1;
        }
    }
    info("announces sub %d open: aspect=%s",
         (int)(slot - s_announce_subs),
         slot->aspect[0] ? slot->aspect : "(all)");
    return (int)(slot - s_announce_subs);
}

static void onAnnouncesDisconnect(int ref)
{
    if (ref < 0 || ref >= RNSD_MAX_ANNOUNCE_SUBS) return;
    announce_sub_t& s = s_announce_subs[ref];
    if (!s.used) return;
    info("announces sub %d close (aspect=%s)", ref,
         s.aspect[0] ? s.aspect : "(all)");
    s.used = false;
    s.handle = -1;
    s.aspect[0] = '\0';
    s.has_filter = false;
}

/* Subscribers don't send anything; if they do, drain and ignore. Port
 * is unidirectional today (toSize=0 at port open), so this should never
 * fire — kept as a defensive sink. */
static void onAnnouncesRecv(int handle, size_t /*bytesAvail*/)
{
    static uint8_t scratch[64];
    (void)itsRecv(handle, scratch, sizeof(scratch), 0);
}

/* ─────────────── path table snapshot ─────────────── */

/** Strip "Interface[name]" → "name". mR's default Interface::toString() wraps
 *  the name; the browser map wants the bare name (e.g. "tcp/0", "lora"). */
static std::string ifaceShortName(const std::string& mrToString)
{
    auto open  = mrToString.find('[');
    auto close = mrToString.rfind(']');
    if (open != std::string::npos && close != std::string::npos && close > open)
        return mrToString.substr(open + 1, close - open - 1);
    return mrToString;
}

/* Cap the number of paths we publish per tick. Each entry runs ~150 B in
 * the cJSON patch, and the storage layer caps patches at 60 KB. Also: each
 * TypedStore iterator step copies a DestinationEntry, which includes a
 * std::set<RNS::Bytes> _random_blobs whose destructor walks an RB-tree in
 * PSRAM — capping bounds that work so IDLE0 doesn't starve. */
#define RNSD_PATHS_PUBLISH_MAX 64
#define RNSD_PATHS_YIELD_EVERY 8

#if 0  /* route publishing to our storage disabled */
static void publishPathTable(void)
{
    cJSON* arr = cJSON_CreateArray();
    int n = 0;
    try {
        auto& paths = RNS::Transport::get_new_path_table();
        for (auto kv : paths) {
            if (n >= RNSD_PATHS_PUBLISH_MAX) break;
            RNS::Persistence::DestinationEntry& entry = kv.value;
            cJSON* obj = cJSON_CreateObject();
            cJSON_AddStringToObject(obj, "dest", kv.key.toHex().c_str());
            cJSON_AddStringToObject(obj, "next_hop_addr", entry._received_from.toHex().c_str());
            cJSON_AddStringToObject(obj, "next_hop", entry._receiving_interface
                ? ifaceShortName(entry._receiving_interface.toString()).c_str() : "");
            cJSON_AddNumberToObject(obj, "hops", (double)entry._hops);
            cJSON_AddNumberToObject(obj, "last_announce", (double)entry._timestamp);
            cJSON_AddItemToArray(arr, obj);
            if ((++n % RNSD_PATHS_YIELD_EVERY) == 0) vTaskDelay(1);
        }
    } catch (const std::exception& e) {
        warn("publishPathTable threw: %s", e.what());
    }
    storageSetTree("rnsd.paths", arr);   /* takes ownership */
}
#endif  /* route publishing to our storage disabled */

/* ─────────────── directory store ───────────────
 *
 * µR owns the arena (three pools: guard / directory / blob, see Directory.h);
 * everything platform-shaped about it lives here — how big it is, where its
 * image lives, and who writes that image.
 *
 * Sizing is a byte budget, never slot counts. Constants tuned on an 8 MB board
 * and inherited by a 2 MB one are the defect this whole design exists to
 * prevent, so the budget is derived from free PSRAM at boot and clamped, with
 * an operator override. */

#define RNSD_DIR_IMG_DIR   "/rnsd"
#define RNSD_DIR_IMG_PATH  "/rnsd/dir.img"

/* A share of free PSRAM at bring-up, clamped. The floor keeps a small board
 * from ending up with a directory too small to hold its own mesh; the ceiling
 * keeps a big one from spending memory on slots a node will never fill (and
 * from lengthening rdirPeekRoute's linear scan for nothing). The ceiling is
 * never below what `s.rnsd.path.max` routes need, since a cap the pool cannot
 * hold is no cap: one budget unit carries four directory records. */
#define RNSD_DIR_PSRAM_SHARE   10
#define RNSD_DIR_BUDGET_MIN_KB 40
#define RNSD_DIR_BUDGET_MAX_KB 96
#define RNSD_PATH_MAX_DEF      500

static uint32_t  s_dirPersistedGen  = 0;
static TickType_t s_dirPersistDueTick = 0;
static size_t    s_dirImgCap        = 0;   /* 0 = whatever the store holds */
static bool      s_dirImgCapWarned  = false;

/* How many bytes of the image /state can carry.
 *
 * The arena budget is derived from PSRAM, and PSRAM says nothing about the
 * flash the image lands in: a board with 2 MB of PSRAM and a 256 KB state
 * partition sizes itself an arena whose full image it could never write,
 * because the atomic rewrite needs the new copy and the old one resident at
 * once.
 * So the image gets its own budget, from the partition it is stored on — an
 * eighth of it, which leaves room for the copy and for everything else that
 * lives there. rdirSnapshot treats a short buffer as a budget and keeps the
 * most valuable records, so a cap costs coverage, never a failed write. */
#define RNSD_DIR_IMG_STATE_SHARE  8

static size_t rnsdDirImageCap(void)
{
    int kb = storageGetInt("s.rnsd.dir.img_max_kb", 0);
    if (kb > 0) return (size_t)kb * 1024;
    size_t total = 0, used = 0;
    if (fsLittlefsInfo("state", &total, &used) != ESP_OK || total == 0) return 0;
    return total / RNSD_DIR_IMG_STATE_SHARE;
}

static void* rnsdDirArenaAlloc(size_t n) { return gp_alloc(n); }

/* Uptime minutes, not wall-clock: the guard pool only ever compares two of
 * these against each other, and an NTP step must not make every entry look
 * ancient at once. Wraps every ~45 days, which costs one slightly-wrong
 * eviction. */
static uint16_t rnsdDirLocalMinutes(void)
{
    return (uint16_t)((xTaskGetTickCount() / configTICK_RATE_HZ) / 60);
}

static bool rnsdDirImageLoad(void* buf, size_t* len)
{
    if (!buf || !len) return false;
    std::string path = fsStatePath(RNSD_DIR_IMG_PATH);
    struct stat st;
    if (fs_stat(path.c_str(), &st) != 0 || st.st_size <= 0) return false;
    if ((size_t)st.st_size > *len) {
        warn("dir: image %ld B exceeds the %u B arena, ignoring",
             (long)st.st_size, (unsigned)*len);
        return false;
    }
    int f = fs_open(path.c_str(), "rb");
    if (f < 0) return false;
    size_t n = fs_read(buf, 1, (size_t)st.st_size, f);
    fs_close(f);
    if (n != (size_t)st.st_size) return false;
    *len = n;
    return true;
}

/* Apply one marshalled directory write. Runs on the rnsd task only — either
 * straight from a same-task caller or from the RNSD_PORT_DIR aux handler. */
static void dirApply(const rnsd_dir_aux_t& m)
{
    if (!rdirReady()) return;
    switch (m.op) {
        case RNSD_DIR_OP_CLAIM: {
            rdir_claim_t c = {};
            c.consumer = m.consumer;
            c.klass    = m.klass;
            c.layers   = m.layers;
            c.decay_s  = m.decay_s;
            rdirClaim(m.dest, &c);
            break;
        }
        case RNSD_DIR_OP_CLAIM_TOUCH: rdirClaimTouch(m.dest, m.consumer); break;
        case RNSD_DIR_OP_CLAIM_DROP:  rdirClaimDrop(m.dest, m.consumer);  break;
        case RNSD_DIR_OP_SEED_PUBKEY: rdirSeedPubkey(m.dest, m.pubkey);   break;
        default: warn("dir: unknown aux op 0x%02x", m.op); break;
    }
}

static void dirAuxRecv(TaskHandle_t /*sender*/, const void* data, size_t len)
{
    if (len != sizeof(rnsd_dir_aux_t)) { warn("dir: aux frame %u B, ignoring", (unsigned)len); return; }
    rnsd_dir_aux_t m;
    std::memcpy(&m, data, sizeof(m));
    dirApply(m);
}

/* ---- storage provider: `rnsd.dir.<hex32>.<field>` ----
 *
 * A read-only, paged view of the directory for the CLI and the browser. It is
 * a provider rather than ordinary storage keys because a directory pages on
 * demand; it does not mirror. Registered under a prefix excluded from the
 * browser dump for the same reason. */

static bool dirKeyParse(const char* key, uint8_t dest[RNSD_DEST_HASH_LEN], const char** field)
{
    /* key arrives with the registered prefix already stripped: "<hex32>.<field>" */
    if (!key) return false;
    size_t i = 0;
    for (; i < RNSD_DEST_HASH_LEN * 2; i++) {
        char c = key[i];
        int v;
        if      (c >= '0' && c <= '9') v = c - '0';
        else if (c >= 'a' && c <= 'f') v = c - 'a' + 10;
        else if (c >= 'A' && c <= 'F') v = c - 'A' + 10;
        else return false;
        if (i & 1) dest[i / 2] = (uint8_t)((dest[i / 2] << 4) | v);
        else       dest[i / 2] = (uint8_t)v;
    }
    if (key[i] != '.') return false;
    *field = key + i + 1;
    return true;
}

static void dirHex(const uint8_t* p, size_t n, char* out, size_t outLen)
{
    static const char* H = "0123456789abcdef";
    size_t w = 0;
    for (size_t i = 0; i < n && w + 2 < outLen; i++) {
        out[w++] = H[p[i] >> 4];
        out[w++] = H[p[i] & 0x0f];
    }
    out[w < outLen ? w : outLen - 1] = '\0';
}

static bool dirProviderGet(const char* key, char* out, size_t outLen)
{
    uint8_t dest[RNSD_DEST_HASH_LEN];
    const char* field = nullptr;
    if (!dirKeyParse(key, dest, &field)) return false;
    rdir_entry_t e;
    if (!rdirPeekEntry(dest, &e)) return false;

    if (!strcmp(field, "pubkey")) {
        if (!e.has_pubkey) return false;
        dirHex(e.pubkey, sizeof(e.pubkey), out, outLen);
    } else if (!strcmp(field, "name_hash")) {
        dirHex(e.name_hash, sizeof(e.name_hash), out, outLen);
    } else if (!strcmp(field, "hops")) {
        snprintf(out, outLen, "%u", (unsigned)e.hops);
    } else if (!strcmp(field, "last_heard")) {
        snprintf(out, outLen, "%u", (unsigned)e.last_heard);
    } else if (!strcmp(field, "claims")) {
        snprintf(out, outLen, "%u", (unsigned)e.claims);
    } else if (!strcmp(field, "route")) {
        if (!e.has_route) return false;
        char via[RNSD_DEST_HASH_LEN * 2 + 1];
        dirHex(e.route.received_from, RNSD_DEST_HASH_LEN, via, sizeof(via));
        RNS::Interface iface = RNS::Transport::find_interface_from_hash_prefix(e.route.iface_hash);
        snprintf(out, outLen, "%s %s %u", via,
                 iface ? ifaceShortName(iface.toString()).c_str() : "?",
                 (unsigned)e.route.hops);
    } else {
        return false;
    }
    return true;
}

static bool dirProviderExists(const char* key)
{
    char tmp[160];
    return dirProviderGet(key, tmp, sizeof(tmp));
}

/* Walk the whole directory under a hash prefix. Emitting every field of every
 * record would be the mirror this design exists to avoid, so the walk yields
 * one summary line per record. */
struct dir_walk_t { const char* prefix; void (*cb)(const char*, const char*); };

static void dirProviderForEach(const char* prefix, void (*cb)(const char*, const char*))
{
    if (!cb) return;
    dir_walk_t w{ prefix ? prefix : "", cb };
    rdirForEach([](const rdir_entry_t* e, void* p) {
        dir_walk_t* w = (dir_walk_t*)p;
        char hex[RNSD_DEST_HASH_LEN * 2 + 1];
        dirHex(e->dest, RNSD_DEST_HASH_LEN, hex, sizeof(hex));
        if (*w->prefix && strncmp(hex, w->prefix, strlen(w->prefix)) != 0) return;
        char key[64];
        snprintf(key, sizeof(key), "%s.summary", hex);
        char val[96];
        char nh[RDIR_NAME_HASH_LEN * 2 + 1];
        dirHex(e->name_hash, RDIR_NAME_HASH_LEN, nh, sizeof(nh));
        snprintf(val, sizeof(val), "%s %u %u %u%s%s", nh,
                 (unsigned)e->route.hops, (unsigned)e->last_heard, (unsigned)e->claims,
                 e->has_route  ? " route"  : "",
                 e->has_pubkey ? " pubkey" : "");
        w->cb(key, val);
    }, &w);
}

static void rnsdDirUp(void)
{
    int blob_slot = storageGetInt("s.rnsd.dir.blob_slot", RDIR_BLOB_SLOT_DEF);
    rdirSetBlobSlotSize((size_t)blob_slot);

    size_t budget;
    int kb = storageGetInt("s.rnsd.dir.budget_kb", 0);
    if (kb > 0) {
        budget = (size_t)kb * 1024;
    } else {
        size_t freeps = heap_caps_get_free_size(MALLOC_CAP_SPIRAM);
        int    routes = storageGetInt("s.rnsd.path.max", RNSD_PATH_MAX_DEF);
        size_t ceiling = (size_t)RNSD_DIR_BUDGET_MAX_KB * 1024;
        size_t routeUnits = (size_t)((routes + RDIR_UNIT_DIRS - 1) / RDIR_UNIT_DIRS);
        /* Blob slots are what answer path requests: one per directory slot
         * where PSRAM holds the whole route count that way, else the 8:4:2
         * split, so the directory itself never shrinks for them. */
        rdirSetBlobUnits(RDIR_UNIT_DIRS);
        if (freeps / RNSD_DIR_PSRAM_SHARE < routeUnits * rdirBudgetUnit())
            rdirSetBlobUnits(RDIR_UNIT_BLOBS);
        size_t forRoutes = routeUnits * rdirBudgetUnit();
        if (forRoutes > ceiling) ceiling = forRoutes;
        budget = freeps / RNSD_DIR_PSRAM_SHARE;
        if (budget < RNSD_DIR_BUDGET_MIN_KB * 1024) budget = RNSD_DIR_BUDGET_MIN_KB * 1024;
        if (budget > ceiling) budget = ceiling;
    }

    rdir_platform_t plat = {};
    plat.arena_alloc   = rnsdDirArenaAlloc;
    plat.image_load    = rnsdDirImageLoad;
    plat.local_minutes = rnsdDirLocalMinutes;

    if (!rdirInit(&plat, budget)) {
        err("dir: store unavailable — no routing or identity cache this boot");
        return;
    }

    /* ROUTES DO NOT SURVIVE A BOOT; KEYS DO.
     *
     * A public key is a fact about a destination and is true whenever we next
     * need it. A route is a statement about the network at one moment — "to
     * reach X, send via Y over Z" — and it holds only while Y is still there
     * and Z is still up. Nothing in a restored image can vouch for either, so
     * trusting persisted routes means booting with an assertion about a
     * topology from before the device was switched off: lines on the graph to
     * neighbours that have gone, over interfaces that are now disabled, and
     * traffic sent at a next hop that is not listening.
     *
     * Dropping them costs one path request, or the next announce, per
     * destination actually used — while keeping every key, which is the
     * expensive half to relearn. A transport node serving path requests for
     * others is the one case with a real appetite for restored routes, so it
     * is a setting rather than a rule; the default is fresh. */
    if (storageGetInt("s.rnsd.dir.persist_routes", 0) == 0) {
        size_t cleared = rdirClearAllRoutes();
        if (cleared) info("dir: dropped %u restored route%s — keys kept, paths "
                          "relearn on demand", (unsigned)cleared,
                          cleared == 1 ? "" : "s");
    }
    s_dirPersistedGen = rdirGeneration();
    s_dirImgCap = rnsdDirImageCap();
    storageSet("rnsd.dir.slots",  (int)rdirSlots());
    storageSet("rnsd.dir.bytes",  (int)rdirArenaBytes());
    storageSet("rnsd.dir.img_cap", (int)s_dirImgCap);

    /* Directory writes arrive here from app tasks; the applying handler runs on
     * this one. */
    itsOnAux(RNSD_PORT_DIR, dirAuxRecv);

    static const storage_provider_t dir_provider = {
        dirProviderGet, dirProviderExists, dirProviderForEach,
    };
    storageRegisterProvider("rnsd.dir.", &dir_provider);
}

/* Debounced image write. rdirSnapshot copies the live set on THIS task, where
 * it is consistent by construction and needs no lock; the blocking write
 * happens on spangap-core's persist worker. A filesystem write must never run
 * on the rnsd task — it stalls for as long as the flash program windows take,
 * which is exactly how RNSD_PORT_IFACE recv starts dropping.
 *
 * The interval is minutes, not the 60 s storage class: the directory changes
 * on every retained announce, so a busy gateway would otherwise rewrite the
 * image every minute forever. Contents are a cache — a crash costs at most
 * one interval. Guard-pool churn deliberately does not count as a change (see
 * rdirGeneration). */
static void rnsdDirPersistTick(TickType_t now)
{
    if (!rdirReady()) return;
    int period_s = storageGetInt("s.rnsd.dir.persist_s", 900);
    if (period_s <= 0) return;

    if (s_dirPersistDueTick == 0) {
        s_dirPersistDueTick = now + pdMS_TO_TICKS(period_s * 1000);
        return;
    }
    if ((int32_t)(now - s_dirPersistDueTick) < 0) return;
    s_dirPersistDueTick = now + pdMS_TO_TICKS(period_s * 1000);

    uint32_t gen = rdirGeneration();
    if (gen == s_dirPersistedGen) return;

    size_t need = rdirImageBytes();
    if (s_dirImgCap && need > s_dirImgCap) {
        if (!s_dirImgCapWarned) {
            s_dirImgCapWarned = true;
            info("dir: image capped at %u B for /state — persisting the most "
                 "valuable records of %u B, the rest re-learn by path request",
                 (unsigned)s_dirImgCap, (unsigned)need);
        }
        need = s_dirImgCap;
    }
    void* buf = gp_alloc(need);
    if (!buf) { warn("dir: no memory for a %u B snapshot, skipping", (unsigned)need); return; }
    size_t n = rdirSnapshot(buf, need);
    if (n == 0) { free(buf); return; }

    fs_mkdirp(fsStatePath(RNSD_DIR_IMG_DIR).c_str());
    /* Ownership of buf transfers to the persist worker. */
    if (storagePersistBlob(fsStatePath(RNSD_DIR_IMG_PATH).c_str(), buf, n))
        s_dirPersistedGen = gen;
    else
        free(buf);
}

/* ─────────────── stats publishing ─────────────── */

static void publishStats(void)
{
    /* Skip on a headless, WiFi-down node — nothing reads these keys there. A UI
     * (web over WiFi, or an LCD build) re-populates them when it appears. */
    if (!uiTelemetryWanted()) return;
    storageBegin();
    storageSet("rnsd.stats.packets_in",  (int)(s_stats.packets_in  & 0x7fffffff));
    storageSet("rnsd.stats.packets_out", (int)(s_stats.packets_out & 0x7fffffff));
    storageSet("rnsd.stats.bytes_in",    (int)(s_stats.bytes_in    & 0x7fffffff));
    storageSet("rnsd.stats.bytes_out",   (int)(s_stats.bytes_out   & 0x7fffffff));
    storageSet("rnsd.stats.busy_yields", (int)(s_stats.busy_yields & 0x7fffffff));
    storageSet("rnsd.stats.link.repairs_sent",
               (int)(RNS::Transport::link_repairs_sent() & 0x7fffffff));
    storageSet("rnsd.stats.link.repairs_helped",
               (int)(RNS::Transport::link_repairs_helped() & 0x7fffffff));
    storageSet("rnsd.stats.announce.rate_blocked",
               (int)(RNS::Transport::announce_rate_blocks() & 0x7fffffff));
    storageSet("rnsd.stats.announce.queue_drops",
               (int)(RNS::Transport::announce_queue_drops() & 0x7fffffff));
    rnsd_stamp_stats_t st;
    rnsdStampStats(&st);
    storageSet("rnsd.stats.stamps.made",     (int)(st.made & 0x7fffffff));
    storageSet("rnsd.stats.stamps.failed",   (int)(st.failed & 0x7fffffff));
    storageSet("rnsd.stats.stamps.rejected", (int)(RNS::Transport::stamp_rejects() & 0x7fffffff));
    int activeIfaces = 0;
    for (int j = 0; j < RNSD_MAX_IFACES; j++) {
        auto& i = s_ifaces[j];
        if (!i.used) continue;
        activeIfaces++;
        char key[80];
        snprintf(key, sizeof(key), "rnsd.ifaces.%s.rx_packets", i.info.name);
        storageSet(key, (int)(i.rx_packets & 0x7fffffff));
        snprintf(key, sizeof(key), "rnsd.ifaces.%s.tx_packets", i.info.name);
        storageSet(key, (int)(i.tx_packets & 0x7fffffff));
        snprintf(key, sizeof(key), "rnsd.ifaces.%s.rx_bytes", i.info.name);
        storageSet(key, (int)(i.rx_bytes & 0x7fffffff));
        snprintf(key, sizeof(key), "rnsd.ifaces.%s.tx_bytes", i.info.name);
        storageSet(key, (int)(i.tx_bytes & 0x7fffffff));
    }
    storageSet("rnsd.stats.ifaces_up", activeIfaces);
    if (rdirReady()) {
        rdir_stats_t d;
        rdirGetStats(&d);
        storageSet("rnsd.stats.dir.entries",     (int)rdirCount());
        storageSet("rnsd.stats.dir.blobs",       (int)rdirBlobCount());
        storageSet("rnsd.stats.dir.guards",      (int)rdirGuardCount());
        storageSet("rnsd.stats.dir.guard_drops", (int)((d.guard_drop_fp + d.guard_drop_emitted) & 0x7fffffff));
        storageSet("rnsd.stats.dir.evictions",   (int)((d.evict_guard + d.evict_blob + [&]{
            uint32_t t = 0; for (auto v : d.evict_dir) t += v; return t; }()) & 0x7fffffff));
        storageSet("rnsd.stats.dir.recall_miss", (int)(d.recall_miss & 0x7fffffff));
        storageSet("rnsd.stats.dir.seq_retries", (int)(d.seq_retries & 0x7fffffff));
    }
    storageEnd();
}

/* ─────────────── CLI ─────────────── */

/* Defined in the consumer-API block below, where s_link_conns lives. */
static int rnsdLinkConnsUsed();

/* One `rnsd memory` breakdown row, aligned, with bytes + % of task PSRAM.
 * count<0 → no count/cap column (ITS / misc / TOTAL rows). For tables,
 * `bytes` is count*perEntry where perEntry is a rough total cost per entry —
 * the std::map/std::set tree node PLUS the Bytes payload blocks it owns
 * (Bytes = shared_ptr<vector>), Xtensa 32-bit, incl. ~12 B heap headers.
 * Estimates: payload size varies, so treat table totals as relative (which
 * table dominates), not exact — the task PSRAM line is authoritative. `approx`
 * prints the "~" estimate marker (tables, misc); ITS/TOTAL are exact. Returns
 * bytes so the caller can sum. */
static unsigned long long memBar(const char* name, int count, unsigned cap,
                                 unsigned long long bytes, unsigned long long total,
                                 bool approx)
{
    unsigned pm = total ? (unsigned)(bytes * 1000ULL / total) : 0;
    char mid[32];
    if (count < 0)   mid[0] = '\0';
    else if (cap)    snprintf(mid, sizeof(mid), "%d / %u", count, cap);
    else             snprintf(mid, sizeof(mid), "%d", count);
    cliPrintf("%-14s %-11s %c%7llu B  %2u.%u%%\n",
              name, mid, approx ? '~' : ' ', bytes, pm / 10, pm % 10);
    return bytes;
}

/* `rnsd memory` — breaks down where rnsd's heap goes, as far as the
 * instrumentation allows: (1) the task's attributed heap from ESP-IDF's
 * per-task tracking, (2) µR's container-allocator live total (the std::map
 * nodes behind the tables), (3) per-table entry counts vs caps, (4) rnsd's
 * own fixed-slot arrays, and (5) system free for context. */
static void cliRnsdMemory(void)
{
    unsigned psramTot = 0, dramTot = 0, pblk = 0, dblk = 0;
#ifdef CONFIG_HEAP_TASK_TRACKING
    {
        constexpr size_t MAX_HT = 40;
        PSRAM_BSS static heap_task_totals_t htotals[MAX_HT];
        memset(htotals, 0, sizeof(htotals));
        size_t ntot = 0;
        heap_task_info_params_t p = {};
        p.caps[0] = MALLOC_CAP_INTERNAL; p.mask[0] = MALLOC_CAP_INTERNAL;
        p.caps[1] = MALLOC_CAP_SPIRAM;   p.mask[1] = MALLOC_CAP_SPIRAM;
        p.totals = htotals; p.num_totals = &ntot; p.max_totals = MAX_HT;
        heap_caps_get_per_task_info(&p);
        for (size_t i = 0; i < ntot; i++) {
            if (htotals[i].task == s_task) {
                dramTot  = (unsigned)htotals[i].size[0]; dblk = (unsigned)htotals[i].count[0];
                psramTot = (unsigned)htotals[i].size[1]; pblk = (unsigned)htotals[i].count[1];
                break;
            }
        }
    }
#endif
    cliPrintf("task heap (attributed to rnsd):\n");
    cliPrintf("DRAM   %8u B  %5u blocks\n", dramTot, dblk);
    cliPrintf("PSRAM  %8u B  %5u blocks\n", psramTot, pblk);

    /* ---- PSRAM breakdown: one row per consumer, % of the task total, summing
     * to ~100%. ITS buffers are exact (with s.rnsd.its_no_pool on); table
     * rows are count*est(node+payload); `misc` is the remainder — engine object
     * graph (Reticulum/Transport/Identity/Interface/Destination), the identity
     * keypair, and transient in-flight Bytes. */
    its_mem_t its = itsTaskMem(s_task);
    bool itsExact = storageGetInt("s.rnsd.its_no_pool", 0) != 0;
    cliPrintf("PSRAM breakdown (%% of %u B task total):  [ITS %s]\n",
              psramTot, itsExact ? "exact (no_pool)" : "approx — set s.rnsd.its_no_pool=1");
    memBar("ITS stream buf", -1, 0, its.streamBytes,  psramTot, false);
    memBar("ITS inbox",      -1, 0, its.inboxBytes,   psramTot, false);
    memBar("ITS in-flight",  -1, 0, its.payloadBytes, psramTot, false);

    /* Per-entry byte costs, calibrated for the real allocation shape: tree
     * node + each Bytes field as a separate shared_ptr<vector> (control block +
     * vector + data buffer), rounded to heap alignment, plus per-block heap/
     * task-tracking overhead. Still estimates (payload length varies), but
     * tuned so the rows account for most of the table footprint and `misc`
     * drains to ~the engine object graph + transient in-flight Bytes. */
    unsigned pa_n = (unsigned)RNS::Transport::path_table_size();
    unsigned an_n = (unsigned)RNS::Transport::announce_table_size();
    unsigned he_n = (unsigned)RNS::Transport::held_announces_size();
    unsigned hl_n = (unsigned)RNS::Transport::hashlist_size();
    unsigned pr_n = (unsigned)RNS::Transport::pr_tags_count();
    unsigned rv_n = (unsigned)RNS::Transport::reverse_table_size();
    unsigned lk_n = (unsigned)RNS::Transport::link_table_size();
    unsigned tu_n = (unsigned)RNS::Transport::tunnels_count();
    unsigned pq_n = (unsigned)RNS::Transport::path_requests_count();
    unsigned de_n = (unsigned)RNS::Transport::destinations_count();
    unsigned if_n = (unsigned)RNS::Transport::interfaces_count();

    unsigned long long tot = 0;
    /* The directory arena is one allocation whose size is known exactly, so
     * these three rows are the only non-estimates among the tables. They are
     * shown per pool for occupancy, and the arena row carries the bytes — the
     * pools do not each own a block. */
    if (rdirReady()) {
        tot += memBar("dir entries", (int)rdirCount(),      (unsigned)rdirSlots(),
                      (unsigned long long)rdirSlots() * RDIR_DIR_SLOT_SZ, psramTot, false);
        tot += memBar("dir guards",  (int)rdirGuardCount(), (unsigned)rdirGuardSlots(),
                      (unsigned long long)rdirGuardSlots() * RDIR_GUARD_SLOT_SZ, psramTot, false);
        tot += memBar("dir blobs",   (int)rdirBlobCount(),  (unsigned)rdirBlobSlots(),
                      (unsigned long long)rdirBlobSlots() * rdirBlobSlotSize(), psramTot, false);
    }
    (void)pa_n;
    /* One fixed ring, so this row is exact: `used` counts queued plus held. */
    tot += memBar("announce queue", (int)(an_n + he_n), (unsigned)RNS::Transport::announce_table_slots(),
                  (unsigned long long)RNS::Transport::announce_queue_bytes(), psramTot, false);
    tot += memBar("hashlist",       (int)hl_n, (unsigned)RNS::Transport::hashlist_maxsize(),
                  (unsigned long long)hl_n * 120, psramTot, true);
    tot += memBar("pr tags",        (int)pr_n, (unsigned)RNS::Transport::max_pr_tags(),
                  (unsigned long long)pr_n * 120, psramTot, true);
    tot += memBar("reverse table",  (int)rv_n, 0, (unsigned long long)rv_n * 110, psramTot, true);
    tot += memBar("link table",     (int)lk_n, 0, (unsigned long long)lk_n * 280, psramTot, true);
    tot += memBar("tunnels",        (int)tu_n, 0, (unsigned long long)tu_n * 220, psramTot, true);
    tot += memBar("path requests",  (int)pq_n, 0, (unsigned long long)pq_n * 120, psramTot, true);
    tot += memBar("destinations",   (int)de_n, 0, (unsigned long long)de_n * 300, psramTot, true);
    tot += memBar("interfaces",     (int)if_n, 0, (unsigned long long)if_n * 220, psramTot, true);

    unsigned long long base = (unsigned long long)its.streamBytes + its.inboxBytes + tot;
    unsigned long long misc = psramTot > base ? psramTot - base : 0;
    memBar("misc",  -1, 0, misc,     psramTot, true);
    memBar("TOTAL", -1, 0, psramTot, psramTot, false);
    cliPrintf("(links: pending %u active %u)\n",
              (unsigned)RNS::Transport::pending_links_count(),
              (unsigned)RNS::Transport::active_links_count());

    {
        int ifc = 0, mbc = 0, lkc = rnsdLinkConnsUsed();
        for (int j = 0; j < RNSD_MAX_IFACES; j++)        if (s_ifaces[j].used)        ifc++;
        for (int j = 0; j < RNSD_MAX_OUR_DESTS; j++) if (s_our_dests[j].used) mbc++;
        cliPrintf("rnsd slots (used / max):  ifaces %d/%d  our-dest %d/%d  link %d/%d\n",
                  ifc, RNSD_MAX_IFACES, mbc, RNSD_MAX_OUR_DESTS, lkc, RNSD_MAX_LINK_CONNS);
    }

    if (rdirReady()) {
        rdir_stats_t d;
        rdirGetStats(&d);
        uint32_t ev = d.evict_guard + d.evict_blob;
        for (auto v : d.evict_dir) ev += v;
        cliPrintf("dir: image %u B, guard drops %u (blob %u / emitted %u / bypass %u / resets %u),\n"
                  "     evictions %u, recall misses %u, seq retries %u\n",
                  (unsigned)rdirImageBytes(),
                  (unsigned)(d.guard_drop_fp + d.guard_drop_emitted),
                  (unsigned)d.guard_drop_fp, (unsigned)d.guard_drop_emitted,
                  (unsigned)d.guard_bypass, (unsigned)d.guard_resets,
                  (unsigned)ev, (unsigned)d.recall_miss, (unsigned)d.seq_retries);
        cliPrintf("     evicted by category: unclaimed %u, lapsed %u, ephemeral %u, edge %u,\n"
                  "     persist %u, in use %u; guards %u, blobs %u\n",
                  (unsigned)d.evict_dir[RDIR_CAT_UNCLAIMED], (unsigned)d.evict_dir[RDIR_CAT_EPH_LAPSED],
                  (unsigned)d.evict_dir[RDIR_CAT_EPH_LIVE], (unsigned)d.evict_dir[RDIR_CAT_EDGE],
                  (unsigned)d.evict_dir[RDIR_CAT_PERSIST], (unsigned)d.evict_dir[RDIR_CAT_IN_USE],
                  (unsigned)d.evict_guard, (unsigned)d.evict_blob);
    }
    cliPrintf("announces: %u queued, %u held\n", an_n, he_n);
    cliPrintf("stats: pkts in %u out %u, dests added %u\n",
              (unsigned)RNS::Transport::packets_received(),
              (unsigned)RNS::Transport::packets_sent(),
              (unsigned)RNS::Transport::destinations_added());
    cliPrintf("system free:  PSRAM %u B  DRAM %u B\n",
              (unsigned)heap_caps_get_free_size(MALLOC_CAP_SPIRAM),
              (unsigned)heap_caps_get_free_size(MALLOC_CAP_INTERNAL));
}

static void clinkEnsureTask();   /* defined with clinkTaskMain below */

static void cliRnsd(const char* args)
{
    if (args && strcmp(args, "help") == 0) {
        cliPrintf("%-*s identity & control (rnstatus for traffic)\n", CLI_HELP_COL, "rnsd [...]");
        return;
    }
    if (args && cliWantsHelp(args)) {
        cliPrintf("usage: rnsd [<verb> ...]\n");
        cliPrintf("  (no args)                       identity, transport, pending/active links\n");
        cliPrintf("  identity                        identity hash + public key\n");
        cliPrintf("  persist [if-transport]          persist transport state (currently a no-op)\n");
        cliPrintf("  reload                          reload / create identity\n");
        cliPrintf("  mem[ory]                        heap usage breakdown\n");
        cliPrintf("  link <dest_hash> [aspect]       outbound Link probe (aspect rnstransport.probe)\n");
        cliPrintf("  link teardown                   drop the active probe link\n");
        cliPrintf("  links                           pending/active Link table sizes\n");
        cliPrintf("  clink <dest_hash> [aspect]      consumer-API link (aspect lxmf.delivery)\n");
        cliPrintf("  clink send <text> | close       send on / close that link\n");
        cliPrintf("  clink listen <aspect> | off     host a destination accepting inbound Links\n");
        cliPrintf("  creq <dest_hash> <path> [aspect]\n");
        cliPrintf("                                  request/response smoke (aspect nomadnetwork.node)\n");
        cliPrintf("  link/clink/creq are queued to the rnsd task; results land in the log.\n");
        cliPrintf("  See also: rnstatus, rnpath, rnprobe.\n");
        return;
    }
    if (!args || !*args) {
        if (s_identity) cliPrintf("identity: %s\n", s_identity->hexhash().c_str());
        else            cliPrintf("identity: not loaded\n");
        cliPrintf("transport: %s\n", storageGetInt("s.rnsd.transport_enabled", 0) ? "enabled" : "disabled");
        cliPrintf("pending_links: %zu\n", RNS::Transport::pending_links_count());
        cliPrintf("active_links:  %zu\n", RNS::Transport::active_links_count());
        return;
    }
    if (strcmp(args, "identity") == 0) {
        if (!s_identity) { cliPrintf("identity: not loaded\n"); return; }
        cliPrintf("hash:    %s\n", s_identity->hexhash().c_str());
        cliPrintf("pubkey:  %s\n", s_identity->get_public_key().toHex().c_str());
        return;
    }
    if (strncmp(args, "persist", 7) == 0) {
        bool ifTransport = strstr(args, "if-transport") != nullptr;
        bool transportEnabled = storageGetInt("s.rnsd.transport_enabled", 0) != 0;
        if (ifTransport && !transportEnabled) return;        /* silent no-op */
        /* TODO: write paths/hashlist/tunnels when Transport is wired. */
        return;
    }
    if (strcmp(args, "reload") == 0) {
        loadOrCreateIdentity();
        adoptTransportIdentity();
        return;
    }
    if (strcmp(args, "memory") == 0 || strcmp(args, "mem") == 0) {
        cliRnsdMemory();
        return;
    }
    if (strncmp(args, "link", 4) == 0 && (args[4] == 0 || args[4] == ' ')) {
        const char* rest = args + 4;
        while (*rest == ' ') rest++;
        if (!*rest) {
            cliPrintf("usage: rnsd link <dest_hash> [aspect]\n");
            cliPrintf("rnsd link teardown\n");
            cliPrintf("default aspect: rnstransport.probe\n");
            return;
        }
        /* Hand off to the rnsd task via storage subscriber. CLI prints
         * the queue ack; subsequent state transitions land in the log. */
        storageSet("rnsd.cmd.link.open", rest);
        cliPrintf("rnsd link: queued (%s) — watch log for state transitions\n", rest);
        return;
    }
    if (strcmp(args, "links") == 0) {
        cliPrintf("pending_links: %zu\n", RNS::Transport::pending_links_count());
        cliPrintf("active_links:  %zu\n", RNS::Transport::active_links_count());
        return;
    }
    if (strncmp(args, "clink", 5) == 0 && (args[5] == 0 || args[5] == ' ')) {
        const char* rest = args + 5;
        while (*rest == ' ') rest++;
        if (!*rest) {
            cliPrintf("usage: rnsd clink <dest_hash> [aspect]   — outbound link\n");
            cliPrintf("rnsd clink send <text>\n");
            cliPrintf("rnsd clink close\n");
            cliPrintf("rnsd clink listen <aspect>        — host dest, accept inbound Links\n");
            cliPrintf("rnsd clink listen off\n");
            cliPrintf("default aspect: lxmf.delivery; watch rnsd.links.* / log\n");
            return;
        }
        clinkEnsureTask();   /* lazily spawn the test task on first use */
        storageSet("rnsd.cmd.clink", rest);
        cliPrintf("rnsd clink: queued (%s) — watch rnsd.links.clink.* and log\n", rest);
        return;
    }
    if (strncmp(args, "creq", 4) == 0 && (args[4] == 0 || args[4] == ' ')) {
        const char* rest = args + 4;
        while (*rest == ' ') rest++;
        if (!*rest) {
            cliPrintf("usage: rnsd creq <dest_hash> <path> [aspect]  — request smoke\n");
            cliPrintf("opens a Link + link.request(path), logs the response bytes\n");
            cliPrintf("default aspect: nomadnetwork.node\n");
            cliPrintf("e.g. rnsd creq <hash> /page/index.mu\n");
            return;
        }
        clinkEnsureTask();   /* lazily spawn the test task on first use */
        storageSet("rnsd.cmd.creq", rest);
        cliPrintf("rnsd creq: queued (%s) — watch log for response\n", rest);
        return;
    }
    cliPrintf("unknown subcommand. try `rnsd -h`\n");
}

/* ─────────────── the routing table, as evidence ─────────────── */

/* rdirForEach hands out stable copies and holds no lock across the callback,
 * which is what makes this safe from any task — the same property rnpath
 * already relies on from the CLI task. The identity is derived here rather
 * than handed out as a public key: the caller wants to know WHICH NODE, and a
 * 64-byte key is not that answer. */
static void rnsdDirCollect(const rdir_entry_t* e, void* vctx)
{
    struct ctx_t { void (*cb)(const rnsd_dir_entry_t*, void*); void* ctx; int n; };
    ctx_t* c = (ctx_t*)vctx;

    rnsd_dir_entry_t p{};
    p.have_route = e->has_route;
    std::memcpy(p.dest, e->dest, RNSD_DEST_HASH_LEN);
    if (e->has_route) {
        p.hops = e->route.hops;
        std::memcpy(p.via, e->route.received_from, RNSD_DEST_HASH_LEN);
        p.timestamp = e->route.timestamp;
        p.expires   = e->route.expires;
    }
    if (e->has_pubkey)
        p.have_identity = rnsdIdentityHashFromPubkey(e->pubkey, p.identity);
    {
        const char* asp = rnsdAspectLabel(e->name_hash);
        safeStrncpy(p.aspect, asp ? asp : "", sizeof(p.aspect));
    }
    if (e->has_route) try {
        RNS::Interface i = RNS::Transport::find_interface_from_hash_prefix(e->route.iface_hash);
        if (i) safeStrncpy(p.iface, ifaceShortName(i.toString()).c_str(), sizeof(p.iface));
    } catch (const std::exception&) { p.iface[0] = '\0'; }
    c->cb(&p, c->ctx);
    c->n++;
}

int rnsdDirForEach(void (*cb)(const rnsd_dir_entry_t*, void*), void* ctx)
{
    if (!cb) return 0;
    struct ctx_t { void (*cb)(const rnsd_dir_entry_t*, void*); void* ctx; int n; } c{ cb, ctx, 0 };
    rdirForEach(rnsdDirCollect, &c);
    return c.n;
}

/* ─────────────── rnpath ─────────────── */

struct PathRow {
    std::string dest;
    std::string next_hop;
    std::string iface;
    int          hops;
    double       timestamp;
};

#define RNPATH_DEFAULT_LIMIT 32
#define RNPATH_YIELD_EVERY   16

/* ── a destination in words ──
 *
 * A path table is a list of hashes, and a hash is the one thing an operator
 * cannot read. Everything needed to say it in words is already in the
 * neighbourhood table: rnsd files a peer row per announce carrying the display
 * name the announce advertised and the aspect behind its name hash. This is
 * that join, and nothing else — where a destination has never announced within
 * earshot there is no name to give, and the hash is the honest answer.
 *
 * Both halves are optional and printed as they come: a nameless probe
 * destination resolves to just its aspect, an announce whose app_data carried
 * no name to just the aspect, and something we have only routed to stays hex. */
struct DestWords { std::string name; std::string aspect; };

static rnsd_name_resolve_t s_name_resolver = nullptr;

void rnsdSetNameResolver(rnsd_name_resolve_t cb) { s_name_resolver = cb; }

static DestWords rnpathResolve(const uint8_t dest[RDIR_DEST_LEN],
                               const std::string& dest_hex)
{
    struct Ctx { const std::string* hex; DestWords* out; } c{ &dest_hex, nullptr };
    DestWords w;
    c.out = &w;
    rnsdPeersForEach("", [](const rnsd_peer_t* p, void* vp) {
        Ctx* c = (Ctx*)vp;
        if (!c->out->name.empty() || !c->out->aspect.empty()) return;   /* first match wins */
        if (RNS::Bytes(p->dest, RNSD_DEST_HASH_LEN).toHex() != *c->hex) return;
        c->out->name   = p->name;
        c->out->aspect = p->aspect;
    }, &c);

    /* A DEVICE name outranks an announced one. The peer row's name came from
     * app_data — a person's display name, on a person's address — and a node's
     * own addresses carry none at all, so the destinations that ARE a device
     * are exactly the ones this walk cannot name. Whoever tracks devices can. */
    if (s_name_resolver) {
        rdir_entry_t e;
        uint8_t ident[RNSD_IDENT_HASH_LEN];
        char dev[RNSD_PEER_NAME_MAX];
        if (rdirPeekEntry(dest, &e) && e.has_pubkey &&
            rnsdIdentityHashFromPubkey(e.pubkey, ident) &&
            s_name_resolver(ident, dev, sizeof dev) && dev[0])
            w.name = dev;
    }
    return w;
}

/** The destination column: "tbeam lxmf.delivery" where we can say it, the hash
 *  where we cannot. */
static std::string rnpathDestLabel(const std::string& dest_hex, bool resolve)
{
    if (!resolve) return dest_hex;
    RNS::Bytes dh;
    dh.assignHex((const uint8_t*)dest_hex.c_str(), dest_hex.size());
    if (dh.size() != RDIR_DEST_LEN) return dest_hex;
    DestWords w = rnpathResolve(dh.data(), dest_hex);
    if (w.name.empty() && w.aspect.empty()) return dest_hex;
    if (w.name.empty())   return w.aspect;
    if (w.aspect.empty()) return w.name;
    return w.name + " " + w.aspect;
}

/** Consume one whitespace-delimited token starting at *i in `a`; advance *i. */
static std::string rnpathNextToken(const std::string& a, size_t* i)
{
    while (*i < a.size() && (a[*i] == ' ' || a[*i] == '\t')) (*i)++;
    size_t s = *i;
    while (*i < a.size() && a[*i] != ' ' && a[*i] != '\t') (*i)++;
    return a.substr(s, *i - s);
}

static bool isHexWord(const std::string& s)
{
    if (s.empty()) return false;
    for (char c : s) if (!isxdigit((unsigned char)c)) return false;
    return true;
}

/** A hash argument from *i: hex tokens joined while short of `want`
 *  characters, so a hash pasted in groups reads as one, and on to twice that
 *  when they make exactly a full-length hash, of which the leading `want`
 *  characters are returned. */
static std::string rnpathNextHex(const std::string& a, size_t* i, size_t want)
{
    std::string h = rnpathNextToken(a, i);
    if (!isHexWord(h)) return h;
    size_t j = *i;
    while (h.size() < want) {
        std::string t = rnpathNextToken(a, &j);
        if (!isHexWord(t)) break;
        h += t;
        *i = j;
    }
    if (h.size() >= want && h.size() < 2 * want) {
        std::string more = h;
        j = *i;
        while (more.size() < 2 * want) {
            std::string t = rnpathNextToken(a, &j);
            if (!isHexWord(t)) break;
            more += t;
        }
        if (more.size() == 2 * want) { h = more; *i = j; }
    }
    if (h.size() == 2 * want) h.resize(want);
    return h;
}

/** A 32-byte hash in hex cut to the 16-byte one it truncates to. */
static void truncFullHash(std::string& h, size_t want)
{
    if (h.size() == 2 * want && isHexWord(h)) h.resize(want);
}

/** "<hash> <rest>" split the same way, the hash possibly in groups. */
static std::string takeHexHead(const std::string& cmd, std::string& rest, size_t want)
{
    size_t i = 0;
    std::string h = rnpathNextHex(cmd, &i, want);
    while (i < cmd.size() && (cmd[i] == ' ' || cmd[i] == '\t')) i++;
    rest = cmd.substr(i);
    return h;
}

static void cliRnpath(const char* args)
{
    std::string filter_dest;
    std::string filter_iface;
    int  max_hops    = -1;
    int  limit       = RNPATH_DEFAULT_LIMIT;
    bool show_all    = false;
    bool summary     = false;
    bool drop        = false;
    bool json        = false;
    bool resolve     = false;
    bool show_help   = false;

    /* `help` listing → one line; `-h`/`--help` → detail. */
    if (args && strcmp(args, "help") == 0) {
        cliPrintf("%-*s routing paths\n", CLI_HELP_COL, "rnpath [destination]");
        return;
    }

    if (args && *args) {
        std::string a = args;
        size_t i = 0;
        while (i < a.size()) {
            std::string t = rnpathNextToken(a, &i);
            if (t.empty()) break;
            if      (t == "-h" || t == "--help")        show_help = true;
            else if (t == "-a" || t == "--all")         show_all = true;
            else if (t == "-s" || t == "--summary")     summary  = true;
            else if (t == "-d" || t == "--drop")        drop     = true;
            else if (t == "-j" || t == "--json")        json     = true;
            else if (t == "-r" || t == "--resolve")     resolve  = true;
            else if (t == "-i" || t == "--iface")       filter_iface = rnpathNextToken(a, &i);
            else if (t == "-m" || t == "--max-hops")    max_hops = atoi(rnpathNextToken(a, &i).c_str());
            else if (t == "-n" || t == "--limit")       limit    = atoi(rnpathNextToken(a, &i).c_str());
            /* Stock switch, stock argument: a transport identity hash, exactly
             * as upstream's rnpath takes it, so the muscle memory transfers. */
            else if (t == "-R" || t == "--remote")      { cliRemoteAsk(rnpathNextHex(a, &i, RNSD_IDENT_HASH_LEN * 2)); return; }
            else if (!t.empty() && t[0] != '-')         filter_dest += t;   /* a grouped paste arrives as several */
            else {
                cliPrintf("unknown option: %s\n", t.c_str());
                cliPrintf("usage: rnpath [destination] [-i iface] [-m hops] [-n N] [-R hash] [-a] [-s] [-d] [-j] [-r]\n");
                return;
            }
        }
    }
    truncFullHash(filter_dest, RNSD_DEST_HASH_LEN * 2);

    if (show_help) {
        cliPrintf("usage: rnpath [destination] [-i iface] [-m hops] [-n N] [-R hash] [-a] [-s] [-d] [-j] [-r]\n");
        cliPrintf("  destination           hash prefix to filter on (full hash for -d)\n");
        cliPrintf("  -i, --iface <iface>   only paths over this interface (exact name)\n");
        cliPrintf("  -m, --max-hops <n>    only paths of at most <n> hops\n");
        cliPrintf("  -n, --limit <N>       row limit (default %d)\n", RNPATH_DEFAULT_LIMIT);
        cliPrintf("  -a, --all             no row limit\n");
        cliPrintf("  -s, --summary         counts only, no rows\n");
        cliPrintf("  -d, --drop            drop the path to destination\n");
        cliPrintf("  -j, --json            JSON output\n");
        cliPrintf("  -r, --resolve         name and aspect instead of the hash, where known\n");
        cliPrintf("  -R, --remote <hash>   ask that transport node instead (answer goes to the log)\n");
        return;
    }

    if (drop) {
        if (filter_dest.empty()) { cliPrintf("rnpath -d: destination required\n"); return; }
        RNS::Bytes h;
        h.assignHex((const uint8_t*)filter_dest.c_str(), filter_dest.size());
        bool ok = false;
        try { ok = RNS::Transport::expire_path(h); }
        catch (const std::exception& e) { cliPrintf("expire_path threw: %s\n", e.what()); return; }
        cliPrintf("%s\n", ok ? "dropped" : "no such path");
        return;
    }

    /* Single pass over the directory pool: collect matching rows and
     * accumulate histograms. Only records carrying a route are paths — the
     * rest are destinations we know the identity of but hold no route to. */
    struct walk_t {
        std::vector<PathRow>*       rows;
        std::map<std::string, int>* by_iface;
        std::map<int, int>*         by_hops;
        const std::string*          filter_dest;
        const std::string*          filter_iface;
        int  max_hops;
        int  total;
        int  yield_n;
    };
    std::vector<PathRow> rows;
    std::map<std::string, int> by_iface;
    std::map<int, int>         by_hops;
    walk_t w{ &rows, &by_iface, &by_hops, &filter_dest, &filter_iface, max_hops, 0, 0 };
    try {
        rdirForEach([](const rdir_entry_t* e, void* ctx) {
            walk_t* w = (walk_t*)ctx;
            if (!e->has_route) return;
            w->total++;
            RNS::Interface iface = RNS::Transport::find_interface_from_hash_prefix(e->route.iface_hash);
            std::string iname = iface ? ifaceShortName(iface.toString()) : "?";
            int hops = (int)e->route.hops;
            (*w->by_iface)[iname]++;
            (*w->by_hops)[hops]++;

            std::string dh = RNS::Bytes(e->dest, RDIR_DEST_LEN).toHex();
            bool keep = (w->filter_dest->empty()  || dh.rfind(*w->filter_dest, 0) == 0)
                     && (w->filter_iface->empty() || iname == *w->filter_iface)
                     && (w->max_hops < 0          || hops <= w->max_hops);
            if (keep)
                w->rows->push_back({dh, RNS::Bytes(e->route.received_from, RDIR_DEST_LEN).toHex(),
                                    iname, hops, (double)e->route.timestamp});
            if ((++w->yield_n % RNPATH_YIELD_EVERY) == 0) vTaskDelay(1);
        }, &w);
    } catch (const std::exception& e) {
        cliPrintf("directory iteration threw: %s\n", e.what());
        return;
    }
    int total = w.total;

    if (json) {
        cJSON* root = cJSON_CreateObject();
        cJSON_AddNumberToObject(root, "total",    total);
        cJSON_AddNumberToObject(root, "matching", (int)rows.size());
        cJSON* arr = cJSON_CreateArray();
        int max_emit = show_all ? (int)rows.size() : std::min((int)rows.size(), limit);
        for (int n = 0; n < max_emit; n++) {
            cJSON* o = cJSON_CreateObject();
            cJSON_AddStringToObject(o, "dest",     rows[n].dest.c_str());
            cJSON_AddStringToObject(o, "next_hop", rows[n].next_hop.c_str());
            cJSON_AddStringToObject(o, "iface",    rows[n].iface.c_str());
            cJSON_AddNumberToObject(o, "hops",     rows[n].hops);
            cJSON_AddNumberToObject(o, "timestamp", rows[n].timestamp);
            cJSON_AddItemToArray(arr, o);
        }
        cJSON_AddItemToObject(root, "paths", arr);
        char* text = cJSON_PrintUnformatted(root);
        if (text) { cliPrintf("%s\n", text); cJSON_free(text); }
        cJSON_Delete(root);
        return;
    }

    cliPrintf("%d paths total", total);
    if ((int)rows.size() != total) cliPrintf(" (%d matching)", (int)rows.size());
    cliPrintf("\n");

    cliPrintf("by iface:");
    for (auto& kv : by_iface) cliPrintf("  %s %d", kv.first.c_str(), kv.second);
    cliPrintf("\nby hops: ");
    for (auto& kv : by_hops)  cliPrintf("  %d:%d", kv.first, kv.second);
    cliPrintf("\n");

    if (summary || rows.empty()) return;

    int to_show = show_all ? (int)rows.size() : std::min((int)rows.size(), limit);
    if (to_show < (int)rows.size())
        cliPrintf("\n(showing %d of %d, use -a or -n N for more)\n", to_show, (int)rows.size());
    /* ── size every column to what is actually in it ──
     *
     * Rendered first, measured, then printed. A fixed width is a guess about
     * content this function already holds: at 32 it leaves an empty third of a
     * line between a resolved name and the next field, and it would truncate a
     * name longer than the guess. Resolving twice — once to measure, once to
     * print — would also mean walking the peer table twice per row, so the
     * rendering is kept rather than repeated. */
    struct OutRow { std::string dest, via, iface, hops, age; };
    std::vector<OutRow> out;
    out.reserve(to_show);

    size_t w_dest  = std::strlen("destination");
    size_t w_via   = std::strlen("next hop");
    size_t w_iface = std::strlen("iface");
    size_t w_hops  = std::strlen("hops");

    double now = RNS::Utilities::OS::time();
    for (int n = 0; n < to_show; n++) {
        OutRow r;
        r.dest = rnpathDestLabel(rows[n].dest, resolve);
        /* AT ONE HOP THERE IS NO NEXT HOP. The field holds the transport id of
         * whoever forwarded the announce, and for a neighbour we heard directly
         * that is nobody — the destination IS the next hop. Printing it repeats
         * the first column, or worse prints an all-zero hash as though it named
         * something. Blank says "straight there", which is the fact. */
        if (rows[n].hops > 1) r.via = rnpathDestLabel(rows[n].next_hop, resolve);
        r.iface = rows[n].iface;
        char b[24];
        snprintf(b, sizeof(b), "%d", rows[n].hops);                              r.hops = b;
        snprintf(b, sizeof(b), "%lus", (unsigned long)(now - rows[n].timestamp)); r.age  = b;

        w_dest  = std::max(w_dest,  r.dest.size());
        w_via   = std::max(w_via,   r.via.size());
        w_iface = std::max(w_iface, r.iface.size());
        w_hops  = std::max(w_hops,  r.hops.size());
        out.push_back(std::move(r));
        if ((n % RNPATH_YIELD_EVERY) == RNPATH_YIELD_EVERY - 1) vTaskDelay(1);
    }

    /* `age` is last and needs no width of its own — nothing follows it to line
     * up against. */
    cliPrintf("\n%-*s %-*s %-*s %-*s %s\n",
              (int)w_dest,  "destination", (int)w_via,   "next hop",
              (int)w_iface, "iface",       (int)w_hops,  "hops", "age");
    for (auto& r : out)
        cliPrintf("%-*s %-*s %-*s %-*s %s\n",
                  (int)w_dest,  r.dest.c_str(),  (int)w_via,   r.via.c_str(),
                  (int)w_iface, r.iface.c_str(), (int)w_hops,  r.hops.c_str(),
                  r.age.c_str());
}

/* ─────────────── rnstatus ─────────────── */

static std::string formatBytes(uint64_t b)
{
    char buf[24];
    if      (b < 1024ULL)              snprintf(buf, sizeof(buf), "%llu B",   (unsigned long long)b);
    else if (b < 1024ULL*1024)         snprintf(buf, sizeof(buf), "%.1f KiB", (double)b / 1024.0);
    else if (b < 1024ULL*1024*1024)    snprintf(buf, sizeof(buf), "%.1f MiB", (double)b / (1024.0*1024.0));
    else                               snprintf(buf, sizeof(buf), "%.2f GiB", (double)b / (1024.0*1024.0*1024.0));
    return buf;
}

static std::string formatBitrate(uint32_t bps)
{
    char buf[24];
    if      (bps < 1000)               snprintf(buf, sizeof(buf), "%u bps",    (unsigned)bps);
    else if (bps < 1000000)            snprintf(buf, sizeof(buf), "%.1f kbps", (double)bps / 1000.0);
    else                               snprintf(buf, sizeof(buf), "%.1f Mbps", (double)bps / 1000000.0);
    return buf;
}

static int countActiveIfaces(void)
{
    int n = 0;
    for (int j = 0; j < RNSD_MAX_IFACES; j++) if (s_ifaces[j].used) n++;
    return n;
}

static bool ifaceMatchesFilter(const iface_t& i, const std::string& filter)
{
    if (filter.empty()) return true;
    return strstr(i.info.name, filter.c_str()) != nullptr;
}

static void rnstatusHeader(void)
{
    bool tx_en = storageGetInt("s.rnsd.transport_enabled", 0) != 0;
    if (s_identity) cliPrintf("Reticulum transport instance %s\n", s_identity->hexhash().c_str());
    else            cliPrintf("Reticulum (no identity)\n");
    cliPrintf("Transport    %s\n", tx_en ? "enabled" : "disabled");
    uint8_t gd = rnsdGatewayDistance();
    if (gd == 0)                 cliPrintf("Gateway      this node (distance 0)\n");
    else if (gd >= RNSD_GW_NONE) cliPrintf("Gateway      none reachable\n");
    else                         cliPrintf("Gateway      %u hop%s away\n", (unsigned)gd, gd == 1 ? "" : "s");
    cliPrintf("Interfaces   %d up\n", countActiveIfaces());
}

static void rnstatusPrintIface(const iface_t& i)
{
    cliPrintf("\n%s\n", i.info.name);
    cliPrintf("Status       up\n");
    cliPrintf("Mode         %s\n", mode_name(i.info.mode));
    cliPrintf("Announce cap %u%%\n",
              (unsigned)(i.info.announce_cap ? i.info.announce_cap
                                             : RNS_IFACE_ANNOUNCE_CAP_DEFAULT));
    if (i.info.community_radius)
        cliPrintf("Community    within %u hop%s (stored, answered for, searched for)\n",
                  (unsigned)i.info.community_radius, i.info.community_radius == 1 ? "" : "s");
    else
        cliPrintf("Community    none (endpoint/uplink: on-demand only)\n");
    cliPrintf("Point-to-point %s\n", i.info.point_to_point ? "yes (no echo back to the peer)"
                                                           : "no (shared/hidden-node)");
    cliPrintf("MTU          %u\n", (unsigned)i.info.mtu);
    cliPrintf("Bitrate      %s\n", formatBitrate(i.info.bitrate).c_str());
    cliPrintf("Traffic      %s in / %s out  (%llu pkt in / %llu out)\n",
              formatBytes(i.rx_bytes).c_str(),
              formatBytes(i.tx_bytes).c_str(),
              (unsigned long long)i.rx_packets,
              (unsigned long long)i.tx_packets);
}

static void rnstatusPrintTotals(void)
{
    cliPrintf("\nTotals\n");
    cliPrintf("Packets      %llu in / %llu out\n",
              (unsigned long long)s_stats.packets_in,
              (unsigned long long)s_stats.packets_out);
    cliPrintf("Bytes        %s in / %s out\n",
              formatBytes(s_stats.bytes_in).c_str(),
              formatBytes(s_stats.bytes_out).c_str());
    cliPrintf("Link repairs %lu sent, %lu helped\n",
              (unsigned long)RNS::Transport::link_repairs_sent(),
              (unsigned long)RNS::Transport::link_repairs_helped());
    cliPrintf("Announces    %lu relays withheld by rate, %lu dropped from full queues\n",
              (unsigned long)RNS::Transport::announce_rate_blocks(),
              (unsigned long)RNS::Transport::announce_queue_drops());
}

static void rnstatusJson(const std::string& filter)
{
    cJSON* root = cJSON_CreateObject();
    if (s_identity) cJSON_AddStringToObject(root, "identity", s_identity->hexhash().c_str());
    cJSON_AddBoolToObject(root, "transport_enabled",
                          storageGetInt("s.rnsd.transport_enabled", 0) != 0);
    {
        uint8_t gd = rnsdGatewayDistance();
        if (gd >= RNSD_GW_NONE) cJSON_AddNullToObject(root, "gateway_distance");
        else                    cJSON_AddNumberToObject(root, "gateway_distance", gd);
    }

    cJSON* arr = cJSON_CreateArray();
    for (int j = 0; j < RNSD_MAX_IFACES; j++) {
        auto& i = s_ifaces[j];
        if (!i.used) continue;
        if (!ifaceMatchesFilter(i, filter)) continue;
        cJSON* o = cJSON_CreateObject();
        cJSON_AddStringToObject(o, "name", i.info.name);
        cJSON_AddStringToObject(o, "mode", mode_name(i.info.mode));
        cJSON_AddNumberToObject(o, "announce_cap",
                                i.info.announce_cap ? i.info.announce_cap
                                                    : RNS_IFACE_ANNOUNCE_CAP_DEFAULT);
        cJSON_AddNumberToObject(o, "mtu", i.info.mtu);
        cJSON_AddNumberToObject(o, "bitrate", i.info.bitrate);
        cJSON_AddNumberToObject(o, "rx_packets", (double)i.rx_packets);
        cJSON_AddNumberToObject(o, "tx_packets", (double)i.tx_packets);
        cJSON_AddNumberToObject(o, "rx_bytes",   (double)i.rx_bytes);
        cJSON_AddNumberToObject(o, "tx_bytes",   (double)i.tx_bytes);
        cJSON_AddItemToArray(arr, o);
    }
    cJSON_AddItemToObject(root, "ifaces", arr);

    cJSON* st = cJSON_CreateObject();
    cJSON_AddNumberToObject(st, "packets_in",    (double)s_stats.packets_in);
    cJSON_AddNumberToObject(st, "packets_out",   (double)s_stats.packets_out);
    cJSON_AddNumberToObject(st, "bytes_in",      (double)s_stats.bytes_in);
    cJSON_AddNumberToObject(st, "bytes_out",     (double)s_stats.bytes_out);
    cJSON_AddNumberToObject(st, "link_repairs_sent",
                            (double)RNS::Transport::link_repairs_sent());
    cJSON_AddNumberToObject(st, "link_repairs_helped",
                            (double)RNS::Transport::link_repairs_helped());
    cJSON_AddNumberToObject(st, "announce_rate_blocked",
                            (double)RNS::Transport::announce_rate_blocks());
    cJSON_AddNumberToObject(st, "announce_queue_drops",
                            (double)RNS::Transport::announce_queue_drops());
    cJSON_AddItemToObject(root, "stats", st);

    char* text = cJSON_PrintUnformatted(root);
    if (text) { cliPrintf("%s\n", text); cJSON_free(text); }
    cJSON_Delete(root);
}

static void cliRnstatus(const char* args)
{
    std::string filter;
    bool show_totals = false;
    bool json        = false;
    bool show_help   = false;

    /* `help` listing → one line. `-h`/`--help` → detail (handled below). */
    if (args && strcmp(args, "help") == 0) {
        cliPrintf("%-*s interfaces & traffic; totals; JSON; gateway; remote\n", CLI_HELP_COL, "rnstatus [...]");
        return;
    }

    if (args && *args) {
        std::string a = args;
        size_t i = 0;
        while (i < a.size()) {
            while (i < a.size() && (a[i] == ' ' || a[i] == '\t')) i++;
            if (i >= a.size()) break;
            size_t s = i;
            while (i < a.size() && a[i] != ' ' && a[i] != '\t') i++;
            std::string t = a.substr(s, i - s);
            if      (t == "-h" || t == "--help")   show_help = true;
            else if (t == "-t" || t == "--totals") show_totals = true;
            else if (t == "-j" || t == "--json")   json = true;
            else if (t == "-g" || t == "--gateway") { rnsdGatewayPrint(); return; }
            else if (t == "-R" || t == "--remote") {
                /* Stock switch, stock argument: a transport identity hash. */
                cliRemoteAsk(rnpathNextHex(a, &i, RNSD_IDENT_HASH_LEN * 2));
                return;
            }
            else if (!t.empty() && t[0] != '-')    filter = t;
            else {
                cliPrintf("unknown option: %s\n", t.c_str());
                cliPrintf("usage: rnstatus [filter] [-t] [-j] [-g] [-R hash]\n");
                return;
            }
        }
    }

    if (show_help) {
        cliPrintf("usage: rnstatus [filter] [-t] [-j] [-g] [-R hash]\n");
        cliPrintf("  filter                only interfaces whose name contains it\n");
        cliPrintf("  -t, --totals          global traffic totals instead of per-interface\n");
        cliPrintf("  -j, --json            JSON output\n");
        cliPrintf("  -g, --gateway         gateway distance and the neighbours it comes from\n");
        cliPrintf("  -R, --remote <hash>   ask that transport node instead (answer goes to the log)\n");
        return;
    }

    if (json) { rnstatusJson(filter); return; }

    rnstatusHeader();

    if (show_totals) { rnstatusPrintTotals(); return; }

    for (int j = 0; j < RNSD_MAX_IFACES; j++) {
        auto& i = s_ifaces[j];
        if (!i.used) continue;
        if (!ifaceMatchesFilter(i, filter)) continue;
        rnstatusPrintIface(i);
    }
}

/* ─────────────── rnprobe ─────────────── */

#define RNPROBE_DEFAULT_SIZE     32
#define RNPROBE_DEFAULT_TIMEOUT  15

/* rnprobe is a client of RNSD_PORT_DEST. CLI task opens an ITS our-dest
 * connection with `identity_key=""` (rnsd uses its own identity) and the
 * target aspect, writes one OUT_PACKET (send_id=1, dest_hash || payload),
 * reads frames until a terminal OUT_RESULT lands, prints, disconnects. */
static void cliRnprobe(const char* args)
{
    std::string aspect, hash_hex;
    int  size      = RNPROBE_DEFAULT_SIZE;
    int  probes    = 1;
    int  timeout   = RNPROBE_DEFAULT_TIMEOUT;
    int  wait      = 1;
    bool show_help = false;
    int  positional = 0;

    /* `help` listing → one line; `-h`/`--help` (or missing args) → detail. */
    if (args && strcmp(args, "help") == 0) {
        cliPrintf("%-*s probe destination, measure RTT\n", CLI_HELP_COL, "rnprobe [aspect] <hash>");
        return;
    }

    if (args && *args) {
        std::string a = args;
        size_t i = 0;
        while (i < a.size()) {
            std::string t = rnpathNextToken(a, &i);
            if (t.empty()) break;
            if      (t == "-h" || t == "--help")     show_help = true;
            else if (t == "-s" || t == "--size")     size    = atoi(rnpathNextToken(a, &i).c_str());
            else if (t == "-n" || t == "--probes")   probes  = atoi(rnpathNextToken(a, &i).c_str());
            else if (t == "-t" || t == "--timeout")  timeout = atoi(rnpathNextToken(a, &i).c_str());
            else if (t == "-w" || t == "--wait")     wait    = atoi(rnpathNextToken(a, &i).c_str());
            else if (!t.empty() && t[0] != '-') {
                /* An aspect first if it is one; every hex word after joins
                 * the hash, so a grouped paste reads as one. */
                if (positional == 0 && !isHexWord(t)) aspect = t;
                else                                  hash_hex += t;
                positional++;
            } else {
                cliPrintf("unknown option: %s\n", t.c_str());
                cliPrintf("usage: rnprobe [aspect] <destination_hash> [-s N] [-n N] [-t S] [-w S]\n");
                return;
            }
        }
    }
    (void)wait;
    truncFullHash(hash_hex, RNSD_DEST_HASH_LEN * 2);

    /* No aspect given: the conventional probe endpoint (rnstransport.probe,
     * which any node with `respond_to_probes = yes` hosts with PROVE_ALL). */
    if (aspect.empty() && !hash_hex.empty()) aspect = "rnstransport.probe";

    if (show_help || aspect.empty() || hash_hex.empty()) {
        cliPrintf("usage: rnprobe [aspect] <destination_hash> [-s N] [-n N] [-t S] [-w S]\n");
        cliPrintf("  aspect                default rnstransport.probe\n");
        cliPrintf("  destination_hash      32 hex (or full 64); grouped hex words are joined\n");
        cliPrintf("  -s, --size <bytes>    payload bytes (default %d)\n", RNPROBE_DEFAULT_SIZE);
        cliPrintf("  -n, --probes <N>      probe count (only 1 is sent)\n");
        cliPrintf("  -t, --timeout <s>     timeout in seconds (default %d)\n", RNPROBE_DEFAULT_TIMEOUT);
        cliPrintf("  -w, --wait <s>        interval between probes (unused while only 1 is sent)\n");
        return;
    }
    if (probes > 1)
        cliPrintf("rnprobe: -n > 1 not yet implemented; sending one probe\n");

    /* Validate hash early so we can give a clean error before opening ITS. */
    RNS::Bytes dh;
    dh.assignHex((const uint8_t*)hash_hex.c_str(), hash_hex.size());
    if (dh.size() != RNS::Type::Reticulum::DESTINATION_LENGTH) {
        cliPrintf("rnprobe: bad hash length (need %u bytes)\n",
                  (unsigned)RNS::Type::Reticulum::DESTINATION_LENGTH);
        return;
    }

    /* No result struct: the narration IS this verb's output. */
    rnsdProbe(aspect.c_str(), dh.data(), size, timeout, nullptr);
}

/* One probe, for `rnprobe` and for anything else that wants a round trip to a
 * node it can already name (rnsd.h). It narrates to the calling task's CLI
 * client as it goes — the path request, the send, the proof — because every
 * caller so far is a console verb and a probe that prints only at the end reads
 * as a hang on a slow link. A caller with no CLI session simply prints nowhere.
 *
 * Blocks the calling task until a terminal result or the deadline. It is the
 * console's task doing the waiting, never the daemon's: the work all happens on
 * rnsd's side of an ITS connection. */
bool rnsdProbe(const char* aspect, const uint8_t dest[RNSD_DEST_HASH_LEN],
               int size, int timeout, rnsd_probe_t* out)
{
    if (out) *out = rnsd_probe_t{};
    if (!aspect || !dest) return false;

    /* identity_key=nullptr → rnsd uses its default identity. The connection is
     * outbound-only whenever this node already hosts the same aspect on that
     * identity — which is the usual case for a probe, since the aspect must be
     * the target's and any node answering probes hosts `rnstransport.probe`
     * itself (ourDestConnect). Sending needs no registration of ours. */
    int handle = rnsdDestOpen(aspect, nullptr, /*SINGLE*/ 0,
                              /*ref*/ 0, nullptr, nullptr);
    if (handle < 0) {
        cliPrintf("rnprobe: connect to rnsd failed\n");
        return false;
    }

    if (size < 0)   size = 0;
    if (size > 400) size = 400;

    /* OUT_PACKET frame: opcode | send_id(2) | dest_hash(16) | payload */
    const uint16_t send_id = 1;
    std::vector<uint8_t> frame(3 + 16 + (size_t)size, 0);
    frame[0] = RNSD_DEST_OUT_PACKET;
    frame[1] = (uint8_t)(send_id >> 8);
    frame[2] = (uint8_t)(send_id & 0xFF);
    memcpy(frame.data() + 3, dest, 16);
    /* Probe payload after dest_hash is zeros (size bytes). */

    if (itsSend(handle, frame.data(), frame.size(), pdMS_TO_TICKS(1000)) == 0) {
        cliPrintf("rnprobe: send failed\n");
        itsDisconnect(handle);
        return false;
    }

    std::string short_hash = RNS::Bytes(dest, 16).toHex().substr(0, 16);
    cliPrintf("probing %s (%d B, %ds timeout)...\n",
              short_hash.c_str(), size, timeout);

    /* Drain frames until a terminal OUT_RESULT lands or the user-visible
     * deadline expires. Aux OUT_STATUS frames are narrated inline. */
    TickType_t deadline = xTaskGetTickCount() + pdMS_TO_TICKS((timeout + 2) * 1000);
    bool done = false;
    while (!done) {
        TickType_t now = xTaskGetTickCount();
        TickType_t left = (deadline > now) ? (deadline - now) : 0;
        uint8_t buf[64];
        size_t got = itsRecv(handle, buf, sizeof(buf), left);
        if (got == 0) {
            cliPrintf("rnprobe: deadline reached, cancelling\n");
            /* OUT_CANCEL: opcode | send_id(2) */
            uint8_t c[3] = { RNSD_DEST_OUT_CANCEL,
                             (uint8_t)(send_id >> 8), (uint8_t)(send_id & 0xFF) };
            itsSend(handle, c, sizeof(c), pdMS_TO_TICKS(200));
            /* Wait a beat for the cancelled OUT_RESULT, then bail. */
            itsRecv(handle, buf, sizeof(buf), pdMS_TO_TICKS(500));
            break;
        }
        switch (buf[0]) {
            case RNSD_DEST_OUT_RESULT: {
                if (got < 9) { cliPrintf("rnprobe: short OUT_RESULT (%zu B)\n", got); done = true; break; }
                uint8_t  status = buf[3];
                uint32_t rtt_ms = ((uint32_t)buf[4] << 24) | ((uint32_t)buf[5] << 16)
                                | ((uint32_t)buf[6] <<  8) |  (uint32_t)buf[7];
                uint8_t  hops   = buf[8];
                if (out) { out->status = status; out->rtt_ms = rtt_ms; out->hops = hops; }
                switch (status) {
                    case RNSD_DEST_STATUS_SENT:
                        /* Non-terminal: a second OUT_RESULT follows when
                         * the delivery proof lands or times out. */
                        cliPrintf("sent to %s: hops=%u (awaiting proof)\n",
                                  short_hash.c_str(), (unsigned)hops);
                        break;
                    case RNSD_DEST_STATUS_DELIVERED:
                        /* What came back is the far end's cryptographic proof,
                         * and the round trip beside it is what that proof took
                         * to return. */
                        cliPrintf("proof from %s: rtt=%u ms hops=%u\n",
                                  short_hash.c_str(), (unsigned)rtt_ms, (unsigned)hops);
                        done = true;
                        break;
                    case RNSD_DEST_STATUS_PROOF_TIMEOUT:
                        cliPrintf("no delivery proof from %s\n", short_hash.c_str());
                        done = true;
                        break;
                    case RNSD_DEST_STATUS_CANCELLED:
                        cliPrintf("cancelled probe to %s\n", short_hash.c_str());
                        done = true;
                        break;
                    case RNSD_DEST_STATUS_EVICTED:
                        cliPrintf("evicted: rnsd dropped the probe (resource limit)\n");
                        done = true;
                        break;
                    case RNSD_DEST_STATUS_FAILED:
                        cliPrintf("failed: no route to %s\n", short_hash.c_str());
                        done = true;
                        break;
                    case RNSD_DEST_STATUS_TOO_LARGE:
                        cliPrintf("too large: probe exceeds single-packet MDU\n");
                        done = true;
                        break;
                    default:
                        cliPrintf("rnprobe: unknown OUT_RESULT status %u\n", (unsigned)status);
                        done = true;
                        break;
                }
                break;
            }
            case RNSD_DEST_OUT_STATUS: {
                if (got < 4) { cliPrintf("rnprobe: short OUT_STATUS (%zu B)\n", got); break; }
                uint8_t type = buf[3];
                switch (type) {
                    case RNSD_DEST_AUX_REQUESTING_PATH:
                        cliPrintf("requesting path...\n");
                        break;
                    case RNSD_DEST_AUX_EGRESS_QUEUED:
                        cliPrintf("egress queued\n");
                        break;
                    case RNSD_DEST_AUX_RETRY:
                        if (got >= 6)
                            cliPrintf("retry (attempt %u, reason %s)\n",
                                      (unsigned)buf[4], destRetryReasonName(buf[5]));
                        else
                            cliPrintf("retry\n");
                        break;
                    default:
                        cliPrintf("status %s\n", destAuxName(type));
                        break;
                }
                break;
            }
            case RNSD_DEST_IN_PACKET:
                /* Probes shouldn't be getting LXMF deliveries — ignore. */
                break;
            default:
                cliPrintf("rnprobe: unknown frame 0x%02x\n", (unsigned)buf[0]);
                break;
        }
    }

    itsDisconnect(handle);
    return done;
}

/* ─────────────── Task ─────────────── */

static TickType_t nextDeadline(void)
{
    /* Housekeeping tick, at the current adaptive cadence (see s_tickPeriodMs). */
    TickType_t now = xTaskGetTickCount();
    TickType_t due = s_lastPublishTick + pdMS_TO_TICKS(s_tickPeriodMs);
    /* A pending per-interface announce replay must not wait for a backed-off
     * cadence: a freshly linked peer hearing nothing hangs up in seconds. The
     * coalesced application announce is not urgent, but it does have to land
     * on an idle node, where nothing else would wake us for a minute. */
    if (s_dest_replay_due_tick != 0 &&
        (int32_t)(s_dest_replay_due_tick - due) < 0)
        due = s_dest_replay_due_tick;
    if (s_dest_announce_due_tick != 0 &&
        (int32_t)(s_dest_announce_due_tick - due) < 0)
        due = s_dest_announce_due_tick;
    if (s_rm_early_due_tick != 0 &&
        (int32_t)(s_rm_early_due_tick - due) < 0)
        due = s_rm_early_due_tick;
    /* Path responses past their grace, first rebroadcasts of announces heard
     * on a radio and path requests waiting to be repeated are a second or two
     * out; the housekeeping cadence may be a minute. */
    double t = RNS::Transport::next_timer();
    if (t > 0) {
        double dt = t - RNS::Utilities::OS::time();
        TickType_t at = now + (dt <= 0 ? 0 : pdMS_TO_TICKS((uint32_t)(dt * 1000.0)) + 1);
        if ((int32_t)(at - due) < 0) due = at;
    }
    if ((int32_t)(due - now) <= 0) return 0;
    return due - now;
}

/* ─────────────── public API (rnsd.h) ───────────────
 *
 * Byte-array wrappers around the mR primitives consumers (lxmf etc.)
 * need. All pure-crypto helpers execute on the caller's task —
 * underlying mbedTLS calls (used by mR) are thread-safe and the
 * Identity objects are local to each call. The recall API reads the
 * directory lock-free (single writer, seqlocked records). The async
 * path request crosses to rnsd's task via a storage sentinel
 * (`rnsd.cmd.request_path`). */

/* Load the identity at `identity_key` (128-hex private bytes in
 * storage) into a local `RNS::Identity`. Returns false on missing /
 * malformed. Used by rnsdSign / rnsdDestinationHash / rnsdIdentityHash. */
static bool loadIdentityFromStorage(const char* identity_key, RNS::Identity& out)
{
    if (!identity_key || !*identity_key) return false;
    char hex[160] = {};
    storageGetStr(identity_key, hex, sizeof(hex), "");
    if (std::strlen(hex) != 128) return false;
    RNS::Bytes prv;
    prv.assignHex((const uint8_t*)hex, 128);
    if (prv.size() != 64) return false;
    RNS::Identity id(false);
    if (!id.load_private_key(prv)) return false;
    out = id;
    return true;
}

void rnsdSha256(const uint8_t* data, size_t n, uint8_t out[RNSD_HASH_LEN])
{
    RNS::Bytes h = RNS::Identity::full_hash(RNS::Bytes(data, n));
    if (h.size() >= RNSD_HASH_LEN) std::memcpy(out, h.data(), RNSD_HASH_LEN);
    else { std::memset(out, 0, RNSD_HASH_LEN); std::memcpy(out, h.data(), h.size()); }
}

bool rnsdDestinationHash(const char* identity_key,
                         const char* app_name, const char* aspect,
                         uint8_t out[RNSD_DEST_HASH_LEN])
{
    RNS::Identity id(RNS::Type::NONE);
    if (!loadIdentityFromStorage(identity_key, id)) return false;
    try {
        RNS::Bytes dh = RNS::Destination::hash(id, app_name, aspect);
        if (dh.size() != RNSD_DEST_HASH_LEN) return false;
        std::memcpy(out, dh.data(), RNSD_DEST_HASH_LEN);
        return true;
    } catch (const std::exception& e) {
        warn("rnsdDestinationHash: %s", e.what());
        return false;
    }
}

bool rnsdSign(const char* identity_key,
              const uint8_t* data, size_t n,
              uint8_t out_sig[RNSD_SIG_LEN])
{
    RNS::Identity id(RNS::Type::NONE);
    if (!loadIdentityFromStorage(identity_key, id)) return false;
    try {
        RNS::Bytes sig = id.sign(RNS::Bytes(data, n));
        if (sig.size() != RNSD_SIG_LEN) return false;
        std::memcpy(out_sig, sig.data(), RNSD_SIG_LEN);
        return true;
    } catch (const std::exception& e) {
        warn("rnsdSign: %s", e.what());
        return false;
    }
}

bool rnsdVerify(const uint8_t pubkey[RNSD_PUBKEY_LEN],
                const uint8_t* data, size_t n,
                const uint8_t sig[RNSD_SIG_LEN])
{
    try {
        RNS::Identity id(false);
        id.load_public_key(RNS::Bytes(pubkey, RNSD_PUBKEY_LEN));
        return id.validate(RNS::Bytes(sig, RNSD_SIG_LEN),
                           RNS::Bytes(data, n));
    } catch (const std::exception& e) {
        warn("rnsdVerify: %s", e.what());
        return false;
    }
}

bool rnsdIdentityGenerate(const char* identity_key)
{
    if (rnsdIdentityExists(identity_key)) return true;
    try {
        RNS::Identity id(true);
        RNS::Bytes prv = id.get_private_key();
        if (prv.size() != RNSD_PRIVKEY_LEN) return false;
        storageSet(identity_key, prv.toHex().c_str());
        return true;
    } catch (const std::exception& e) {
        err("rnsdIdentityGenerate: %s", e.what());
        return false;
    }
}

bool rnsdIdentityExists(const char* identity_key)
{
    if (!identity_key || !*identity_key) return false;
    char hex[160] = {};
    storageGetStr(identity_key, hex, sizeof(hex), "");
    return std::strlen(hex) == 128;
}

bool rnsdIdentityHash(const char* identity_key,
                      uint8_t out[RNSD_IDENT_HASH_LEN])
{
    RNS::Identity id(RNS::Type::NONE);
    if (!loadIdentityFromStorage(identity_key, id)) return false;
    RNS::Bytes h = id.hash();
    if (h.size() != RNSD_IDENT_HASH_LEN) return false;
    std::memcpy(out, h.data(), RNSD_IDENT_HASH_LEN);
    return true;
}

bool rnsdIdentityPubkey(const char* identity_key,
                        uint8_t out[RNSD_PUBKEY_LEN])
{
    RNS::Identity id(RNS::Type::NONE);
    if (!loadIdentityFromStorage(identity_key, id)) return false;
    RNS::Bytes pub = id.get_public_key();
    if (pub.size() != RNSD_PUBKEY_LEN) return false;
    std::memcpy(out, pub.data(), RNSD_PUBKEY_LEN);
    return true;
}

bool rnsdIdentityHashFromPubkey(const uint8_t pubkey[RNSD_PUBKEY_LEN],
                                uint8_t out[RNSD_IDENT_HASH_LEN])
{
    try {
        RNS::Identity id(false);
        id.load_public_key(RNS::Bytes(pubkey, RNSD_PUBKEY_LEN));
        RNS::Bytes h = id.hash();
        if (h.size() != RNSD_IDENT_HASH_LEN) return false;
        std::memcpy(out, h.data(), RNSD_IDENT_HASH_LEN);
        return true;
    } catch (const std::exception& e) {
        warn("rnsdIdentityHashFromPubkey: %s", e.what());
        return false;
    }
}

bool rnsdDestinationHashFromPubkey(const uint8_t pubkey[RNSD_PUBKEY_LEN],
                                   const char* app_name, const char* aspect,
                                   uint8_t out[RNSD_DEST_HASH_LEN])
{
    try {
        RNS::Identity id(false);
        id.load_public_key(RNS::Bytes(pubkey, RNSD_PUBKEY_LEN));
        RNS::Bytes dh = RNS::Destination::hash(id, app_name, aspect);
        if (dh.size() != RNSD_DEST_HASH_LEN) return false;
        std::memcpy(out, dh.data(), RNSD_DEST_HASH_LEN);
        return true;
    } catch (const std::exception& e) {
        warn("rnsdDestinationHashFromPubkey: %s", e.what());
        return false;
    }
}

bool rnsdDestinationHashFromIdentityHash(const uint8_t ident_hash[RNSD_IDENT_HASH_LEN],
                                         const char* app_name, const char* aspect,
                                         uint8_t out[RNSD_DEST_HASH_LEN])
{
    if (!ident_hash || !app_name) return false;
    try {
        /* Destination::hash's own material, with the identity supplied as the
         * hash it would have taken anyway: name_hash(app, aspect) ‖ identity
         * hash, truncated. Built here rather than through Destination::hash
         * because that wants an Identity object and the whole point of this
         * entry point is not having one. */
        RNS::Bytes material = RNS::Destination::name_hash(app_name, aspect ? aspect : "");
        if (material.size() != RNSD_NAME_HASH_LEN) return false;
        material << RNS::Bytes(ident_hash, RNSD_IDENT_HASH_LEN);
        RNS::Bytes dh = RNS::Identity::truncated_hash(material);
        if (dh.size() != RNSD_DEST_HASH_LEN) return false;
        std::memcpy(out, dh.data(), RNSD_DEST_HASH_LEN);
        return true;
    } catch (const std::exception& e) {
        warn("rnsdDestinationHashFromIdentityHash: %s", e.what());
        return false;
    }
}

bool rnsdEncryptFor(const uint8_t pubkey[RNSD_PUBKEY_LEN],
                    const uint8_t dest_hash[RNSD_DEST_HASH_LEN],
                    const uint8_t* in, size_t in_len,
                    uint8_t* out, size_t* out_len)
{
    if (!in || !out || !out_len) return false;
    try {
        RNS::Identity id(false);
        id.load_public_key(RNS::Bytes(pubkey, RNSD_PUBKEY_LEN));
        RNS::Bytes ratchet;
        if (dest_hash)
            ratchet = RNS::Identity::get_ratchet(RNS::Bytes(dest_hash, RNSD_DEST_HASH_LEN));
        RNS::Bytes token = id.encrypt(RNS::Bytes(in, in_len), ratchet);
        if (!token || token.size() == 0) return false;
        if (token.size() > in_len + RNSD_ENCRYPT_OVERHEAD) return false;
        std::memcpy(out, token.data(), token.size());
        *out_len = token.size();
        return true;
    } catch (const std::exception& e) {
        warn("rnsdEncryptFor: %s", e.what());
        return false;
    }
}

bool rnsdDecryptSelf(const char* identity_key,
                     const uint8_t dest_hash[RNSD_DEST_HASH_LEN],
                     const uint8_t* in, size_t in_len,
                     uint8_t* out, size_t* out_len)
{
    if (!in || !out || !out_len) return false;
    RNS::Identity id(RNS::Type::NONE);
    if (!loadIdentityFromStorage(identity_key, id)) return false;
    try {
        /* Ratchets belong to the destination, not the identity: a payload
         * deposited on a node days ago was encrypted to whichever ratchet
         * that destination was advertising then, so every retained one is
         * tried before the identity key. */
        std::vector<RNS::Bytes> ratchets;
        if (dest_hash) ratchets = ourDestRatchets(dest_hash);
        RNS::Bytes plain = id.decrypt(RNS::Bytes(in, in_len), ratchets);
        if (!plain || plain.size() == 0) return false;
        if (plain.size() > in_len) return false;
        std::memcpy(out, plain.data(), plain.size());
        *out_len = plain.size();
        return true;
    } catch (const std::exception& e) {
        warn("rnsdDecryptSelf: %s", e.what());
        return false;
    }
}

void rnsdIdentityErase(const char* identity_key)
{
    if (!identity_key || !*identity_key) return;
    storageUnset(identity_key);
}

bool rnsdRecallPubkey(const uint8_t dest_hash[RNSD_DEST_HASH_LEN],
                      uint8_t out_pubkey[RNSD_PUBKEY_LEN])
{
    try {
        /* Identity::recall copies the record out of the directory under
         * its sequence counter, so this is safe from any task. */
        RNS::Identity id = RNS::Identity::recall(
            RNS::Bytes(dest_hash, RNSD_DEST_HASH_LEN));
        if (!id) return false;
        RNS::Bytes pk = id.get_public_key();
        if (pk.size() != RNSD_PUBKEY_LEN) return false;
        std::memcpy(out_pubkey, pk.data(), RNSD_PUBKEY_LEN);
        return true;
    } catch (const std::exception& e) {
        warn("rnsdRecallPubkey: %s", e.what());
        return false;
    }
}

/* Every directory write happens on the rnsd task — that is what lets every
 * other task read the store without a lock. Claims and seeded keys originate
 * on app tasks (lxmf/nomad/lxmproxy react to a storage write on their own task), so
 * they ride an aux frame to RNSD_PORT_DIR and are applied by dirAuxRecv below.
 * Fire-and-forget: a claim is advisory, so there is no reply to wait for. */
static void dirSendAux(const rnsd_dir_aux_t& m)
{
    if (!s_task) return;
    if (xTaskGetCurrentTaskHandle() == s_task) { dirApply(m); return; }
    itsSendAuxByTaskHandle(s_task, RNSD_PORT_DIR, &m, sizeof(m),
                           pdMS_TO_TICKS(50), ITS_WAIT_PICKUP);
}

bool rnsdSeedPubkey(const uint8_t dest_hash[RNSD_DEST_HASH_LEN],
                    const uint8_t pubkey[RNSD_PUBKEY_LEN])
{
    if (!dest_hash || !pubkey) return false;
    rnsd_dir_aux_t m = {};
    m.op = RNSD_DIR_OP_SEED_PUBKEY;
    std::memcpy(m.dest,   dest_hash, RNSD_DEST_HASH_LEN);
    std::memcpy(m.pubkey, pubkey,    RNSD_PUBKEY_LEN);
    dirSendAux(m);
    return true;
}

void rnsdClaim(const uint8_t dest_hash[RNSD_DEST_HASH_LEN],
               uint8_t consumer, uint8_t klass, uint8_t layers, uint32_t decay_s)
{
    if (!dest_hash) return;
    rnsd_dir_aux_t m = {};
    m.op       = RNSD_DIR_OP_CLAIM;
    m.consumer = consumer;
    m.klass    = klass;
    m.layers   = layers;
    m.decay_s  = decay_s;
    std::memcpy(m.dest, dest_hash, RNSD_DEST_HASH_LEN);
    dirSendAux(m);
}

void rnsdClaimTouch(const uint8_t dest_hash[RNSD_DEST_HASH_LEN], uint8_t consumer)
{
    if (!dest_hash) return;
    rnsd_dir_aux_t m = {};
    m.op       = RNSD_DIR_OP_CLAIM_TOUCH;
    m.consumer = consumer;
    std::memcpy(m.dest, dest_hash, RNSD_DEST_HASH_LEN);
    dirSendAux(m);
}

void rnsdClaimDrop(const uint8_t dest_hash[RNSD_DEST_HASH_LEN], uint8_t consumer)
{
    if (!dest_hash) return;
    rnsd_dir_aux_t m = {};
    m.op       = RNSD_DIR_OP_CLAIM_DROP;
    m.consumer = consumer;
    std::memcpy(m.dest, dest_hash, RNSD_DEST_HASH_LEN);
    dirSendAux(m);
}

bool rnsdRecallAppData(const uint8_t dest_hash[RNSD_DEST_HASH_LEN],
                       uint8_t* out, size_t* inout_len)
{
    if (!out || !inout_len) return false;
    try {
        RNS::Bytes ad = RNS::Identity::recall_app_data(
            RNS::Bytes(dest_hash, RNSD_DEST_HASH_LEN));
        if (ad.size() == 0 || ad.size() > *inout_len) return false;
        std::memcpy(out, ad.data(), ad.size());
        *inout_len = ad.size();
        return true;
    } catch (const std::exception& e) {
        warn("rnsdRecallAppData: %s", e.what());
        return false;
    }
}

void rnsdRequestPath(const uint8_t dest_hash[RNSD_DEST_HASH_LEN])
{
    /* Write a self-clearing sentinel; rnsd's task picks it up via
     * subscription and calls Transport::request_path on its own
     * task (where mR state is safe to touch). */
    char hex[RNSD_DEST_HASH_LEN * 2 + 1];
    for (size_t i = 0; i < RNSD_DEST_HASH_LEN; ++i)
        std::snprintf(hex + 2*i, 3, "%02x", dest_hash[i]);
    storageSet("rnsd.cmd.request_path", hex);
}

void rnsdDropPath(const uint8_t dest_hash[RNSD_DEST_HASH_LEN])
{
    /* Same self-clearing-sentinel discipline as rnsdRequestPath: Transport's
     * path table is owned by the rnsd task, so the removal runs there. */
    char hex[RNSD_DEST_HASH_LEN * 2 + 1];
    for (size_t i = 0; i < RNSD_DEST_HASH_LEN; ++i)
        std::snprintf(hex + 2*i, 3, "%02x", dest_hash[i]);
    storageSet("rnsd.cmd.drop_path", hex);
}

/* ──────────────── destination / link client API ──────────────── */

int rnsdDestOpen(const char* aspect,
                 const char* identity_key,
                 uint8_t     dest_type,
                 int         ref,
                 void (*on_recv)(int, size_t),
                 void (*on_disconnect)(int))
{
    if (!aspect || !*aspect) {
        warn("rnsdDestOpen: aspect required");
        return -1;
    }
    rnsd_dest_connect_t req = {};
    safeStrncpy(req.aspect, aspect, sizeof(req.aspect));
    if (identity_key && *identity_key)
        safeStrncpy(req.identity_key, identity_key, sizeof(req.identity_key));
    req.dest_type = dest_type;
    return itsConnect("rnsd", RNSD_PORT_DEST,
                      &req, sizeof(req), pdMS_TO_TICKS(2000),
                      ref, on_recv, on_disconnect);
}

int rnsdLinkOpen(const uint8_t dest_hash[RNSD_DEST_HASH_LEN],
                 const char*   aspect,
                 const char*   identity_key,
                 const char*   tag,
                 uint32_t      path_timeout_ms,
                 uint32_t      link_timeout_ms,
                 int           ref,
                 void (*on_recv)(int, size_t),
                 void (*on_disconnect)(int))
{
    if (!aspect || !*aspect) { warn("rnsdLinkOpen: aspect required"); return -1; }
    if (!tag || !*tag)       { warn("rnsdLinkOpen: tag required");    return -1; }
    rnsd_link_connect_t req = {};
    memcpy(req.dest_hash, dest_hash, RNSD_DEST_HASH_LEN);
    safeStrncpy(req.aspect, aspect, sizeof(req.aspect));
    safeStrncpy(req.tag, tag, sizeof(req.tag));
    if (identity_key && *identity_key)
        safeStrncpy(req.identity_key, identity_key, sizeof(req.identity_key));
    req.path_timeout_ms = path_timeout_ms;
    req.link_timeout_ms = link_timeout_ms;
    return itsConnect("rnsd", RNSD_PORT_LINK,
                      &req, sizeof(req), pdMS_TO_TICKS(2000),
                      ref, on_recv, on_disconnect);
}

int rnsdChannelOpen(const uint8_t dest_hash[RNSD_DEST_HASH_LEN],
                    const char*   aspect,
                    const char*   identity_key,
                    const char*   tag,
                    uint32_t      path_timeout_ms,
                    uint32_t      link_timeout_ms,
                    int           ref,
                    void (*on_recv)(int, size_t),
                    void (*on_disconnect)(int))
{
    if (!aspect || !*aspect) { warn("rnsdChannelOpen: aspect required"); return -1; }
    if (!tag || !*tag)       { warn("rnsdChannelOpen: tag required");    return -1; }
    rnsd_channel_connect_t req = {};
    memcpy(req.dest_hash, dest_hash, RNSD_DEST_HASH_LEN);
    safeStrncpy(req.aspect, aspect, sizeof(req.aspect));
    safeStrncpy(req.tag, tag, sizeof(req.tag));
    if (identity_key && *identity_key)
        safeStrncpy(req.identity_key, identity_key, sizeof(req.identity_key));
    req.path_timeout_ms = path_timeout_ms;
    req.link_timeout_ms = link_timeout_ms;
    return itsConnect("rnsd", RNSD_PORT_CHANNEL,
                      &req, sizeof(req), pdMS_TO_TICKS(2000),
                      ref, on_recv, on_disconnect);
}

/* ─────────────── the announce beat (rnsd.h) ─────────────── */

void rnsdIfaceAnnounceNow(const char* prefix)
{
    rnsd_iface_announce_t m = {};
    m.op = RNSD_IFACE_AUX_ANNOUNCE;
    if (prefix) safeStrncpy(m.prefix, prefix, sizeof(m.prefix));
    /* Short timeout, no retry, result ignored: the worst case is one skipped
     * announce on a node whose rnsd task is momentarily backed up, and the
     * next beat covers it. A caller on the storage task must not block here. */
    itsSendAux("rnsd", RNSD_PORT_IFACE, &m, sizeof(m), pdMS_TO_TICKS(50));
}

int rnsdPathBudgetS(void)
{
    int s = storageGetInt("s.rnsd.link.path_timeout_s", 30);
    int search = (int)RNS::Transport::discovery_timeout();
    return s > search ? s : search;
}

void rnsdAnnounceBeat(uint32_t* next_ms, int interval_min, const char* prefix)
{
    if (!next_ms) return;
    if (interval_min <= 0) { *next_ms = 0; return; }   /* off: re-arms when turned back on */

    /* ±10 %, so a fleet flashed and powered up together drifts apart instead of
     * colliding on the same second for ever. */
    uint32_t base = (uint32_t)interval_min * 60u * 1000u;
    uint32_t jit  = base / 10u;
    uint32_t gap  = base - jit + (jit ? (esp_random() % (2u * jit)) : 0u);

    uint32_t now = millis();
    if (*next_ms == 0) { *next_ms = now + gap; return; }   /* first call arms only */
    if ((int32_t)(now - *next_ms) < 0) return;
    *next_ms = now + gap;
    rnsdIfaceAnnounceNow(prefix);
}

bool rnsdLinkSendResource(const char* tag, void* buf, size_t len,
                          uint32_t opaque_id)
{
    if (!tag || !*tag || !buf || len == 0) {
        warn("rnsdLinkSendResource: bad args");
        if (buf) free(buf);
        return false;
    }
    rnsd_link_send_resource_t p = {};
    p.op = RNSD_LINK_AUX_SEND_RESOURCE;
    safeStrncpy(p.tag, tag, sizeof(p.tag));
    p.buf       = buf;          /* ownership transfers to rnsd */
    p.len       = (uint32_t)len;
    p.opaque_id = opaque_id;
    bool ok = itsSendAux("rnsd", RNSD_PORT_LINK, &p, sizeof(p),
                         pdMS_TO_TICKS(1000));
    if (!ok) {
        warn("rnsdLinkSendResource: aux send failed, freeing buf");
        free(buf);
    }
    return ok;
}

bool rnsdChannelSendResource(const char* tag, void* buf, size_t len,
                             uint32_t opaque_id)
{
    if (!tag || !*tag || !buf || len == 0) {
        warn("rnsdChannelSendResource: bad args");
        if (buf) free(buf);
        return false;
    }
    rnsd_link_send_resource_t p = {};
    p.op = RNSD_CHAN_AUX_SEND_RESOURCE;
    safeStrncpy(p.tag, tag, sizeof(p.tag));
    p.buf       = buf;
    p.len       = (uint32_t)len;
    p.opaque_id = opaque_id;
    bool ok = itsSendAux("rnsd", RNSD_PORT_CHANNEL, &p, sizeof(p),
                         pdMS_TO_TICKS(1000));
    if (!ok) {
        warn("rnsdChannelSendResource: aux send failed, freeing buf");
        free(buf);
    }
    return ok;
}

int rnsdLinkRequest(const char* tag, const char* path,
                    const void* data, size_t data_len,
                    uint16_t resp_port, bool data_packed)
{
    if (!tag || !*tag || !path) { warn("rnsdLinkRequest: bad args"); return -1; }
    if (!data) data_len = 0;
    size_t path_len = strlen(path);
    if (path_len > 0xffff || data_len > 0xffff) {
        warn("rnsdLinkRequest: path/data too long");
        return -1;
    }
    size_t total = sizeof(rnsd_link_request_t) + path_len + data_len;
    if (total > ITS_MAX_MSG_DATA) {
        warn("rnsdLinkRequest: inline payload too large (%zu > %d)",
             total, (int)ITS_MAX_MSG_DATA);
        return -1;
    }

    /* Monotonic correlation id. Single-byte-wraps are fine: it only has to
     * be unique among a consumer's in-flight requests (one per link in v1). */
    static uint16_t s_req_seq = 0;
    uint16_t req_id = ++s_req_seq;
    if (req_id == 0) req_id = ++s_req_seq;   /* never hand out 0 */

    uint8_t buf[ITS_MAX_MSG_DATA];
    rnsd_link_request_t hdr = {};
    hdr.op        = RNSD_LINK_AUX_REQUEST;
    safeStrncpy(hdr.tag, tag, sizeof(hdr.tag));
    hdr.req_id    = req_id;
    hdr.resp_port = resp_port;
    hdr.path_len  = (uint16_t)path_len;
    hdr.data_len  = (uint16_t)data_len;
    hdr.data_packed = data_packed ? 1 : 0;
    memcpy(buf, &hdr, sizeof(hdr));
    memcpy(buf + sizeof(hdr), path, path_len);
    if (data_len) memcpy(buf + sizeof(hdr) + path_len, data, data_len);

    if (!itsSendAux("rnsd", RNSD_PORT_LINK, buf, total, pdMS_TO_TICKS(1000))) {
        warn("rnsdLinkRequest: aux send failed");
        return -1;
    }
    return (int)req_id;
}

void rnsdResourceRelease(void* buf)
{
    if (buf) free(buf);
}

bool rnsdLinkIdentify(const char* tag, const char* identity_key)
{
    if (!tag || !*tag) { warn("rnsdLinkIdentify: bad args"); return false; }
    rnsd_link_identify_t p = {};
    p.op = RNSD_LINK_AUX_IDENTIFY;
    safeStrncpy(p.tag, tag, sizeof(p.tag));
    if (identity_key) safeStrncpy(p.identity_key, identity_key, sizeof(p.identity_key));
    return itsSendAux("rnsd", RNSD_PORT_LINK, &p, sizeof(p),
                      pdMS_TO_TICKS(1000));
}

bool rnsdLinkExpectProofs(const char* tag, bool expect)
{
    if (!tag || !*tag) { warn("rnsdLinkExpectProofs: bad args"); return false; }
    rnsd_link_proofs_t p = {};
    p.op = RNSD_LINK_AUX_PROOFS;
    safeStrncpy(p.tag, tag, sizeof(p.tag));
    p.expect = expect ? 1 : 0;
    return itsSendAux("rnsd", RNSD_PORT_LINK, &p, sizeof(p),
                      pdMS_TO_TICKS(1000));
}

bool rnsdDestListenLinks(int dest_handle, uint16_t target_port)
{
    if (dest_handle < 0 || target_port == 0) {
        warn("rnsdDestListenLinks: bad args");
        return false;
    }
    /* In-band frame on the existing RNSD_PORT_DEST handle — rnsd
     * already knows the owning task via itsRemoteTask(handle), so the
     * frame only carries the inbox port. The act of sending it on a
     * handle you own proves you own the destination. */
    uint8_t f[3] = {
        RNSD_DEST_LINK_LISTEN,
        (uint8_t)(target_port >> 8),
        (uint8_t)(target_port & 0xFF),
    };
    return itsSend(dest_handle, f, sizeof(f), pdMS_TO_TICKS(500)) == sizeof(f);
}

bool rnsdDestListenChannels(int dest_handle, uint16_t target_port)
{
    if (dest_handle < 0 || target_port == 0) {
        warn("rnsdDestListenChannels: bad args");
        return false;
    }
    uint8_t f[3] = {
        RNSD_DEST_CHANNEL_LISTEN,
        (uint8_t)(target_port >> 8),
        (uint8_t)(target_port & 0xFF),
    };
    return itsSend(dest_handle, f, sizeof(f), pdMS_TO_TICKS(500)) == sizeof(f);
}

bool rnsdDestSetAccept(int dest_handle, bool accept)
{
    if (dest_handle < 0) { warn("rnsdDestSetAccept: bad handle"); return false; }
    uint8_t f[2] = { RNSD_DEST_SET_ACCEPT, (uint8_t)(accept ? 1 : 0) };
    return itsSend(dest_handle, f, sizeof(f), pdMS_TO_TICKS(500)) == sizeof(f);
}

/* Subscription handler for rnsdRequestPath. Runs on rnsd's task. */
static void onCmdRequestPath(const char* key, const char* val)
{
    if (!val || !*val) return;   /* self-unset re-fire */
    if (std::strlen(val) != RNSD_DEST_HASH_LEN * 2) {
        warn("cmd.request_path: bad hex length");
        storageUnset(key);
        return;
    }
    try {
        RNS::Bytes dh;
        dh.assignHex((const uint8_t*)val, std::strlen(val));
        if (dh.size() == RNSD_DEST_HASH_LEN) {
            RNS::Transport::request_path(dh);
            info("cmd.request_path: %s", val);
        }
    } catch (const std::exception& e) {
        warn("cmd.request_path threw: %s", e.what());
    }
    storageUnset(key);
}

/* Subscription handler for rnsdDropPath. Runs on rnsd's task. */
static void onCmdDropPath(const char* key, const char* val)
{
    if (!val || !*val) return;   /* self-unset re-fire */
    if (std::strlen(val) != RNSD_DEST_HASH_LEN * 2) {
        warn("cmd.drop_path: bad hex length");
        storageUnset(key);
        return;
    }
    try {
        RNS::Bytes dh;
        dh.assignHex((const uint8_t*)val, std::strlen(val));
        if (dh.size() == RNSD_DEST_HASH_LEN) {
            bool removed = RNS::Transport::remove_path(dh);
            info("cmd.drop_path: %s (%s)", val, removed ? "removed" : "no entry");
        }
    } catch (const std::exception& e) {
        warn("cmd.drop_path threw: %s", e.what());
    }
    storageUnset(key);
}

/* ─────────────── one-shot Link probe ───────────────
 *
 * `rnsd link <hash> [aspect]` triggers an outbound Link establishment to
 * the named destination, with state transitions logged via info(). This
 * is the device-side counterpart to scripts/link-probe (which exercises
 * the inbound path). It deliberately skips the rnsdLinkOpen() consumer
 * API — this is just about getting establishment to work end-to-end, so
 * we hold one Link in a static slot and report.
 *
 * `rnsd link teardown` drops the active probe link (if any). Without
 * that, a stuck-in-PENDING link stays until mR's stale-time cull. */

/* Human-readable Link teardown reason (mR Type.h teardown_reason).
 * Link callbacks all run on the rnsd task, so the static fallback
 * buffer is safe. */
static const char* tdrName(unsigned reason)
{
    switch (reason) {
        case RNS::Type::Link::TEARDOWN_NONE:      return "none";
        case RNS::Type::Link::TIMEOUT:            return "timeout";
        case RNS::Type::Link::INITIATOR_CLOSED:   return "initiator closed";
        case RNS::Type::Link::DESTINATION_CLOSED: return "destination closed";
        default: {
            static char b[24];
            snprintf(b, sizeof(b), "unknown(%u)", reason);
            return b;
        }
    }
}

static RNS::Link s_probe_link{RNS::Type::NONE};
static std::string s_probe_link_pending;

static void onProbeLinkEstablished(RNS::Link& link)
{
    /* link.link_id() and friends are valid only once ACTIVE, hence the
     * full dump on this callback. RTT comes from the LRPROOF round-trip. */
    info("rnsd link: ESTABLISHED link_id=%s mtu=%u rtt=%.3fs",
         link.link_id().toHex().c_str(),
         (unsigned)link.get_mtu(),
         link.rtt());

    /* Send one test packet on establish so we exercise the
     * encrypted send path and (for an echo-style peer) get a reply on the
     * packet callback. RNS::Packet(link, payload).send() per upstream's
     * Link API — Link::send is not a member, that's the Packet ctor that
     * branches on its destination's type (Link vs SINGLE). */
    try {
        static const RNS::Bytes probe_payload =
            RNS::Bytes((const uint8_t*)"reticulous probe", 16);
        RNS::Packet pkt(link, probe_payload);
        info("rnsd link: sending test packet (16B)");
        pkt.send();
    } catch (const std::exception& e) {
        warn("rnsd link: test send threw: %s", e.what());
    }
}

static void onProbeLinkClosed(RNS::Link& link)
{
    info("rnsd link: CLOSED reason=%s",
         tdrName((unsigned)link.teardown_reason()));
    /* Single-slot design — clear unconditionally so the next `rnsd link
     * <hash>` doesn't trip the "previous probe link still exists" branch.
     * Comparing &link == &s_probe_link wouldn't work: mR copies Link
     * wrappers into its tables (shared_ptr backed), so the callback runs
     * with a different wrapper address even when the underlying state is
     * ours. */
    s_probe_link = RNS::Link{RNS::Type::NONE};
}

static void onProbeLinkPacket(const RNS::Bytes& plaintext,
                              const RNS::Packet& /*packet*/)
{
    size_t n = plaintext.size();
    size_t show = n < 32 ? n : 32;
    info("rnsd link: PKT %zuB head=%s%s",
         n,
         RNS::Bytes(plaintext.data(), show).toHex().c_str(),
         n > show ? "…" : "");
}

/* Subscription handler for `rnsd link <hash> [aspect]`. Runs on rnsd's
 * task — mR's Link constructor takes Transport state and the callbacks
 * fire on the rnsd task too, so we must build the Link here, not on CLI. */
static void onCmdLinkOpen(const char* key, const char* val)
{
    if (!val || !*val) { storageUnset(key); return; }

    std::string cmd = val;
    const std::string original = cmd;
    storageUnset(key);  /* consume — single-shot */

    /* Special verb: teardown the active probe link. */
    if (cmd == "teardown") {
        if (!s_probe_link) {
            info("rnsd link: no active probe link to tear down");
            return;
        }
        try {
            s_probe_link.teardown();
            info("rnsd link: teardown requested");
        } catch (const std::exception& e) {
            warn("rnsd link: teardown threw: %s", e.what());
        }
        s_probe_link = RNS::Link{RNS::Type::NONE};
        return;
    }

    /* Parse: "<32-hex> [<aspect>]" */
    std::string aspect;
    std::string hash_hex = takeHexHead(cmd, aspect, RNSD_DEST_HASH_LEN * 2);
    if (aspect.empty()) aspect = "rnstransport.probe";

    if (hash_hex.size() != RNSD_DEST_HASH_LEN * 2) {
        warn("rnsd link: bad hash length (got %zu, need %u)",
             hash_hex.size(), (unsigned)(RNSD_DEST_HASH_LEN * 2));
        return;
    }

    RNS::Bytes dh;
    try { dh.assignHex((const uint8_t*)hash_hex.c_str(), hash_hex.size()); }
    catch (...) { warn("rnsd link: bad hash hex"); return; }
    if (dh.size() != RNSD_DEST_HASH_LEN) {
        warn("rnsd link: bad hash bytes");
        return;
    }

    /* Aspect format mirrors what our-dest does (rnsd.cpp ~line 538): split
     * at first dot → app_name + aspects. "rnstransport.probe" → app
     * "rnstransport" aspect "probe"; "lxmf.delivery" → "lxmf"/"delivery". */
    std::string app_name = aspect, aspects;
    auto dot = aspect.find('.');
    if (dot != std::string::npos) {
        app_name = aspect.substr(0, dot);
        aspects  = aspect.substr(dot + 1);
    }

    /* Recall identity; if absent, request a path and tell the user to retry
     * once the announce lands. Asynchronous path waits don't belong in a
     * storage subscriber — keep this side simple. */
    RNS::Identity target = RNS::Identity::recall(dh);
    if (!target) {
        info("rnsd link: no identity cached for %s, requesting path — retry once announced",
             hash_hex.c_str());
        try { RNS::Transport::request_path(dh); }
        catch (const std::exception& e) {
            warn("rnsd link: request_path threw: %s", e.what());
        }
        return;
    }

    /* A storage subscriber does not wait: while the link request's key is
     * searched for, the command is remembered and replayed by onLinkKeysReady. */
    RNS::Bytes lr_prv, lr_sig;
    switch (rnsdLinkKeys(dh, lr_prv, lr_sig)) {
    case RNSD_LR_KEYS_PENDING:
        info("rnsd link: stamping the link request to %s, opening once it is made", hash_hex.c_str());
        s_probe_link_pending = original;
        return;
    case RNSD_LR_KEYS_FAILED:
        warn("rnsd link: no link request stamp for %s could be made", hash_hex.c_str());
        return;
    case RNSD_LR_KEYS_READY:
        break;
    }

    if (s_probe_link) {
        warn("rnsd link: previous probe link still exists, replacing");
        try { s_probe_link.teardown(); } catch (...) {}
        s_probe_link = RNS::Link{RNS::Type::NONE};
    }

    try {
        RNS::Destination out_dest(target,
                                  RNS::Type::Destination::OUT,
                                  RNS::Type::Destination::SINGLE,
                                  app_name.c_str(), aspects.c_str());
        info("rnsd link: opening Link → %s aspect=%s",
             hash_hex.c_str(), aspect.c_str());
        s_probe_link = RNS::Link(out_dest, lr_prv, lr_sig);
        s_probe_link.set_link_established_callback(onProbeLinkEstablished);
        s_probe_link.set_link_closed_callback(onProbeLinkClosed);
        s_probe_link.set_packet_callback(onProbeLinkPacket);
    } catch (const std::exception& e) {
        warn("rnsd link threw: %s", e.what());
        s_probe_link = RNS::Link{RNS::Type::NONE};
    }
}

/* ─────────────── RNSD_PORT_LINK outbound consumer API ───────────────
 *
 * Consumers (lxmf, CLI tools) call rnsdLinkOpen() →
 * itsConnect(RNSD_PORT_LINK) with an rnsd-private rnsd_link_connect_t.
 * The connect accepts immediately; the Link establishes asynchronously
 * on the rnsd task. Per-link progress is published to the ephemeral
 * rnsd.links.<tag>.* tree (browser-synced for free via storage's
 * empty-prefix subscriber). Slot↔Link is resolved by shared-LinkData
 * pointer identity, not wrapper address — mR passes Link wrapper
 * *copies* into callbacks; copies share the shared_ptr<LinkData> and the
 * public operator< compares _object.get().
 *
 * Link lifetime tracks the consumer's ITS handle 1:1: when the consumer
 * disconnects (or its handle dies), the Link is torn down immediately —
 * no parking, no orphan window. A consumer that wants a warm Link across
 * idle periods keeps its handle open and reuses it (lxmf's conv-link
 * pool, nomad's per-session link); the hold/idle policy lives in those
 * consumers, not here. */

/* Establishments per link open. An attempt that times out is followed by a
 * fresh one only while the peer has been heard from within RNSD_ALIVE_WINDOW_S
 * (linkPeerAlive): a lost handshake frame is worth another try, a node that is
 * off is not. */
#define RNSD_LINK_ATTEMPTS   3
#define RNSD_ALIVE_WINDOW_S  1800

enum link_state_t : uint8_t {
    LST_FREE = 0, LST_AWAITING_PATH, LST_ESTABLISHING,
    LST_ACTIVE, LST_CLOSING, LST_CLOSED, LST_FAILED
};

static const char* lstName(link_state_t s)
{
    switch (s) {
        case LST_AWAITING_PATH: return "awaiting_path";
        case LST_ESTABLISHING:  return "establishing";
        case LST_ACTIVE:        return "active";
        case LST_CLOSING:       return "closing";
        case LST_CLOSED:        return "closed";
        case LST_FAILED:        return "failed";
        default:                return "free";
    }
}

struct link_conn_t {
    bool                 used;
    int                  handle;        /* -1 once consumer disconnected */
    int                  ref;           /* opaque, echoed to ITS callbacks */
    char                 tag[24];
    RNS::Bytes           dest_hash;
    std::string          aspect;
    std::string          identity_key;
    link_state_t         state;
    RNS::Link            link{RNS::Type::NONE};
    double               opened_at;     /* OS::time() */
    double               last_activity; /* OS::time() of last open/establish/traffic — LRU eviction key */
    double               path_deadline; /* OS::time() a path must answer by */
    double               path_asked_at; /* OS::time() of the last path request */
    double               estab_deadline;/* OS::time() ACTIVE must arrive by */
    uint8_t              attempts;      /* establishments kicked off (linkKickoff) */
    double               attempt_at;    /* OS::time() the current attempt was kicked off */
    uint32_t             link_timeout_ms;/* consumer override; 0 = ref-impl budget */
    double               dead_at;       /* OS::time() entered CLOSED/FAILED; 0 = n/a */
    bool                 pend_used;     /* one-packet pre-active outbox */
    uint32_t             pend_dropped;  /* sends dropped while the outbox was full */
    std::vector<uint8_t> pend_bytes;

    /* Delivery-proof tracking for consumer packets sent over this Link.
     * lxmf serializes sends per link (at most one unsettled outbound), so
     * one receipt slot suffices and the per-link counters published to
     * rnsd.links.<tag>.{tx_proven,proof_timeouts} are unambiguous.
     * linkTick polls the receipt status — mR validates link-packet proofs
     * and flips the receipt DELIVERED, but never fires timeout callbacks,
     * so both outcomes are observed by polling. */
    RNS::PacketReceipt   tx_receipt{RNS::Type::NONE};
    double               tx_receipt_deadline;   /* 0 = none pending */
    bool                 no_proofs;     /* no delivery proofs either way (rnsdLinkExpectProofs) */

    /* Consumer packet counters, kept here on the hot path and published to
     * rnsd.links.<tag>.{tx,rx}_packets / last_{outbound,inbound}_s by linkTick,
     * so a stream of packets costs no storage write per packet. */
    uint32_t             tx_count, rx_count;
    uint32_t             tx_published, rx_published;
    double               last_out, last_in;

    /* Resource transfer. One in-flight resource per link in v1
     * (transfers are sequential). consumer_task is where the
     * rnsd_link_resource_done_t aux is delivered. */
    TaskHandle_t         consumer_task; /* lxmf task for the resource aux */
    RNS::Bytes           res_hash;      /* in-flight resource_hash; empty = idle */
    bool                 res_outbound;  /* true = we are sending it */
    uint32_t             res_opaque;    /* outbound: caller correlation id */

    /* Pre-active outbound-Resource deferral: rnsdLinkSendResource may
     * arrive before the async link reaches ACTIVE (lxmf opens the link
     * then immediately sends). Hold the buffer and start the Resource
     * from onLinkEstablishedCb — mirrors the one-packet pend_* outbox. */
    bool                 pend_res_used;
    void*                pend_res_buf;
    uint32_t             pend_res_len;
    uint32_t             pend_res_opaque;

    /* Request/response (nomad page fetch). One in-flight
     * request per link (v1). req_mrid is µR's RequestReceipt request_id —
     * the response/failed callbacks have no userdata, so the slot is
     * resolved by matching it (linkFindByReqMrid), the same trick the
     * Resource path uses with res_hash. req_cid/req_port/req_task are the
     * consumer's correlation id + where to deliver the response aux. */
    RNS::Bytes           req_mrid;       /* empty = idle */
    uint16_t             req_cid;
    uint16_t             req_port;
    TaskHandle_t         req_task;
    double               req_deadline;   /* OS::time() response must arrive by; 0 = n/a */

    /* Pre-active identify deferral. A consumer that identifies for the
     * SESSION rather than after a delivery (nomad's ID button) issues it
     * with the link open request, before the handshake finishes; the
     * establish callback runs it ahead of the deferred request, so the
     * remote knows who is asking before it answers the first one. */
    bool                 pend_identify;
    std::string          pend_identify_key;   /* "" = the link's own identity */

    /* The identify sent on this link, until the responder's proof of it
     * settles its receipt. Unproven at ident_deadline it is sent once more
     * (ident_resent); a Python reference responder never proves one, so
     * toward those that second copy is the cost. */
    RNS::Packet          ident_packet{RNS::Type::NONE};
    RNS::PacketReceipt   ident_first{RNS::Type::NONE};  /* the first copy's; a late proof of it counts */
    double               ident_deadline;
    double               ident_window;
    bool                 ident_resent;

    /* Pre-active request deferral — held request issued on establish
     * (mirrors pend_res_*). One pending request. */
    bool                 pend_req_used;
    std::string          pend_req_path;
    std::vector<uint8_t> pend_req_data;
    uint16_t             pend_req_cid;
    uint16_t             pend_req_port;
    TaskHandle_t         pend_req_task;
    bool                 pend_req_packed;

    /* First hop as last published to rnsd.links.<tag>.{iface,bitrate}
     * (linkPublishHop); "" / 0 = not yet published. */
    char                 hop_iface[24];
    uint32_t             hop_bitrate;

    /* As last published to rnsd.links.<tag>.{heard_s,keepalive_s}
     * (linkPublishHeard); 0 = not yet published. */
    int                  heard_published;
    int                  ka_published;
};

static link_conn_t* s_link_conns = nullptr;

/* Count active link-consumer slots — for the `rnsd memory` breakdown,
 * which is defined earlier than s_link_conns. */
static int rnsdLinkConnsUsed() {
    int n = 0;
    if (s_link_conns)
        for (int j = 0; j < RNSD_MAX_LINK_CONNS; j++)
            if (s_link_conns[j].used) n++;
    return n;
}

/* Two Link wrappers reference the same underlying LinkData iff neither
 * orders before the other under mR's public operator< (which compares
 * _object.get()). Works in every state — link_id is empty on a failed
 * establishment, the shared_ptr identity is not. */
static inline bool sameLink(const RNS::Link& a, const RNS::Link& b)
{
    return a && b && !(a < b) && !(b < a);
}

static link_conn_t* linkFindByHandle(int handle)
{
    if (handle < 0) return nullptr;
    for (int j = 0; j < RNSD_MAX_LINK_CONNS; j++)
        if (s_link_conns[j].used && s_link_conns[j].handle == handle)
            return &s_link_conns[j];
    return nullptr;
}

static link_conn_t* linkFindByLink(const RNS::Link& l)
{
    for (int j = 0; j < RNSD_MAX_LINK_CONNS; j++) {
        link_conn_t& c = s_link_conns[j];
        if (c.used && c.link && sameLink(c.link, l)) return &c;
    }
    return nullptr;
}

static link_conn_t* linkFindByTag(const char* tag)
{
    for (int j = 0; j < RNSD_MAX_LINK_CONNS; j++)
        if (s_link_conns[j].used && strcmp(s_link_conns[j].tag, tag) == 0)
            return &s_link_conns[j];
    return nullptr;
}

/* True when `dh` is one of our hosted destination hashes or an active link id —
 * i.e. the packet is addressed to us, not just transiting through us. */
static bool rnsdAddressedToUs(const RNS::Bytes& dh)
{
    if (ourDestFindByDestHash(dh)) return true;
    if (s_link_conns)
        for (int j = 0; j < RNSD_MAX_LINK_CONNS; j++) {
            link_conn_t& c = s_link_conns[j];
            if (c.used && c.link && c.link.link_id().size() >= 16 && c.link.link_id() == dh)
                return true;
        }
    return false;
}

/* Central inbound gw hook (Transport packet filter): ANY packet addressed to one
 * of our destinations or links — opportunistic data, link setup, link data,
 * resource, every stage — feeds the gateway signal when it was relayed to us
 * over radio (rnsdPublishGwSignal applies the hops>1 + signal-present criteria).
 * Doing it here, once, avoids instrumenting each protocol path. Delivery proofs
 * (addressed by packet hash, not our dest) are handled in the receipt-delivery
 * callback. Observe only — always accepts, never drops. Runs on the rnsd task
 * (Transport::inbound is driven from onTransportRecv), so table access is
 * lock-free. */
static bool onInboundPacketFilter(const RNS::Packet& packet)
{
    if (rnsdAddressedToUs(packet.destination_hash()))
        rnsdPublishGwSignal(packet);
    return true;
}

static void linkFreeSlot(link_conn_t& c);   /* defined below */

static inline void linkTouch(link_conn_t& c)
{
    c.last_activity = RNS::Utilities::OS::time();
}

static link_conn_t* linkAlloc(void)
{
    for (int j = 0; j < RNSD_MAX_LINK_CONNS; j++)
        if (!s_link_conns[j].used) return &s_link_conns[j];
    /* Table full — evict the longest-idle link rather than refuse a new one.
     * linkFreeSlot tears the victim down cleanly: cascades a disconnect to
     * its consumer and fails any outstanding request, so the consumer learns
     * its link went away instead of hanging. */
    int    victim = -1;
    double oldest = 0;
    for (int j = 0; j < RNSD_MAX_LINK_CONNS; j++) {
        if (!s_link_conns[j].used) continue;
        if (victim < 0 || s_link_conns[j].last_activity < oldest) {
            oldest = s_link_conns[j].last_activity;
            victim = j;
        }
    }
    if (victim < 0) return nullptr;
    link_conn_t& v = s_link_conns[victim];
    info("link[%s]: evicting longest-idle (link slot table full)", v.tag);
    try { if (v.link) v.link.teardown(); } catch (...) {}
    v.link = RNS::Link{RNS::Type::NONE};
    linkFreeSlot(v);
    return &s_link_conns[victim];
}

/* rnsd.links.<tag>.<field> — segments are well under the 95-char cap. */
static void linkKey(const link_conn_t& c, const char* field,
                    char* out, size_t n)
{
    snprintf(out, n, "rnsd.links.%s.%s", c.tag, field);
}

static void linkSetStr(const link_conn_t& c, const char* field, const char* v)
{
    char k[96];
    linkKey(c, field, k, sizeof(k));
    storageSet(k, v);
}

static void linkSetInt(const link_conn_t& c, const char* field, int v)
{
    char k[96];
    linkKey(c, field, k, sizeof(k));
    storageSet(k, v);
}

/* The first hop the link's outbound packets take, as Transport::outbound
 * picks it: the link's attached interface when it is one of our current OUT
 * interfaces, else every OUT interface (the pin is unmatchable or not set
 * yet, so the packet is broadcast) — then the slowest of them is the hop
 * that bounds the stream. Publishes rnsd.links.<tag>.iface (interface short
 * name) and .bitrate (that interface's registered nominal bitrate, bits/s;
 * 0 = unknown) whenever either changes. Called on activation and from the
 * 1 Hz linkTick, so a re-pin or an interface going away shows within a
 * second. Caller brackets storage writes when batching. */
static void linkPublishHop(link_conn_t& c)
{
    if (!c.link) return;
    std::string name;
    uint32_t    bitrate = 0;
    try {
        const RNS::Interface& pin = c.link.attached_interface();
        std::string pin_name = pin ? pin.toString() : std::string();
        bool matched = false;
        if (!pin_name.empty()) {
            for (auto& [h, ifc] : RNS::Transport::get_interfaces()) {
                if (ifc.OUT() && ifc.toString() == pin_name) {
                    name = ifaceShortName(pin_name);
                    bitrate = ifc.bitrate();
                    matched = true;
                    break;
                }
            }
        }
        if (!matched) {
            bool any = false;
            for (auto& [h, ifc] : RNS::Transport::get_interfaces()) {
                if (!ifc.OUT()) continue;
                uint32_t br = ifc.bitrate();
                /* An unknown (0) bitrate never hides a known slow one. */
                if (!any || (br && (bitrate == 0 || br < bitrate))) {
                    name = ifaceShortName(ifc.toString());
                    bitrate = br;
                    any = true;
                }
            }
        }
    } catch (const std::exception& e) {
        warn("link[%s]: first-hop lookup threw: %s", c.tag, e.what());
        return;
    }
    if (bitrate == c.hop_bitrate && strcmp(name.c_str(), c.hop_iface) == 0) return;
    if (c.hop_iface[0])
        info("link[%s]: first hop now %s (%u bit/s, was %s)", c.tag,
             name.empty() ? "<none>" : name.c_str(), (unsigned)bitrate, c.hop_iface);
    safeStrncpy(c.hop_iface, name.c_str(), sizeof(c.hop_iface));
    c.hop_bitrate = bitrate;
    linkSetStr(c, "iface", c.hop_iface);
    linkSetInt(c, "bitrate", (int)bitrate);
}

/* When the link last heard its peer, any packet including keepalives
 * (heard_s, OS::time seconds), and the keepalive interval it runs on
 * (keepalive_s, with rtt_ms beside it: on an inbound link both come from the
 * initiator's RTT packet). A responder cannot probe a silent initiator, so a
 * consumer that must judge one sooner than the link's own stale timer reads
 * these. Published on change by the link tick. */
static void linkPublishHeard(link_conn_t& c, double now)
{
    if (!c.link) return;
    int heard = (int)(now - c.link.no_inbound_for());
    int ka    = (int)c.link.keepalive();
    if (heard == c.heard_published && ka == c.ka_published) return;
    storageBegin();
    if (heard != c.heard_published) linkSetInt(c, "heard_s", heard);
    if (ka != c.ka_published) {
        linkSetInt(c, "keepalive_s", ka);
        linkSetInt(c, "rtt_ms", (int)(c.link.rtt() * 1000.0));
    }
    storageEnd();
    c.heard_published = heard;
    c.ka_published = ka;
}

static void linkBumpInt(link_conn_t& c, const char* field)
{
    char k[96];
    linkKey(c, field, k, sizeof(k));
    storageSet(k, storageGetInt(k, 0) + 1);
}

/* Adopt the receipt of a just-sent consumer packet for proof tracking. */
static void linkTrackTxReceipt(link_conn_t& c, const RNS::PacketReceipt& receipt)
{
    if (!receipt || c.no_proofs) return;
    if (c.tx_receipt) {
        /* A previous send is still unsettled (consumers are expected to
         * serialize) — close it out as unproven before replacing, so the
         * counters always account for every tracked send. */
        linkBumpInt(c, "proof_timeouts");
    }
    const int window = rnsdProofWindowS();
    c.tx_receipt = receipt;
    c.tx_receipt.set_timeout((int16_t)window);
    c.tx_receipt_deadline = RNS::Utilities::OS::time() + window;
    tickSnapToFloor();
}

static void linkPublishState(link_conn_t& c)
{
    linkSetStr(c, "state", lstName(c.state));
}

static void linkSetError(link_conn_t& c, const char* err_msg)
{
    linkSetStr(c, "last_error", err_msg);
}

/* Resolve our local identity for the OUT destination. Mirrors the
 * our-dest path: identity_key or the rnsd default. */
static bool linkLoadIdentity(const std::string& identity_key, RNS::Identity& out)
{
    const char* key = !identity_key.empty()
                     ? identity_key.c_str() : "secrets.rnsd.identity";
    char hex[160] = {};
    storageGetStr(key, hex, sizeof(hex), "");
    if (strlen(hex) != 128) {
        warn("link: no identity at %s", key);
        return false;
    }
    RNS::Bytes prv;
    prv.assignHex((const uint8_t*)hex, 128);
    if (prv.size() != 64) { warn("link: bad identity hex at %s", key); return false; }
    RNS::Identity id(false);
    if (!id.load_private_key(prv)) {
        warn("link: identity load failed for %s", key);
        return false;
    }
    out = id;
    return true;
}

/* Defined below; needed here by linkStartOutboundResource. */
static void onResConcluded(const RNS::Resource& r);
static void resSendAux(link_conn_t& c, uint8_t opcode,
                       void* buf, uint32_t len, uint8_t flags);

/* Defined below (request/response block); needed here by
 * onLinkEstablishedCb to flush a request deferred before ACTIVE. */
static void linkStartRequest(link_conn_t& c, const std::string& path,
                             const std::vector<uint8_t>& data,
                             uint16_t cid, uint16_t port, TaskHandle_t task,
                             bool data_packed);

/* Construct + advertise an outbound Resource on an ACTIVE link from a
 * caller-owned buffer. The engine encrypts/chunks (copies) at
 * construction, registers on the link's outgoing set and advertises,
 * so the buffer is freed immediately after. Used by onLinkAux (link
 * already active) and onLinkEstablishedCb (deferred pre-active send). */
static void linkStartOutboundResource(link_conn_t& c, void* buf,
                                      uint32_t reqlen, uint32_t opaque)
{
    if (c.res_hash.size()) {
        warn("link[%s]: resource already in flight, dropping send", c.tag);
        if (buf) free(buf);
        return;
    }
    try {
        RNS::Resource res(RNS::Bytes((const uint8_t*)buf, reqlen),
                          c.link, /*advertise=*/true,
                          /*auto_compress=*/false,
                          /*concluded=*/onResConcluded,
                          /*progress=*/nullptr);
        if (buf) free(buf);
        c.res_hash     = res.hash();
        c.res_outbound = true;
        c.res_opaque   = opaque;
        char k[96];
        storageBegin();
        linkKey(c, "resource.state", k, sizeof(k)); storageSet(k, "sending");
        linkKey(c, "resource.size",  k, sizeof(k)); storageSet(k, (int)reqlen);
        storageEnd();
        info("link[%s]: sending %uB resource (opaque=%u)",
             c.tag, (unsigned)reqlen, (unsigned)opaque);
    } catch (const std::exception& e) {
        warn("link[%s]: resource send threw: %s", c.tag, e.what());
        if (buf) free(buf);
        resSendAux(c, RNSD_LINK_RESOURCE_FAILED, nullptr, 0, 0);
    }
}

/* Identify to the peer on an ACTIVE outbound link. `identity_key` names the
 * private key to sign with; empty falls back to the link's own identity.
 * Used by the IDENTIFY aux (link already active) and by onLinkEstablishedCb
 * (identify deferred from before the handshake). */
static void linkIdentifyNow(link_conn_t& c, const std::string& identity_key)
{
    const char* key = !identity_key.empty()   ? identity_key.c_str()
                    : !c.identity_key.empty() ? c.identity_key.c_str()
                                              : "secrets.rnsd.identity";
    RNS::Identity ident(RNS::Type::NONE);
    if (!loadIdentityFromStorage(key, ident)) {
        warn("link[%s]: IDENTIFY identity load failed (%s)", c.tag, key);
        return;
    }
    try {
        /* µR guards initiator + ACTIVE internally; on an inbound link
         * this is a silent no-op, matching upstream semantics. */
        RNS::Packet sent = c.link.identify(ident);
        linkSetInt(c, "identified_s", (int)RNS::Utilities::OS::time());
        info("link[%s]: identified to peer as %s",
             c.tag, ident.hash().toHex().c_str());
        if (sent) {
            /* The responder proves it; give that proof the link's own traffic
             * window, and never less than one hop's worth. */
            double window = std::max(
                (double)RNS::Type::Link::TRAFFIC_TIMEOUT_FACTOR * c.link.rtt(),
                RNS::Transport::per_hop_timeout(c.link.attached_interface()));
            RNS::PacketReceipt r = sent.receipt();
            if (r) r.set_timeout((int16_t)(window + 2.0));
            c.ident_packet   = sent;
            c.ident_first    = RNS::PacketReceipt{RNS::Type::NONE};
            c.ident_window   = window;
            c.ident_deadline = RNS::Utilities::OS::time() + window;
            c.ident_resent   = false;
            tickSnapToFloor();
        }
    } catch (const std::exception& e) {
        warn("link[%s]: identify threw: %s", c.tag, e.what());
    }
}

static void onLinkEstablishedCb(RNS::Link& link)
{
    link_conn_t* c = linkFindByLink(link);
    if (!c) { warn("link: established cb, no slot"); return; }

    c->state         = LST_ACTIVE;
    c->estab_deadline = 0;
    linkTouch(*c);
    std::string lid  = link.link_id().toHex();
    info("link[%s]: ACTIVE link_id=%s mtu=%u rtt=%.3fs",
         c->tag, lid.c_str(), (unsigned)link.get_mtu(), link.rtt());

    storageBegin();
    linkSetStr(*c, "link_id", lid.c_str());
    linkSetInt(*c, "mtu", (int)link.get_mtu());
    linkSetInt(*c, "mdu", (int)link.get_mdu());
    linkSetInt(*c, "rtt_ms", (int)(link.rtt() * 1000.0));
    linkSetInt(*c, "activated_s", (int)RNS::Utilities::OS::time());
    /* Interface (raw mR short name) + hop count, so lxmf's resolveDirectSends can
     * record routing telemetry for an outbound DIRECT/Resource send (the pill +
     * interface in the message-detail box). linkTick keeps iface/bitrate
     * current as the link re-pins. */
    {
        linkPublishHop(*c);
        if (c->dest_hash.size() == RNSD_DEST_HASH_LEN)
            linkSetInt(*c, "hops", (int)RNS::Transport::hops_to(c->dest_hash));
    }
    /* Per-link delivery-proof counters (consumers baseline these at send
     * time and watch for increments — publish zeros so the keys exist).
     * tx_rtt_ms is the round trip µR measured for the packet the latest
     * increment of tx_proven settled, so a consumer that sees the counter
     * move has the measurement to go with it rather than a clock of its own. */
    linkSetInt(*c, "tx_proven", 0);
    linkSetInt(*c, "tx_rtt_ms", 0);
    linkSetInt(*c, "proof_timeouts", 0);
    linkPublishState(*c);
    /* Reverse index for inbound/link_id-only lookups. */
    {
        char k[96];
        snprintf(k, sizeof(k), "rnsd.links.byid.%s", lid.c_str());
        storageSet(k, c->tag);
    }
    storageEnd();

    /* Identify BEFORE anything deferred goes out. A peer that gates a page on
     * who is asking must have the identity in hand when the request arrives,
     * and a peer that has to validate a signed payload against the sender's
     * identity must have it before the payload — LXMF drops a message it
     * cannot attribute, so an identify behind the first message is an
     * identify the peer never gets a reason to use. The consumer queued
     * these in that order; send them in it. */
    if (c->pend_identify) {
        c->pend_identify = false;
        linkIdentifyNow(*c, c->pend_identify_key);
        c->pend_identify_key.clear();
    }

    /* Flush the one-packet pre-active outbox. */
    if (c->pend_used) {
        try {
            RNS::Packet pkt(c->link,
                            RNS::Bytes(c->pend_bytes.data(), c->pend_bytes.size()));
            if (c->no_proofs) pkt.create_receipt(false);
            linkTrackTxReceipt(*c, pkt.send());
            c->tx_count++;
            c->last_out = RNS::Utilities::OS::time();
            info("link[%s]: flushed queued %zuB on establish",
                 c->tag, c->pend_bytes.size());
        } catch (const std::exception& e) {
            warn("link[%s]: flush send threw: %s", c->tag, e.what());
            linkSetError(*c, "flush_failed");
        }
        if (c->pend_dropped)
            info("link[%s]: %u newer sends were dropped while establishing",
                 c->tag, (unsigned)c->pend_dropped);
        c->pend_used = false;
        c->pend_dropped = 0;
        c->pend_bytes.clear();
    }

    /* Flush a deferred outbound Resource (rnsdLinkSendResource that
     * arrived before the link was ACTIVE). */
    if (c->pend_res_used) {
        c->pend_res_used = false;
        linkStartOutboundResource(*c, c->pend_res_buf,
                                  c->pend_res_len, c->pend_res_opaque);
        c->pend_res_buf = nullptr;
        c->pend_res_len = 0;
        c->pend_res_opaque = 0;
    }

    /* Flush a deferred request (rnsdLinkRequest before ACTIVE). */
    if (c->pend_req_used) {
        c->pend_req_used = false;
        linkStartRequest(*c, c->pend_req_path, c->pend_req_data,
                         c->pend_req_cid, c->pend_req_port, c->pend_req_task,
                         c->pend_req_packed);
        c->pend_req_path.clear();
        c->pend_req_data.clear();
        c->pend_req_task = nullptr;
        c->pend_req_packed = false;
    }
}

static void onLinkClosedCb(RNS::Link& link)
{
    link_conn_t* c = linkFindByLink(link);
    if (!c) return;   /* already culled */
    unsigned reason = (unsigned)link.teardown_reason();
    if (c->state == LST_ESTABLISHING) {
        /* µR's reaper closes a link whose establishment ran out, on the same
         * deadline this slot holds. That is an establishment timeout, and
         * linkTick decides what follows it — another attempt or a failure —
         * on its next pass. */
        dbg("link[%s]: establishment ended by µR (reason=%s)", c->tag, tdrName(reason));
        c->link = RNS::Link{RNS::Type::NONE};
        c->estab_deadline = RNS::Utilities::OS::time();
        return;
    }
    info("link[%s]: CLOSED reason=%s", c->tag, tdrName(reason));
    c->state   = LST_CLOSED;
    c->dead_at = RNS::Utilities::OS::time();
    storageBegin();
    if (reason == (unsigned)RNS::Type::Link::TIMEOUT)
        linkSetError(*c, "timeout");
    else if (reason == (unsigned)RNS::Type::Link::DESTINATION_CLOSED)
        linkSetError(*c, "remote_closed");
    linkPublishState(*c);
    storageEnd();
    /* Release the mR wrapper now; slot + storage tree are reclaimed
     * after a short grace window by linkTick so subscribers observe
     * the "closed" transition first. */
    c->link = RNS::Link{RNS::Type::NONE};
}

/* A peer identified on a link we host (µR validated the LINKIDENTIFY
 * signature before firing this). Publish who: `remote_identity` is the
 * identity hash, `remote_dest` the peer's destination hash on this
 * link's own aspect — i.e. for a link into lxmf.delivery, the peer's
 * lxmf.delivery hash. remote_dest is what makes the link usable as a
 * *backchannel*: the consumer can match it against the peer it is
 * about to send to and ride this link instead of opening its own. */
static void onLinkRemoteIdentifiedCb(const RNS::Link& link,
                                     const RNS::Identity& identity)
{
    link_conn_t* c = linkFindByLink(link);
    if (!c) { warn("link: remote identified, no slot"); return; }
    linkSetStr(*c, "remote_identity", identity.hash().toHex().c_str());
    try {
        RNS::Bytes rdest = RNS::Destination::hash_from_name_and_identity(
            c->aspect.c_str(), identity);
        linkSetStr(*c, "remote_dest", rdest.toHex().c_str());
        /* The identity is proven, so its key is known for that destination
         * from here on — whether or not an announce ever arrives. A consumer
         * that has to verify what the peer sends over this link (lxmf checks
         * the LXM signature against the sender's key) would otherwise hold the
         * message behind a path request, on a mesh where the peer's announce
         * may never reach us. */
        RNS::Bytes pk = identity.get_public_key();
        if (rdest.size() == RNSD_DEST_HASH_LEN && pk.size() == RNSD_PUBKEY_LEN)
            rnsdSeedPubkey(rdest.data(), pk.data());
        RNS::Transport::mark_alive(rdest);
        info("link[%s]: peer identified as %s (dest %s on %s)",
             c->tag, identity.hash().toHex().c_str(),
             rdest.toHex().c_str(), c->aspect.c_str());
    } catch (const std::exception& e) {
        warn("link[%s]: remote_dest derivation threw: %s", c->tag, e.what());
    }
}

static void onLinkPacketCb(const RNS::Bytes& plaintext, const RNS::Packet& packet)
{
    /* No Link arg on this callback; Transport stamped packet.link()
     * with the matched active Link just before link.receive(). */
    link_conn_t* c = linkFindByLink(packet.link());
    if (!c) { warn("link: inbound pkt, no slot"); return; }
    linkTouch(*c);
    if (c->handle < 0) {
        /* Slot tearing down / consumer connect not yet completed: drop the
         * in-flight packet AND do not prove it. Silence here used to phantom-
         * ack a message the consumer never saw. */
        warn("link[%s]: inbound pkt but consumer handle gone (%zuB) — dropped, NOT proved",
             c->tag, plaintext.size());
        return;
    }
    /* Packet-mode handle: one Link plaintext = one ITS packet, the plaintext
     * verbatim. Drop on back-pressure (timeout 0) rather than stall rnsd. */
    size_t body = plaintext.size();
    if (body > RNSD_OUR_DEST_INBOUND_MAX) body = RNSD_OUR_DEST_INBOUND_MAX;   /* defensive */
    size_t w = itsSend(c->handle, plaintext.data(), body, 0);
    if (w == 0) {
        linkSetError(*c, "rx_overflow");
        warn("link[%s]: inbound pkt dropped, consumer rx overflow (%zuB) — NOT proved",
             c->tag, plaintext.size());
        return;
    }
    /* Delivered to the consumer task → emit the delivery proof now, mirroring
     * upstream LXMF (which proves inside its delivery callback). A failed
     * hand-off above returns without proving, so a black-holed message is
     * never acked and the sender retries. Gated on the operator dial, and
     * never done on a link whose protocol has no proofs (rnsdLinkExpectProofs
     * false) — the reference initiator never proves link packets. */
    if (s_prove_incoming && !c->no_proofs)
        const_cast<RNS::Packet&>(packet).prove();
    c->rx_count++;
    c->last_in = RNS::Utilities::OS::time();
}

/* ─────────────── Resource transfer ───────────────
 *
 * The Link's resource callbacks are plain C function pointers with no
 * userdata; we resolve the owning slot the same way the packet path
 * does — onResAdvertised gets adv.link (stamped by Link.cpp), and
 * onResConcluded matches r.hash() against the slot's in-flight
 * res_hash recorded at advertisement (inbound) or send (outbound). */

/* A Channel slot owns a hidden Link, so an advertisement or a conclusion the
 * LINK table does not recognise may still belong to a channel. These resolve it
 * against the channel table and run the same accept/hand-off logic; they are
 * defined in the RNSD_PORT_CHANNEL block below and return false when the
 * channel table does not know it either. Without them a Resource on a Channel's
 * Link is refused, which is the one thing a Channel consumer cannot work
 * around: the Link is never exposed to it. */
static bool chanResAdvertised(const RNS::ResourceAdvertisement& adv);
static bool chanResConcluded(const RNS::Resource& r);

static link_conn_t* linkFindByResHash(const RNS::Bytes& h)
{
    if (h.size() == 0) return nullptr;
    for (int j = 0; j < RNSD_MAX_LINK_CONNS; j++) {
        link_conn_t& c = s_link_conns[j];
        if (c.used && c.res_hash.size() && c.res_hash == h) return &c;
    }
    return nullptr;
}

/* Human-readable resource/request aux opcode (RNSD_LINK_* in ports.h). */
static const char* lnkAuxOpName(uint8_t opcode)
{
    switch (opcode) {
        case RNSD_LINK_RESOURCE_INBOUND_DONE:  return "resource_inbound_done";
        case RNSD_LINK_RESOURCE_OUTBOUND_DONE: return "resource_outbound_done";
        case RNSD_LINK_RESOURCE_FAILED:        return "resource_failed";
        case RNSD_LINK_REQUEST_RESPONSE:       return "request_response";
        case RNSD_LINK_REQUEST_FAILED:         return "request_failed";
        default: {
            static char b[24];
            snprintf(b, sizeof(b), "unknown(%u)", (unsigned)opcode);
            return b;
        }
    }
}

/* One small ITS aux frame to the consumer's resource-aux port. */
static void resSendAux(link_conn_t& c, uint8_t opcode,
                       void* buf, uint32_t len, uint8_t flags)
{
    if (!c.consumer_task) {
        warn("link[%s]: resource aux but no consumer task", c.tag);
        if (buf) free(buf);
        return;
    }
    rnsd_link_resource_done_t d = {};
    d.opcode = opcode;
    if (c.link && c.link.link_id().size() >= 16)
        memcpy(d.link_id, c.link.link_id().data(), 16);
    if (c.res_hash.size() >= 32) memcpy(d.resource_hash, c.res_hash.data(), 32);
    if (c.dest_hash.size() >= 16)
        memcpy(d.local_dest_hash, c.dest_hash.data(), 16);
    d.buf       = buf;
    d.len       = len;
    d.opaque_id = c.res_opaque;
    d.flags     = flags;
    if (!itsSendAuxByTaskHandle(c.consumer_task, RNSD_LINK_RESOURCE_AUX_PORT,
                                &d, sizeof(d), pdMS_TO_TICKS(2000))) {
        warn("link[%s]: resource aux send failed (op=%s)",
             c.tag, lnkAuxOpName(opcode));
        if (buf) free(buf);   /* consumer never took ownership */
    }
}

/* ACCEPT_APP gate. Returns true to accept the advertised resource. */
static bool onResAdvertised(const RNS::ResourceAdvertisement& adv)
{
    if (!adv.link) { warn("resource adv: no link"); return false; }
    link_conn_t* c = linkFindByLink(*adv.link);
    if (!c) return chanResAdvertised(adv);

    /* The per-destination inbound gate: a hosted destination that is not
     * accepting drops the advertisement, so the transfer never starts and
     * nothing is proved. `dest_hash` on an INBOUND link is the hosted dest the
     * link landed on; on one we opened it is the remote's, which matches no
     * hosted destination and so passes. */
    if (our_dest_t* od = ourDestFindByDestHash(c->dest_hash)) {
        if (!od->accept_inbound) {
            info("link[%s]: dest not accepting — resource advertisement refused",
                 c->tag);
            return false;
        }
    }

    if (c->res_hash.size()) {
        warn("link[%s]: resource already in flight, rejecting", c->tag);
        return false;
    }
    int total_inflight = 0;
    for (int j = 0; j < RNSD_MAX_LINK_CONNS; j++)
        if (s_link_conns[j].used && s_link_conns[j].res_hash.size())
            total_inflight++;
    if (total_inflight >= storageGetInt("s.rnsd.link.max_inbound_resources_total", 4)) {
        warn("link[%s]: inbound resource cap reached, rejecting", c->tag);
        return false;
    }
    uint32_t maxsz = (uint32_t)storageGetInt("s.lxmf.max_resource_size", 262144);
    if (adv.d > maxsz) {
        warn("link[%s]: resource %uB > max %uB, rejecting",
             c->tag, (unsigned)adv.d, (unsigned)maxsz);
        return false;
    }

    c->res_hash     = adv.h;
    c->res_outbound = false;
    c->res_opaque   = 0;
    char k[96];
    storageBegin();
    linkKey(*c, "resource.state", k, sizeof(k)); storageSet(k, "receiving");
    linkKey(*c, "resource.size",  k, sizeof(k)); storageSet(k, (int)adv.d);
    linkKey(*c, "resource.parts", k, sizeof(k)); storageSet(k, (int)adv.n);
    storageEnd();
    info("link[%s]: accepting resource %uB (%u parts)",
         c->tag, (unsigned)adv.d, (unsigned)adv.n);
    return true;
}

/* Human-readable mR resource engine status (Type.h Resource::status). */
static const char* resStatusName(int s)
{
    switch (s) {
        case RNS::Type::Resource::NONE:           return "none";
        case RNS::Type::Resource::QUEUED:         return "queued";
        case RNS::Type::Resource::ADVERTISED:     return "advertised";
        case RNS::Type::Resource::TRANSFERRING:   return "transferring";
        case RNS::Type::Resource::AWAITING_PROOF: return "awaiting_proof";
        case RNS::Type::Resource::ASSEMBLING:     return "assembling";
        case RNS::Type::Resource::COMPLETE:       return "complete";
        case RNS::Type::Resource::FAILED:         return "failed";
        case RNS::Type::Resource::CORRUPT:        return "corrupt";
        default: {
            static char b[24];
            snprintf(b, sizeof(b), "unknown(%d)", s);
            return b;
        }
    }
}

static void onResConcluded(const RNS::Resource& r)
{
    link_conn_t* c = linkFindByResHash(r.hash());
    if (!c) {
        if (chanResConcluded(r)) return;
        warn("resource concluded: no slot for hash");
        return;
    }

    bool ok = (r.status() == RNS::Type::Resource::COMPLETE);
    char k[96];
    if (ok && !c->res_outbound) {
        const RNS::Bytes& d = r.data();
        size_t len = d.size();
        void* buf = (len > 0) ? gp_alloc(len) : nullptr;
        if (len > 0 && !buf) {
            warn("link[%s]: resource malloc %zuB failed", c->tag, len);
            resSendAux(*c, RNSD_LINK_RESOURCE_FAILED, nullptr, 0, 0);
        } else {
            if (len > 0) memcpy(buf, d.data(), len);
            linkKey(*c, "resource.state", k, sizeof(k));
            storageSet(k, "received");
            info("link[%s]: inbound resource complete %zuB → consumer",
                 c->tag, len);
            resSendAux(*c, RNSD_LINK_RESOURCE_INBOUND_DONE,
                       buf, (uint32_t)len, 0);
        }
    } else if (ok && c->res_outbound) {
        linkKey(*c, "resource.state", k, sizeof(k)); storageSet(k, "sent");
        info("link[%s]: outbound resource delivered (proof ok)", c->tag);
        resSendAux(*c, RNSD_LINK_RESOURCE_OUTBOUND_DONE, nullptr, 0, 0);
    } else {
        /* Encode the engine status so spangap-cli reveals the precise
         * outcome without device logs: 7=FAILED 8=CORRUPT 3=still
         * TRANSFERRING-when-concluded (timeout/cancel mid-flight). */
        char st[24];
        snprintf(st, sizeof(st), "failed:%s:%d",
                 c->res_outbound ? "out" : "in", (int)r.status());
        linkKey(*c, "resource.state", k, sizeof(k)); storageSet(k, st);
        warn("link[%s]: resource %s failed (status=%s)",
             c->tag, c->res_outbound ? "outbound" : "inbound",
             resStatusName((int)r.status()));
        resSendAux(*c, RNSD_LINK_RESOURCE_FAILED, nullptr, 0, 0);
    }
    c->res_hash     = RNS::Bytes();
    c->res_outbound = false;
    c->res_opaque   = 0;
}

/* Wire the resource strategy + callbacks onto a freshly-built Link.
 * ACCEPT_APP routes every advertisement through onResAdvertised's gate. */
static void linkWireResource(RNS::Link& link)
{
    try {
        link.set_resource_strategy(RNS::Type::Link::ACCEPT_APP);
        link.set_resource_callback(onResAdvertised);
        link.set_resource_concluded_callback(onResConcluded);
    } catch (const std::exception& e) {
        warn("link: resource wire threw: %s", e.what());
    }
}

/* ─────────────── nomad: request / response ───────────────
 *
 * Bridges µR's Link::request(path, data) to the byte-array consumer
 * world. The consumer (nomad task; the `creq` smoke task here) calls
 * rnsdLinkRequest(tag, path, …) → RNSD_LINK_AUX_REQUEST aux → onLinkAux →
 * linkStartRequest, which issues the request with our static response /
 * failed thunks. µR's callbacks carry no userdata, so the owning slot is
 * resolved in the thunk by matching the RequestReceipt's request_id
 * against the slot's req_mrid (the same shared-identity trick the packet
 * and Resource paths use). Responses ride back to the consumer as a heap
 * buffer over one aux frame (rnsd_link_resource_done_t), exactly like an
 * inbound Resource — a page response can be large. */

static link_conn_t* linkFindByReqMrid(const RNS::Bytes& mrid)
{
    if (mrid.size() == 0) return nullptr;
    for (int j = 0; j < RNSD_MAX_LINK_CONNS; j++) {
        link_conn_t& c = s_link_conns[j];
        if (c.used && c.req_mrid.size() && c.req_mrid == mrid) return &c;
    }
    return nullptr;
}

/* Deliver a request response/failure to the consumer's aux port. Mirrors
 * resSendAux but uses the per-request task+port captured at issue time
 * (the requester, which may differ from the link opener). */
static void reqSendAux(link_conn_t& c, uint8_t opcode, void* buf, uint32_t len)
{
    if (!c.req_task || c.req_port == 0) {
        warn("link[%s]: request aux but no consumer port", c.tag);
        if (buf) free(buf);
        return;
    }
    rnsd_link_resource_done_t d = {};
    d.opcode = opcode;
    if (c.link && c.link.link_id().size() >= 16)
        memcpy(d.link_id, c.link.link_id().data(), 16);
    if (c.req_mrid.size() >= 16) memcpy(d.resource_hash, c.req_mrid.data(), 16);
    if (c.dest_hash.size() >= 16) memcpy(d.local_dest_hash, c.dest_hash.data(), 16);
    d.buf       = buf;
    d.len       = len;
    d.opaque_id = c.req_cid;
    if (!itsSendAuxByTaskHandle(c.req_task, c.req_port, &d, sizeof(d),
                                pdMS_TO_TICKS(2000))) {
        warn("link[%s]: request aux send failed (op=%s)",
             c.tag, lnkAuxOpName(opcode));
        if (buf) free(buf);   /* consumer never took ownership */
    }
}

/* Fail a request before a slot is bound to it (unknown link, request
 * already in flight, request() threw) — we still owe the requester a
 * REQUEST_FAILED so it doesn't hang. */
static void reqFailDirect(TaskHandle_t task, uint16_t port, uint16_t cid)
{
    if (!task || port == 0) return;
    rnsd_link_resource_done_t d = {};
    d.opcode    = RNSD_LINK_REQUEST_FAILED;
    d.opaque_id = cid;
    itsSendAuxByTaskHandle(task, port, &d, sizeof(d), pdMS_TO_TICKS(500));
}

static void onReqResponseCb(const RNS::RequestReceipt& rr)
{
    link_conn_t* c = linkFindByReqMrid(rr.get_request_id());
    if (!c) { warn("link: request response, no slot"); return; }
    linkTouch(*c);
    RNS::Bytes resp = rr.get_response();
    size_t len = resp.size();
    void* buf = (len > 0) ? gp_alloc(len) : nullptr;
    if (len > 0 && !buf) {
        warn("link[%s]: response malloc %zuB failed", c->tag, len);
        reqSendAux(*c, RNSD_LINK_REQUEST_FAILED, nullptr, 0);
    } else {
        if (len > 0) memcpy(buf, resp.data(), len);
        char k[96];
        linkKey(*c, "request.state", k, sizeof(k)); storageSet(k, "done");
        info("link[%s]: request response %zuB → consumer (cid=%u)",
             c->tag, len, (unsigned)c->req_cid);
        reqSendAux(*c, RNSD_LINK_REQUEST_RESPONSE, buf, (uint32_t)len);
    }
    c->req_mrid     = RNS::Bytes();
    c->req_deadline = 0;
}

static void onReqFailedCb(const RNS::RequestReceipt& rr)
{
    link_conn_t* c = linkFindByReqMrid(rr.get_request_id());
    if (!c) return;
    char k[96];
    linkKey(*c, "request.state", k, sizeof(k)); storageSet(k, "failed");
    warn("link[%s]: request failed (cid=%u)", c->tag, (unsigned)c->req_cid);
    reqSendAux(*c, RNSD_LINK_REQUEST_FAILED, nullptr, 0);
    c->req_mrid     = RNS::Bytes();
    c->req_deadline = 0;
}

/* Issue link.request on an ACTIVE link. Forward-declared above. */
static void linkStartRequest(link_conn_t& c, const std::string& path,
                             const std::vector<uint8_t>& data,
                             uint16_t cid, uint16_t port, TaskHandle_t task,
                             bool data_packed)
{
    if (c.req_mrid.size()) {
        warn("link[%s]: request already in flight, dropping (cid=%u)",
             c.tag, (unsigned)cid);
        reqFailDirect(task, port, cid);
        return;
    }
    try {
        RNS::Bytes path_b((const uint8_t*)path.data(), path.size());
        /* Empty data → a plain GET. NOTE: the MsgPack shim packs an empty
         * Bytes as an empty bin (0xc4 0x00), not msgpack nil. Real
         * NomadNet static-page handlers ignore the request-data element,
         * so a GET interops; if a desktop node is found to require nil for
         * the data-less case, pack nil in Link::request.
         * When data_packed, `data` is a complete msgpack object (form map)
         * spliced verbatim as the request's 3rd element. */
        RNS::Bytes data_b = data.empty()
                          ? RNS::Bytes()
                          : RNS::Bytes(data.data(), data.size());
        double timeout = (double)storageGetInt("s.rnsd.link.request_timeout_s", 15);
        if (timeout < 1.0) timeout = 15.0;
        RNS::RequestReceipt rr = c.link.request(path_b, data_b,
                                                onReqResponseCb, onReqFailedCb,
                                                nullptr, timeout, data_packed);
        if (!rr) {
            warn("link[%s]: request returned none", c.tag);
            reqFailDirect(task, port, cid);
            return;
        }
        c.req_mrid     = rr.get_request_id();
        c.req_cid      = cid;
        c.req_port     = port;
        c.req_task     = task;
        c.req_deadline = RNS::Utilities::OS::time() + timeout + 5.0;
        linkTouch(c);
        char k[96];
        storageBegin();
        linkKey(c, "request.path", k, sizeof(k));  storageSet(k, path.c_str());
        linkKey(c, "request.state", k, sizeof(k)); storageSet(k, "sent");
        storageEnd();
        info("link[%s]: request '%s' sent (cid=%u, req_id=%s)",
             c.tag, path.c_str(), (unsigned)cid, c.req_mrid.toHex().c_str());
    } catch (const std::exception& e) {
        warn("link[%s]: request threw: %s", c.tag, e.what());
        reqFailDirect(task, port, cid);
    }
}

/* Construct the OUT destination + RNS::Link and wire callbacks. The
 * target identity must already be recallable. Runs on the rnsd task. */
static bool linkKickoff(link_conn_t& c)
{
    RNS::Identity target = RNS::Identity::recall(c.dest_hash);
    if (!target) return false;

    RNS::Identity local{RNS::Type::NONE};
    if (!linkLoadIdentity(c.identity_key, local)) {
        c.state = LST_FAILED;
        storageBegin();
        linkSetError(c, "no_identity");
        linkPublishState(c);
        storageEnd();
        return true;   /* terminal — caller stops retrying */
    }

    std::string app_name = c.aspect, aspects;
    auto dot = c.aspect.find('.');
    if (dot != std::string::npos) {
        app_name = c.aspect.substr(0, dot);
        aspects  = c.aspect.substr(dot + 1);
    }
    try {
        RNS::Destination out_dest(target, RNS::Type::Destination::OUT,
                                  RNS::Type::Destination::SINGLE,
                                  app_name.c_str(), aspects.c_str());
        /* dest_hash is a one-way function of (identity, aspect) and the
         * caller passed both — verify they agree. A mismatch means the
         * aspect doesn't belong to the hash we recalled/path-requested, so
         * the Link would address a different destination than intended.
         * Fail terminally rather than silently dial the wrong endpoint. */
        if (out_dest.hash() != c.dest_hash) {
            warn("link[%s]: aspect '%s' mismatches dest_hash %s (aspect derives %s)",
                 c.tag, c.aspect.c_str(), c.dest_hash.toHex().c_str(),
                 out_dest.hash().toHex().c_str());
            c.state = LST_FAILED;
            storageBegin();
            linkSetError(c, "aspect_mismatch");
            linkPublishState(c);
            storageEnd();
            return true;   /* terminal — caller stops retrying */
        }
        /* The link request carries a stamp, and its key may take a second to
         * find. Meanwhile the slot waits in awaiting_path — the one state
         * consumers read as "not yet" rather than "failed" — with its path
         * deadline stretched past the search, and onLinkKeysReady (or the next
         * tick) brings it back here. */
        RNS::Bytes lr_prv, lr_sig;
        switch (rnsdLinkKeys(c.dest_hash, lr_prv, lr_sig)) {
        case RNSD_LR_KEYS_PENDING: {
            double now = RNS::Utilities::OS::time();
            if (c.state != LST_AWAITING_PATH) {
                c.state = LST_AWAITING_PATH;
                c.path_asked_at = now;
                linkPublishState(c);
            }
            if (c.path_deadline < now + RNS::Cryptography::Stamps::LR_STAMP_TIMEOUT + 5.0)
                c.path_deadline = now + RNS::Cryptography::Stamps::LR_STAMP_TIMEOUT + 5.0;
            return false;
        }
        case RNSD_LR_KEYS_FAILED:
            c.state = LST_FAILED;
            storageBegin();
            linkSetError(c, "stamp_failed");
            linkPublishState(c);
            storageEnd();
            c.dead_at = RNS::Utilities::OS::time();
            return true;
        case RNSD_LR_KEYS_READY:
            break;
        }
        c.link = RNS::Link(out_dest, lr_prv, lr_sig);
        c.link.set_link_established_callback(onLinkEstablishedCb);
        c.link.set_link_closed_callback(onLinkClosedCb);
        c.link.set_packet_callback(onLinkPacketCb);
        linkWireResource(c.link);                 /* resource callbacks */
        c.state = LST_ESTABLISHING;

        /* Establishment timeout. A consumer-supplied value is THE timeout,
         * used verbatim. Otherwise the Link's own budget — the next hop's
         * first-hop timeout plus ESTABLISHMENT_TIMEOUT_PER_HOP (6 s) per hop,
         * as the initiator in Link.cpp sets it — plus the same 6 s per hop
         * again: a relay under a SUPE hold keeps a link request for tens of
         * seconds, and the Python reference's initiator budget is the first
         * hop alone. Pushed back onto the Link so mR's own watchdog uses
         * this deadline rather than its shorter one. */
        double estab;
        const char* estab_src;
        if (c.link_timeout_ms != 0) {
            estab = (double)c.link_timeout_ms / 1000.0;
            estab_src = "supplied";
        } else {
            int hops = (int)RNS::Transport::hops_to(c.dest_hash);
            /* Defensive: kickoff is gated on has_path(), so hops is < PATHFINDER_M
             * here — but never let the "no path" hop sentinel (128) inflate the
             * budget to ~13 min if this is reached another way. */
            if (hops >= (int)RNS::Type::Transport::PATHFINDER_M) hops = 1;
            estab = c.link.establishment_timeout()
                  + (double)RNS::Type::Link::ESTABLISHMENT_TIMEOUT_PER_HOP
                    * (double)std::max(1, hops);
            estab_src = "calculated";
        }
        c.link.establishment_timeout(estab);
        c.attempt_at = RNS::Utilities::OS::time();
        c.estab_deadline = c.attempt_at + estab;
        if (c.attempts < 255) c.attempts++;
        /* Publish the budget, not just log it. A consumer waiting on this link
         * has to outlast it or it tears down an establishment that was still
         * within its own deadline — and the budget is ours to compute (it
         * scales with the next hop's speed and the hop count), so a consumer
         * guessing at a constant is guessing wrong on every slow interface.
         * It is the budget of one attempt; `attempt` says which one this is. */
        storageBegin();
        linkSetInt(c, "estab_timeout_s", (int)(estab + 0.5));
        linkSetInt(c, "attempt", (int)c.attempts);
        linkPublishState(c);
        storageEnd();
        if (c.attempts > 1)
            info("link[%s]: attempt %u of %u", c.tag, (unsigned)c.attempts,
                 (unsigned)RNSD_LINK_ATTEMPTS);
        info("link[%s]: kickoff → %s aspect=%s estab_timeout=%.1fs (%s)", c.tag,
             c.dest_hash.toHex().c_str(), c.aspect.c_str(), estab, estab_src);
    } catch (const std::exception& e) {
        warn("link[%s]: kickoff threw: %s", c.tag, e.what());
        c.state = LST_FAILED;
        storageBegin();
        linkSetError(c, "ctor_threw");
        linkPublishState(c);
        storageEnd();
    }
    return true;
}

static void linkFreeSlot(link_conn_t& c)
{
    /* A request still outstanding when the link is reclaimed (establish
     * failure, no-path, remote close, consumer disconnect) will never get
     * a response — tell the consumer so it doesn't hang. Done before the
     * field resets below so req_task/port are still valid. After a normal
     * DONE the callbacks already cleared req_mrid, so this no-ops. */
    if (c.req_mrid.size())
        reqSendAux(c, RNSD_LINK_REQUEST_FAILED, nullptr, 0);
    if (c.pend_req_used)
        reqFailDirect(c.pend_req_task, c.pend_req_port, c.pend_req_cid);

    char prefix[64];
    snprintf(prefix, sizeof(prefix), "rnsd.links.%s", c.tag);
    {
        char k[96], lid[72];
        snprintf(k, sizeof(k), "%s.link_id", prefix);
        storageGetStr(k, lid, sizeof(lid), "");
        if (lid[0]) {
            snprintf(k, sizeof(k), "rnsd.links.byid.%s", lid);
            storageUnset(k);
        }
    }
    storageDeleteTree(prefix);
    if (c.handle >= 0) itsDisconnect(c.handle);
    c.used = false;
    c.handle = -1;
    c.last_activity = 0;
    c.link = RNS::Link{RNS::Type::NONE};
    c.dest_hash = RNS::Bytes();
    c.aspect.clear();
    c.identity_key.clear();
    c.pend_used = false;
    c.pend_dropped = 0;
    c.pend_bytes.clear();
    c.tx_receipt = RNS::PacketReceipt{RNS::Type::NONE};
    c.tx_receipt_deadline = 0;
    c.no_proofs = false;
    c.tx_count = c.rx_count = c.tx_published = c.rx_published = 0;
    c.last_out = c.last_in = 0;
    if (c.pend_res_used && c.pend_res_buf) free(c.pend_res_buf);
    c.pend_res_used = false;
    c.pend_res_buf = nullptr;
    c.pend_res_len = 0;
    c.pend_res_opaque = 0;
    c.consumer_task = nullptr;
    c.res_hash = RNS::Bytes();
    c.res_outbound = false;
    c.res_opaque = 0;
    c.req_mrid = RNS::Bytes();
    c.req_cid = 0;
    c.req_port = 0;
    c.req_task = nullptr;
    c.req_deadline = 0;
    c.pend_req_used = false;
    c.pend_req_path.clear();
    c.pend_req_data.clear();
    c.pend_req_cid = 0;
    c.pend_req_port = 0;
    c.pend_req_task = nullptr;
    c.hop_iface[0] = '\0';
    c.hop_bitrate = 0;
    c.heard_published = 0;
    c.ka_published = 0;
    c.pend_req_packed = false;
    c.pend_identify = false;
    c.pend_identify_key.clear();
    c.ident_packet = RNS::Packet{RNS::Type::NONE};
    c.ident_first = RNS::PacketReceipt{RNS::Type::NONE};
    c.ident_deadline = 0;
    c.ident_window = 0;
    c.ident_resent = false;
    c.attempts = 0;
    c.attempt_at = 0;
    c.state = LST_FREE;
}

/* True while a link packet is still waiting on its delivery proof — the link
 * counterpart of ourDestReceiptsPending(), and held at the floor for the same
 * reason: linkTick is what settles a proof that never comes. */
static bool linkTxReceiptsPending(void)
{
    if (!s_link_conns) return false;
    for (int j = 0; j < RNSD_MAX_LINK_CONNS; j++)
        if (s_link_conns[j].used &&
            (s_link_conns[j].tx_receipt || s_link_conns[j].ident_packet)) return true;
    return false;
}

/* Settle the identify's proof (linkIdentifyNow): proven, or resent once, or
 * given up on after the second window. */
static void linkIdentifyTick(link_conn_t& c, double now)
{
    if (!c.ident_packet) return;
    if (c.no_proofs) {                  /* nor will it prove the identify */
        c.ident_packet = RNS::Packet{RNS::Type::NONE};
        return;
    }
    RNS::PacketReceipt r = c.ident_packet.receipt();
    bool second = r && r.status() == RNS::Type::PacketReceipt::DELIVERED && c.ident_resent;
    bool first  = c.ident_first && c.ident_first.status() == RNS::Type::PacketReceipt::DELIVERED;
    if (!c.ident_resent && r && r.status() == RNS::Type::PacketReceipt::DELIVERED) first = true;
    if (first || second) {
        info("link[%s]: identify proven by the peer%s", c.tag,
             first ? "" : " (second copy)");
        c.ident_packet = RNS::Packet{RNS::Type::NONE};
        c.ident_first  = RNS::PacketReceipt{RNS::Type::NONE};
        return;
    }
    if (now < c.ident_deadline) return;
    if (!c.ident_resent && c.link && c.state == LST_ACTIVE) {
        c.ident_resent = true;
        c.ident_first  = r;
        c.ident_deadline = now + c.ident_window;
        info("link[%s]: identify not proven within %.1fs, sending it once more",
             c.tag, c.ident_window);
        if (c.ident_first) c.ident_first.set_timeout((int16_t)(2.0 * c.ident_window + 2.0));
        try {
            c.ident_packet.resend();
            RNS::PacketReceipt r2 = c.ident_packet.receipt();
            if (r2) r2.set_timeout((int16_t)(c.ident_window + 2.0));
        } catch (const std::exception& e) {
            warn("link[%s]: identify resend threw: %s", c.tag, e.what());
            c.ident_packet = RNS::Packet{RNS::Type::NONE};
        }
        return;
    }
    info("link[%s]: identify not proven (a peer that does not prove identifies, or both copies lost)",
         c.tag);
    c.ident_packet = RNS::Packet{RNS::Type::NONE};
}

/* Was the peer heard from recently enough that an establishment which got
 * nothing back is worth trying again? Its directory record carries the time of
 * the last packet it authored (Directory's last_alive), and any stamp within
 * RNSD_ALIVE_WINDOW_S counts, at every distance. `age` is set to the stamp's
 * age in seconds, -1 when there is none. */
static bool linkPeerAlive(const link_conn_t& c, double now, int* age)
{
    *age = -1;
    if (c.dest_hash.size() != RNSD_DEST_HASH_LEN) return false;
    rdir_entry_t e;
    if (!rdirPeekEntry(c.dest_hash.data(), &e) || e.last_alive == 0) return false;
    *age = (int)(now - (double)e.last_alive);
    return now - (double)e.last_alive <= RNSD_ALIVE_WINDOW_S;
}

/* A fresh establishment for the same consumer after one timed out: new keys, a
 * new link id, the same outboxes. Back through the path wait when the route
 * went with the failed attempt. */
static void linkRetry(link_conn_t& c, double now)
{
    if (RNS::Transport::has_path(c.dest_hash) && RNS::Identity::recall(c.dest_hash)) {
        c.state = LST_ESTABLISHING;
        linkKickoff(c);
        return;
    }
    c.state = LST_AWAITING_PATH;
    c.estab_deadline = 0;
    int path_to_s = rnsdPathBudgetS();
    c.path_deadline = now + (path_to_s > 0 ? path_to_s : 30);
    c.path_asked_at = now;
    linkPublishState(c);
    info("link[%s]: no path for %s, requesting path before the next attempt",
         c.tag, c.dest_hash.toHex().c_str());
    try { RNS::Transport::request_path(c.dest_hash); }
    catch (const std::exception& e) { warn("link[%s]: request_path threw: %s", c.tag, e.what()); }
}

/* 1 Hz from the rnsd loop (tickPhase 0), beside ourDestTickPending. */
static void linkTick(void)
{
    if (!s_link_conns) return;
    double now = RNS::Utilities::OS::time();

    for (int j = 0; j < RNSD_MAX_LINK_CONNS; j++) {
        link_conn_t& c = s_link_conns[j];
        if (!c.used) continue;

        /* Publish the consumer packet counters (counted on the hot path). */
        if (c.tx_count != c.tx_published || c.rx_count != c.rx_published) {
            storageBegin();
            if (c.tx_count != c.tx_published) {
                linkSetInt(c, "tx_packets", (int)c.tx_count);
                linkSetInt(c, "last_outbound_s", (int)c.last_out);
            }
            if (c.rx_count != c.rx_published) {
                linkSetInt(c, "rx_packets", (int)c.rx_count);
                linkSetInt(c, "last_inbound_s", (int)c.last_in);
            }
            storageEnd();
            c.tx_published = c.tx_count;
            c.rx_published = c.rx_count;
        }

        if (c.state == LST_ACTIVE) {
            linkPublishHop(c);
            linkPublishHeard(c, now);
        }

        /* Settle the outstanding packet delivery-proof receipt, if any.
         * mR validates link-packet proofs (flipping the receipt to
         * DELIVERED) but never fires timeout callbacks, so poll status —
         * the receipt object is shared with Transport's _receipts list. */
        if (c.tx_receipt) {
            RNS::Type::PacketReceipt::Status pst = c.tx_receipt.status();
            if (pst == RNS::Type::PacketReceipt::DELIVERED) {
                /* µR timed this one itself, from the packet going out to its
                 * proof validating. Publish it with the counter, in the same
                 * transaction: a consumer watching tx_proven move (lxmf's
                 * Ping) then reads a measurement instead of timing the poll
                 * that noticed — this tick runs at 1 Hz, so its own clock
                 * would round a 200 ms round trip up to a second. */
                int rtt_ms = (int)(c.tx_receipt.get_rtt() * 1000.0);
                storageBegin();
                linkSetInt(c, "tx_rtt_ms", rtt_ms);
                linkBumpInt(c, "tx_proven");
                storageEnd();
                info("link[%s]: packet delivery proven (rtt=%d ms)", c.tag, rtt_ms);
                c.tx_receipt = RNS::PacketReceipt{RNS::Type::NONE};
                c.tx_receipt_deadline = 0;
            } else if (pst != RNS::Type::PacketReceipt::SENT ||
                       (c.tx_receipt_deadline != 0 &&
                        now >= c.tx_receipt_deadline)) {
                linkBumpInt(c, "proof_timeouts");
                info("link[%s]: packet delivery proof timed out", c.tag);
                c.tx_receipt = RNS::PacketReceipt{RNS::Type::NONE};
                c.tx_receipt_deadline = 0;
            }
        }

        linkIdentifyTick(c, now);

        /* Request timeout backstop. µR does not drive RequestReceipt
         * timeouts (the upstream response-timeout thread isn't ported),
         * so fail the consumer here if no response arrived in time. */
        if (c.req_mrid.size() && c.req_deadline != 0 && now >= c.req_deadline) {
            warn("link[%s]: request timed out (cid=%u)", c.tag, (unsigned)c.req_cid);
            char k[96];
            linkKey(c, "request.state", k, sizeof(k)); storageSet(k, "timeout");
            reqSendAux(c, RNSD_LINK_REQUEST_FAILED, nullptr, 0);
            c.req_mrid     = RNS::Bytes();
            c.req_deadline = 0;
        }

        switch (c.state) {
        case LST_AWAITING_PATH:
            if (RNS::Transport::has_path(c.dest_hash) && RNS::Identity::recall(c.dest_hash)) {
                RNS::Interface oif = RNS::Transport::next_hop_interface(c.dest_hash);
                info("link[%s]: path found for %s via %s (hops=%u)",
                     c.tag, c.dest_hash.toHex().c_str(),
                     oif ? oif.toString().c_str() : "<none>",
                     (unsigned)RNS::Transport::hops_to(c.dest_hash));
                linkKickoff(c);
            } else if (now - c.path_asked_at >= RNSD_PATH_REASK_S && now < c.path_deadline) {
                /* A question or its answer lost on a radio would otherwise
                 * cost the whole budget; paced, because every question is a
                 * walk across the radio. */
                c.path_asked_at = now;
                try { RNS::Transport::request_path(c.dest_hash); }
                catch (const std::exception& e) { warn("link[%s]: request_path threw: %s", c.tag, e.what()); }
            } else if (now >= c.path_deadline) {
                warn("link[%s]: no path within budget", c.tag);
                c.state = LST_FAILED;
                storageBegin();
                linkSetError(c, "no_path");
                linkPublishState(c);
                storageEnd();
                c.dead_at = now;
            }
            break;

        case LST_ESTABLISHING:
            if (c.estab_deadline != 0 && now >= c.estab_deadline) {
                /* The wrapper leaves the slot before teardown, so the closed
                 * callback it fires finds no slot to act on. */
                RNS::Link old = c.link;
                c.link = RNS::Link{RNS::Type::NONE};
                try { if (old) old.teardown(); } catch (...) {}
                /* As upstream does for a link that never established: the next
                 * hop may be gone (an interface down on the far side), so a
                 * retry rediscovers the path instead of re-dialling it. */
                try { RNS::Transport::expire_path(c.dest_hash); }
                catch (const std::exception& e) { warn("link[%s]: expire_path threw: %s", c.tag, e.what()); }
                int age = -1;
                bool alive = linkPeerAlive(c, now, &age);
                if (alive && c.attempts < RNSD_LINK_ATTEMPTS) {
                    info("link[%s]: establishment timed out; peer alive %ds ago, "
                         "path expired, trying a fresh link", c.tag, age);
                    linkRetry(c, now);
                    break;
                }
                warn("link[%s]: establishment timed out after %u attempt(s) (%s)",
                     c.tag, (unsigned)c.attempts, alive ? "alive" : "unseen");
                c.state = LST_FAILED;
                storageBegin();
                linkSetError(c, "establish_timeout");
                linkSetStr(c, "estab_budget", alive ? "alive" : "unseen");
                linkPublishState(c);
                storageEnd();
                c.dead_at = now;
            }
            break;

        case LST_CLOSED:
        case LST_FAILED:
            /* Grace so subscribers see the terminal state, then reclaim. */
            if (c.dead_at == 0) c.dead_at = now;
            if (now - c.dead_at >= 3.0) linkFreeSlot(c);
            break;

        default:
            break;
        }
    }
}

static int onLinkConnect(int handle, const void* data, size_t len)
{
    if (len != sizeof(rnsd_link_connect_t)) {
        err("link connect: bad payload len %zu (want %zu)",
            len, sizeof(rnsd_link_connect_t));
        return -1;
    }
    rnsd_link_connect_t req;
    memcpy(&req, data, sizeof(req));
    req.aspect[sizeof(req.aspect) - 1]             = '\0';
    req.identity_key[sizeof(req.identity_key) - 1] = '\0';
    req.tag[sizeof(req.tag) - 1]                   = '\0';

    if (req.tag[0] == '\0') { err("link connect: empty tag"); return -1; }
    if (link_conn_t* dup = linkFindByTag(req.tag)) {
        if (dup->handle >= 0) {
            /* A live consumer still holds this tag — genuine duplicate. */
            err("link connect: duplicate tag '%s' (still active)", req.tag);
            return -1;
        }
        /* Handle gone but the slot is still mid-teardown (its 3 s terminal
         * grace, or being freed this same tick). A same-tag reopen is
         * legitimate — reclaim the slot and establish fresh. */
        info("link[%s]: reclaiming closing slot for reopen", dup->tag);
        linkFreeSlot(*dup);
    }
    link_conn_t* c = linkAlloc();
    if (!c) { err("link connect: no slots"); return -1; }

    c->used   = true;
    c->handle = handle;
    c->ref    = (int)(c - s_link_conns);
    safeStrncpy(c->tag, req.tag, sizeof(c->tag));
    c->dest_hash    = RNS::Bytes(req.dest_hash, RNSD_DEST_HASH_LEN);
    c->aspect       = req.aspect;
    c->identity_key = req.identity_key;
    c->opened_at    = RNS::Utilities::OS::time();
    c->last_activity = c->opened_at;
    c->dead_at      = 0;
    c->estab_deadline = 0;
    c->pend_used    = false;
    c->pend_dropped = 0;
    c->pend_bytes.clear();
    c->pend_res_used = false;
    c->pend_res_buf = nullptr;
    c->pend_res_len = 0;
    c->pend_res_opaque = 0;
    c->consumer_task = itsRemoteTask(handle);   /* resource aux target */
    c->res_hash      = RNS::Bytes();
    c->res_outbound  = false;
    c->res_opaque    = 0;
    c->req_mrid      = RNS::Bytes();
    c->req_cid       = 0;
    c->req_port      = 0;
    c->req_task      = nullptr;
    c->req_deadline  = 0;
    c->pend_req_used = false;
    c->pend_req_path.clear();
    c->pend_req_data.clear();
    c->pend_req_cid  = 0;
    c->pend_req_port = 0;
    c->pend_req_task = nullptr;
    c->pend_req_packed = false;
    c->pend_identify = false;
    c->pend_identify_key.clear();
    c->ident_packet = RNS::Packet{RNS::Type::NONE};
    c->ident_first = RNS::PacketReceipt{RNS::Type::NONE};
    c->ident_deadline = 0;
    c->ident_resent = false;
    c->attempts = 0;
    c->attempt_at = 0;

    int path_to_s = rnsdPathBudgetS();
    if (req.path_timeout_ms != 0) path_to_s = (int)(req.path_timeout_ms / 1000);
    c->path_deadline = c->opened_at + (path_to_s > 0 ? path_to_s : 30);
    c->path_asked_at = c->opened_at;
    c->link_timeout_ms = req.link_timeout_ms;   /* 0 = ref-impl budget (linkKickoff) */

    /* Initial state tree. storageSet (not Default) so the browser /
     * consumer subscribers fire on every field. */
    storageBegin();
    linkSetStr(*c, "direction", "out");
    linkSetStr(*c, "aspect", c->aspect.c_str());
    linkSetStr(*c, "remote_hash", c->dest_hash.toHex().c_str());
    linkSetInt(*c, "opened_s", (int)c->opened_at);
    linkSetStr(*c, "last_error", "");
    storageEnd();

    /* Require BOTH a path and a recallable identity before establishing (mirrors
     * chanConnect): a cached identity alone (recall() true) does not mean the
     * path table still has a route — an announced-but-now-unreachable node still
     * recalls an identity but has no next hop, so the link request is silently
     * dropped and the establish just retransmits into the void for the whole
     * estab_timeout (base + 6 s × hops, ~774 s at the no-path hop sentinel 128).
     * That 13-minute flood is what wedged the device. Otherwise wait for the
     * path; if none lands by path_deadline the tick fails it fast with "no_path". */
    if (RNS::Transport::has_path(c->dest_hash) && RNS::Identity::recall(c->dest_hash)) {
        c->state = LST_ESTABLISHING;
        linkPublishState(*c);
        linkKickoff(*c);
    } else {
        c->state = LST_AWAITING_PATH;
        linkPublishState(*c);
        info("link[%s]: no path for %s, requesting path",
             c->tag, c->dest_hash.toHex().c_str());
        try { RNS::Transport::request_path(c->dest_hash); }
        catch (const std::exception& e) {
            warn("link[%s]: request_path threw: %s", c->tag, e.what());
        }
    }
    return c->ref;
}

static void linkConsumerSend(link_conn_t* c, const uint8_t* buf, size_t n)
{
    if (c->state == LST_ACTIVE && c->link) {
        if (n > c->link.get_mdu()) {
            warn("link[%s]: oversize send %zuB", c->tag, n);
            linkSetError(*c, "oversize");
            return;
        }
        try {
            RNS::Packet pkt(c->link, RNS::Bytes(buf, n));
            /* A receipt no proof will settle still sits in internal RAM until
             * it times out; at a streaming consumer's packet rate those
             * exhaust the heap. */
            if (c->no_proofs) pkt.create_receipt(false);
            linkTrackTxReceipt(*c, pkt.send());
            linkTouch(*c);
            c->tx_count++;
            c->last_out = RNS::Utilities::OS::time();
        } catch (const std::exception& e) {
            warn("link[%s]: send threw: %s", c->tag, e.what());
            linkSetError(*c, "send_threw");
        }
        return;
    }

    /* Pre-active: one-packet outbox, drop-newer. */
    if (c->pend_used) {
        if (c->pend_dropped++ == 0) {
            warn("link[%s]: send queue full, dropping newer %zuB", c->tag, n);
            linkSetError(*c, "send_queue_full");
        }
        return;
    }
    c->pend_used = true;
    c->pend_bytes.assign(buf, buf + n);
}

/* Drains every queued packet: a recv dispatch is not owed per packet, so a
 * consumer sending a steady stream would otherwise back up its port. */
static void onLinkRecv(int handle, size_t /*bytesAvail*/)
{
    PSRAM_BSS static uint8_t buf[2048];
    for (;;) {
        link_conn_t* c = linkFindByHandle(handle);
        if (!c) return;
        size_t n = itsRecv(handle, buf, sizeof(buf), 0);
        if (n == 0) return;
        linkConsumerSend(c, buf, n);
    }
}

static void onLinkDisconnect(int ref)
{
    if (ref < 0 || ref >= RNSD_MAX_LINK_CONNS) return;
    link_conn_t& c = s_link_conns[ref];
    if (!c.used) return;
    /* ITS lifetime == Link lifetime: the consumer's handle is gone, so the
     * Link goes with it. No parking — a consumer that wants the Link warm
     * keeps its handle open. Null our handle first so linkFreeSlot won't
     * re-disconnect it, tear the mR Link down, then free the slot + tag
     * (immediately, so a same-tag reopen FIFO-after this sees it gone). */
    c.handle = -1;
    info("link[%s]: consumer detached, tearing down", c.tag);
    try { if (c.link) c.link.teardown(); } catch (...) {}
    c.link  = RNS::Link{RNS::Type::NONE};
    c.state = LST_CLOSED;
    linkPublishState(c);
    linkFreeSlot(c);
}

/* Out-of-band aux frames on RNSD_PORT_LINK (big resource sends, link
 * requests). Runs on the rnsd task (itsOnAux dispatches on the registering
 * task), where mR Link state must be touched. Link teardown is not an aux
 * op — closing the consumer's ITS handle (itsDisconnect) tears the Link
 * down via onLinkDisconnect. */
static void onLinkAux(TaskHandle_t sender, const void* data, size_t len)
{
    if (len < 1) return;
    uint8_t op = ((const uint8_t*)data)[0];

    if (op == RNSD_LINK_AUX_SEND_RESOURCE) {
        if (len < sizeof(rnsd_link_send_resource_t)) {
            warn("link: short SEND_RESOURCE aux %zu", len);
            return;
        }
        rnsd_link_send_resource_t req;
        memcpy(&req, data, sizeof(req));
        req.tag[sizeof(req.tag) - 1] = '\0';
        void* buf = req.buf;            /* rnsd owns this now */
        link_conn_t* c = linkFindByTag(req.tag);
        if (!c) {
            warn("link[%s]: SEND_RESOURCE for unknown link", req.tag);
            if (buf) free(buf);
            return;
        }
        if (c->pend_res_used || c->res_hash.size()) {
            warn("link[%s]: resource already pending/in-flight, dropping",
                 c->tag);
            if (buf) free(buf);
            return;
        }
        if (!c->link || c->state != LST_ACTIVE) {
            /* lxmf opens the link then immediately sends; the async
             * handshake (~200 ms) isn't done yet. Defer to
             * onLinkEstablishedCb (mirrors the one-packet outbox). */
            c->pend_res_used   = true;
            c->pend_res_buf    = buf;
            c->pend_res_len    = req.len;
            c->pend_res_opaque = req.opaque_id;
            info("link[%s]: SEND_RESOURCE deferred (link %s) %uB",
                 c->tag, lstName(c->state), (unsigned)req.len);
            return;
        }
        linkStartOutboundResource(*c, buf, req.len, req.opaque_id);
        return;
    }

    if (op == RNSD_LINK_AUX_IDENTIFY) {
        if (len < sizeof(rnsd_link_identify_t)) {
            warn("link: short IDENTIFY aux %zu", len);
            return;
        }
        rnsd_link_identify_t req;
        memcpy(&req, data, sizeof(req));
        req.tag[sizeof(req.tag) - 1] = '\0';
        req.identity_key[sizeof(req.identity_key) - 1] = '\0';
        link_conn_t* c = linkFindByTag(req.tag);
        if (!c) { warn("link[%s]: IDENTIFY for unknown link", req.tag); return; }
        if (!c->link || c->state != LST_ACTIVE) {
            /* A link still coming up holds the identify and runs it at
             * establish, ahead of any deferred request — that is the whole
             * point for a consumer identifying for the session rather than
             * after a delivery. A link already past ACTIVE has nothing to
             * hold it for: losing it there is the pre-identify behaviour. */
            if (c->state == LST_AWAITING_PATH || c->state == LST_ESTABLISHING) {
                c->pend_identify     = true;
                c->pend_identify_key = req.identity_key;
                info("link[%s]: IDENTIFY deferred (link %s)",
                     c->tag, lstName(c->state));
            } else {
                warn("link[%s]: IDENTIFY on non-active link (%s)",
                     c->tag, lstName(c->state));
            }
            return;
        }
        linkIdentifyNow(*c, req.identity_key);
        return;
    }

    if (op == RNSD_LINK_AUX_PROOFS) {
        if (len < sizeof(rnsd_link_proofs_t)) {
            warn("link: short PROOFS aux %zu", len);
            return;
        }
        rnsd_link_proofs_t req;
        memcpy(&req, data, sizeof(req));
        req.tag[sizeof(req.tag) - 1] = '\0';
        link_conn_t* c = linkFindByTag(req.tag);
        if (!c) { warn("link[%s]: PROOFS for unknown link", req.tag); return; }
        c->no_proofs = !req.expect;
        if (c->no_proofs) {
            c->tx_receipt = RNS::PacketReceipt{RNS::Type::NONE};
            c->tx_receipt_deadline = 0;
        }
        return;
    }

    if (op == RNSD_LINK_AUX_REQUEST) {
        if (len < sizeof(rnsd_link_request_t)) {
            warn("link: short REQUEST aux %zu", len);
            return;
        }
        rnsd_link_request_t hdr;
        memcpy(&hdr, data, sizeof(hdr));
        hdr.tag[sizeof(hdr.tag) - 1] = '\0';
        if (len < sizeof(hdr) + (size_t)hdr.path_len + (size_t)hdr.data_len) {
            warn("link[%s]: REQUEST aux truncated (have %zu, need %zu)", hdr.tag,
                 len, sizeof(hdr) + (size_t)hdr.path_len + (size_t)hdr.data_len);
            reqFailDirect(sender, hdr.resp_port, hdr.req_id);
            return;
        }
        const uint8_t* p = (const uint8_t*)data + sizeof(hdr);
        std::string          path((const char*)p, hdr.path_len);
        std::vector<uint8_t> rdata(p + hdr.path_len,
                                   p + hdr.path_len + hdr.data_len);
        link_conn_t* c = linkFindByTag(hdr.tag);
        if (!c) {
            warn("link[%s]: REQUEST for unknown link", hdr.tag);
            reqFailDirect(sender, hdr.resp_port, hdr.req_id);
            return;
        }
        if (c->state != LST_ACTIVE || !c->link) {
            /* Defer until ACTIVE (one pending request, mirrors pend_res). */
            if (c->pend_req_used || c->req_mrid.size()) {
                warn("link[%s]: request already pending/in-flight, dropping",
                     c->tag);
                reqFailDirect(sender, hdr.resp_port, hdr.req_id);
                return;
            }
            c->pend_req_used = true;
            c->pend_req_path = path;
            c->pend_req_data = rdata;
            c->pend_req_cid  = hdr.req_id;
            c->pend_req_port = hdr.resp_port;
            c->pend_req_task = sender;
            c->pend_req_packed = (hdr.data_packed != 0);
            info("link[%s]: REQUEST deferred (link %s) path='%s'",
                 c->tag, lstName(c->state), path.c_str());
            return;
        }
        linkStartRequest(*c, path, rdata, hdr.req_id, hdr.resp_port, sender,
                         hdr.data_packed != 0);
        return;
    }
}

/* ─────────────── inbound Link → consumer forwarding ───────────────
 *
 * A consumer that has an RNSD_PORT_DEST handle sends RNSD_DEST_LINK_LISTEN
 * with an inbox port; rnsd flips accepts_links(true) on that IN
 * destination and sets *this* as its Destination-level established
 * callback. mR fires it (Link.cpp:539,
 * `_owner.callbacks()._link_established`) once an inbound Link reaches
 * ACTIVE. We slot it into the shared s_link_conns table (direction
 * "in"), reuse the outbound packet/closed thunks (sameLink resolves the
 * slot), and itsConnectByTaskHandle back to the registered consumer
 * with an rnsd_link_incoming_t describing the remote. Consumer→link
 * sends and consumer detach reuse onLinkRecv / onLinkDisconnect. */
static void onIncomingLinkEstablished(RNS::Link& link)
{
    RNS::Bytes local = link.destination().hash();   /* our IN dest (set
                                                       by validate_request) */
    our_dest_t* mc = ourDestFindByDestHash(local);
    if (!mc || !mc->link_listener_task || mc->link_inbox_port == 0) {
        warn("inlink: LR on %s with no listener — tearing down",
             local.toHex().c_str());
        try { link.teardown(); } catch (...) {}
        return;
    }
    link_conn_t* c = linkAlloc();
    if (!c) {
        warn("inlink: no slots — tearing down");
        try { link.teardown(); } catch (...) {}
        return;
    }
    std::string lid = link.link_id().toHex();
    std::string tag = "in." + lid.substr(0, 8);

    c->used   = true;
    c->handle = -1;
    c->ref    = (int)(c - s_link_conns);
    safeStrncpy(c->tag, tag.c_str(), sizeof(c->tag));
    c->dest_hash    = local;
    c->aspect       = mc->req.aspect;
    c->identity_key.clear();
    c->state        = LST_ACTIVE;
    c->link         = link;          /* copy shares shared_ptr<LinkData> */
    c->opened_at    = RNS::Utilities::OS::time();
    c->last_activity = c->opened_at;
    c->dead_at      = 0;
    c->estab_deadline = 0;
    c->pend_used    = false;
    c->pend_dropped = 0;
    c->pend_bytes.clear();
    c->pend_res_used = false;
    c->pend_res_buf = nullptr;
    c->pend_res_len = 0;
    c->pend_res_opaque = 0;

    link.set_packet_callback(onLinkPacketCb);
    link.set_link_closed_callback(onLinkClosedCb);
    /* Peers backchannel-identify *after* their first delivery (upstream
     * LXMRouter), so the identity nearly always lands post-accept —
     * publish it from the callback when it does. */
    link.set_remote_identified_callback(onLinkRemoteIdentifiedCb);
    linkWireResource(link);                       /* resource callbacks */
    c->consumer_task = mc->link_listener_task;     /* resource aux target */
    c->res_hash      = RNS::Bytes();
    c->res_outbound  = false;
    c->res_opaque    = 0;

    RNS::Bytes rid;
    {
        const RNS::Identity& ri = link.get_remote_identity();
        if (ri) rid = ri.hash();
    }

    storageBegin();
    linkSetStr(*c, "direction", "in");
    linkSetStr(*c, "aspect", c->aspect.c_str());
    linkSetStr(*c, "local_hash", local.toHex().c_str());
    if (rid) {
        linkSetStr(*c, "remote_identity", rid.toHex().c_str());
        /* Identified before accept (rare) — publish remote_dest here since
         * the identified callback already fired without a slot to land in. */
        try {
            RNS::Bytes rdest = RNS::Destination::hash_from_name_and_identity(
                c->aspect.c_str(), link.get_remote_identity());
            linkSetStr(*c, "remote_dest", rdest.toHex().c_str());
        } catch (const std::exception& e) {
            warn("inlink[%s]: remote_dest derivation threw: %s", c->tag, e.what());
        }
    }
    linkSetStr(*c, "link_id", lid.c_str());
    linkSetInt(*c, "mtu", (int)link.get_mtu());
    linkSetInt(*c, "opened_s", (int)c->opened_at);
    linkSetInt(*c, "activated_s", (int)c->opened_at);
    linkSetStr(*c, "last_error", "");
    linkPublishHop(*c);
    linkPublishState(*c);
    {
        char k[96];
        snprintf(k, sizeof(k), "rnsd.links.byid.%s", lid.c_str());
        storageSet(k, c->tag);
    }
    storageEnd();

    rnsd_link_incoming_t pl = {};
    safeStrncpy(pl.tag, c->tag, sizeof(pl.tag));
    if (link.link_id().size() >= 16)
        memcpy(pl.link_id, link.link_id().data(), 16);
    if (rid.size() >= 16) memcpy(pl.remote_identity_hash, rid.data(), 16);
    if (local.size() >= 16) memcpy(pl.local_dest_hash, local.data(), 16);
    pl.mtu = link.get_mtu();

    int h = itsConnectByTaskHandle(mc->link_listener_task,
                                   mc->link_inbox_port,
                                   &pl, sizeof(pl), pdMS_TO_TICKS(2000),
                                   c->ref, onLinkRecv, onLinkDisconnect);
    if (h < 0) {
        warn("inlink[%s]: consumer unreachable (%d), tearing down",
             c->tag, h);
        linkSetError(*c, "consumer_unreachable");
        try { link.teardown(); } catch (...) {}
        c->link  = RNS::Link{RNS::Type::NONE};
        c->state = LST_FAILED;
        c->dead_at = RNS::Utilities::OS::time();
        return;   /* linkTick reclaims after grace */
    }
    c->handle = h;
    info("inlink[%s]: ACTIVE link_id=%s mtu=%u → consumer port %u",
         c->tag, lid.c_str(), (unsigned)link.get_mtu(),
         (unsigned)mc->link_inbox_port);
}

/* ═══════════════ RNSD_PORT_CHANNEL — reliable Channel consumer API ═══════════
 *
 * Mirrors the RNSD_PORT_LINK block above, but each slot owns a hidden Link plus
 * its Channel (Link::get_channel()). Consumer bytes are sent as reliable,
 * in-order Channel messages, and delivered messages are forwarded back to the
 * consumer's packet-mode handle. The Link is never exposed. Both the outbound
 * (rnsdChannelOpen) and inbound (rnsdDestListenChannels →
 * onIncomingChannelEstablished) paths share this one slot table — the same way
 * the link block shares s_link_conns for its two directions. Reuses the
 * link_state_t enum + lstName + sameLink + linkLoadIdentity helpers above. */

#define RNSD_MAX_CHAN_CONNS   8
#define RNSD_CHAN_MAX_OUTBOX  16   /* not-ready / pre-active buffered messages */

struct chan_conn_t {
    bool         used;
    int          handle;
    int          ref;
    char         tag[24];
    RNS::Bytes   dest_hash;
    std::string  aspect;
    std::string  identity_key;
    uint8_t      direction;        /* 0 = out, 1 = in */
    link_state_t state;
    RNS::Link    link{RNS::Type::NONE};      /* hidden — never exposed */
    RNS::Channel channel{RNS::Type::NONE};
    double       opened_at;
    double       last_activity;
    double       path_deadline;
    double       path_asked_at;
    double       estab_deadline;
    uint32_t     link_timeout_ms;
    double       dead_at;
    int          pub_outstanding = -1;  /* last `outstanding` published, so the
                                         * hot poll loop writes only on change */
    std::vector<std::vector<uint8_t>> outbox; /* messages awaiting a ready channel */

    /* Resource transfer on the hidden Link — the only way a Channel consumer
     * can carry a payload past the channel MDU, since it never sees the Link.
     * Same one-in-flight rule and the same aux lifecycle as the link table's,
     * resolved through chanResAdvertised / chanResConcluded. */
    TaskHandle_t consumer_task = nullptr;   /* where the resource aux goes */
    RNS::Bytes   res_hash;                  /* in-flight resource hash; empty = idle */
    bool         res_outbound = false;
    uint32_t     res_opaque = 0;
    /* Pre-active deferral: a consumer may open the channel and send at once,
     * before the handshake finishes. Hold the buffer and start the Resource
     * from the establish callback, exactly as the link table's pend_res_* does. */
    bool         pend_res_used = false;
    void*        pend_res_buf = nullptr;
    uint32_t     pend_res_len = 0;
    uint32_t     pend_res_opaque = 0;
};

static chan_conn_t* s_chan_conns = nullptr;

static chan_conn_t* chanFindByHandle(int handle) {
    for (int j = 0; j < RNSD_MAX_CHAN_CONNS; j++)
        if (s_chan_conns[j].used && s_chan_conns[j].handle == handle) return &s_chan_conns[j];
    return nullptr;
}
static chan_conn_t* chanFindByLink(const RNS::Link& l) {
    for (int j = 0; j < RNSD_MAX_CHAN_CONNS; j++)
        if (s_chan_conns[j].used && sameLink(s_chan_conns[j].link, l)) return &s_chan_conns[j];
    return nullptr;
}
static chan_conn_t* chanFindByTag(const char* tag) {
    for (int j = 0; j < RNSD_MAX_CHAN_CONNS; j++)
        if (s_chan_conns[j].used && strcmp(s_chan_conns[j].tag, tag) == 0) return &s_chan_conns[j];
    return nullptr;
}
static chan_conn_t* chanFindByResHash(const RNS::Bytes& h) {
    if (h.size() == 0) return nullptr;
    for (int j = 0; j < RNSD_MAX_CHAN_CONNS; j++)
        if (s_chan_conns[j].used && s_chan_conns[j].res_hash.size() &&
            s_chan_conns[j].res_hash == h) return &s_chan_conns[j];
    return nullptr;
}
static void chanTouch(chan_conn_t& c) { c.last_activity = RNS::Utilities::OS::time(); }

static void chanKey(const chan_conn_t& c, const char* field, char* out, size_t n) {
    snprintf(out, n, "rnsd.chan.%s.%s", c.tag, field);
}
static void chanSetStr(const chan_conn_t& c, const char* field, const char* v) {
    char k[96]; chanKey(c, field, k, sizeof(k)); storageSet(k, v);
}
static void chanSetInt(const chan_conn_t& c, const char* field, int v) {
    char k[96]; chanKey(c, field, k, sizeof(k)); storageSet(k, v);
}
static void chanBumpInt(chan_conn_t& c, const char* field) {
    char k[96]; chanKey(c, field, k, sizeof(k)); storageSet(k, storageGetInt(k, 0) + 1);
}
static void chanPublishState(chan_conn_t& c) { chanSetStr(c, "state", lstName(c.state)); }
static void chanSetError(chan_conn_t& c, const char* m) { chanSetStr(c, "last_error", m); }

static void chanFreeSlot(chan_conn_t& c) {
    if (c.channel) c.channel.set_receive_callback(nullptr, nullptr);
    if (c.link) { try { c.link.teardown(); } catch (...) {} }
    c.channel = RNS::Channel{RNS::Type::NONE};
    c.link    = RNS::Link{RNS::Type::NONE};
    if (c.tag[0]) {
        char p[64], k[96], lid[72];
        snprintf(p, sizeof(p), "rnsd.chan.%s", c.tag);
        snprintf(k, sizeof(k), "%s.link_id", p);
        storageGetStr(k, lid, sizeof(lid), "");
        if (lid[0]) {
            snprintf(k, sizeof(k), "rnsd.chan.byid.%s", lid);
            storageUnset(k);
        }
        storageDeleteTree(p);
    }
    if (c.handle >= 0) { itsDisconnect(c.handle); }
    c.used = false; c.handle = -1; c.ref = -1; c.tag[0] = '\0'; c.pub_outstanding = -1;
    c.dest_hash = RNS::Bytes(); c.aspect.clear(); c.identity_key.clear();
    c.direction = 0; c.state = LST_FREE;
    c.opened_at = c.last_activity = c.path_deadline = c.estab_deadline = c.dead_at = 0;
    c.link_timeout_ms = 0;
    c.outbox.clear();
    c.consumer_task = nullptr;
    c.res_hash = RNS::Bytes(); c.res_outbound = false; c.res_opaque = 0;
    if (c.pend_res_used && c.pend_res_buf) free(c.pend_res_buf);
    c.pend_res_used = false; c.pend_res_buf = nullptr;
    c.pend_res_len = 0; c.pend_res_opaque = 0;
}

static chan_conn_t* chanAlloc() {
    for (int j = 0; j < RNSD_MAX_CHAN_CONNS; j++)
        if (!s_chan_conns[j].used) return &s_chan_conns[j];
    chan_conn_t* victim = nullptr;
    for (int j = 0; j < RNSD_MAX_CHAN_CONNS; j++)
        if (!victim || s_chan_conns[j].last_activity < victim->last_activity) victim = &s_chan_conns[j];
    if (victim) {
        warn("chan: table full — evicting longest-idle tag=%s", victim->tag);
        chanFreeSlot(*victim);
        return victim;
    }
    return nullptr;
}

/* The channel ITS pipe frames every message as [msgtype:2 BE][payload], so a
 * consumer speaking a typed application protocol (rnsh, byte-identical to
 * upstream Reticulum) chooses the envelope msgtype per message and sees the
 * peer's. Opaque-bytes consumers simply prefix MSGTYPE_RAW. */
#define CHAN_MSGTYPE_PREFIX 2

/* bz2-decompress an rnsh stream chunk (it carries no uncompressed length, so
 * the caller bounds the output). Exposed via rnsd.h so rnsh can read compressed
 * StreamData frames from stock upstream peers. */
size_t rnsdBz2Decompress(const uint8_t* in, size_t in_len, uint8_t* out, size_t max_out) {
    RNS::Bytes decoded;
    if (!RNS::bz2_decompress_bounded(RNS::Bytes(in, in_len), max_out, decoded)) return 0;
    if (decoded.size() > max_out) return 0;
    if (decoded.size()) memcpy(out, decoded.data(), decoded.size());
    return decoded.size();
}

/* Delivered Channel message → consumer handle. ctx is the chan_conn_t*; the
 * message layer carries the opaque ctx so this needs no match-by-id. A short
 * itsSend timeout absorbs transient consumer backpressure (the channel already
 * proved+advanced this message, so a hard drop would break in-order delivery). */
static void onChannelMsgCb(void* ctx, uint16_t msgtype, const RNS::Bytes& data) {
    chan_conn_t* c = (chan_conn_t*)ctx;
    if (!c || !c->used || c->handle < 0) return;
    chanTouch(*c);
    PSRAM_BSS static uint8_t framed[2048];
    size_t n = data.size();
    if (n + CHAN_MSGTYPE_PREFIX > sizeof(framed)) {
        warn("chan[%s]: rx message %zuB too big to frame", c->tag, n);
        chanSetError(*c, "rx_oversize");
        return;
    }
    framed[0] = (uint8_t)(msgtype >> 8);
    framed[1] = (uint8_t)(msgtype & 0xFF);
    if (n) memcpy(framed + CHAN_MSGTYPE_PREFIX, data.data(), n);
    if (itsSend(c->handle, framed, n + CHAN_MSGTYPE_PREFIX, pdMS_TO_TICKS(50)) == 0) {
        warn("chan[%s]: rx overflow (%zuB dropped)", c->tag, n);
        chanSetError(*c, "rx_overflow");
    } else {
        chanBumpInt(*c, "rx_msgs");
    }
}

/* Split a framed [msgtype][payload] consumer message and send it as one typed
 * Channel envelope. Returns false if the channel is not ready (caller buffers). */
static bool chanSendFramed(chan_conn_t& c, const uint8_t* p, size_t n) {
    if (n < CHAN_MSGTYPE_PREFIX) return true;   /* malformed — drop, treat as sent */
    uint16_t msgtype = (uint16_t)((p[0] << 8) | p[1]);
    return c.channel.send(msgtype, RNS::Bytes(p + CHAN_MSGTYPE_PREFIX, n - CHAN_MSGTYPE_PREFIX));
}

/* Flush as many buffered messages as the channel window allows. */
static void chanFlushOutbox(chan_conn_t& c) {
    while (!c.outbox.empty() && c.channel && c.channel.is_ready_to_send()) {
        std::vector<uint8_t>& m = c.outbox.front();
        if (!chanSendFramed(c, m.data(), m.size())) break;
        c.outbox.erase(c.outbox.begin());
        chanBumpInt(c, "tx_msgs");
    }
}

/* ── Resources on a Channel's hidden Link ──
 *
 * A Channel slot never exposes its Link, so a consumer with a payload past the
 * channel MDU has nowhere else to put it. These mirror the link table's
 * resSendAux / linkStartOutboundResource / onResAdvertised / onResConcluded
 * against the channel table; the engine callbacks themselves are shared
 * (linkWireResource), and they fall through to here when the link table does
 * not recognise the Link or the resource hash. */

static void chanResSendAux(chan_conn_t& c, uint8_t opcode,
                           void* buf, uint32_t len, uint8_t flags)
{
    if (!c.consumer_task) {
        warn("chan[%s]: resource aux but no consumer task", c.tag);
        if (buf) free(buf);
        return;
    }
    rnsd_link_resource_done_t d = {};
    d.opcode = opcode;
    if (c.link && c.link.link_id().size() >= 16)
        memcpy(d.link_id, c.link.link_id().data(), 16);
    if (c.res_hash.size() >= 32) memcpy(d.resource_hash, c.res_hash.data(), 32);
    if (c.dest_hash.size() >= 16) memcpy(d.local_dest_hash, c.dest_hash.data(), 16);
    d.buf       = buf;
    d.len       = len;
    d.opaque_id = c.res_opaque;
    d.flags     = flags;
    if (!itsSendAuxByTaskHandle(c.consumer_task, RNSD_LINK_RESOURCE_AUX_PORT,
                                &d, sizeof(d), pdMS_TO_TICKS(2000))) {
        warn("chan[%s]: resource aux send failed (op=%s)",
             c.tag, lnkAuxOpName(opcode));
        if (buf) free(buf);   /* consumer never took ownership */
    }
}

static void chanStartOutboundResource(chan_conn_t& c, void* buf,
                                      uint32_t reqlen, uint32_t opaque)
{
    if (c.res_hash.size()) {
        warn("chan[%s]: resource already in flight, dropping send", c.tag);
        if (buf) free(buf);
        return;
    }
    try {
        RNS::Resource res(RNS::Bytes((const uint8_t*)buf, reqlen),
                          c.link, /*advertise=*/true,
                          /*auto_compress=*/false,
                          /*concluded=*/onResConcluded,
                          /*progress=*/nullptr);
        if (buf) free(buf);
        c.res_hash     = res.hash();
        c.res_outbound = true;
        c.res_opaque   = opaque;
        storageBegin();
        chanSetStr(c, "resource.state", "sending");
        chanSetInt(c, "resource.size",  (int)reqlen);
        storageEnd();
        info("chan[%s]: sending %uB resource (opaque=%u)",
             c.tag, (unsigned)reqlen, (unsigned)opaque);
    } catch (const std::exception& e) {
        warn("chan[%s]: resource send threw: %s", c.tag, e.what());
        if (buf) free(buf);
        chanResSendAux(c, RNSD_LINK_RESOURCE_FAILED, nullptr, 0, 0);
    }
}

static bool chanResAdvertised(const RNS::ResourceAdvertisement& adv)
{
    if (!s_chan_conns || !adv.link) return false;
    chan_conn_t* c = chanFindByLink(*adv.link);
    if (!c) { warn("resource adv: no slot"); return false; }

    /* The per-destination inbound gate, as on a plain link: an inbound channel
     * whose hosted destination is not accepting refuses the advertisement, so
     * nothing is transferred and nothing is proved. */
    if (c->direction == 1) {
        if (our_dest_t* od = ourDestFindByDestHash(c->dest_hash)) {
            if (!od->accept_inbound) {
                info("chan[%s]: dest not accepting — resource advertisement refused",
                     c->tag);
                return false;
            }
        }
    }
    if (c->res_hash.size()) {
        warn("chan[%s]: resource already in flight, rejecting", c->tag);
        return false;
    }
    uint32_t maxsz = (uint32_t)storageGetInt("s.lxmf.max_resource_size", 262144);
    if (adv.d > maxsz) {
        warn("chan[%s]: resource %uB > max %uB, rejecting",
             c->tag, (unsigned)adv.d, (unsigned)maxsz);
        return false;
    }
    c->res_hash     = adv.h;
    c->res_outbound = false;
    c->res_opaque   = 0;
    storageBegin();
    chanSetStr(*c, "resource.state", "receiving");
    chanSetInt(*c, "resource.size",  (int)adv.d);
    chanSetInt(*c, "resource.parts", (int)adv.n);
    storageEnd();
    info("chan[%s]: accepting resource %uB (%u parts)",
         c->tag, (unsigned)adv.d, (unsigned)adv.n);
    return true;
}

static bool chanResConcluded(const RNS::Resource& r)
{
    if (!s_chan_conns) return false;
    chan_conn_t* c = chanFindByResHash(r.hash());
    if (!c) return false;

    bool ok = (r.status() == RNS::Type::Resource::COMPLETE);
    if (ok && !c->res_outbound) {
        const RNS::Bytes& d = r.data();
        size_t len = d.size();
        void* buf = (len > 0) ? gp_alloc(len) : nullptr;
        if (len > 0 && !buf) {
            warn("chan[%s]: resource malloc %zuB failed", c->tag, len);
            chanResSendAux(*c, RNSD_LINK_RESOURCE_FAILED, nullptr, 0, 0);
        } else {
            if (len > 0) memcpy(buf, d.data(), len);
            chanSetStr(*c, "resource.state", "received");
            info("chan[%s]: inbound resource complete %zuB → consumer", c->tag, len);
            chanResSendAux(*c, RNSD_LINK_RESOURCE_INBOUND_DONE, buf, (uint32_t)len, 0);
        }
    } else if (ok && c->res_outbound) {
        chanSetStr(*c, "resource.state", "sent");
        info("chan[%s]: outbound resource delivered (proof ok)", c->tag);
        chanResSendAux(*c, RNSD_LINK_RESOURCE_OUTBOUND_DONE, nullptr, 0, 0);
    } else {
        char st[24];
        snprintf(st, sizeof(st), "failed:%s:%d",
                 c->res_outbound ? "out" : "in", (int)r.status());
        chanSetStr(*c, "resource.state", st);
        warn("chan[%s]: resource %s failed (status=%s)", c->tag,
             c->res_outbound ? "outbound" : "inbound",
             resStatusName((int)r.status()));
        chanResSendAux(*c, RNSD_LINK_RESOURCE_FAILED, nullptr, 0, 0);
    }
    c->res_hash     = RNS::Bytes();
    c->res_outbound = false;
    c->res_opaque   = 0;
    return true;
}

/* Out-of-band aux on RNSD_PORT_CHANNEL: the big-Resource send. Mirrors
 * onLinkAux, resolving the tag against the channel table. */
static void onChannelAux(TaskHandle_t /*sender*/, const void* data, size_t len)
{
    if (!data || len < 1) return;
    uint8_t op = *(const uint8_t*)data;
    if (op != RNSD_CHAN_AUX_SEND_RESOURCE) {
        warn("chan aux: unknown opcode 0x%02x", (unsigned)op);
        return;
    }
    if (len < sizeof(rnsd_link_send_resource_t)) {
        err("chan aux: SEND_RESOURCE too short (%zu)", len);
        return;
    }
    rnsd_link_send_resource_t req;
    memcpy(&req, data, sizeof(req));
    char tag[24]; safeStrncpy(tag, req.tag, sizeof(tag));
    void* buf = req.buf;
    chan_conn_t* c = chanFindByTag(tag);
    if (!c) {
        warn("chan aux: no channel tagged '%s' — freeing %uB", tag, (unsigned)req.len);
        if (buf) free(buf);
        return;
    }
    if (c->res_hash.size() || c->pend_res_used) {
        warn("chan[%s]: resource already pending/in-flight, dropping", c->tag);
        if (buf) free(buf);
        return;
    }
    if (c->state != LST_ACTIVE || !c->link) {
        /* Pre-active: hold it and start the Resource from the establish
         * callback, so a consumer can open and send back to back. */
        c->pend_res_used   = true;
        c->pend_res_buf    = buf;
        c->pend_res_len    = req.len;
        c->pend_res_opaque = req.opaque_id;
        verb("chan[%s]: resource send deferred until ACTIVE (%uB)",
             c->tag, (unsigned)req.len);
        return;
    }
    chanStartOutboundResource(*c, buf, req.len, req.opaque_id);
}

static void onChanLinkEstablishedCb(RNS::Link& link) {
    chan_conn_t* c = chanFindByLink(link);
    if (!c) return;
    c->state = LST_ACTIVE;
    c->estab_deadline = 0;
    chanTouch(*c);
    c->channel = link.get_channel();
    c->channel.set_receive_callback(onChannelMsgCb, c);
    /* Reveal our identity to the listener before any channel message, so a
     * remote that gates on allowed initiator identities accepts the session
     * (e.g. upstream rnsh's `-a <hash>`). Gated on an identity_key being set. */
    if (!c->identity_key.empty()) {
        RNS::Identity id{RNS::Type::NONE};
        if (linkLoadIdentity(c->identity_key, id)) {
            try { c->link.identify(id); }
            catch (const std::exception& e) { warn("chan[%s]: identify threw: %s", c->tag, e.what()); }
        }
    }
    storageBegin();
    chanSetStr(*c, "link_id", link.link_id().toHex().c_str());
    chanSetInt(*c, "mtu", (int)link.get_mtu());
    chanSetInt(*c, "rtt_ms", (int)(link.rtt() * 1000.0));
    chanSetInt(*c, "activated_s", (int)RNS::Utilities::OS::time());
    chanSetStr(*c, "last_error", "");
    chanPublishState(*c);
    {
        char k[96];
        snprintf(k, sizeof(k), "rnsd.chan.byid.%s", link.link_id().toHex().c_str());
        storageSet(k, c->tag);
    }
    storageEnd();
    info("chan[%s]: ACTIVE link_id=%s mtu=%u", c->tag,
         link.link_id().toHex().c_str(), (unsigned)link.get_mtu());
    chanFlushOutbox(*c);
    /* A Resource handed over before the handshake finished starts now. */
    if (c->pend_res_used) {
        c->pend_res_used = false;
        void* b = c->pend_res_buf; c->pend_res_buf = nullptr;
        chanStartOutboundResource(*c, b, c->pend_res_len, c->pend_res_opaque);
    }
}

/* A peer identified on a channel Link we host (µR validated the LINKIDENTIFY
 * signature before firing this). Publish `remote_identity` so the consumer can
 * gate on who the initiator is — an inbound Channel is forwarded the moment the
 * Link comes up, which is before the initiator's identify packet arrives, so
 * the connect payload's remote_identity_hash is normally still zero and this
 * key is where the answer lands. rnsh's passwordless-identity list reads it. */
static void onChanRemoteIdentifiedCb(const RNS::Link& link,
                                     const RNS::Identity& identity)
{
    chan_conn_t* c = chanFindByLink(link);
    if (!c) { warn("chan: remote identified, no slot"); return; }
    chanSetStr(*c, "remote_identity", identity.hash().toHex().c_str());
    info("chan[%s]: peer identified as %s", c->tag, identity.hash().toHex().c_str());
}

static void onChanLinkClosedCb(RNS::Link& link) {
    chan_conn_t* c = chanFindByLink(link);
    if (!c) return;
    c->state = LST_CLOSED;
    c->dead_at = RNS::Utilities::OS::time();
    storageBegin();
    switch (link.teardown_reason()) {
        case RNS::Type::Link::TIMEOUT:            chanSetError(*c, "timeout"); break;
        case RNS::Type::Link::DESTINATION_CLOSED: chanSetError(*c, "remote_closed"); break;
        default: break;
    }
    chanPublishState(*c);
    storageEnd();
    c->channel = RNS::Channel{RNS::Type::NONE};
    c->link    = RNS::Link{RNS::Type::NONE};
}

/* Construct the OUT destination + hidden Link and wire the channel callbacks.
 * Target identity must already be recallable. Mirrors linkKickoff. */
static bool chanKickoff(chan_conn_t& c) {
    RNS::Identity target = RNS::Identity::recall(c.dest_hash);
    if (!target) return false;
    RNS::Identity local{RNS::Type::NONE};
    if (!linkLoadIdentity(c.identity_key, local)) {
        c.state = LST_FAILED; chanSetError(c, "no_identity"); chanPublishState(c); return true;
    }
    std::string app_name = c.aspect, aspects;
    auto dot = c.aspect.find('.');
    if (dot != std::string::npos) { app_name = c.aspect.substr(0, dot); aspects = c.aspect.substr(dot + 1); }
    try {
        RNS::Destination out_dest(target, RNS::Type::Destination::OUT,
                                  RNS::Type::Destination::SINGLE,
                                  app_name.c_str(), aspects.c_str());
        if (out_dest.hash() != c.dest_hash) {
            warn("chan[%s]: aspect '%s' mismatches dest_hash %s", c.tag,
                 c.aspect.c_str(), c.dest_hash.toHex().c_str());
            c.state = LST_FAILED; chanSetError(c, "aspect_mismatch"); chanPublishState(c); return true;
        }
        /* A stamped key for the hidden link's request; see linkKickoff. */
        RNS::Bytes lr_prv, lr_sig;
        switch (rnsdLinkKeys(c.dest_hash, lr_prv, lr_sig)) {
        case RNSD_LR_KEYS_PENDING: {
            double now = RNS::Utilities::OS::time();
            if (c.state != LST_AWAITING_PATH) {
                c.state = LST_AWAITING_PATH;
                c.path_asked_at = now;
                chanPublishState(c);
            }
            if (c.path_deadline < now + RNS::Cryptography::Stamps::LR_STAMP_TIMEOUT + 5.0)
                c.path_deadline = now + RNS::Cryptography::Stamps::LR_STAMP_TIMEOUT + 5.0;
            return false;
        }
        case RNSD_LR_KEYS_FAILED:
            c.state = LST_FAILED; chanSetError(c, "stamp_failed"); chanPublishState(c);
            c.dead_at = RNS::Utilities::OS::time();
            return true;
        case RNSD_LR_KEYS_READY:
            break;
        }
        c.link = RNS::Link(out_dest, lr_prv, lr_sig);
        c.link.set_link_established_callback(onChanLinkEstablishedCb);
        c.link.set_link_closed_callback(onChanLinkClosedCb);
        /* No packet callback: the Channel consumes CHANNEL-context packets via
         * Link::receive; plain link packets are unused on this path. */
        linkWireResource(c.link);   /* a payload past the channel MDU rides here */
        c.state = LST_ESTABLISHING;
        double estab;
        if (c.link_timeout_ms != 0) {
            estab = (double)c.link_timeout_ms / 1000.0;
        } else {
            int hops = (int)RNS::Transport::hops_to(c.dest_hash);
            /* Defensive: kickoff is gated on has_path(), so hops is < PATHFINDER_M
             * here — but never let the "no path" hop sentinel (128) inflate the
             * budget to ~13 min if this is reached another way (mirrors linkKickoff). */
            if (hops >= (int)RNS::Type::Transport::PATHFINDER_M) hops = 1;
            estab = c.link.establishment_timeout()
                  + (double)RNS::Type::Link::ESTABLISHMENT_TIMEOUT_PER_HOP * (double)std::max(1, hops);
        }
        c.link.establishment_timeout(estab);
        c.estab_deadline = RNS::Utilities::OS::time() + estab;
        chanPublishState(c);
        info("chan[%s]: kickoff → %s aspect=%s estab=%.1fs", c.tag,
             c.dest_hash.toHex().c_str(), c.aspect.c_str(), estab);
    } catch (const std::exception& e) {
        warn("chan[%s]: kickoff threw: %s", c.tag, e.what());
        c.state = LST_FAILED; chanSetError(c, "ctor_threw"); chanPublishState(c);
    }
    return true;
}

static int onChannelConnect(int handle, const void* data, size_t len) {
    if (len != sizeof(rnsd_channel_connect_t)) {
        err("chan connect: bad payload len %zu (want %zu)", len, sizeof(rnsd_channel_connect_t));
        return -1;
    }
    const rnsd_channel_connect_t* req = (const rnsd_channel_connect_t*)data;
    char tag[24]; safeStrncpy(tag, req->tag, sizeof(tag));
    if (tag[0] == '\0') { err("chan connect: empty tag"); return -1; }
    if (chan_conn_t* dup = chanFindByTag(tag)) {
        if (dup->handle >= 0) { err("chan connect: duplicate tag '%s'", tag); return -1; }
        chanFreeSlot(*dup);   /* stale mid-teardown slot — reclaim */
    }
    chan_conn_t* c = chanAlloc();
    if (!c) { err("chan connect: no slots"); return -1; }
    c->used = true; c->handle = handle; c->ref = (int)(c - s_chan_conns);
    safeStrncpy(c->tag, tag, sizeof(c->tag));
    c->dest_hash.assign(req->dest_hash, RNSD_DEST_HASH_LEN);
    { char a[32]; safeStrncpy(a, req->aspect, sizeof(a)); c->aspect = a; }
    { char k[40]; safeStrncpy(k, req->identity_key, sizeof(k)); c->identity_key = k; }
    c->direction = 0;
    c->opened_at = c->last_activity = RNS::Utilities::OS::time();
    c->dead_at = 0; c->estab_deadline = 0;
    c->link_timeout_ms = req->link_timeout_ms;
    c->outbox.clear();
    c->consumer_task = itsRemoteTask(handle);   /* resource aux target */
    int path_to_s = req->path_timeout_ms ? (int)(req->path_timeout_ms / 1000)
                                         : rnsdPathBudgetS();
    c->path_deadline = c->opened_at + path_to_s;
    c->path_asked_at = c->opened_at;

    storageBegin();
    chanSetStr(*c, "direction", "out");
    chanSetStr(*c, "aspect", c->aspect.c_str());
    chanSetStr(*c, "remote_hash", c->dest_hash.toHex().c_str());
    chanSetInt(*c, "opened_s", (int)c->opened_at);
    chanSetStr(*c, "last_error", "");
    storageEnd();

    /* Require BOTH a path and a recallable identity before establishing — a
     * cached identity alone (recall() true) does not mean the path table still
     * has a route (it churns, esp. on a busy public mesh), and an LR with no
     * next hop is silently dropped → establish_timeout. Otherwise wait for the
     * path and (re-)request it from channelTick. */
    if (RNS::Transport::has_path(c->dest_hash) && RNS::Identity::recall(c->dest_hash)) {
        c->state = LST_ESTABLISHING; chanPublishState(*c); chanKickoff(*c);
    } else {
        c->state = LST_AWAITING_PATH; chanPublishState(*c);
        try { RNS::Transport::request_path(c->dest_hash); }
        catch (const std::exception& e) { warn("chan[%s]: request_path threw: %s", c->tag, e.what()); }
    }
    return c->ref;
}

static void onChannelRecv(int handle, size_t /*avail*/) {
    chan_conn_t* c = chanFindByHandle(handle);
    if (!c) return;
    PSRAM_BSS static uint8_t buf[2048];
    size_t n = itsRecv(handle, buf, sizeof(buf), 0);
    if (n == 0) return;
    chanTouch(*c);
    if (n < CHAN_MSGTYPE_PREFIX) { warn("chan[%s]: runt send (%zuB)", c->tag, n); return; }
    if (c->state == LST_ACTIVE && c->channel) {
        uint16_t mdu = c->channel.mdu();
        size_t payload = n - CHAN_MSGTYPE_PREFIX;   /* MDU bounds the envelope payload */
        if (mdu != 0 && payload > mdu) {
            warn("chan[%s]: send %zuB exceeds channel MDU %u", c->tag, payload, (unsigned)mdu);
            chanSetError(*c, "oversize");
            return;
        }
        if (c->outbox.empty() && c->channel.is_ready_to_send() &&
            chanSendFramed(*c, buf, n)) {
            chanBumpInt(*c, "tx_msgs");
            return;
        }
    }
    /* Not active yet, window full, or already draining an outbox: buffer in
     * order (bounded). */
    if (c->outbox.size() < RNSD_CHAN_MAX_OUTBOX) {
        c->outbox.emplace_back(buf, buf + n);
    } else {
        warn("chan[%s]: outbox full (%d) — dropping send", c->tag, RNSD_CHAN_MAX_OUTBOX);
        chanSetError(*c, "send_queue_full");
    }
}

static void onChannelDisconnect(int ref) {
    if (ref < 0 || ref >= RNSD_MAX_CHAN_CONNS) return;
    chan_conn_t& c = s_chan_conns[ref];
    if (!c.used) return;
    c.handle = -1;   /* consumer gone — don't itsDisconnect it back */
    info("chan[%s]: consumer detached", c.tag);
    chanFreeSlot(c);
}

/* Inbound Channel: an accepted inbound Link on a CHANNEL_LISTEN destination.
 * Mirrors onIncomingLinkEstablished, but obtains the Channel and forwards
 * reliable messages. Connect the consumer inbox FIRST, then wire the channel
 * receive callback, so no delivered message can land with handle < 0 (a plain
 * link packet arriving before get_channel() is just re-proven by the sender's
 * Channel retransmit). */
static void onIncomingChannelEstablished(RNS::Link& link) {
    RNS::Bytes local = link.destination().hash();
    our_dest_t* mc = ourDestFindByDestHash(local);
    if (!mc || !mc->link_listener_task || mc->link_inbox_port == 0) {
        warn("inchan: LR on %s with no listener — tearing down", local.toHex().c_str());
        try { link.teardown(); } catch (...) {}
        return;
    }
    chan_conn_t* c = chanAlloc();
    if (!c) { warn("inchan: no slots — tearing down"); try { link.teardown(); } catch (...) {} return; }

    std::string lid = link.link_id().toHex();
    std::string tag = "cin." + lid.substr(0, 8);
    c->used = true; c->handle = -1; c->ref = (int)(c - s_chan_conns);
    safeStrncpy(c->tag, tag.c_str(), sizeof(c->tag));
    c->dest_hash = local; c->aspect = mc->req.aspect; c->identity_key.clear();
    c->direction = 1; c->state = LST_ACTIVE;
    c->link = link;
    c->opened_at = c->last_activity = RNS::Utilities::OS::time();
    c->dead_at = 0; c->estab_deadline = 0;
    c->outbox.clear();
    c->consumer_task = mc->link_listener_task;   /* resource aux target */
    linkWireResource(link);   /* a payload past the channel MDU rides here */
    link.set_link_closed_callback(onChanLinkClosedCb);
    /* The initiator identifies just after the handshake, so who it is arrives
     * after this forward — publish it when it does (rnsh gates on it). */
    link.set_remote_identified_callback(onChanRemoteIdentifiedCb);

    RNS::Bytes rid;
    { const RNS::Identity& ri = link.get_remote_identity(); if (ri) rid = ri.hash(); }

    storageBegin();
    chanSetStr(*c, "direction", "in");
    chanSetStr(*c, "aspect", c->aspect.c_str());
    chanSetStr(*c, "local_hash", local.toHex().c_str());
    if (rid) chanSetStr(*c, "remote_identity", rid.toHex().c_str());
    chanSetStr(*c, "link_id", lid.c_str());
    chanSetInt(*c, "mtu", (int)link.get_mtu());
    chanSetInt(*c, "opened_s", (int)c->opened_at);
    chanSetInt(*c, "activated_s", (int)c->opened_at);
    chanSetStr(*c, "last_error", "");
    chanPublishState(*c);
    { char k[96]; snprintf(k, sizeof(k), "rnsd.chan.byid.%s", lid.c_str()); storageSet(k, c->tag); }
    storageEnd();

    rnsd_link_incoming_t pl = {};
    safeStrncpy(pl.tag, c->tag, sizeof(pl.tag));
    if (link.link_id().size() >= 16) memcpy(pl.link_id, link.link_id().data(), 16);
    if (rid.size() >= 16) memcpy(pl.remote_identity_hash, rid.data(), 16);
    if (local.size() >= 16) memcpy(pl.local_dest_hash, local.data(), 16);
    pl.mtu = link.get_mtu();

    int h = itsConnectByTaskHandle(mc->link_listener_task, mc->link_inbox_port,
                                   &pl, sizeof(pl), pdMS_TO_TICKS(2000),
                                   c->ref, onChannelRecv, onChannelDisconnect);
    if (h < 0) {
        warn("inchan[%s]: consumer unreachable (%d), tearing down", c->tag, h);
        chanSetError(*c, "consumer_unreachable");
        try { link.teardown(); } catch (...) {}
        c->link = RNS::Link{RNS::Type::NONE};
        c->state = LST_FAILED; c->dead_at = RNS::Utilities::OS::time();
        return;
    }
    c->handle = h;
    /* Now that the consumer handle is live, wire the channel so delivered
     * messages have somewhere to go. */
    c->channel = link.get_channel();
    c->channel.set_receive_callback(onChannelMsgCb, c);
    info("inchan[%s]: ACTIVE link_id=%s mtu=%u → consumer port %u",
         c->tag, lid.c_str(), (unsigned)link.get_mtu(), (unsigned)mc->link_inbox_port);
}

/* Poll every active channel's reliability engine + flush outboxes. Called every
 * rnsd loop iteration (proof arrival wakes the loop via ITS, so delivery
 * detection is prompt). */
static void channelPollAll() {
    if (!s_chan_conns) return;
    for (int j = 0; j < RNSD_MAX_CHAN_CONNS; j++) {
        chan_conn_t& c = s_chan_conns[j];
        if (!c.used || c.state != LST_ACTIVE || !c.channel) continue;
        c.channel.poll();
        if (c.channel) chanFlushOutbox(c);   /* poll() may have torn the link down */
        /* HOW MANY OF THIS CONSUMER'S MESSAGES ARE STILL UNPROVED.
         *
         * A Channel envelope has exactly two ends: the far side proves it, or
         * the retries run out and the Channel tears the link down (Channel.cpp,
         * "retry count exceeded ... tearing down"). Nothing is ever lost
         * quietly. So ZERO HERE MEANS EVERYTHING SENT SO FAR HAS BEEN RECEIVED
         * — which is why a consumer protocol needs no acknowledgement frame of
         * its own to learn that, and need not spend the air on one.
         *
         * Published here rather than from the 1 Hz tick because a consumer acts
         * on it: a value a second stale could read zero while a message it just
         * sent is still in flight. Cached in RAM so the common case (unchanged)
         * costs an int compare and touches storage not at all. It answers a
         * question about the whole channel, not about one message, which is why
         * it is a published number and not a per-message callback. */
        if (c.channel) {
            int out = (int)c.channel.outstanding();
            if (out != c.pub_outstanding) {
                c.pub_outstanding = out;
                chanSetInt(c, "outstanding", out);
            }
        }
    }
}

/* 1 Hz state machine: path-wait / establishment timeouts + terminal reclaim.
 * Mirrors linkTick. */
static void channelTick() {
    if (!s_chan_conns) return;
    double now = RNS::Utilities::OS::time();
    for (int j = 0; j < RNSD_MAX_CHAN_CONNS; j++) {
        chan_conn_t& c = s_chan_conns[j];
        if (!c.used) continue;
        switch (c.state) {
            case LST_AWAITING_PATH:
                if (RNS::Transport::has_path(c.dest_hash) && RNS::Identity::recall(c.dest_hash)) {
                    chanKickoff(c);
                } else if (now >= c.path_deadline) {
                    c.state = LST_FAILED; chanSetError(c, "no_path"); chanPublishState(c); c.dead_at = now;
                } else if (now - c.path_asked_at >= RNSD_PATH_REASK_S) {
                    /* Keep asking until the path resolves or the deadline hits:
                     * one question or its answer lost on a radio is otherwise
                     * the whole budget gone. Paced, because every question is
                     * a walk across the radio. */
                    c.path_asked_at = now;
                    try { RNS::Transport::request_path(c.dest_hash); } catch (...) {}
                }
                break;
            case LST_ESTABLISHING:
                if (now >= c.estab_deadline) {
                    if (c.link) { try { c.link.teardown(); } catch (...) {} }
                    /* A link that never established expires its path, so the
                     * consumer's next open rediscovers it. */
                    try { RNS::Transport::expire_path(c.dest_hash); } catch (...) {}
                    c.state = LST_FAILED; chanSetError(c, "establish_timeout"); chanPublishState(c); c.dead_at = now;
                }
                break;
            case LST_CLOSED:
            case LST_FAILED:
                if (c.dead_at == 0) c.dead_at = now;
                else if (now - c.dead_at >= 3.0) chanFreeSlot(c);
                break;
            default: break;
        }
    }
}

/* A link-request key search for `dest_hash` ended: every link and channel
 * waiting on one is kicked off again at once (each takes its own pair, or
 * fails with stamp_failed), and a probe link the CLI asked for is replayed. */
static void onLinkKeysReady(const RNS::Bytes& dest_hash)
{
    bool reachable = RNS::Transport::has_path(dest_hash) && RNS::Identity::recall(dest_hash);
    for (int j = 0; reachable && s_link_conns && j < RNSD_MAX_LINK_CONNS; j++) {
        link_conn_t& c = s_link_conns[j];
        if (c.used && c.state == LST_AWAITING_PATH && c.dest_hash == dest_hash) linkKickoff(c);
    }
    for (int j = 0; reachable && s_chan_conns && j < RNSD_MAX_CHAN_CONNS; j++) {
        chan_conn_t& c = s_chan_conns[j];
        if (c.used && c.state == LST_AWAITING_PATH && c.dest_hash == dest_hash) chanKickoff(c);
    }
    if (!s_probe_link_pending.empty() &&
        strncasecmp(s_probe_link_pending.c_str(), dest_hash.toHex().c_str(), RNSD_DEST_HASH_LEN * 2) == 0) {
        std::string pending;
        pending.swap(s_probe_link_pending);
        onCmdLinkOpen("rnsd.cmd.link.open", pending.c_str());
    }
}

/* A hosted destination's announce stamp was just made. Every announce of it
 * until now was held, so it is aired at once on every interface — that one
 * destination only, not the node's whole replay. */
static void onDestStampReady(const RNS::Bytes& dest_hash)
{
    if (!s_ifaces) return;
    int n = 0;
    for (int s = 0; s < RNSD_MAX_IFACES; s++) {
        iface_t& ifc = s_ifaces[s];
        if (!ifc.used || !ifc.mr_iface) continue;
        try {
            for (int j = 0; s_our_dests && j < RNSD_MAX_OUR_DESTS; j++) {
                our_dest_t& c = s_our_dests[j];
                if (!c.used || !c.listener_dest || !c.want_announce || c.listener_hash != dest_hash) continue;
                c.listener_dest.announce(c.last_announce_data, /*path_response=*/false, ifc.mr_iface);
                n++;
            }
            if (s_probe_dest && s_probe_dest.hash() == dest_hash && storageGetInt("s.rnsd.announce_probe", 0)) {
                s_probe_dest.announce({}, /*path_response=*/false, ifc.mr_iface);
                n++;
            }
            if (s_rm_dest && s_rm_dest.hash() == dest_hash) {
                s_rm_dest.announce(s_rm_announce_data, /*path_response=*/false, ifc.mr_iface);
                n++;
            }
        } catch (const std::exception& e) {
            err("announce for %s threw: %s", dest_hash.toHex().c_str(), e.what());
        }
    }
    if (n) info("announced %s now that its stamp is made", dest_hash.toHex().c_str());
}

/* ─────────────── `clink` test consumer task ───────────────
 *
 * A trivial test consumer task on the device that can open a Link, send,
 * receive, and disconnect. This is a *real* RNSD_PORT_LINK consumer (its
 * own ITS-client task), distinct from the `rnsd link` probe (which builds
 * RNS::Link directly on the rnsd task). Driven by `rnsd clink …` →
 * `rnsd.cmd.clink` storage key.
 *
 *   rnsd clink <hash> [aspect]   open via rnsdLinkOpen() + queue a probe
 *                                packet (exercises the pre-active outbox)
 *   rnsd clink send <text>       send one Link packet
 *   rnsd clink close             itsDisconnect (tears the Link down)
 *
 * Inbound Link packets are logged. With an echo-style peer the probe
 * round-trips, proving establish + outbox flush + inbound forwarding. */

static const char* CLINK_TAG = "clink";
static int s_clink_handle      = -1;   /* outbound RNSD_PORT_LINK handle */
static int s_clink_dest_handle = -1;   /* hosted RNSD_PORT_DEST handle (listen) */
#define CLINK_INBOX_PORT 120           /* consumer-side inbound-Link port */
#define CREQ_RESP_PORT   121           /* consumer-side request-response aux port */

static void onClinkRecv(int handle, size_t /*bytesAvail*/)
{
    PSRAM_BSS static uint8_t buf[1024];
    size_t n = itsRecv(handle, buf, sizeof(buf), 0);
    if (n == 0) return;
    size_t show = n < 48 ? n : 48;
    info("clink: RX %zuB head=%s%s", n,
         RNS::Bytes(buf, show).toHex().c_str(), n > show ? "…" : "");
}

static void onClinkDisc(int /*handle*/)
{
    info("clink: ITS handle closed");
    s_clink_handle = -1;
}

/* ---- test: host a destination + receive inbound Links ---- */

static void onClinkDestRecv(int handle, size_t /*n*/)
{
    /* Drain whatever rnsd sends on the hosted-dest handle (IN_PACKET,
     * OUT_RESULT, …). The test only cares about inbound Links, which
     * arrive on CLINK_INBOX_PORT, not here. */
    PSRAM_BSS static uint8_t b[700];
    itsRecv(handle, b, sizeof(b), 0);
}
static void onClinkDestDisc(int /*handle*/)
{
    info("clink: hosted dest closed");
    s_clink_dest_handle = -1;
}

static int onClinkInboxConnect(int /*handle*/, const void* data, size_t len)
{
    if (len < sizeof(rnsd_link_incoming_t)) {
        warn("clink inbox: short payload %zu", len);
        return -1;
    }
    rnsd_link_incoming_t pl;
    memcpy(&pl, data, sizeof(pl));
    pl.tag[sizeof(pl.tag) - 1] = '\0';
    info("clink inbox: INBOUND LINK tag=%s link_id=%s mtu=%u "
         "remote_id=%s local=%s",
         pl.tag,
         RNS::Bytes(pl.link_id, 16).toHex().c_str(),
         (unsigned)pl.mtu,
         RNS::Bytes(pl.remote_identity_hash, 16).toHex().c_str(),
         RNS::Bytes(pl.local_dest_hash, 16).toHex().c_str());
    return 0;   /* accept */
}
static void onClinkInboxRecv(int handle, size_t /*n*/)
{
    PSRAM_BSS static uint8_t b[1024];
    size_t n = itsRecv(handle, b, sizeof(b), 0);
    if (n == 0) return;
    /* onLinkPacketCb prepends the inbound telemetry header
     * (hops | rssi(2) | snr(2) | first_hop(16) | iface_len | iface[]); strip it
     * so the echo carries only the peer's payload. */
    size_t off = 0;
    if (n >= 1 + 2 + 2 + RNSD_DEST_HASH_LEN + 1) {
        size_t ilen = b[1 + 2 + 2 + RNSD_DEST_HASH_LEN];
        size_t hdr  = 1 + 2 + 2 + RNSD_DEST_HASH_LEN + 1 + ilen;
        if (hdr <= n) off = hdr;
    }
    size_t show = (n - off) < 48 ? (n - off) : 48;
    info("clink inbox: RX %zuB head=%s%s", n - off,
         RNS::Bytes(b + off, show).toHex().c_str(), (n - off) > show ? "…" : "");
    /* Echo it straight back over the same inbound Link. */
    itsSend(handle, b + off, n - off, 0);
}
static void onClinkInboxDisc(int /*handle*/)
{
    info("clink inbox: link forward closed");
}

/* ---- smoke: request/response (nomad page fetch) ---- */

/* Request response/failure handoff from rnsd (rnsd_link_resource_done_t
 * on CREQ_RESP_PORT). Logs the response bytes hex + ASCII so a page GET
 * is human-readable at the serial console. */
static void onCreqResponse(TaskHandle_t /*sender*/, const void* data, size_t len)
{
    if (len < sizeof(rnsd_link_resource_done_t)) {
        warn("creq: short response aux %zu", len);
        return;
    }
    rnsd_link_resource_done_t d;
    memcpy(&d, data, sizeof(d));

    if (d.opcode == RNSD_LINK_REQUEST_FAILED) {
        warn("creq: request FAILED (cid=%u)", (unsigned)d.opaque_id);
        return;
    }
    if (d.opcode != RNSD_LINK_REQUEST_RESPONSE) return;

    if (d.buf && d.len) {
        /* One-line preview: hex head + a sanitized text fragment (CR/LF/
         * controls folded to '.') + ellipsis. No full-page dump in the log. */
        const uint8_t* b = (const uint8_t*)d.buf;
        size_t hx = d.len < 12 ? d.len : 12;
        size_t fn = d.len < 56 ? d.len : 56;
        std::string frag = logSafe(b, fn);
        info("creq: RESPONSE %uB (cid=%u) hex=%s%s text=\"%s%s\"",
             (unsigned)d.len, (unsigned)d.opaque_id,
             RNS::Bytes(b, hx).toHex().c_str(), d.len > hx ? "…" : "",
             frag.c_str(), d.len > fn ? "…" : "");
    } else {
        info("creq: RESPONSE %uB (cid=%u)", (unsigned)d.len, (unsigned)d.opaque_id);
    }
    rnsdResourceRelease(d.buf);   /* we own it on REQUEST_RESPONSE */
}

/* `rnsd creq <hash> <path> [aspect]` → rnsd.cmd.creq. Opens an outbound
 * Link (reusing the clink slot/tag) and issues one request; rnsd holds it
 * until the Link is ACTIVE, then fires it. The response lands in
 * onCreqResponse above. */
static void onCmdCreq(const char* key, const char* val)
{
    if (!val || !*val) return;            /* self-unset re-fire */
    std::string cmd = val;
    storageUnset(key);                    /* single-shot */

    /* "<hash> <path> [aspect]" */
    std::string tail;
    std::string hash_hex = takeHexHead(cmd, tail, RNSD_DEST_HASH_LEN * 2);
    if (tail.empty()) {
        warn("creq: usage <dest_hash> <path> [aspect]");
        return;
    }
    std::string path = tail, aspect = "nomadnetwork.node";
    size_t sp2 = tail.find(' ');
    if (sp2 != std::string::npos) {
        path   = tail.substr(0, sp2);
        aspect = tail.substr(sp2 + 1);
        while (!aspect.empty() && aspect[0] == ' ') aspect.erase(0, 1);
    }
    if (path.empty()) path = "/page/index.mu";
    if (hash_hex.size() != RNSD_DEST_HASH_LEN * 2) {
        warn("creq: bad hash length %zu", hash_hex.size());
        return;
    }
    RNS::Bytes dh;
    try { dh.assignHex((const uint8_t*)hash_hex.c_str(), hash_hex.size()); }
    catch (...) { warn("creq: bad hash hex"); return; }
    if (dh.size() != RNSD_DEST_HASH_LEN) { warn("creq: bad hash bytes"); return; }

    /* itsDisconnect tears the prior Link down (onLinkDisconnect); it is
     * FIFO-before the reopen below, which then sees the tag freed. */
    if (s_clink_handle >= 0) { itsDisconnect(s_clink_handle); s_clink_handle = -1; }
    int h = rnsdLinkOpen(dh.data(), aspect.c_str(), "", CLINK_TAG,
                         /*path_timeout_ms=*/0, /*link_timeout_ms=*/0, /*ref=*/0,
                         onClinkRecv, onClinkDisc);
    if (h < 0) { warn("creq: rnsdLinkOpen failed (%d)", h); return; }
    s_clink_handle = h;
    int rid = rnsdLinkRequest(CLINK_TAG, path.c_str(), nullptr, 0, CREQ_RESP_PORT);
    info("creq: opened → %s aspect=%s path=%s (req_id=%d)",
         hash_hex.c_str(), aspect.c_str(), path.c_str(), rid);
}

static void onCmdClink(const char* key, const char* val)
{
    if (!val || !*val) return;            /* self-unset re-fire */
    std::string cmd = val;
    storageUnset(key);                    /* single-shot */

    if (cmd == "close") {
        /* Closing the handle tears the Link down + frees the tag. */
        if (s_clink_handle >= 0) { itsDisconnect(s_clink_handle); s_clink_handle = -1; }
        info("clink: teardown requested");
        return;
    }
    if (cmd.rfind("send ", 0) == 0) {
        std::string txt = cmd.substr(5);
        if (s_clink_handle < 0) { warn("clink: no link open"); return; }
        info("clink: sending %zuB", txt.size());
        itsSend(s_clink_handle, txt.data(), txt.size(), 0);
        return;
    }
    if (cmd.rfind("listen", 0) == 0) {
        std::string arg = cmd.size() > 6 ? cmd.substr(7) : "";
        while (!arg.empty() && arg[0] == ' ') arg.erase(0, 1);
        if (arg == "off" || arg.empty()) {
            if (s_clink_dest_handle >= 0) {
                itsDisconnect(s_clink_dest_handle);
                s_clink_dest_handle = -1;
            }
            info("clink: listen off");
            return;
        }
        /* Host an IN destination on the rnsd default identity, register
         * for inbound Links to CLINK_INBOX_PORT, then announce so a
         * host-side peer can resolve + open a Link to it. */
        int dh = rnsdDestOpen(arg.c_str(), "", /*SINGLE*/0, /*ref=*/1,
                              onClinkDestRecv, onClinkDestDisc);
        if (dh < 0) { warn("clink: rnsdDestOpen failed (%d)", dh); return; }
        s_clink_dest_handle = dh;
        if (!rnsdDestListenLinks(dh, CLINK_INBOX_PORT))
            warn("clink: rnsdDestListenLinks failed");
        uint8_t ann = RNSD_DEST_ANNOUNCE;            /* empty app_data */
        itsSend(dh, &ann, 1, pdMS_TO_TICKS(500));
        info("clink: listening on aspect=%s (announced; inbox port %u)",
             arg.c_str(), (unsigned)CLINK_INBOX_PORT);
        return;
    }

    /* "<32-hex> [aspect]" */
    std::string aspect;
    std::string hash_hex = takeHexHead(cmd, aspect, RNSD_DEST_HASH_LEN * 2);
    if (aspect.empty()) aspect = "lxmf.delivery";
    if (hash_hex.size() != RNSD_DEST_HASH_LEN * 2) {
        warn("clink: bad hash length %zu", hash_hex.size());
        return;
    }
    RNS::Bytes dh;
    try { dh.assignHex((const uint8_t*)hash_hex.c_str(), hash_hex.size()); }
    catch (...) { warn("clink: bad hash hex"); return; }
    if (dh.size() != RNSD_DEST_HASH_LEN) { warn("clink: bad hash bytes"); return; }

    /* itsDisconnect tears the prior Link down (onLinkDisconnect); it is
     * FIFO-before the reopen below, which then sees the tag freed. */
    if (s_clink_handle >= 0) { itsDisconnect(s_clink_handle); s_clink_handle = -1; }
    int h = rnsdLinkOpen(dh.data(), aspect.c_str(), "", CLINK_TAG,
                         /*path_timeout_ms=*/0, /*link_timeout_ms=*/0, /*ref=*/0,
                         onClinkRecv, onClinkDisc);
    if (h < 0) { warn("clink: rnsdLinkOpen failed (%d)", h); return; }
    s_clink_handle = h;
    /* Queue a probe immediately — rnsd's one-packet pre-active outbox
     * buffers it and flushes on establishment. */
    static const char probe[] = "reticulous clink probe";
    itsSend(h, probe, sizeof(probe) - 1, 0);
    info("clink: opened → %s aspect=%s (probe queued)",
         hash_hex.c_str(), aspect.c_str());
}

/* clink is a test-only scaffold, spawned on demand by clinkEnsureTask() the
 * first time an `rnsd clink`/`rnsd creq` command is issued, and it deletes
 * itself once the test is torn down (no hosted dest, no open link) — so a
 * production node that never runs a clink test carries no clink task at all. */
static TaskHandle_t s_clink_task = nullptr;
#define CLINK_IDLE_GRACE_MS 5000   /* linger this long fully idle before self-delete */

static void clinkTaskMain(void*)
{
    info("[%s] task up", CLINK_TAG);
    /* Both server (inbound-Link inbox port) and client (rnsdLinkOpen /
     * rnsdDestOpen connect to rnsd). itsServerInit sets up the shared
     * inbox; itsClientInit then reuses it. */
    if (!itsServerInit()) { err("clink itsServerInit failed"); }
    itsServerPortOpen(CLINK_INBOX_PORT, ITS_PACKET,
                      /*maxHandles=*/4, /*toCap=*/4096, /*fromCap=*/4096,
                      /*depth=*/0, /*maxMsg=*/4096);
    itsServerOnConnect(CLINK_INBOX_PORT,    onClinkInboxConnect);
    itsServerOnDisconnect(CLINK_INBOX_PORT, onClinkInboxDisc);
    itsServerOnRecv(CLINK_INBOX_PORT,       onClinkInboxRecv);
    itsOnAux(CREQ_RESP_PORT,                onCreqResponse);   /* request smoke */
    itsClientInit(4);
    storageSubscribeChanges("rnsd.cmd.clink", onCmdClink);
    storageSubscribeChanges("rnsd.cmd.creq",  onCmdCreq);
    /* Apply the command that triggered our spawn: the setter (cliRnsd) only
     * fires the change, and it may have landed before we subscribed, so read
     * and process the current value once. Empty → onCmd* early-outs. */
    onCmdClink("rnsd.cmd.clink", storageGetStr("rnsd.cmd.clink").c_str());
    onCmdCreq ("rnsd.cmd.creq",  storageGetStr("rnsd.cmd.creq").c_str());
    TickType_t lastAnnounce = 0;
    TickType_t idleSince    = xTaskGetTickCount();
    for (;;) {
        bool hosting = s_clink_dest_handle >= 0;
        bool busy    = hosting || s_clink_handle >= 0;
        /* Hosting a dest: wake every 20 s to re-announce. Holding an open link
         * but not hosting: park (link upkeep is rnsd's job, not ours). Fully
         * idle: a short poll so we can self-delete after the grace window. */
        itsPoll(hosting ? pdMS_TO_TICKS(20000)
                        : busy ? portMAX_DELAY
                               : pdMS_TO_TICKS(CLINK_IDLE_GRACE_MS));
        if (s_clink_dest_handle >= 0) {
            TickType_t now = xTaskGetTickCount();
            if (now - lastAnnounce >= pdMS_TO_TICKS(20000)) {
                uint8_t ann = RNSD_DEST_ANNOUNCE;
                itsSend(s_clink_dest_handle, &ann, 1, 0);
                lastAnnounce = now;
            }
        }
        if (s_clink_dest_handle >= 0 || s_clink_handle >= 0) {
            idleSince = xTaskGetTickCount();
        } else if ((int32_t)(xTaskGetTickCount() - idleSince) >=
                   (int32_t)pdMS_TO_TICKS(CLINK_IDLE_GRACE_MS)) {
            /* Nothing left to maintain for the grace window — tear down cleanly
             * so a re-spawn reclaims the port/subscriptions, and exit. */
            info("[%s] idle, self-terminating", CLINK_TAG);
            storageUnsubscribe("rnsd.cmd.clink");
            storageUnsubscribe("rnsd.cmd.creq");
            itsServerPortClose(CLINK_INBOX_PORT);
            s_clink_task = nullptr;
            killSelf();
        }
    }
}

/* Spawn the clink test task if it isn't already running. Called from the CLI
 * command handler (cliRnsd) the moment a clink/creq command is issued. */
static void clinkEnsureTask()
{
    if (!s_clink_task)
        s_clink_task = spawnTask(clinkTaskMain, CLINK_TAG, 6144, nullptr, 1, 0, STACK_PSRAM);
}

/* Mesh-safety boot window — holds RNS offline before it may first transmit, so a
 * brownout/boot-looping node can't spam the shared medium with re-announces.
 * Always serves s.rns.boot_min_s, human present or not; then holds up to
 * s.rns.boot_max_s (default 5 min) — the wild-mesh safeguard — and drops that
 * hold the moment `sys.human_detected` says somebody is at the controls, since
 * an attended device isn't a bootloop. Every input path feeds that flag (a
 * keystroke on any console, a USB host enumerating, any touch/button/key on the
 * screen, a click in the browser UI), so the hold ends on the first sign of a
 * person rather than only on one who found the screen dark. Measured from
 * boot (uptime); both waits light-sleep, so the window itself costs nothing. */
static void rnsBootWindow(void) {
    uint32_t min_ms = (uint32_t)storageGetInt("s.rns.boot_min_s", 10) * 1000;
    uint32_t max_ms = (uint32_t)storageGetInt("s.rns.boot_max_s", 300) * 1000;
    if (max_ms < min_ms) max_ms = min_ms;
    /* Minimum: always served. delay() takes milliseconds and sleeps whole
     * ticks, so the wait asks for at least one: a remainder shorter than a
     * tick, rounded down to none, would yield in a loop until it ran out. */
    while (millis() < min_ms) {
        uint32_t rem = min_ms - millis();
        if (rem > 1000) rem = 1000;
        delay(rem < portTICK_PERIOD_MS ? portTICK_PERIOD_MS : rem);
    }
    /* Maximum: the wild-mesh hold, released early by a human. */
    uint32_t now = millis();
    if (now >= max_ms) return;
    int rem_s = (int)((max_ms - now + 999) / 1000);
    if (waitForFlag("sys.human_detected", rem_s))
        info("rns: boot window released early — human present (%lu ms)\n",
             (unsigned long)millis());
    else
        info("rns: boot window elapsed (%lu ms)\n", (unsigned long)millis());
}

static void rnsdTaskMain(void*)
{
    info("[%s] task up", TAG);

    /* PSRAM-place the iface and packet-connection tables in task context, so
     * heap tracking attributes them to rnsd rather than the main task. RNS::
     * Interface / Destination / Identity have non-trivial ctors — placement-
     * new each slot. */
    s_ifaces = (iface_t*)heap_caps_malloc(RNSD_MAX_IFACES * sizeof(iface_t), MALLOC_CAP_SPIRAM);
    s_our_dests = (our_dest_t*)heap_caps_malloc(
        RNSD_MAX_OUR_DESTS * sizeof(our_dest_t), MALLOC_CAP_SPIRAM);
    s_link_conns = (link_conn_t*)heap_caps_malloc(
        RNSD_MAX_LINK_CONNS * sizeof(link_conn_t), MALLOC_CAP_SPIRAM);
    s_our_dest_receipts = (our_dest_receipt_t*)heap_caps_malloc(
        RNSD_MAX_PENDING_RECEIPTS * sizeof(our_dest_receipt_t), MALLOC_CAP_SPIRAM);
    s_chan_conns = (chan_conn_t*)heap_caps_malloc(
        RNSD_MAX_CHAN_CONNS * sizeof(chan_conn_t), MALLOC_CAP_SPIRAM);
    if (!s_ifaces || !s_our_dests || !s_link_conns || !s_our_dest_receipts || !s_chan_conns) {
        err("rnsd table PSRAM alloc failed"); killSelf();
    }
    for (int j = 0; j < RNSD_MAX_IFACES; j++)        new (&s_ifaces[j])        iface_t{};
    for (int j = 0; j < RNSD_MAX_OUR_DESTS; j++) new (&s_our_dests[j]) our_dest_t{};
    for (int j = 0; j < RNSD_MAX_LINK_CONNS; j++)    new (&s_link_conns[j])    link_conn_t{};
    for (int j = 0; j < RNSD_MAX_CHAN_CONNS; j++)    new (&s_chan_conns[j])    chan_conn_t{};
    for (int j = 0; j < RNSD_MAX_PENDING_RECEIPTS; j++)
        new (&s_our_dest_receipts[j]) our_dest_receipt_t{};

    /* Master enable, read ONCE at boot. When off, rnsd brings up nothing — no
     * Transport, no ITS ports, and crucially rns.ready is never set, so every
     * iface and client waits on the boot barrier, times out, and bails (the
     * node stays dark). Changing it requires a reboot by design — there is no
     * live path. The task idles (rather than exiting) so the CLI registered in
     * rnsdInit still reports state and the empty tables stay valid for it. */
    if (storageGetInt("s.rnsd.enable", 1) == 0) {
        warn("[%s] s.rnsd.enable=0 — RNS disabled; mesh not started "
             "(set s.rnsd.enable=1 and reboot to enable)", TAG);
        storageBegin();
        storageSet("rnsd.up", 0);
        storageSet("rnsd.enabled", 0);
        storageEnd();
        for (;;) vTaskDelay(portMAX_DELAY);
    }

    /* A passwordless node must never join Reticulum. Hold the entire stack here
     * — publishing a dark state, rns.ready never set — until an admin password
     * is set (`auth passwd admin <pw>`), then proceed. No timeout: an unprotected
     * node never engages the mesh. We subscribe to secrets.auth changes and block
     * in itsPoll rather than spinning; the write that sets the password wakes us,
     * and we re-check. Dependent ifaces/clients wait on rns.ready with their own
     * ~120 s budget, so a password set during setup brings the whole stack up
     * without a reboot; set later, a reboot is needed. A build with no
     * credentials (CONFIG_SPANGAP_AUTH_OPEN) has no realm unset, and starts at
     * once. */
    if (authRealmUnset("admin")) {
        warn("[%s] no device password set — Reticulum held until one is set "
             "(auth passwd admin <pw>)", TAG);
        storageBegin();
        storageSet("rnsd.up", 0);
        storageSet("rnsd.enabled", 0);
        storageEnd();
        /* Subscribe first, then re-check in the loop: a write racing between the
         * check above and here is already queued to our inbox, so itsPoll returns
         * immediately and the loop exits — no missed-wakeup deadlock. */
        storageSubscribeChanges("secrets.auth.", [](const char*, const char*) {});
        while (authRealmUnset("admin")) itsPoll(portMAX_DELAY);
        storageUnsubscribe("secrets.auth.");
        info("[%s] device password set — starting Reticulum", TAG);
    }

    /* Gate the entire rnsd ITS/Transport surface on a known-valid clock (or a
     * bounded wait), BEFORE opening any ITS port. Standing the ports up first
     * advertises a server that isn't pumping its inbox during the
     * wait: clients' connects sit unacked, time out, and get abandoned, and
     * when we later drain the inbox we allocate slots/buffers for those dead
     * connects and permanently leak them (notably all RNSD_MAX_ANNOUNCE_SUBS
     * announce-sub slots, wedging lxmf/nomad discovery until reboot). With the
     * ports still closed, a connecting client fails its local pre-flight
     * (unopened port) and simply retries — no server-side state, nothing to
     * leak. Every other mesh task (lxmf, the interfaces) already waits here
     * before its ITS work; this brings rnsd into line. Waiting also keeps
     * announces and path-table entries off the pre-sync 1970 epoch. An offline
     * node with no time source proceeds after the timeout. */
    waitForTime(0);

    /* s.rnsd.its_no_pool (default off): when on, rnsd's ITS connections bypass
     * the shared buffer pool — buffers are created on connect and freed on
     * disconnect. Returns transient buffers to the heap and makes `rnsd memory`'s
     * ITS figure exact under per-task heap tracking (no cross-task borrowing).
     * Read once here — takes effect on the next boot after toggling. */
    bool itsNoPool = storageGetInt("s.rnsd.its_no_pool", 0) != 0;
    if (!itsServerInit(0, 0, itsNoPool)) { err("itsServerInit failed"); killSelf(); return; }
    /* rnsd is also an ITS *client*: inbound Links back-connect
     * to the registered consumer via itsConnectByTaskHandle. Without
     * this the connect fails and onIncomingLinkEstablished tears the
     * Link down (peer sees DESTINATION_CLOSED). Shares the itsServerInit
     * inbox. RNSD_MAX_LINK_CONNS inbound forwards + headroom. */
    itsClientInit(RNSD_MAX_LINK_CONNS + RNSD_MAX_CHAN_CONNS + 4);
    /* 4 KB per direction per handle — bursty announce traffic on a busy
     * testnet can fill 2 KB before rnsd drains during the 1 Hz publish
     * block. On a packet port these are lazy backpressure windows, not
     * reserved rings, so the figure bounds one interface's in-flight bytes
     * rather than costing RNSD_MAX_IFACES × 2 × 4 KB at rest. */
    if (!itsServerPortOpen(RNSD_PORT_IFACE, ITS_PACKET,
                           /*maxHandles=*/RNSD_MAX_IFACES,
                           /*toCap=*/4096, /*fromCap=*/4096,
                           /*depth=*/0, /*maxMsg=*/4096)) {
        err("RNSD_PORT_IFACE open failed");
        killSelf();
        return;
    }
    itsServerOnConnect(RNSD_PORT_IFACE, onTransportConnect);
    itsServerOnDisconnect(RNSD_PORT_IFACE, onTransportDisconnect);
    itsServerOnRecv(RNSD_PORT_IFACE, onTransportRecv);
    itsOnAux(RNSD_PORT_IFACE, onIfaceAux);   /* "announce on these, now" */

    if (!itsServerPortOpen(RNSD_PORT_DEST, ITS_PACKET,
                           /*maxHandles=*/RNSD_MAX_OUR_DESTS,
                           /*toCap=*/4096, /*fromCap=*/2048,
                           /*depth=*/0, /*maxMsg=*/4096)) {
        err("RNSD_PORT_DEST open failed");
        killSelf();
        return;
    }
    itsServerOnConnect(RNSD_PORT_DEST,    onOurDestConnect);
    itsServerOnDisconnect(RNSD_PORT_DEST, onOurDestDisconnect);
    itsServerOnRecv(RNSD_PORT_DEST,       onOurDestRecv);

    /* Announce fan-out — unidirectional rnsd → subscribers (toSize=0).
     * 4 KB per-connection outbound buffer comfortably holds a few queued
     * announces (typical app_data is < 200 B). */
    if (!itsServerPortOpen(RNSD_PORT_ANNOUNCES, ITS_PACKET,
                           /*maxHandles=*/RNSD_MAX_ANNOUNCE_SUBS,
                           /*toCap=*/0, /*fromCap=*/4096,
                           /*depth=*/0, /*maxMsg=*/4096)) {
        err("RNSD_PORT_ANNOUNCES open failed");
        killSelf();
        return;
    }
    itsServerOnConnect(RNSD_PORT_ANNOUNCES,    onAnnouncesConnect);
    itsServerOnDisconnect(RNSD_PORT_ANNOUNCES, onAnnouncesDisconnect);
    itsServerOnRecv(RNSD_PORT_ANNOUNCES,       onAnnouncesRecv);

    /* RNSD_PORT_LINK — outbound Link consumer API.
     * Packet-mode: one Link plaintext per itsSend/itsRecv, no framing.
     * 4 KB/dir ≈ 9 in-flight Link packets — matches Resource cadence. */
    if (!itsServerPortOpen(RNSD_PORT_LINK, ITS_PACKET,
                           /*maxHandles=*/RNSD_MAX_LINK_CONNS,
                           /*toCap=*/4096, /*fromCap=*/4096,
                           /*depth=*/0, /*maxMsg=*/4096)) {
        err("RNSD_PORT_LINK open failed");
        killSelf();
        return;
    }
    itsServerOnConnect(RNSD_PORT_LINK,    onLinkConnect);
    itsServerOnDisconnect(RNSD_PORT_LINK, onLinkDisconnect);
    itsServerOnRecv(RNSD_PORT_LINK,       onLinkRecv);
    itsOnAux(RNSD_PORT_LINK,              onLinkAux);   /* explicit teardown */

    /* RNSD_PORT_CHANNEL — reliable Channel consumer API. Packet-mode: one
     * Channel message per itsSend/itsRecv. Same buffering as RNSD_PORT_LINK. */
    if (!itsServerPortOpen(RNSD_PORT_CHANNEL, ITS_PACKET,
                           /*maxHandles=*/RNSD_MAX_CHAN_CONNS,
                           /*toCap=*/4096, /*fromCap=*/4096,
                           /*depth=*/0, /*maxMsg=*/4096)) {
        err("RNSD_PORT_CHANNEL open failed");
        killSelf();
        return;
    }
    itsServerOnConnect(RNSD_PORT_CHANNEL,    onChannelConnect);
    itsServerOnDisconnect(RNSD_PORT_CHANNEL, onChannelDisconnect);
    itsServerOnRecv(RNSD_PORT_CHANNEL,       onChannelRecv);
    itsOnAux(RNSD_PORT_CHANNEL,              onChannelAux);  /* big-Resource send */

    loadOrCreateIdentity();
    storageBegin();
    /* rnsd.up is the ECOSYSTEM up/down signal, owned by rnsStart()/rnsStop() —
     * set below once the whole stack is brought up, cleared by `rns stop`. */
    storageSet("rnsd.enabled", 1);
    if (s_identity) storageSet("rnsd.identity_hash", s_identity->hexhash().c_str());
    storageEnd();

    /* ── Boot barrier: publish rns.ready (ephemeral) ─────────────────────────
     * rnsd's ports are open now, but the whole RNS universe stays quiet until
     * this fires: every iface/client gates its task body on rns.ready before it
     * connects, registers, or transmits. Three reasons to hold off:
     *   1. mesh hygiene — a node stuck in a brownout / boot-loop must never reach
     *      the transmit phase and spam the shared LoRa/ESPnow medium, so we
     *      enforce a hard minimum-settle floor (10 s, hardcoded below; a proper
     *      per-interface safeguard for dangerous RF ifaces is planned);
     *   2. no announces under a pre-sync ~1970 clock (waitForTime already ran
     *      before we opened ports, so the clock wait is folded into uptime here);
     *   3. don't engage before the network we depend on is up — but only when
     *      WiFi is actually configured: net publishes net.want / net.up via
     *      ephemeral storage, so rns needs no net dependency and a net-less LoRa
     *      build skips the wait entirely.
     * All waits are bounded, so rns.ready is guaranteed to fire. */
    if (storageGetInt("net.want", 0))
        waitForFlag("net.up", storageGetInt("s.net.up_wait_s", 20));
    rnsBootWindow();
    storageSet("rns.ready", 1);
    signalFlag("rns.ready");   /* wake any iface/client still on the legacy barrier */
    info("rns: ready to engage (uptime %lu ms)\n", (unsigned long)millis());

    /* The directory store comes up before anything else can touch it: Transport's
     * first path lookup and every announce ingest read it, and the client tasks
     * rnsStart() releases assert their claims into it the moment they run. Its
     * image is loaded here, not by µR. */
    rnsdDirUp();

    /* Bring the ecosystem up from one place: rnsStart() walks every registered
     * iface/client start hook in dependency (registration) order and sets
     * rnsd.up=1. Registration ran during serviceRunInit, long before the boot
     * window elapsed, so the list is complete by here. */
    rnsStart();

    /* Runtime-tunable mR caps/TTLs/cadence. Each fires once now (applying the
     * current stored value, or the fallback default if unset) and re-applies
     * on later `set`. Fallbacks are the working defaults; operators override
     * via `set s.rnsd.*`. No storageDefault — silent defaults wouldn't fire a
     * subscription, and the fallback in each read already covers "unset". */
    /* Delivery-proof dial (see the our-dest-dest comment). Consumer dests stay
     * PROVE_NONE at the RNS layer; this only toggles whether the hand-off
     * callbacks (onOurDestInbound / onLinkPacketCb) prove after delivering a
     * packet to the consumer task. So it's a single cached flag, not a
     * per-destination proof strategy. */
    NOW_AND_ON_CHANGE("s.rnsd.prove_incoming", {
        s_prove_incoming = storageGetInt(key, 1) != 0;
    });
    /* Ratchets, live: a hosted destination picks the setting up at connect,
     * and a change reaches the ones already up. Turning them off keeps the
     * stored privates — mail already in flight to an advertised ratchet is
     * still openable when they come back on. */
    NOW_AND_ON_CHANGE("s.rnsd.ratchets", {
        bool on = storageGetInt(key, 1) != 0;
        if (on == s_ratchets_enabled) return;
        s_ratchets_enabled = on;
        if (!s_our_dests) return;
        for (int j = 0; j < RNSD_MAX_OUR_DESTS; j++) {
            our_dest_t& c = s_our_dests[j];
            if (!c.used || !c.listener_dest) continue;
            if (c.listener_dest.type() != RNS::Type::Destination::SINGLE) continue;
            if (on) {
                RNS::Bytes dest_hash = c.listener_hash;
                double rotated_at = 0;
                std::vector<RNS::Bytes> privs = ourDestRatchetsLoad(dest_hash, rotated_at);
                c.listener_dest.enable_ratchets(privs, rotated_at,
                                                [dest_hash](const std::vector<RNS::Bytes>& set, double at) {
                                                    ourDestRatchetsPersist(dest_hash, set, at);
                                                });
            }
            else c.listener_dest.disable_ratchets();
        }
        info("ratchets %s for hosted destinations", on ? "enabled" : "disabled");
    });
    /* Path table cap. Enforced by Transport::cull_path_table() at the
     * announce-insert site, evicting never-used-outbound paths first (oldest
     * announce first), then least-recently-used — NOT by the store's own
     * set_max_recs, whose eviction is by key order and use-blind. */
    NOW_AND_ON_CHANGE("s.rnsd.path.max", {
        RNS::Transport::path_table_maxsize(storageGetInt(key, RNSD_PATH_MAX_DEF));
    });
    NOW_AND_ON_CHANGE("s.rnsd.announce.table_max", {
        RNS::Transport::announce_table_maxsize(storageGetInt(key, 100));
    });
    NOW_AND_ON_CHANGE("s.rnsd.hashlist_max", {
        /* ~150 B an entry, always full: ten times the entries where the
         * heap they land on is PSRAM, three times with only 2 MB of it. */
#if CONFIG_SPANGAP_MEM_PSRAM_2MB
        int def = 300;
#else
        int def = heap_caps_get_total_size(MALLOC_CAP_SPIRAM) > 0 ? 1000 : 100;
#endif
        RNS::Transport::hashlist_maxsize(storageGetInt(key, def));
    });
    NOW_AND_ON_CHANGE("s.rnsd.path.request_tags_max", {
        RNS::Transport::max_pr_tags(storageGetInt(key, 256));
    });
    /* Path-entry TTLs, seconds. */
    NOW_AND_ON_CHANGE("s.rnsd.path.ttl", {
        RNS::Transport::destination_timeout(storageGetInt(key, 86400));
    });
    NOW_AND_ON_CHANGE("s.rnsd.path.ttl_ap", {
        RNS::Transport::ap_path_time(storageGetInt(key, 21600));
    });
    NOW_AND_ON_CHANGE("s.rnsd.path.ttl_roaming", {
        RNS::Transport::roaming_path_time(storageGetInt(key, 3600));
    });
    /* Destinations we are custodian of — reached via an interface whose policy
     * says we route for it — outlive ones we merely heard announced. */
    NOW_AND_ON_CHANGE("s.rnsd.path.ttl_custody", {
        RNS::Transport::custody_path_time(storageGetInt(key, 86400));
    });
    /* Cheapest-first discovery: how long a path request we originated waits on
     * the cheap interfaces before it is also asked of the expensive ones, and
     * where the line between the two falls. */
    NOW_AND_ON_CHANGE("s.rnsd.path.escalate_s", {
        RNS::Transport::path_escalate_time(storageGetInt(key, 3));
    });
    NOW_AND_ON_CHANGE("s.rnsd.path.cheap_bps", {
        RNS::Transport::path_cheap_bitrate(storageGetInt(key, 50000));
    });
    NOW_AND_ON_CHANGE("s.rnsd.gateway.self", { (void)key; rnsdGatewayTick(); });
    /* jobs() cadence + table-cull cadence. */
    NOW_AND_ON_CHANGE("s.rnsd.jobs_interval_ms", {
        RNS::Transport::job_interval(storageGetInt(key, 250) / 1000.0f);
    });
    NOW_AND_ON_CHANGE("s.rnsd.cull_interval_s", {
        RNS::Transport::tables_cull_interval((float)storageGetInt(key, 60));
    });
    /* Adaptive main-loop cadence bounds (ms). tick_min_ms is the busy floor —
     * the wake period while packets flow or links are up; keep it at 1000 to
     * preserve the burst load-shed tuning (see the jobs() defer block). Drop it
     * toward 250 only if you want faster housekeeping under load. tick_max_ms is
     * the idle ceiling the period backs off to (×2 per idle tick) on a silent
     * LoRa-only node. */
    NOW_AND_ON_CHANGE("s.rnsd.tick_min_ms", {
        int v = storageGetInt(key, 1000);
        s_tickMinMs = v < 50 ? 50 : (uint32_t)v;
        if (s_tickMaxMs < s_tickMinMs) s_tickMaxMs = s_tickMinMs;
        if (s_tickPeriodMs < s_tickMinMs) s_tickPeriodMs = s_tickMinMs;
    });
    NOW_AND_ON_CHANGE("s.rnsd.tick_max_ms", {
        int v = storageGetInt(key, 60000);
        s_tickMaxMs = (uint32_t)v < s_tickMinMs ? s_tickMinMs : (uint32_t)v;
    });

    /* Bring up mR. Reticulum::transport_enabled() is a static global
     * consulted by Transport for forwarding decisions. We mirror our
     * persistent flag into it before start(). */
    try {
        s_reticulum = std::make_unique<RNS::Reticulum>();
        /* Before start(): Transport mints its own on start when it has none,
         * and that one would not survive the reboot. */
        adoptTransportIdentity();
        /* Transport-node participation. Mirror the persistent flag into mR's
         * static before start(), and re-mirror on live changes: Transport reads
         * transport_enabled() per forwarding decision, so flipping the setting
         * takes effect immediately, no reboot. The node re-announces its
         * transport capability on the next announce cycle. */
        NOW_AND_ON_CHANGE("s.rnsd.transport_enabled", {
            bool en = storageGetInt(key, 0) != 0;
            if (en != RNS::Reticulum::transport_enabled()) {
                RNS::Reticulum::transport_enabled(en);
                info("transport_enabled -> %d (live)", (int)en);
            }
        });
        /* Stamps, both ways and live (README "Stamps"). The worker and the
         * requester are in place before start(), since the first announce or
         * path request may want a stamp. */
        NOW_AND_ON_CHANGE("s.rnsd.stamps.generate", {
            RNS::Transport::stamps_generate(storageGetInt(key, 1) != 0);
        });
        NOW_AND_ON_CHANGE("s.rnsd.stamps.enforce", {
            RNS::Transport::stamps_enforce(storageGetInt(key, 1) != 0);
        });
        rnsdStampsStart(xTaskGetCurrentTaskHandle(), onDestStampReady, onLinkKeysReady);
        RNS::Transport::set_stamp_requester(rnsdStampRequest);
        s_reticulum->start();
        /* Central gw-signal hook: see onInboundPacketFilter. Set after start so
         * the stack is up; it only observes (always accepts). */
        RNS::Transport::set_filter_packet_callback(onInboundPacketFilter);
        info("Reticulum/Transport up (transport_enabled=%d)",
             (int)RNS::Reticulum::transport_enabled());

        s_announce_logger = std::make_shared<AnnounceDebugLogger>();
        RNS::Transport::register_announce_handler(s_announce_logger);

        /* Fan-out handler — every announce mR sees gets dispatched to
         * connected RNSD_PORT_ANNOUNCES subscribers. Empty aspect filter
         * so we catch every announce; per-subscriber aspect filtering
         * lives in AnnounceFanout::received_announce. */
        s_announce_fanout = std::make_shared<AnnounceFanout>();
        RNS::Transport::register_announce_handler(s_announce_fanout);

        /* Gateway distance: which way a path request walks. */
        s_discovery_listener = std::make_shared<DiscoveryListener>();
        RNS::Transport::register_announce_handler(s_discovery_listener);
        RNS::Transport::set_distance_hooks(rnsdGatewayDistanceOf, rnsdGatewayDistance);
        gatewayUplinkRecompute();

        /* Probe responder, gated by s.rnsd.respond_to_probes (default
         * 1). Bring it up if enabled and subscribe for runtime flips of
         * the gate. The subscriber callback runs on the rnsd task
         * (storage subs dispatch on the registering task), which is
         * where mR state must be touched. */
        if (storageGetInt("s.rnsd.respond_to_probes", 1))
            rnsdProbeDestUp();
        storageSubscribeChanges("s.rnsd.respond_to_probes",
                                onRespondToProbesChange);

        /* µR's per-call step narration. `log rnsd verbose` otherwise means a
         * dozen lines per packet — enough, on a busy TCP link, to be the load
         * rather than to describe it. Verbose alone now gives one line per
         * event; this switch adds the steps inside them, and flips live. */
        RNS::trace_enabled(storageGetInt("s.rnsd.log.trace", 0) != 0);
        storageSubscribeChanges("s.rnsd.log.trace", [](const char*, const char* val) {
            RNS::trace_enabled(val && atoi(val) != 0);
        });

        /* Async-path-request endpoint for the rnsd.h API. Callers
         * write `rnsd.cmd.request_path = <32-hex>`; we process it on
         * this task (mR's Transport::request_path silently drops when
         * called from any other task). */
        storageSubscribeChanges("rnsd.cmd.request_path", onCmdRequestPath);

        /* Path-eviction endpoint (rnsd.h API). Callers write
         * `rnsd.cmd.drop_path = <32-hex>`; we call Transport::remove_path on
         * this task. Used by lxmf's delivery retry to force a fresh path
         * lookup after a proof/response timeout. */
        storageSubscribeChanges("rnsd.cmd.drop_path", onCmdDropPath);

        /* `rnsd link <hash> [aspect]` one-shot probe.
         * CLI writes to this key; we build the Link here on the rnsd task. */
        storageSubscribeChanges("rnsd.cmd.link.open", onCmdLinkOpen);

    } catch (const std::exception& e) {
        err("Reticulum::start threw: %s", e.what());
    }

    s_lastPublishTick = xTaskGetTickCount();
    s_tickPrevPktsIn  = s_stats.packets_in;
    s_tickPeriodMs    = s_tickMinMs;
    int tickPhase = 0;

    /* Load-shedding state for the Transport::jobs() sweep (see below). */
    uint32_t jobsPrevPktsIn = s_stats.packets_in;
    int      jobsDeferred   = 0;

    /* itsPoll only blocks when nothing is pending, so a peer that keeps the
     * inbound rings non-empty (each announce costs a signature check, each
     * link packet a decrypt) would keep this task runnable indefinitely and
     * starve every lower-priority task on its core, IDLE included, into the
     * task watchdog. Each wake first polls without blocking: finding nothing
     * to do means the rings ran dry, so the task is idle and blocks for the
     * next deadline. Past RNSD_BUSY_YIELD_US without such an idle moment the
     * task drops to the IDLE task's priority and yields, staying ready: IDLE
     * (ahead of it in the ready list) runs and feeds the watchdog until the
     * next tick's time slice, or until a task above IDLE becomes ready, and
     * the task then restores its own priority. Ready tasks of the task's
     * own priority are already time-sliced with it. A steady stream the task
     * keeps up with never yields. */
    int64_t busySince = esp_timer_get_time();
    const UBaseType_t ownPrio = uxTaskPriorityGet(nullptr);

    for (;;) {
        if (!itsPoll(0)) {
            busySince = esp_timer_get_time();
            itsPoll(nextDeadline());
        } else if (esp_timer_get_time() - busySince >= RNSD_BUSY_YIELD_US) {
            vTaskPrioritySet(nullptr, tskIDLE_PRIORITY);
            taskYIELD();
            vTaskPrioritySet(nullptr, ownPrio);
            s_stats.busy_yields++;
            busySince = esp_timer_get_time();
        }

        /* Drive Channel reliability every wake — proof arrivals wake itsPoll,
         * so delivery detection and window-freeing are prompt. */
        channelPollAll();

        /* Both announce deadlines are checked on EVERY wake, not in the
         * cadence-gated block below: the replay's is seconds and the block's
         * cadence backs off to a minute when the node is idle.
         *
         * The coalesced application announce is folded into the replay rather
         * than aired itself: same bytes, same per-interface pinning, same
         * debounce — a sweep that lands mid-window simply joins the pass that
         * was already coming. */
        try { RNS::Transport::timers(); }
        catch (const std::exception& e) { warn("Transport::timers threw: %s", e.what()); }

        TickType_t wake = xTaskGetTickCount();
        if (s_rm_early_due_tick != 0 &&
            (int32_t)(wake - s_rm_early_due_tick) >= 0) {
            s_rm_early_due_tick = 0;
            if (s_rm_dest) {
                try {
                    s_rm_dest.announce(s_rm_announce_data);
                    info("management announce aired early: gateway distance %u",
                         (unsigned)rnsdGatewayDistance());
                } catch (const std::exception& e) {
                    err("early management announce threw: %s", e.what());
                }
            }
        }
        if (s_dest_announce_due_tick != 0 &&
            (int32_t)(wake - s_dest_announce_due_tick) >= 0) {
            s_dest_announce_due_tick = 0;
            armDestReplay(ifaceSlotMask(), 0);
        }
        if (s_dest_replay_due_tick != 0 &&
            (int32_t)(wake - s_dest_replay_due_tick) >= 0) {
            s_dest_replay_due_tick = 0;
            replayOurDestAnnounces();
        }

        TickType_t now = xTaskGetTickCount();
        /* Run the block on schedule, but if we're backed off and a packet has
         * landed since the last block, run it now so the cadence snaps back to
         * the floor promptly. In the busy state (period == floor) this is inert,
         * so bursts keep the normal periodic cadence rather than running the
         * block per packet. */
        bool wakeForPkt = s_tickPeriodMs > s_tickMinMs &&
                          s_stats.packets_in != s_tickPrevPktsIn;
        if (wakeForPkt || now - s_lastPublishTick >= pdMS_TO_TICKS(s_tickPeriodMs)) {
            /* Did anything happen this tick that needs the fast floor? Real
             * packet flow (dinTick) or a link still establishing (pending) —
             * both want prompt jobs() servicing. An *established, idle* link does
             * NOT: link keepalive is RTT-derived and clamped to 5–360 s
             * (Type::Link::KEEPALIVE_MIN/MAX), so the backed-off cadence is
             * capped at a quarter of the shortest live keepalive (below) —
             * jobs() runs every other block, so a keepalive goes out within
             * half an interval of falling due — rather than pinned to the floor.
             * Pinning the floor on mere link *existence* would hold the whole
             * device at 1 Hz for an idle rnsh session over a slow radio whose
             * keepalive is minutes. Resource transfers stay fast
             * without the pin: their parts are packets, so dinTick keeps the tick
             * at the floor while data moves, and every inbound part snaps it back
             * via wakeForPkt above.
             *
             * An outstanding delivery-proof receipt DOES pin it. Its deadline is
             * seconds-scale and ourDestReceiptTick/linkTick are the only things
             * that enforce it, so a backed-off cadence overshoots the window by
             * more than the window — long enough for the consumer's own backstop
             * to take the send back first and for the result to land on a send
             * that is gone. The pin lasts one proof window at most, and the
             * proven case ends it the moment the proof validates. */
            uint32_t dinTick = (uint32_t)(s_stats.packets_in - s_tickPrevPktsIn);
            s_tickPrevPktsIn = s_stats.packets_in;
            bool tickBusy = dinTick > 0 ||
                            RNS::Transport::pending_links_count() > 0 ||
                            RNS::Transport::handshake_repairs_pending() ||
                            ourDestReceiptsPending() ||
                            linkTxReceiptsPending();
            /* The 1 Hz block is unyieldy except for publishPathTable's
             * internal yield-every-8. Running Transport::jobs() *and*
             * publishPathTable() in the same tick can park the rnsd task
             * past tcp's 100 ms itsSend timeout on busy networks —
             * RNSD_PORT_IFACE recv drops follow. Stagger across two
             * ticks so each tick only carries one slow workload. */
            if (tickPhase == 0) {
                /* Load-shed the sweep. Transport::jobs() is unyieldy and its
                 * cost scales with the path table; running it parks the task
                 * past the ifaces' 100 ms itsSend timeout, dropping
                 * RNSD_PORT_IFACE recv. During an inbound burst (e.g. a
                 * resource pull) the sweep has little essential work, so skip
                 * it for up to _DEFER_MAX consecutive sweep-ticks whenever the
                 * packets received since the last sweep exceed _DEFER_PKTS. The
                 * cap guarantees link keepalives / path retries / resource
                 * timeouts still run within a few seconds; the housekeeping
                 * calls below stay on every tick. */
                uint32_t din = s_stats.packets_in - jobsPrevPktsIn;
                jobsPrevPktsIn = s_stats.packets_in;
                if (din >= (uint32_t)CONFIG_SPANGAP_RNSD_JOBS_DEFER_PKTS &&
                    jobsDeferred < CONFIG_SPANGAP_RNSD_JOBS_DEFER_MAX) {
                    jobsDeferred++;
                } else {
                    jobsDeferred = 0;
                    /* The sweep is unyieldy: it holds the core for its whole
                     * duration, and every task it shares core 0 with — the
                     * storage actor, the interfaces feeding this task — is at
                     * the same priority, so none of them runs until it
                     * returns. From over there that is indistinguishable from
                     * a storage stall or a wedged consumer. Time it so the
                     * sweep accuses itself instead. */
                    int64_t jt0 = esp_timer_get_time();
                    try { RNS::Transport::jobs(); }
                    catch (const std::exception& e) { warn("Transport::jobs threw: %s", e.what()); }
                    int64_t jus = esp_timer_get_time() - jt0;
                    if (jus >= 200000)
                        warn("jobs() ran %lldms — every lower-priority task on "
                             "core 0 was frozen for it", jus / 1000);
                }
                ourDestTickPending();
                ourDestReceiptTick();
                linkTick();
                channelTick();
                rnsdDirPersistTick(now);

            } else {
#if 0  /* route publishing to our storage disabled */
                publishPathTable();
#endif
                /* Ages peers out and republishes, but only when the table
                 * actually changed. On the OTHER phase from Transport::jobs():
                 * a neighbourhood moves at announce intervals, so it has no
                 * claim to share a tick with the sweep. */
                rnsdPeersTick();
                rnsdGatewayTick();
            }
            publishStats();   /* cheap, every tick */
            tickPhase ^= 1;
            s_lastPublishTick = now;

            /* Adapt the cadence: floor when busy, else double up to the cap. */
            if (tickBusy) {
                s_tickPeriodMs = s_tickMinMs;
            } else {
                uint32_t next = s_tickPeriodMs * 2;
                s_tickPeriodMs = next > s_tickMaxMs ? s_tickMaxMs : next;
            }
            uint32_t kaCapMs = (uint32_t)RNS::Transport::min_active_keepalive() * 250;
            if (kaCapMs != 0 && s_tickPeriodMs > kaCapMs)
                s_tickPeriodMs = kaCapMs < s_tickMinMs ? s_tickMinMs : kaCapMs;
        }
    }
}

/* ─────────────── RNS ecosystem lifecycle ───────────────
 *
 * One place that brings the whole RNS ecosystem (rnsd + every iface and client)
 * up and down in order. Components register a start/stop hook pair from their
 * onInit() instead of self-spawning; the orchestrator drives them. `rnsd.up` is
 * the observable up/down signal (1 = ecosystem up, 0 = stopping/down).
 *
 * Registration order IS bring-up order (onInit runs in init_order() — deps before
 * dependents), so start walks forward and stop walks backward, guaranteeing a
 * client is torn down before rnsd frees the transport state it referenced. */
typedef void (*rns_hook_t)(void);
struct rns_service_t { const char* name; rns_hook_t start; rns_hook_t stop; int phase; };
#define RNS_MAX_SERVICES 24
static rns_service_t s_rnsServices[RNS_MAX_SERVICES];
static int           s_rnsServiceCount = 0;

/* Called from a component's onInit(). `name` must be a static string; either hook
 * may be null. Not thread-safe (runs single-threaded during serviceRunInit). */
void rnsServiceRegister(const char* name, rns_hook_t start, rns_hook_t stop, int phase) {
    if (s_rnsServiceCount < RNS_MAX_SERVICES)
        s_rnsServices[s_rnsServiceCount++] = { name, start, stop, phase };
    else
        warn("rns: service registry full, dropping '%s'\n", name);
}

void rnsStart(void) {
    if (storageGetInt("rnsd.up", 0)) { info("rns: already up\n"); return; }
    info("rns: starting ecosystem (%d services)\n", s_rnsServiceCount);
    /* Ascending phase: interfaces (RNS_PHASE_IFACE) up before clients, so a
     * client's first announce has an interface to ride on. Registration order
     * breaks ties within a phase (deps before dependents). */
    for (int ph = RNS_PHASE_IFACE; ph <= RNS_PHASE_CLIENT; ph++)
        for (int i = 0; i < s_rnsServiceCount; i++)
            if (s_rnsServices[i].phase == ph && s_rnsServices[i].start)
                s_rnsServices[i].start();
    storageSet("rnsd.up", 1);
}

void rnsStop(void) {
    if (!storageGetInt("rnsd.up", 0)) { info("rns: already down\n"); return; }
    info("rns: stopping ecosystem\n");
    /* Publish the down signal first so anything watching rnsd.up stops issuing
     * new work into the ecosystem while we tear it down. */
    storageSet("rnsd.up", 0);
    /* Descending phase, reverse within a phase: clients (and their link/dest
     * teardowns) go first, while interfaces are still up to carry the teardown
     * on air; interfaces (RNS_PHASE_IFACE) go LAST. */
    for (int ph = RNS_PHASE_CLIENT; ph >= RNS_PHASE_IFACE; ph--)
        for (int i = s_rnsServiceCount - 1; i >= 0; i--)
            if (s_rnsServices[i].phase == ph && s_rnsServices[i].stop)
                s_rnsServices[i].stop();
}

/* `rns [start|stop]` — the whole ecosystem, distinct from `rnsd` (daemon
 * diagnostics). Bare `rns` reports rnsd.up. */
static void cliRns(const char* args)
{
    if (!args) args = "";
    while (*args == ' ') args++;

    if (strcmp(args, "help") == 0) {
        cliPrintf("%-*s ecosystem status; start/stop rnsd + all ifaces/clients\n", CLI_HELP_COL, "rns [start|stop]");
        return;
    }
    if (cliWantsHelp(args)) {
        cliPrintf("usage: rns [start|stop]\n");
        cliPrintf("  (no args)    rnsd.up, rns.ready, registered services, pending/active links\n");
        cliPrintf("  start        bring rnsd + all ifaces/clients up, in order\n");
        cliPrintf("  stop         take the whole ecosystem down (frees memory)\n");
        return;
    }
    if (strcmp(args, "start") == 0) { rnsStart(); return; }
    if (strcmp(args, "stop")  == 0) { rnsStop();  return; }
    if (*args) { cliPrintf("rns: unknown arg '%s' (try -h)\n", args); return; }

    /* Bare: status. */
    cliPrintf("rnsd.up:   %d\n", storageGetInt("rnsd.up", 0));
    cliPrintf("rns.ready: %d\n", storageGetInt("rns.ready", 0));
    cliPrintf("services:  %d registered\n", s_rnsServiceCount);
    cliPrintf("links:     pending %u active %u\n",
              (unsigned)RNS::Transport::pending_links_count(),
              (unsigned)RNS::Transport::active_links_count());
}

void RnsdService::onInit()
{
    /* The iface / packet-connection tables are allocated in rnsdTaskMain (task
     * context) so heap tracking attributes them to rnsd, not the main task. */
    for (auto& s : s_announce_subs) { s.used = false; s.handle = -1; s.aspect[0] = '\0'; }

    /* One-time storage defaults gated on version. */
    int prev_version = storageGetInt("s.rnsd.version", 0);
    if (prev_version < RNSD_VERSION) {
        storageBegin();
        storageDefault("s.rnsd.respond_to_probes", 1);      /* host rnstransport.probe (PROVE_ALL) */
        storageDefault("s.rnsd.link.path_timeout_s", 30);   /* LR retry budget */
        /* `s.rnsd.path.max` and `s.rnsd.path.ttl` are not seeded: their
         * readers carry the defaults (RNSD_PATH_MAX_DEF routes, 86400 s). */
        /* v1→v2: rnstransport.remote.management was never implemented
         * (announced an endpoint that dropped every packet), so it's
         * gone. Drop its orphaned gate, and promote the probe responder
         * to on-by-default — v1 devices stored respond_to_probes=0, so
         * force the flip rather than leaving the stale value. */
        if (prev_version >= 1 && prev_version < 2) {
            storageUnset("s.rnsd.remote_management");
            storageSet("s.rnsd.respond_to_probes", 1);
        }
        storageSet("s.rnsd.version", RNSD_VERSION);
        storageEnd();
    }


    rnsdPillPaletteInit();

    cliRegisterCmd("rns",      cliRns);
    cliRegisterCmd("rnsd",     cliRnsd);
    cliRegisterCmd("rnstatus", cliRnstatus);
    cliRegisterCmd("rnpath",   cliRnpath);
    cliRegisterCmd("rnprobe",  cliRnprobe);

    /* PSRAM stack, core 0 alongside tcpip_thread, prio 1 — the one tier the whole
     * RNS ecosystem and every other processing task on this core (storage, lxmf,
     * nomad, web) share; see the lifecycle block in rnsd.h for why the pipeline
     * is flat.
     *
     * Transport is not a driver. The interfaces drain the socket or the radio and
     * hand packets here over ITS, and what happens next — announce parse, path
     * table, directory insert and eviction — is unbounded per burst. Above the
     * processing tier that work would not merely go first, it would go to
     * completion: a firehose of announces holding core 0 for the length of the
     * burst with everything else stopped for it, config writes and browser mirror
     * included. At the same priority the 100 Hz tick round-robins the burst
     * against its peers in 10 ms slices, which is the granularity those peers
     * already poll at. Latency here is queueing, not loss: back-pressure lands in
     * the announce queue and the interface queues, where dropping the surplus of
     * a firehose is the correct outcome — announces are periodic and the
     * catalogue they feed is a bounded RAM cache. */
    s_task = spawnTask(rnsdTaskMain, TAG, 12288, nullptr, 1, 0, STACK_PSRAM);

    /* The clink smoke consumer is a test-only task: it is spawned on demand by
     * clinkEnsureTask() the first time an `rnsd clink`/`creq` command runs, and
     * self-deletes when the test is done — so it never exists on a node that
     * isn't being tested. */
}
