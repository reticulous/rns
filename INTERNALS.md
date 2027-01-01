# rns — internals

Maintainer reference for `rnsd` and our microReticulum (µR) fork. The
[README](README.md) is the operator guide; this document is for changing the
code without breaking it. It is the authoritative source — there is no separate
plan document.

## 1. Everything we changed or added

### 1.1 Modifications to microReticulum

The engine is a modified fork of
[`attermann/microReticulum`](https://github.com/attermann/microReticulum),
pinned (see [components/microreticulum/README.md](esp-idf/components/microreticulum/README.md)).
Our deltas, by category:

**Functionality we brought up**

- **`Link` implemented.** Before us, the fork shipped `Link` as a stub
  (`Link_stub.cpp`) — no establishment, no link packets, no request/response.
  The real `Link` (LR/LRPROOF handshake + key derivation, link packets,
  request/response, Resource-over-link) is now in the build: unblocked by the
  MsgPack shim (`Link` needs the `Packer`/`Unpacker`/`bin_t` surface) and
  carrying ~28 of our own fixes on top. `Link_stub.cpp` is gone. The entire
  rnsd link lifecycle (§5) and nomad's page fetch rest on this — it's the single
  largest thing we added to µR.
- **`Channel` implemented.** The fork shipped `Channel` as an empty pimpl and
  `Link::get_channel()` commented out. `Channel.{h,cpp}` now hold a real port of
  upstream `RNS/Channel.py` — reliable, sequenced, windowed messaging that rides
  *inside* a `Link` (§5.6). `Link::get_channel()` is live and `Link::receive`
  routes `CONTEXT.CHANNEL` (0x0E) packets into it (`prove → decrypt →
  _receive`). This is what the [rnsh](../rnsh) shell rides on.
- **Link handshake repair.** Upstream sends each of the three handshake packets
  once end to end. Here every party waiting on an answer resends its own last
  handshake packet once — relays from a small fixed store beside the link
  table, the responder its proof, the initiator its RTT packet on any repeated
  proof — so a frame lost at one hop costs one retransmission at that hop, not
  the link (§5.1a). The responder also proves a `LINKIDENTIFY`, which upstream
  does not.
- **Link round-trip re-measurement.** Upstream takes one RTT sample at
  establishment and every retry timer above the link is a multiple of it.
  `Link::rtt_sample()` folds each delivered link proof's own round trip into a
  smoothed estimate instead (§5.3a), so a link that established while the medium
  was busy is not paced by that one reading forever.
- **`AnnounceHandler::received_announce` carries the receiving interface.** The
  handler is where a node learns of every destination on the network, and
  upstream tells it *how far away* the origin is (`hops`) without telling it
  *which way*. The pair is what a handler actually needs: whose neighbour the
  origin is, which interface's community it falls in, and — through the
  interface's own `r_stat_rssi`/`r_stat_snr`, which still hold this packet's
  sample on this call stack — how well it was heard. It is `Type::NONE` for an
  announce with no interface behind it. This is what lets one handler in rnsd
  build the direct-peer table for every medium at once (§1.3) instead of each
  interface straddle reconstructing it from its own wire.
- **IFAC enforcement in `Transport.cpp`.** The fork had no Interface Access
  Code support; `ifac_salt`/`derive_ifac` (HKDF from netname+netkey, size
  clamped 1–64), outbound masking/signing, and inbound verify-by-recompute
  (unmask, recompute the signature over the reconstructed raw packet, drop on
  mismatch — an open interface likewise drops any packet with the IFAC flag
  set) are ours, byte-compatible with upstream Reticulum. **Pitfall:** the
  verify-by-recompute scheme depends on Ed25519 signing being deterministic
  (RFC 8032). Substituting a randomized signer silently drops 100% of inbound
  IFAC traffic.

**Dependency / platform swaps**

- **Crypto rewritten** against mbedTLS plus foreign primitives vendored under
  `src/donna/`: ed25519-donna (sign/verify/key-derivation, with SHA-512 via
  mbedTLS and RNG via spangap-core's `randomBytes`) and x25519 (ECDH, the same MIT
  implementation [wg](../wg) uses). The donna route is a performance
  requirement, not a convenience: mbedTLS's Curve25519 scalar multiplication
  takes ~100 ms on the ESP32-S3, versus under 10 ms for the software donna
  implementation — and X25519 ECDH runs per opportunistic packet outside an
  established Link. `Hashes`, `HKDF`, `Fernet`, `Token`,
  `X25519`, `Ed25519` are rewritten; `AES`/`HMAC`/`Random`/`PKCS7` are
  header-only; `CBC` was dropped. `Stamps` is new (§1.1.4), and so is the one
  addition to the vendored donna, `x25519_walk_*` at the end of `ed25519.c`,
  which needs donna's internal point arithmetic.
- **PKCS#7 padding fills every byte with the pad length**, `data + bytes([n])*n`,
  not zeroes with the length in the last byte. Both the reference unpadder and
  this one read only that last byte, so the zero-filled shortcut round-trips
  against them and against each other and looks correct from inside the
  ecosystem. A strict unpadder — RustCrypto's `Pkcs7`, and anything else that
  validates all `n` bytes — rejects the token instead, *after* the HMAC has
  verified and the AES block decrypted. A peer reporting a padding error on
  traffic whose MAC checked out is this, not a key disagreement.
- **MsgPack shim** — `src/MsgPack.h` is a hand-rolled msgpack encoder/decoder
  (the narrow `Packer`/`Unpacker`/`bin_t<uint8_t>` surface `Link` needs),
  replacing the Arduino `hideakitai/MsgPack` dependency — the prerequisite that
  unblocked the real `Link` (above).
- **cJSON** instead of ArduinoJson; the `convertToJson`/`convertFromJson`
  adapters were removed or block-commented.
- **No-op file I/O** — `OS::read_file`/`write_file`/etc. return empty/false; we
  own persistence end-to-end (§7). The path store uses µR's `BasicHeapStore`
  fallback (the pinned commit's `#if` guard makes this work without
  `RNS_USE_FS`/`RNS_PERSIST_PATHS`, which we deliberately do not define).
- **Logging rerouted** — `src/Log.cpp` maps every µR log call onto spangap's
  `info()`/`warn()`/`err()`/`dbg()`/`verb()`; `Serial.print*`/`printf` removed,
  `getTimeString()` stubbed (spangap prepends its own timestamp).
- **`malloc` → `gp_alloc`** — µR allocations go through the central allocator
  policy so placement (internal vs PSRAM) is governed in one place.
- **Event-driven** — no top-level `Reticulum::loop()`; rnsd drives µR from its
  own ITS wait loop.

**Interface capability flags upstream never used**

- `Interface.h` — **an interface declares `IN` and `OUT`, and nothing else
  about its role.** Upstream's base `Interface` also carries `FWD` ("may carry
  transit traffic") and `RPT` ("repeats announces"); in RNS 1.5.0 both are
  declared on the class and never assigned or read, left over from before
  transport became a property of the node. They are not in this fork, and
  `rnsd_iface_t` has no field for them. The two questions they gesture at are
  both answered elsewhere and per-node or per-interface as the question
  deserves: whether this node forwards at all is `s.rnsd.transport_enabled`,
  and how much work it does for the nodes reachable through one interface —
  announces relayed onto it, paths kept and answered for, searches run — is
  that interface's **community radius**, which is a distance rather
  than a bit, and the reason a radius-0 uplink is still routed over while
  nothing is advertised into it.

**Correctness patches against upstream behaviour**

- `Transport.cpp` — **RAII guard for `_jobs_locked`.** Upstream leaks the lock
  on early returns from `Transport::inbound` (malformed packet, cache request,
  link-MTU clamp), permanently disabling `Transport::jobs()` for the session. A
  function-local guard releases it on every path.
- `Transport.cpp` — a requested `PATH_RESPONSE` **bypasses the `random_blob`
  replay guard** in announce ingest. Relays answer from a cached announce, so a
  re-requested path always carries an already-seen blob; upstream escapes via
  `path_is_unresponsive` (not ported), so we key on an outstanding
  `_path_requests` entry instead. Without this, path discovery works exactly
  once and then goes silent.
- `Transport.cpp` — **announce handlers fire on a `PATH_RESPONSE` we
  requested.** Upstream suppresses handlers for every path response. An
  application learns a destination's display name from the announce and from
  nothing else, and on a quiet network the answer to a path request is the only
  announce for that destination that will ever arrive — so LXMF contacts and
  nomad nodes resolved on demand stayed nameless, listed by address hash. The
  same outstanding `_path_requests` entry is the gate; a path response we did
  not ask for is somebody else's answer in transit and stays silent.
- `Directory.{h,cpp}` (new) + `Identity.cpp`/`.h` — **one record pool replaces the
  identity cache and the path table.** `Identity` has no `_known_destinations`
  map: `recall()` reads the directory pool, `recall_app_data()` slices the
  retained raw announce, and `remember()` is gone — validation no longer stores
  anything, because what to keep and at which depth is the retention decision in
  `Transport::inbound`. Single writer (the rnsd task), lock-free readers via a
  per-record sequence counter (§1.1.2).
- `Link.cpp` — **a response is a packed msgpack OBJECT, spliced verbatim.** The
  generator's return value is already packed, so `handle_request` writes the
  two-element array by hand and inserts those bytes as the second element — the
  inbound mirror of `request()`'s `data_packed` path. Reference RNS packs
  whatever the handler returned, and for the handlers that matter (`/path`
  answers a list of dicts, `/status` a list whose head is a dict) that is a
  structure, not a blob; bin-wrapping it hands a stock `rnstatus` a byte string
  where it unpacks a list, and it fails with no diagnosis on either side.
- `Link.cpp` — **a response too large for a packet goes as a Resource flagged as
  one**, five-argument constructor. `Bytes` has a non-explicit `operator bool`,
  so the four-argument call binds to the *other* constructor with `request_id`
  read as `advertise` and `is_response` left false: the answer then advertises
  as an ordinary resource, and every consumer that asked a question larger than
  the MDU gets it handed to the resource port, where nothing is waiting for it.
- `Link.cpp`/`Resource.cpp` — **teardown cannot be abandoned half way.**
  `teardown_packet`'s `try` covers the decryption and nothing else (closing the
  link runs consumer callbacks, and a throw from those was reported as a
  decryption failure); `link_closed` cancels each resource under its own `try`,
  so one consumer's throwing `concluded` callback cannot leave the channel
  running, the keys in memory and the destination still holding the link; and
  `Resource::cancel` sends its `RESOURCE_ICL` only while the link is still
  `ACTIVE` — the commonest reason to cancel is that the link just went away, at
  which point `Packet::send()` refuses and there is nobody listening anyway.
- `Directory.{h,cpp}` — **`rdirClearAllRoutes`**, the route half of every record
  dropped and everything else kept: what a boot does with a restored image
  unless `s.rnsd.dir.persist_routes` says otherwise (README).
- `MsgPack.h` — **whole objects in both directions**, for the remote-management
  service: `pack_str`/`pack_int`/`pack_bool`/`nil` and an integral overload that
  beats the `double` conversion (upstream type-checks `hops` as an integer),
  plus `MapReader`/`ArrayReader` — walk a map, dispatch on the string keys we
  want, `skip_value()` the rest. That last clause is the design: a status dict
  from a newer Reticulum carries keys this firmware has never heard of, and a
  reader that treated one as an error would break on every upstream release.
- `Packet.cpp` — malformed-packet error path **dumps the first ≤8 bytes hex** so
  HEADER_1-vs-HEADER_2 mis-parse, HDLC desync, or a noise byte are
  distinguishable in the log.
- `Packet.cpp`/`Link.cpp`/`Transport.cpp` — **an unprovable proof is dropped, not
  fatal.** `Identity::validate` opens with `assert(_object)`, so calling it on an
  unset identity aborts the device. Three paths reached it from the air: the
  *explicit* branch of `PacketReceipt::validate_proof` (the implicit branch
  beside it had always guarded), `Link::validate_proof`, and `Transport`'s
  link-proof relay, where `Identity::recall()` answers "not known" with an unset
  identity that `get_public_key()` would have asserted on before `validate()`
  even ran. All three now check first and treat it as a proof that cannot be
  verified, which is what the surrounding code already claimed to do. A
  destination holding no identity is a remote party's doing, never a local
  invariant, so this is reachable by anyone in radio earshot: it presented as a
  reboot part-way through a 2 kB LXMF resource, which is simply a long enough
  run of proofs to find one.
- `Packet.cpp` — **link-packet proof validation enabled.**
  `PacketReceipt::validate_link_proof` was stubbed (`if (false)`); `Link::validate`
  exists and verifies against the peer's link signing key, so the call is wired
  up. Without it a packet sent over a Link could never conclude its receipt
  (`DELIVERED`), which the per-link proof counters depend on.
- `Packet.cpp` — **`validate_proof_packet` captures the proof packet's own
  rssi/snr/hops onto the receipt** before validating, so the delivery callback
  can read the received quality of the transport node that relayed the proof
  back (the gateway indicator, rnsd §5.7).
- `Link.cpp`/`Transport.h`/`Transport.cpp` — **one link per link id.** A link id
  is the hash of the link request that made it, so a retransmitted request —
  the initiator never saw our proof, or the duplicate filter below let it
  through — names a link we already hold. `Link::validate_request` built a
  second one regardless, with its own ephemeral keys and its own LRPROOF; since
  `Link::operator<` orders by object address rather than by link id, neither
  `_active_links` nor `Destination::_links` deduplicates, so both survived. The
  DATA dispatch in `Transport::inbound` hands a packet to *every* active link
  whose id matches, so whichever twin the initiator did not key on logged
  "Token token HMAC was invalid" for every packet of the session while the
  other carried it fine. `validate_request` now looks the id up
  (`Transport::find_active_link`) and answers a repeat by re-proving the
  existing link, which is what makes retransmission idempotent.
- `Transport.cpp` — **a link proof is forwarded from one distance and once.**
  An LRPROOF is deliberately kept out of the packet hashlist (it may arrive on
  the wrong interface first, and recording it early would filter the real
  arrival), so nothing downstream will ever call a second copy a duplicate.
  What tells a proof in transit from a reflection of it is therefore the hop
  count alone, and each of the three places that handle one carries its own
  guard:
  - the **link table** path forwards only when `packet.hops() ==
    link_entry._remaining_hops` — the distance the proof was always going to
    come back from. Dropping that test (the port did) forwards every copy,
    including the neighbour's forward of the one just sent, one hop further
    along; on a shared medium that is a permanent reflection between the relays
    of a path, hop counts climbing past a hundred and the carrier saturated by
    one packet.
  - the **reverse table** path spends its entry: one request going out earns
    one proof coming back, so the entry is erased as it is used. A relay that
    keeps it transports every further copy it hears, and the interface test
    below it cannot help — on one radio the outbound and receiving interfaces
    are the same, so it passes for a rebroadcast as readily as for the original.
  - the **initiator** takes the answer only from the distance it asked over
    (`Link::expected_hops()`, or anything when that is `PATHFINDER_M` — we had
    no path when we asked, so there is no distance to check against). Nothing
    forwards here, so this is what stops a reflected copy being another
    signature to verify rather than what stops a loop. The proof never enters
    the hashlist here: an identical repeat at the right distance is a relay or
    the responder repairing a lost RTT packet (§5.1a), and the initiator — pending
    or already active — answers every valid one with its RTT packet.

  Spending the link-table entry instead of testing the hop count would be
  wrong, tempting as the symmetry is: a repeated LINKREQUEST names the same
  link id and is answered by re-proving the existing link, so a relay that had
  spent its forward would black-hole the re-proof.
- `Transport.cpp` — **an announce folded into a queued copy is deferred, not
  dropped.** Under an interface's announce cap a re-broadcast joins that
  interface's queue; when a copy for the same destination is already waiting,
  the newer one replaces its payload instead of taking a second slot. That is
  still deferral, and saying otherwise reports a relay that does happen as one
  that found nowhere to go — in the log, and in what `outbound()` returns.
- `Transport.{h,cpp}` — **the packet hashlist evicts oldest-first.**
  `_packet_hashlist` is a `std::set<Bytes>`, and the cull erased from its
  `begin()` — the *lowest hashes*, which is unrelated to age: a hash inserted
  moments ago was as likely to go as one from minutes back. At the 100-entry
  cap that made duplicate suppression a lottery, and the packet it failed to
  suppress could be a link request (above). A `_packet_hashlist_order` list
  gives the FIFO the cull needs, the same shape `_discovery_pr_tags` already
  used; every insertion goes through `Transport::remember_hash` so the two
  structures cannot drift.
- `Link.cpp`/`Transport.cpp` — **links follow the peer across interfaces.**
  `Link::receive` treated a link packet arriving on an interface other than
  `_attached_interface` as hostile ("Someone might be trying to manipulate your
  communication!") and refused to process it — but peers flip interfaces
  mid-link legitimately: a TCP reconnect yields a new iface impl (same name,
  different ptr), and a multi-path peer's traffic can start arriving via a
  different hop. Link payloads authenticate under the link token, so the packet
  is now processed regardless; the pin is *moved* only when the packet proves
  knowledge of the link key via a successful trial token decrypt (keepalives,
  resource parts and proofs are not token-encrypted — they are handled but never
  move the pin, so a replayed link_id cannot steer our traffic). On the outbound
  side, `Transport::outbound` now pins link traffic to the link's attached
  interface (upstream checks `destination.attached_interface`; this port keeps
  the pin on the Link), compared **by name** so a reconnect's new impl keeps
  carrying the link; a not-yet-pinned link broadcasts as before.
- `Log.{h,cpp}` — **step narration is a switch, not a level.** µR's `LOG_VERBOSE`,
  `LOG_MEM` and `LOG_TRACE` all map to `ESP_LOGV`, so `log rnsd verbose` could
  not ask for events without also asking for the dozen-lines-per-packet
  narration inside them — which on a busy TCP link *is* the load rather than a
  description of it. `TRACE`/`TRACEF` now test `RNS::trace_enabled()` (a plain
  bool, read before any formatting, so a suppressed `TRACEF` costs no
  `vsnprintf`), driven live from `s.rnsd.log.trace` and off by default. Nothing
  is lost and no level moves: verbose alone is one line per event, the switch
  adds the steps.
- **Bytes from strangers never reach the console unfiltered** (`logSafe()` in
  `rnsd.cpp`). Announce app_data, msgpack strings, announced names and remote
  request-response previews all pass through it: printable ASCII survives,
  everything else becomes `.`. The bar is *printable ASCII*, not *not a control
  code*, for a reason — a single 0x0E (Shift Out) in one announce switches the
  terminal to the DEC line-drawing charset, and from there every line the device
  emits, including other tasks' and the timestamps, renders as box glyphs until
  something sends 0x0F. One byte of someone else's app_data corrupts the entire
  log stream. High bytes go in the same sweep: validating UTF-8 cheaply is not
  worth it and a lone high byte renders as garbage regardless.
- `Transport.cpp` — **table culls are bounded and summarised** (`CULL_PER_PASS`).
  A busy peer leaves hundreds of pending path requests that expire together;
  the per-entry log line turned each expiry into a burst of blocking writes on
  the rnsd task, long enough that nothing drained the ITS inbox and interfaces
  logged `ITS send dropped` underneath it. A yield would not have helped —
  rnsd is the task that must drain its own inbox, so the sweep has to be
  *shorter*, not merely interruptible. One line per sweep, a cap on removals
  per pass (an entry a pass late is still expired), and `OS::time()` hoisted
  out of the walks — it was a call per entry, compared against a value that
  cannot change mid-walk.
- `Transport.cpp` — **`Bytes::toString()` is not a hash formatter.** The
  waiting-path-request expiry printed `destination_hash.toString()`, i.e. raw
  binary as text — mojibake in the log where a hash belonged. Hashes are
  `toHex()`; `toString()` is for `Interface`/`Identity`.
- `Transport.cpp` — **one announce, one line.** The relay decision is a clause
  on the announce's own `Destination %s is now %d hops away…` line, not a line
  of its own. Adding a line per decision to a path already emitting several is
  how that flood got built in the first place.
- `Transport.cpp` — **an announce nothing could carry is refused at ingress.**
  `announce_relay_possible()` asks, before the announce table is touched,
  whether *any* OUT interface could re-broadcast this announce: an announce
  from beyond an interface's service radius is never re-broadcast onto it
  (radius 0 relays nothing), and a point-to-point interface
  never echoes back out what arrived on it. A node where neither survives — a
  radius-bounded radio plus the TCP link the announce came in on — used to store
  every announce it heard and retry it to the retry limit, walking the whole
  outbound path per attempt and refusing on every interface, refilled from the
  ingress faster than it drained. It is a **necessary** condition only: rate
  caps, queue depth and the roaming/boundary next-hop rules depend on emission
  -time state and stay in `outbound()`, which remains authoritative. The
  decision is one `VERBOSEF` line per announce, replacing the ten-per-attempt
  the retry walk emitted.
- `Transport.cpp` — **the announce walk is bounded per pass**
  (`ANNOUNCE_EMITS_PER_PASS`, round-robin from a cursor). Nothing in the
  emission path yields, so a full ring coming due together ran ~100 pack +
  decide + transmit cycles back-to-back on the rnsd task — IDLE0 starved into
  the task watchdog, with `[tcp] rnsd ITS send dropped` underneath it. The pass
  repeats at least once a second against a re-arm interval of seconds, so the
  ceiling costs no drain rate.
- `Transport.cpp`/`Packet.cpp` — **"handed to transport" is not "transmitted".**
  `outbound()` reports a deliberately-unrelayed forwarded announce as handled
  so `Packet::send` does not cry "No interfaces could process" over a routing
  decision — but it now says so in its own line, and `Packet::send` no longer
  logs `successfully sent packet!!!` over it. Conflating the two is how a node
  that relayed nothing for hours still read as working.
- `Transport.cpp` — **routing lives in the directory pool.** `Transport::outbound`
  copies a fixed-size `rdir_route_t` out and resolves one interface: it allocates
  nothing and constructs no `Packet` on the per-packet path. `has_path`,
  `hops_to`, `next_hop`, `next_hop_interface` and `remove_path` all read the same
  record; `remove_path` clears the *routing* fields and keeps the identity, since
  that is what makes the next path response cheap. There is no periodic path
  sweep: expiry and vanished-interface detection are lazy, in
  `peek_live_route()`, which clears a dead record's routing fields and reports a
  miss on first use so the caller path-requests instead of black-holing.
- `Transport.cpp` — **announce ingest splits forwarding from storage.** Upstream
  computes one `should_add` over retained state and uses it to gate the
  retransmission queue, the immediate rebroadcasts *and* the table insert. Here
  `fresh` is the forwarding input, computed by the seen-record pool over every announce
  we ever validated rather than over whatever we happened to keep; `retain` is
  the storage decision, true when the announce was resolved on demand (an
  outstanding path request), originated within the ingress interface's
  service radius, was originated by the direct peer, is claimed, or is in
  active use. A longer path displaces a shorter valid one only as a new
  emission, and an announce
  we have already seen and already hold is not re-stored — on a mesh where
  several neighbours rebroadcast the same announce, that is most of the traffic.
- `Interface.{h}` — **`community_radius`**, set at registration the way `mode`
  is. This is what keeps the ingest split portable while the *policy* — how far
  each interface's community reaches — stays outside µR, in each interface
  straddle's own `community_radius` setting.

- `Destination.cpp` — **empty aspect adds no separator.** `expand_name` appended
  `"." + aspects` unconditionally, so an app-name-only destination (e.g. rnsh's
  `"rnsh"`, passed as app_name `rnsh` + empty aspects) expanded to `"rnsh."` —
  a different `name_hash`, hence a different address than upstream RNS computes
  for the same destination. Now the dot is only added for a non-empty aspect.
  All multi-segment destinations (`lxmf.delivery`, `nomadnetwork.node`) are
  unaffected; the fix only changes app-name-only destinations, which were
  previously mis-hashed and matched nothing.
- `Resource.cpp`/`ResourceData.h`/`Link.cpp`/`Transport.cpp`/`Type.h` —
  **Resource retransmission watchdogs.** The port originally had no equivalent
  of upstream's per-resource `__watchdog_job` thread: one lost RESOURCE_REQ,
  part or proof packet stalled a transfer forever (rnsd's wall-clock backstop
  then failed the whole message). Ported poll-driven: `Transport::jobs()` calls
  `Link::resource_watchdogs()` for every active link on the links-check cadence
  (~1 s, matching upstream's `WATCHDOG_MAX_SLEEP`), deferred past the
  `_jobs_running` clear like link teardown because retries transmit through
  `Transport::outbound`. `Resource::watchdog(now)` re-checks each state's
  deadline (upstream's arithmetic verbatim): advertisement retries
  (`MAX_ADV_RETRIES`), receiver part re-requests with window shrink, sender
  part-request timeout, and `AWAITING_PROOF` (upstream retries via the network
  packet cache, which this port lacks — a retry just extends the wait).
  Alongside it, the receiver's adaptive window now matches upstream:
  `_request_window` only fires when the outstanding window has drained (asking
  while parts are in flight made the sender resend them), the window grows
  toward `window_max`, and measured request→data rates escalate to
  `WINDOW_MAX_FAST` or cap at `WINDOW_MAX_VERY_SLOW` (the newer upstream
  very-slow-link constants are ported too, and `MAX_RETRIES` is upstream's
  current 16). `Resource::cancel()` on an outbound resource now sends
  `RESOURCE_ICL` so the receiver drops its inbound state instead of waiting
  out its own timeout.
- `Resource.cpp`/`Compression.h` — **bz2 decode tables sized from the caller's
  output bound, not from the stream header.** Stock bzip2 sizes the
  decompressor's working set from the `blockSize100k` digit in the four-byte
  stream header, before it has looked at a byte of the compressed data behind
  it. Python's `bz2.compress` defaults to level 9, so every stock peer's
  compressed Resource — a 2 KB NomadNet page included — asks for ~2.25 MB,
  1.8 MB of that a single contiguous block, even with `small=1`. That fails on
  a 2 MB-PSRAM board whatever else is resident, and fails on an 8 MB one as
  soon as PSRAM is fragmented enough to have no 200 KB run left; either way the
  Resource is simply undecompressable.
  The vendored bzip2 therefore carries a local entry point,
  `BZ2_bzDecompressInitBounded(strm, verbosity, small, maxOut)`, which derives
  the decoder's block ceiling `nblockLimit` from `maxOut` — the largest output
  the caller will accept — and clamps it to the header digit, never above.
  `ll16`/`ll4`/`tt` are allocated to that ceiling, and every `nblock`/`tPos`/
  `origPtr` bound in `decompress.c` and the `BZ_GET_*` macros tests against it,
  so a shrunken table can never be indexed past its end. A 1.5 KB page decodes
  in ~4 KB of tables instead of 250 KB, and the cost stops depending on the
  peer's choice of level.
  `maxOut` is an *output* bound, and a block's Burrows-Wheeler data is the RLE1
  encoding of what it decodes to, which expands by at most 5/4 (a run of
  exactly four identical bytes becomes those four plus a count byte) — so
  `nblockLimit` is `5/4·maxOut`, computed inside the library where callers
  cannot get it wrong, and left unbounded above 720000 where that ceiling
  exceeds bzip2's largest block anyway. The bound is a *ceiling*: a block that
  genuinely needs more is refused as `BZ_DATA_ERROR`, not silently truncated,
  so an under-estimate fails loudly. Decompression drives `BZ2_bzDecompress`
  over the stream API rather than `BZ2_bzBuffToBuffDecompress`, which has no
  bounded variant. This is the receive-side counterpart of the
  `blockSize100k=1` we already compress with — both sides bound their own
  working set, and neither depends on the peer's choice of level.
  Alongside it, a failed inbound Resource says which stage failed: the assembled
  byte count against the advertised transfer size (parts arrived short or long),
  decryption failure over that count, and the bz2 return code with bytes
  produced against the cap. Previously every one of these surfaced as the same
  single "corrupt" line.
- **Announce/path-request logs are verbose** — the high-volume DEBUGFs in
  `Transport::inbound`/`packet_filter`/`path_request` and
  route through `DBGF_DEMOTE`/`DBG_DEMOTE`
  macros that emit at verbose unconditionally — busy TCP peers deliver hundreds
  of announces and route requests, and it's all other people's traffic. Same for
  rnsd's own per-announce logger and the per-packet iface tx/rx wire log. The one
  exception stays at INFOF: answering a path request for a destination local to
  this system. (Formerly switchable via `s.rnsd.debug.only_local`; the knob is
  gone.) A few DEBUGFs were also promoted to INFOF, plus a diagnostic for "DATA
  arrived for a dest with no local destination."

**Constraint we design around (not a patch)**

- µR concludes receipts on proof (`DELIVERED`, firing the delivery callback)
  but **never fires receipt-timeout callbacks** — `check_timeout()` flips status
  but the upstream callback-thread spawn is unported. rnsd drives all receipt
  *and* request timeouts itself by polling status from its 1 Hz tick, plus a
  wall-clock backstop.
- **`Buffer` is still stubbed.** `Channel` is now real (above, §5.6), but the
  `Buffer` / `RawChannelReader`/`Writer` byte-stream layer over it (StreamData
  chunking, bz2 compression) is not ported — rnsh frames its own bytes directly
  on Channel messages instead. Anything needing the upstream `Buffer` API must
  implement it first.

#### 1.1.1 Announce & path-request propagation

The upstream port left the whole announce-bandwidth-management path stubbed;
it is now implemented, plus fork-specific behaviour for point-to-point links.

- **`announce_cap` now works.** Upstream RNS caps announce bandwidth per
  interface (`Reticulum.ANNOUNCE_CAP`, default 2%): an announce whose airtime
  would exceed the cap is deferred into a per-interface `announce_queue` and
  emitted later. The port had `_announce_cap` hard-wired to `0` (so the throttle
  never engaged) and `Interface::process_announce_queue()` stubbed. Both are
  now live: `_announce_cap` is set at interface registration (percentage carried
  in `rnsd_iface_t.announce_cap`, `0` ⇒ the 2% default; `RNS_IFACE_ANNOUNCE_CAP_DEFAULT`
  in `ports.h`), configurable per interface. **The throttle math was also
  broken by integer truncation** — `tx_time = (bytes*8)/bitrate` in `uint16_t`
  is `0` for any sub-1-second frame, so `wait_time` was always `0`. All three
  cap sites (`outbound()`, recursive `request_path()`, `process_announce_queue()`)
  now compute in `double` seconds, matching upstream's float `announce_allowed_at`.
- **The retransmission queue is one fixed ring** (`Transport::AnnounceRec`),
  allocated once at `start()` from `s.rnsd.announce.table_max`. Each record
  carries the announce payload inline and names its receiving and attached
  interfaces by hash prefix rather than holding handles, so an entry costs a
  flat `sizeof(AnnounceRec)` with no allocation and nothing to run out of
  mid-burst — a queued `Packet` held nine separate `Bytes`, each its own heap
  block, and the cull that ran when the table filled built a sort index, which
  is an allocation at exactly the wrong moment. `cull_announce_table()` is now a
  select-min pass with no allocation at all.

  It keeps its own storage rather than referencing the directory's blob pool,
  deliberately: an entry lands here when we are *forwarding* for someone else,
  which on a gateway is precisely the traffic the retention policy declines to
  keep — so most references would dangle. Blob slots are also evicted under
  pressure at any moment, which a cache tolerates and a work queue does not.

  The held-announce edge case (a path request arriving for a destination whose
  announce is queued but not yet rebroadcast) is a flag on the record, not a
  second table: the announce is marked `ANNOUNCE_F_HELD`, the path response
  takes a slot of its own, and the held record is re-armed once that response
  has gone out.
- **Queue drain.** µR has no `threading.Timer`; `Transport::jobs()` polls each
  interface and calls `process_announce_queue()` once `announce_allowed_at` has
  elapsed, emitting one held announce (lowest hop count first). Queued announces
  count as *handled* in `outbound()` (a `deferred` flag), so `Packet::send` no
  longer logs a spurious "No interfaces could process" for a capped announce.
- **Point-to-point echo suppression.** A new interface property `point_to_point`
  (`rnsd_iface_t.point_to_point`, mirrored to `Interface::_point_to_point`)
  marks links with no hidden-node problem — a single peer (TCP) or a switched
  LAN (auto). On those, `outbound()` does *not* re-broadcast a forwarded
  announce back out the interface it arrived on, and `request_path()` does not
  ask a peer for a path it just provided. This is a fork addition — stock RNS
  does neither (it relies on `announce_cap` + receiver dedup). Radio interfaces
  (LoRa, ESP-NOW) leave `point_to_point` false so re-broadcasts still reach
  nodes hidden from the origin. The announce check keys off the rebroadcast
  packet's `receiving_interface()` (carried from the stored announce packet at
  retransmit time), **not** a `next_hop_interface()` path-table lookup — the
  latter misses after path culls or interface reconnects.
- **Instance-local destinations announce everywhere.** Upstream blocks *every*
  unattached announce on a `MODE_ACCESS_POINT` interface — the node's own
  included — so a radio-edge node whose only interface is an AP is
  undiscoverable *and* unreachable: its announce enters no cache, so no path
  request for it can ever be answered. Here the announce egress gate is the
  service radius (`Transport::outbound` blocks a forwarded announce whose
  hops exceed the egress interface's radius), and destinations in
  `_destinations` are exempt from it — this node's own announces are a
  trickle and must reach every interface. The radius keeps the airtime
  purpose: the transport network's announce flood never lands on an edge
  link, because it arrives deeper than any radius.
- **Path-request handling is community-aware.** Whether a request is carried
  on to other interfaces is the requestor-side gate (`path_search_possible`: a
  request from an interface with no community is answered from what is stored
  or not at all, and passed on nowhere, §1.1.3); a search that is taken on goes
  out every other interface, honouring the point-to-point echo suppression. The
  forwarded-request dedup table (`_discovery_pr_tags`) evicts **FIFO**
  (`_discovery_pr_tags_order`) instead of by `std::set` content order, and its
  cap (`RNS_PR_TAGS_MAX`) is 256 — the old content-ordered eviction dropped
  tags still circulating and let path requests loop between parallel uplinks.
  "Every other interface" is none on a node whose only interface is the one
  the request arrived on, which is every ordinary LoRa node — so on a shared
  radio the same-interface repeat of §1.1.3 is what carries a question further,
  toward a gateway. Nothing carries one inward.
- **On a radio, the weakest hearer repeats an announce first, and one repeat
  heard is enough.**

  ```
  S  → radio   announce (hops 0)
  N1           heard at −9 dB, usual −2 → share 0.15 of the window
  N2           heard at +4 dB           → share 0.8
  N1 → radio   rebroadcast (hops 1)      first: it is the furthest out
  N2           hears N1's repeat at hops 1 → one is enough, its own dropped
  ```

  Upstream queues every heard announce for rebroadcast after a random
  `PATHFINDER_RW` (0.5 s) and drops it once `LOCAL_REBROADCASTS_MAX` (2) repeats
  of it were heard. On a shared radio that makes most neighbours repeat into
  the same ears. Here an announce heard with a signal level on an interface
  that is not point-to-point waits a share of a window instead: the window is
  four airtimes of the announce at the interface's bitrate (never under
  `PATHFINDER_RW`, never over 4 s), and the share runs from 0.1 for 10 dB or
  more below the SNR announces usually arrive at on that interface
  (`Interface::announce_snr_typical`, a running average kept in `inbound`) to 1
  for 10 dB or more above it (`announce_radio_share`), jittered by up to 40%
  so equal levels do not collide. The record is flagged `ANNOUNCE_F_RADIO`;
  `timers()` sends its first rebroadcast at that moment rather than at the next
  `jobs()` sweep, which on a quiet node is seconds away and would erase the
  ordering; and one heard repeat at the same hop count drops it. A later try,
  and every announce heard on a point-to-point or signal-less interface, keeps
  upstream's timing and its two-repeat rule. The one crossing: an announce
  heard on the radio and also due onto a community TCP peer is dropped for
  both once one radio neighbour repeats it. An emission the interface's
  announce cap defers goes into that interface's `announce_queue`, which drains
  lowest hop count first whenever the cap allows; a repeat heard on that
  interface drops the deferred copy along with the ring entry, since the
  neighbours it was for have it already.
- **`transport_enabled` is live.** rnsd mirrors `s.rnsd.transport_enabled` into
  the µR static via `NOW_AND_ON_CHANGE`, so toggling it takes effect without a
  reboot (Transport reads the flag per forwarding decision). On the *disable*
  transition `jobs()` clears `_announce_table` and drops all interface announce
  queues (`drop_announce_queues()`, previously stubbed), so pending rebroadcasts
  stop immediately instead of trickling the backlog out for minutes.

#### 1.1.2 The directory (`Directory.{h,cpp}`)

Everything this node knows about *other* destinations is one record pool of packed
fixed-size records: the public key, the aspect name hash and the route are
fields of the same record, so they are acquired together, evicted together, and
cannot disagree. It depends on nothing outside µR's own types and a three-hook
platform struct (`record pool_alloc`, `image_load`, `local_minutes`) — no filesystem,
no configuration store, no allocator policy. The embedder (rnsd) supplies the
hooks, the byte budget, and the file the image lands in (§7).

**Three pools, joined only by the destination hash.** No pool stores an index
into another: a stored link is a second expression of a relationship the key
already carries, and therefore a consistency obligation across a lock-free
reader and a raw persisted image.

| pool | means | slot |
|---|---|---|
| seen | "I have seen this announce" | 28 B |
| directory | "I know who this is" — keys, name hash, routing, claims | 160 B |
| blob | "I can answer a path request for this" — the raw signed announce | 320 B (`s.rnsd.dir.blob_slot`) |

Slot counts come from a byte budget (`s.rnsd.dir.budget_kb`, or a share of free
PSRAM at boot) split 8 : 4 : 2 seen : directory : blob, one budget unit
(`rdirBudgetUnit()`) being 1504 B — 216 : 108 : 54 in the 40 KiB floor. Where a
share of free PSRAM holds the default `s.rnsd.path.max` of 500 routes at 8 : 4 : 4
(2144 B a unit), that is the split: 1000 : 500 : 500 in 268 000 B. Nothing allocates after `rdirInit`, so no arrival path can fail
for memory: a full pool evicts, and an ingest that cannot get its deeper layer
silently keeps the weaker one. Lookup is a linear scan of the pool, which is
what having no index to keep coherent with a raw image costs, and at these slot
counts is a few hundred `memcmp`s of a 16-byte key.

**Concurrency: one writer, many readers.** Only the rnsd task writes; only the
directory pool is read cross-task, and only it carries a per-record sequence
counter — odd while the payload is in flux, even when coherent, closed with a
release store so no payload write sinks past it. A reader copies the record
out, re-reads the counter, and retries (`RDIR_SEQ_TRIES` = 8, then reports a
miss into `rnsd.stats.dir.seq_retries`). Slot reuse deliberately does **not**
reset the counter: a counter restarting at zero could match a value a reader
captured before the reuse, and that reader would accept a torn record. The
reader's *scan* is racy by construction — a slot can be reused mid-walk — so
the candidate is confirmed (used flag, key match) inside the seqlocked copy,
not before it. No pointer into the record pool escapes.

**The seen record is the forwarding memory, and it is not the directory.** Every
announce we validate updates it, whether or not we keep anything else: a
4-byte-truncated destination hash, a four-deep ring of 4-byte random-blob
fingerprints, the announce's own emission time, and a local age in wrapping
minutes. A blob already in the ring, or an emission older than the one held, is
a replay and does not reach the retransmission queue — which is what stops a
repeat announce costing ~1.5 s of LoRa airtime. Two things fall out of the
truncated key: a destination collision is possible, so a *run* of
older-emission suppressions (`RDIR_G_RUN_LIMIT`) resets the entry rather than
silencing the losing destination forever, at a cost of one duplicate forward;
and a requested `PATH_RESPONSE` must bypass the fingerprint check, because a
relay answers from its own cached announce and its blob is necessarily one we
have already heard — treat that as a replay and path discovery works exactly
once and then goes silent.

**Ingest splits forwarding from storage.** In `Transport::inbound`, `fresh` is
the forwarding input (the seen records, over every announce ever validated) and
`retain` is the storage decision, true when a route no longer than the held one,
a new emission or a route replacing an expired one arrives *and* one of: the announce was resolved on demand (an outstanding path
request — the arm that keeps a radius-0 interface usable at all, or a node
with only a cheap link would discard the path response it just asked for), its
origin is within the ingress interface's service radius, it was originated
by the direct peer (hops 1 on the wire), the destination is claimed, or
its route is in active use. A longer path displaces a shorter valid one only as a
new emission, as upstream, so a destination that moved is followed; an announce already seen and already held is not re-stored, which on a mesh
where several neighbours rebroadcast the same announce is most of the traffic.
The *policy* — how far each interface's community reaches — stays outside µR,
in each interface straddle's `community_radius` setting, carried in at
registration.

**Claims and eviction.** The claim vocabulary lives outside the store and is
compiled into the record at assert time (a per-consumer bit field for presence,
persistence and blob interest, plus `claim_touch`/`claim_decay`), so eviction
reads only in-record data. Records are removed lowest category first, oldest
first within a category:

| category | ordered by |
|---|---|
| seen-only | local age |
| unclaimed, no live route | `last_heard` |
| ephemeral claim past decay | `claim_touch` |
| ephemeral claim, live | `claim_touch` |
| interface-retained (`EDGE`), unclaimed | `last_heard` |
| persist claims, and stored announces | `claim_touch`, or `last_heard` for a stored announce |
| route used recently | `last_used` |

`RDIR_CLAIM_ANSWER_FOR` means "we answer for this", not a consumer claim: it is set when the
destination is a community member — within its interface's service radius —
and it ranks with the persistent claims — without it a gateway's own
segment competes for slots with a large network's announce churn and loses
continuously, because the churn is what keeps arriving. It is re-evaluated on
every announce rather than latched, so a destination that drifts beyond the
radius stops being our obligation. Eviction is a select-min pass,
not a sort index: the store allocates nothing after init, and building one is
an allocation at exactly the wrong moment.

**Routing reads and writes the same record.** `Transport::outbound` copies a
fixed-size `rdir_route_t` out and resolves one interface — no allocation, no
`Packet` construction on the per-packet path. There is no periodic path sweep:
expiry and vanished-interface detection are lazy, in `peek_live_route()`, which
clears a dead record's routing fields and reports a miss on first use so the
caller path-requests instead of black-holing. `rdirTouchUsed` stamps outbound
use and slides the expiry out, because use is the evidence that a route is
good; `rdirClearRoute` drops the routing fields and keeps the identity, which
is what makes the next path response cheap.

**Liveness is a field of the record.** `last_alive` is the local time of the
last packet the destination itself authored that reached us: a new emission of
its announce (the seen record reports it as `novel` — a blob it has not heard
at an emission no older than the newest, which a relay's cached copy of an
emission we already had is not), a proof it signed for one of our packets or
links, any packet over a link we opened to it, and its identity proven over a
link it opened to us. A rebroadcast announce also stamps the record named by its
transport id, the node that sent it on the last hop, however stale the announce
itself (on any other header-2 packet the transport id is the addressee and
stamps nothing). `rdirMarkAlive` stamps a record we already hold and
creates none, at `RDIR_ALIVE_RESOLUTION_S` (10 s) resolution so a busy link
does not rewrite the record per packet. Zero is "never seen alive". It is what
decides whether a link establishment that got nothing back is tried again
(§5.1).

**Reader surface.** `rnsdRecallPubkey` / `rnsdRecallAppData` (the latter slices
the retained blob, so it answers only while one is held), `rnsdClaim` /
`rnsdClaimTouch` / `rnsdClaimDrop` / `rnsdSeedPubkey` (marshalled to the rnsd
task over `RNSD_PORT_DIR`, §3), and `rnsd.dir.<hex32>.{pubkey,name_hash,hops,`
`last_heard,claims,route}` as a storage *provider* — a read answered from the
store per key, not a mirrored subtree, so nothing is published against the
chance that someone asks. Occupancy and the counters that explain it are in
`rnsd.stats.dir.*`; the persisted image is §7.

#### 1.1.3 Path requests on one radio (`Transport.cpp`, `rnsd_gateway.cpp`)

```
A → radio   path.request X (asker A, tag T)       A at distance 2
B           distance 1 < 2 → repeat_schedule(REQUEST, delay ≈ 1 s × 1)
B → radio   path.request X (asker B, tag T)       timers() fires it
G           distance 0 → the existing cross-interface forward, to the uplink
up → G      path response → discovery entry → G → radio → B (entry) → radio → A

up → G      path.request Y                         from a radius-0 interface
G → up      path response, if G stores Y; else nothing (path_search_possible)
```

The README section "Finding the way out" is the behaviour; this is where it
sits.

- **Distance comes from outside µR.** `Transport::set_distance_hooks` takes two
  functions: this node's distance and the distance of an identity by its hash.
  rnsd supplies `rnsdGatewayDistance` / `rnsdGatewayDistanceOf` from
  `rnsd_gateway.cpp`, a 48-row table filled from netgraph (a verified member's
  management announce heard at hops 1, `rnsdGatewayNote`), from the stock
  discovery listener in `rnsd.cpp` (`DiscoveryListener`, which checks
  upstream's stamp — LXMF's workblock over the packed dict — before counting a
  wired interface) and from the operator's overrides. Without hooks every node
  is `DISTANCE_NONE` and nothing is repeated onto the interface it arrived on,
  which is upstream's behaviour. The requestor's transport id is compared
  against the table, which is only meaningful because rnsd hands Transport the
  node identity as its own (§7).
- **Repeats wait in a table, not in jobs().** `PendingRepeat` (24 slots, one
  per destination) is serviced by `Transport::timers()`, which rnsd calls on
  every wake and whose `next_timer()` it folds into its sleep: `jobs()` runs on
  a cadence that backs off to minutes on an idle node, and the delays are a
  second or two. `timers()` also sends a path response whose grace is over, and
  the first rebroadcast of an announce heard on a radio (§1.1.1), for the same
  reason — the ring emission is shared with jobs() as `announce_rec_emit`.
- **Direction.** A request is repeated only by a relay nearer a gateway than
  the asker. Nothing is repeated the other way: a question from an uplink is
  answered from what the gateway stores, so the world finds only the nodes
  within some gateway's radius.
- **Suppression.** `repeat_heard` is called from the path-request handler's
  duplicate-tag branch: a repeat from a node whose distance is no greater than
  ours cancels ours. `repeats_cancel` runs on every validated announce, since
  any announce for the destination answers the question, and on every other
  accepted packet addressed to the destination — a link request or a data
  packet to it means a route exists on the asker's side, and when the answer
  came by a relay hidden from this node, the asker's first packet is the only
  sign of it this node gets. A path response heard on the medium ours was
  queued for drops ours while it is still inside its grace — every holder of
  the destination answers the same question.
- **A relay keeps the answer it is waiting for.** An unanswered discovery entry
  makes an arriving path response bypass the replay guard (a relay answering
  from its store sends a blob this node may already have heard) and count for
  retention, and the entry is marked `_answered` when the response is passed
  back, so it is passed back once. The entry also records the transport id the
  question came from (`_requestor`); an answer transmitted by that node is
  already on the asker's side and is not passed back. A multi-hop route is
  answered back out the interface it was learned on everywhere except on a
  point-to-point interface, where that is an echo; on a shared radio the asker
  is somebody else.
- **Timeouts.** `discovery_timeout()` is `2 × ESTABLISHMENT_TIMEOUT_PER_HOP ×
  DISTANCE_NONE` (96 s), never below `PATH_REQUEST_TIMEOUT`: a question may
  walk the widest gateway distance and its answer walk back. `rnsdPathBudgetS()`
  gives consumers at least as long, re-asking every 30 s. A discovery entry
  older than `DISCOVERY_RETRY_AFTER` (45 s) no longer blocks a fresh forward for
  the same destination: the asker asking again means the answer went missing.

#### 1.1.4 Stamps (`Cryptography/Stamps.cpp`, `rnsd_stamps.cpp`)

```
rnsd  → µR      Transport::set_stamp_requester(rnsdStampRequest)
µR    → rnsd    request(kind, material, cost)   announce held / path request parked
rnsd  → worker  job queue (mutex)               searched on the rnsd_stamp task
worker→ rnsd    RNSD_PORT_STAMP aux Result      on the rnsd task:
rnsd  → µR        destination_stamp_ready()     + announce it on every interface
rnsd  → µR        path_request_stamp_ready()    sends the parked request
rnsd  → slot      link keys ready               linkKickoff / chanKickoff resume
```

The wire forms and costs are in the README ("Stamps"). This is how the work is
arranged.

**µR knows the format and checks; it never searches.** `Stamps.cpp` holds the
cost arithmetic — the fixed-point value (1/256 bit) against upstream's
authoritative 256-entry mantissa table, which must never be recomputed, only
copied — the announce extension parse/build, and two resumable searches that run
a bounded number of attempts per call: `HashSearch` (nonce over a material,
SHA-256 midstate precomputed over the material's whole blocks) and `KeySearch`
(X25519 keys, below). It carries its own software SHA-256 so a check never takes
the hardware lock. Checks happen inline: `Identity::validate_announce` before
the signature (one hash, cheaper than the Ed25519 verify it can spare),
`path_request_handler` before the tag dedup, `Link::validate_request` before
any key is built. Every reader of announce app_data goes through
`Identity::announce_app_data`, which strips the extension structurally (marker,
reserved anchor bit, cost within cap) — upstream strips only after validating,
but a structurally valid extension is never app_data, and the readers must not
care whether this node enforces. `rnsdAnnounceName` strips too, because
iface-lora's neighbour table hands it raw off-air bytes.

**Searching is never on the rnsd task.** A stamp is a random search: an
announce stamp averages a minute, and blocking rnsd for it would stop the
mesh. µR therefore defers what needs one — `Destination::announce` returns
`NONE` until its stamp exists; a path request this node originates is parked in
`_stamped_requests` (one tag per destination per sweep, so the cheapest-first
interfaces and a `NONE` broadcast share one stamp) — and the embedder's
requester queues the search. `rnsdStampRequest` answers an announce stamp from
`secrets.rnsd.stamps.<dest>` when one is stored and still valid, which is every
announce after the first.

**One worker, two priorities.** `rnsd_stamp` runs path-request and link-key
searches at the ecosystem's priority (they gate a path or a link someone is
waiting on, and last about a second) and announce stamps at the IDLE task's
priority, so an announce stamp uses only cycles nothing else wants. That is
the one exception to "every RNS task runs at prio 1" (§2). Its consequence:
during boot, when every task is busy, an announce stamp may wait a minute or
two before it gets any CPU at all. Urgent jobs pre-empt it between 20 ms
slices. The worker holds a pm boost while it has work.

**The SHA engine does the hashing for announce and path-request stamps.** On a
chip with resumable SHA (`SOC_SHA_SUPPORT_RESUME`) the worker drives the
peripheral through the inline `sha_ll_*` register functions, under
`esp_sha_acquire_hardware` for batches of 1024 attempts: write the saved
midstate, fill the tail block, continue, wait. The CPU, not the engine, is the
bottleneck — the engine finishes a block in a fraction of the time it takes to
feed it — so the loop is about register traffic: it reads back only the
digest's first word and the full digest only when that word could be a hit.
About 165k hashes/s at IDLE priority on an S3, 300k/s in the foreground,
against about 35k/s for software SHA on a whole core. Two guards: each job
first compares 64 engine digests with software ones, and every hit is
re-verified in software; either failing switches to software for good, with a
warning. A second core searching in software would add a few percent and
contend for nothing useful, so there is one worker.

**Link-request keys are walked, not drawn.** A link stamp is
`SHA-256(dest ‖ sig_pub ‖ x25519_pub)`, so the search is over X25519 keys, and a
fresh scalar multiplication per attempt is ~10 ms. `x25519_walk_*` (added to
the vendored `donna/ed25519.c`) instead starts at a random clamped scalar `k`
and steps `k += 8`, adding `8·B` to the Edwards point and converting to the
Montgomery u-coordinate with one batched inversion per 16 points — a few field
multiplications per candidate. Adding 8 keeps the scalar clamped; the top bits
are cleared at the start so it never carries into bit 254. The walk state is
plain data located at the start of its buffer, never by address alignment: a
search is copied in and out of job slots, and state found by rounding an
address up moves when the copy lands at a different alignment. The worker
recomputes the public key from the found private key before handing it on.
About 4.5k candidates/s, so the default cost of 12.5 takes about 1.3 s.

**Link keys reach the Link through rnsd, not µR.** `linkKickoff`,
`chanKickoff` and the CLI probe link ask `rnsdLinkKeys` before they build the
`Link`; while a key is being searched the slot stays (or goes back) in
`LST_AWAITING_PATH`, because consumers read any other state as a failure, and
its path deadline is stretched past the search timeout. The worker's result
kicks every waiting slot for that destination at once. Each key pair is used
for one link only — a link id is the hash of its request — so a second link
to the same destination searches again. The cost comes from the
destination's retained announce (`Identity::recall_link_cost`); with none
retained, upstream's 12.5.

**What this node announces as its link cost follows enforcement**
(`Transport::link_cost()`): 12.5 while enforcing, 0 when not, since a cost
nobody checks only makes peers grind.

### 1.2 The rnsd layer (all new on top of µR)

`rnsd` is entirely ours — µR has no concept of it. It adds:

- **ITS bridging** — the whole port surface (§3) exposing µR to other straddles
  as byte arrays and framed ITS messages; no consumer sees an `RNS::` type.
- **Byte-array C API** (`rnsd.h`) — SHA-256, identity generate/sign/verify,
  destination-hash derivation, key recall, async path request.
- **Interface registration + packet bridge** (`RNSD_PORT_IFACE`).
- **IFAC** (Interface Access Codes) — per-interface PSK + per-packet HMAC
  access control, derived in rnsd from an interface's `ifac_netname`/`ifac_netkey`.
- **Boot barrier** (§6).
- **Hosted destinations (our-dests)** with concurrent path searches,
  `QUEUE_FULL` backpressure, and a per-destination accept gate that drops
  inbound *without proving it* (§4).
- **Announce fan-out** with optional per-subscriber aspect filtering.
- **Outbound + inbound Link lifecycle** (§5), including the pre-active outboxes
  and the establishment-timeout budget.
- **Channel bridge** (§5.6) — outbound (`rnsdChannelOpen`) and inbound
  (`rnsdDestListenChannels`) reliable-messaging over a hidden Link, exposed as a
  packet-mode ITS handle where each message is delivered once, in order, plus
  `rnsdChannelSendResource` for a payload past the channel MDU.
- **Resource transfer** (shared-memory hand-off) and **request/response** (page
  fetch) bridges.
- **Outbound delivery-proof tracking** (§5.4).
- **Remote management** — Reticulum's own `rnstransport.remote.management`
  served from the stock address (`/path`, `/status`, an `ALLOW_LIST` on each
  handler, and an app_data hook for a membership frame), plus the `-R` half of
  `rnstatus`/`rnpath` handed to whoever registered as the asker.
- **Route invalidation** — an interface going down drops the routes learned over
  it, a peer detaching on a connection-oriented medium drops the routes to and
  through it, and a boot drops the restored ones unless
  `s.rnsd.dir.persist_routes` is set. Keys survive all three.
- **CLI + debug surfaces** (`rnsd`, `clink`, `rnprobe`).

### 1.3 The neighbourhood (`rnsd_peers.cpp`)

Nodes and their direct peers, for every medium at once. It hangs off the same
announce handler as the fan-out: an announce with `hops == 1` was transmitted by
the node that originated it, and the fork's `received_announce` now says which
interface it arrived on (§1.1), so the whole neighbourhood is computable in one
place.

**Only for an interface with a community** (`community_radius > 0`). A radius-0
interface is an uplink: its far end is a route rather than a neighbourhood, and
its announce load is every node in the wide network that is one hop from
*it*. That is also what bounds the tables — 32 nodes and 32 peers, PSRAM,
least-recently-heard evicted — since the media that have communities have
neighbourhoods the size of a room, a LAN or a radio's range. The node table is
as large as the peer table because a radio neighbour that does not speak SUPE
cannot be merged: each of its destinations is declared as a node of its own, so
a radio with eight neighbours declares twenty-odd nodes.

**A peer is a DESTINATION; a node is the thing at the far end.** Grouping them
takes attribution, which an interface declares one of two ways:

- `rnsd_iface_t.point_to_point` — one peer, so the interface *is* the node, filed
  under an all-zero origin key with `peer_label` as its address. rnsd declares it
  at registration.
- `rnsd_iface_t.rx_origin` — several peers under one registration, so every
  inbound frame is prefixed with a 16-byte origin key and each peer is declared
  with `RNSD_IFACE_AUX_PEER` (which carries the *exact* interface name, because
  aux is addressed to a port rather than to a handle). An all-zero key is "the
  sender is unknown": the field is present on every frame so the strip stays a
  fixed offset, and a medium that can name some senders and not others says so
  per packet. It overrides `point_to_point` for this purpose: iface-auto sets
  both, the one for the no-echo rule and the other because it has many peers.
  iface-lora sets it too — a shared radio cannot name the sender of a packet it
  overheard, but it names the sender of an **announce** from its own peer table,
  and announces are the only frames this table is built from.

The key is stripped in `onTransportRecv` and stashed in `s_rxOrigin` for the
length of one `handle_incoming` — not threaded through mR, because
`Transport::inbound` and every handler it calls run synchronously in that call
stack, so "the packet being processed" is a well-defined thing there and nowhere
else. It is cleared immediately after, since `Transport::inbound` is also reached
by a cache replay that has no arriving frame behind it.

**Without attribution there is no grouping, deliberately.** Two destinations
announced into the air by one node are indistinguishable from two nodes, so a
medium that declares no origin gets one row per destination (`node == -1`) and
nothing is merged on a guess. That is [iface-espnow](../iface-espnow), which has
no node-level protocol to cluster with. It is NOT iface-lora: that straddle's
own table already does the harder version of this join (announce identities,
0x03 linkages, SUPE associations all ending in one row), so it hands the row
over as the origin key rather than leaving rnsd to guess. `lora n` stays the
richer view of the same nodes — link ids, identity prefixes, SUPE budget,
derived power — none of which belongs in a shape every medium must fill.

**`( TRANSPORT )` is free.** An announce arriving through a node with `hops > 1`
travelled through it from elsewhere, which nothing but a transport node produces.
That test runs *before* the direct-peer test, since it is the one useful thing a
beyond-the-radius announce says.

**A node's lifetime is the transport's statement, not the announces'.** It exists
from the moment the interface says it is reachable and goes when the interface
withdraws it or deregisters — the only thing that can ever say a peer has left,
since nothing announces a departure. Peers age out under it on `s.rnsd.path.ttl`
(a neighbour that has not announced in a whole path lifetime is not a neighbour,
and its interface would re-learn it exactly as the directory does); the node
does not, because a silent peer is still a peer.

**A departure invalidates ONE node's routes.** A withdrawal drops the routes to
the destinations that node hosted and the routes through it, and it finds them
by the node index its peers were filed under (`rnsd_peer_t::node`) — never by
the interface. On a shared radio every neighbour is a peer of the same
interface, so taking the interface's peers would drop the routes to and through
every neighbour each time any one of them detaches, and a node would lose the
ability to forward a packet to the station next door — which is the last hop of
every path that ends there.

**A row merged is not a node gone.** An interface that joins two of its own rows
into one withdraws the absorbed key, but its destinations are still on the air
under the surviving key, so the withdrawal carries `moved` and the routes stay.
Only a withdrawal without it says something left.

**No µR types.** `rnsd_peers.cpp` takes byte arrays and C strings, exactly as a
consumer would, so the tables have no opinion about the protocol engine
underneath. The seam is `rnsd_peers.h`: `rnsdNodeDeclare` and `rnsdPeersObserve`
in, `rnsdIfaceWalk` back out for the registered-interface list.

**Locking.** One mutex. Writes are on the rnsd task (inside `Transport::inbound`);
reads come from the CLI task as well. `rnsdPeersForEach` takes an ORDER under
the lock and then copies one record at a time, releasing it around every
callback: a callback is a printer or a publisher and either can block on its own
transport, and a whole-table snapshot would be near four kilobytes of stack on a
task that has a few. A slot reused between the two passes is skipped rather than
shown under the wrong heading.

**Publication** is `rnsd.nodes.*` / `rnsd.peers.*` on the housekeeping tick's
OTHER phase from `Transport::jobs()` — a neighbourhood moves at announce
intervals and has no claim to share a tick with the sweep — and only when a
generation counter says something changed. Peer indices are table order rather
than recency, so an ordinary announce dirties two keys instead of rewriting every
row; NODE indices are the table slot itself and a withdrawn node's subtree is
deleted rather than the rest compacted, because a peer names its node by that
index and compaction would move the graph's edges under a reader.

## 2. The `rnsd` task

One FreeRTOS task, **core 0, prio 1, 12 KB PSRAM stack**. It owns µR's
`Reticulum` + `Transport`, the interface table, the hosted-destination (our-dest)
ports, the announce fan-out, the link slots, and the probe responder
(`rnstransport.probe`, gated on `s.rnsd.respond_to_probes`, default on).

**Every task in the RNS ecosystem runs at prio 1** — rnsd, every interface
(`tcp`, `auto`, `espnow`, `lora`), and every client (`lxmf`, `nomad`, `rnsh`).
The ecosystem is a pipeline: an interface produces what rnsd consumes, rnsd
produces what a client consumes. FreeRTOS does not time-slice across
priorities, so a producer ranked above its consumer owns the core outright for
as long as it has work, and the consumer never runs to drain it — at which
point back-pressure feeds itself, because the fuller the consumer's link the
more work the producer has failing to fill it, and the only CPU that could
clear it is the one the producer is holding. A flat ecosystem makes the 100 Hz
tick round-robin them in 10 ms slices instead, which is the only arrangement
where that resolves. Rank is for work that should genuinely starve while the
device is busy; nothing that carries packets qualifies. The declaration lives
with the lifecycle contract in `rnsd.h`. The one task that does rank lower is
the stamp worker while it searches for an announce stamp (§1.1.4): that work
can wait for spare cycles, and carries nothing.

**Threading rule that governs everything:** µR's Transport/Link/Identity state
is single-task-owned. Anything that mutates it — `Transport::request_path`,
building an `RNS::Link`, registering a destination — **must run on the rnsd
task**, or the work silently no-ops (an outbound path-request packet is just
dropped). Cross-task entry points therefore split in two: pure-crypto helpers
(`sha256`/`sign`/`verify`/`dest_hash`) run inline on the caller; `recall*` take
the recursive mutex; everything else is deferred to the rnsd task via an ITS
message or a storage command key (`rnsd.cmd.*`), which rnsd drains on its
own task.

**Single wait point.** `itsPoll(deadline)` is the only blocking call — it wakes
on an ITS message, a task notification (radio ISR, lwIP recv), or a computed
deadline. Idle CPU is zero; there are no `while (itsPoll(0)) {}` drains. The
1 Hz `linkTick` services receipt/request timeouts, link state transitions, and
the terminal-grace slot reclaim.

## 3. ITS surface

Port numbers and the high-level purpose are in the [README](README.md#its-port-map);
the framing details:

- **`RNSD_PORT_IFACE` (1)** — connect with `rnsd_iface_t` (name, MTU,
  bitrate, mode, in/out, community radius, IFAC fields). The connect *is* the
  registration; the handle is then a packet-mode pipe (one RNS packet per
  send/recv). Disconnect deregisters. `rns_iface_mode` is a rnsd-facing enum and
  does **not** share µR's `Type::Interface::modes` bit layout — `mapIfaceMode`
  translates; never raw-cast between them. An inbound frame may carry prefixes,
  stripped in the order they are written: the 16-byte origin key first
  (`rx_origin`, §1.3), then the 4-byte signal header (`rx_signal`). Aux ops are
  `RNSD_IFACE_AUX_ANNOUNCE` (replay onto a name prefix) and
  `RNSD_IFACE_AUX_PEER` (declare/withdraw a peer under a multi-peer interface).
- **`RNSD_PORT_DEST` (4)** — opened by `rnsdDestOpen`. Type-tagged frames both
  ways (`RNSD_DEST_*` opcodes in `ports.h`): `OUT_PACKET`/`IN_PACKET` for data,
  `OUT_RESULT` for send outcome, `OUT_STATUS` for aux progress narration,
  `ANNOUNCE` to emit an announce, `LINK_LISTEN` to register for inbound links.
- **`RNSD_PORT_ANNOUNCES` (6)** — connect with `rnsd_announces_connect_t`
  (optional dotted aspect filter). rnsd registers one internal `AnnounceHandler`
  with an empty filter at boot and fans each announce out to matching
  subscribers as one packet-mode message:
  `hops(1) | dest_hash(16) | identity_hash(16) | pubkey(64) | ratchet(32) |
  app_data(N)`.
  The public key rides along because without it a subscriber cannot cache
  anything actionable and must call back into a node-global identity map to
  send — the structural reason that map had to be large in the first place.
  The `ratchet` field is the announce's own ratchet, all-zero when the peer
  advertises none (§4.2). It is a field, never a prefix on `app_data`: rnsd
  slices the tail through `Identity::announce_ratchet()` /
  `announce_app_data_offset()` so no subscriber has to guess at a layout.
  The per-subscriber aspect filter is the announce's **carried name hash**
  matched against one compiled at subscribe time: `validate_announce` has
  already proven `dest_hash == full_hash(carried_name_hash ‖ identity)[:16]`,
  so that is exactly equivalent to re-deriving the destination hash per
  subscriber — a ten-byte compare instead of a SHA-256, which is what used to
  stall the browser transport during announce bursts.
  The `hops` byte is the **announce's own** hop count, passed to the handler
  rather than looked up: a subscriber hears every announce, but a route exists
  only for the ones this node retains, so a routing lookup would report
  `PATHFINDER_M` — "unreachable", 128 — for everything arriving on an interface
  that forwards without keeping.
  Per-slot drop-on-full (`itsSend(..,0)`) — a slow subscriber loses announces, it
  never stalls rnsd.
- **`RNSD_PORT_DIR` (12)** — aux only, no connection. One `rnsd_dir_aux_t` per
  message: assert / touch / drop a claim, or seed a public key learned off the
  network. Every directory write must happen on the rnsd task (single writer is
  what lets every other task read lock-free), and claims originate on app tasks —
  lxmf/nomad/lxmproxy react to a storage write on their own task — so `rnsdClaim` /
  `rnsdSeedPubkey` marshal here. Fire-and-forget: a claim is advisory, so there
  is no reply to wait for.
- **`RNSD_PORT_LINK` (10)** — connect (`rnsd_link_connect_t`, built by
  `rnsdLinkOpen`) opens an outbound link; the handle is the packet-mode data
  path. Out-of-band aux frames carry `SEND_RESOURCE` (0x02), `REQUEST` (0x03)
  and `IDENTIFY` (0x04, `rnsdLinkIdentify` — sign a `LINKIDENTIFY` to the peer
  with the identity at the frame's `identity_key`, or the one the link was
  opened with when that is empty; initiator-side only). Who a link says it is
  need not be whose link it is — µR signs with whatever identity it is handed —
  which is how nomad browses on rnsd's identity and identifies as an LXMF one. An
  `IDENTIFY` on a link still awaiting a path or establishing is **held and run
  at establishment, ahead of every deferred packet, resource and `REQUEST`** —
  a consumer identifying for the session (nomad's ID button) issues it with the
  link open, and the node must know who is asking before it answers the first
  request; a consumer sending a signed payload (lxmf's conversation link) needs
  the peer holding the identity that payload is verified against before the
  payload arrives, or the peer drops what it cannot attribute. Past
  ACTIVE there is nothing left to hold it for, so it is dropped with a warning.
  Opcode `0x01` was a teardown frame, now removed — see §5.
  On the *hosting* side, a validated inbound `LINKIDENTIFY` publishes
  `rnsd.links.<tag>.remote_identity` (identity hash) and `.remote_dest` (the
  peer's destination hash derived on the link's own aspect) — consumers poll
  these to treat an identified inbound link as a reply backchannel (lxmf does).

Consumer connect payloads are rnsd-private structs; callers use the `rnsd.h`
wrappers and never build them by hand. Every framed struct `static_assert`s
`<= ITS_MAX_MSG_DATA`.

## 4. Hosted destinations

`rnsdDestOpen(aspect, identity_key, dest_type, …)` registers an IN destination
on the named identity (`""` → `secrets.rnsd.identity`) and returns a
bidirectional handle. The aspect string is split at the **first dot** into µR's
`app_name` + `aspects` ctor args (`"lxmf.delivery"` → `lxmf` / `delivery`).
Opportunistic packets to/from that destination flow as `OUT_PACKET`/`IN_PACKET`
frames. These are the destinations *we* host — the code calls them **our-dests**
(`s_our_dests`, `our_dest_t`), distinct from `link_conns` (connections to
*others*) — and they're surfaced at `rnsd.dest.<idx>.{aspect,dest}`. The traffic
is Reticulum **opportunistic packets** (single packet, no Link). ("Mailbox" was
an earlier in-house name; it isn't Reticulum vocabulary and collided with ITS's
own "mailbox" message-queue term, so it's gone.)

**Twelve slots, and asking which they are.** `RNSD_MAX_OUR_DESTS` is 12: a
fully-loaded node hosts `lxmf.delivery` (one per lxmf identity slot), `rnsh`,
`lxmproxy.server` and `netgraph.discovery` at once, and an lxmproxy server hosts
one further `lxmf.delivery` per account it serves — a hosted account is an
ordinary lxmf identity — so the table is sized to lxmf's full identity count
plus the node's own destinations. Each slot is a few hundred bytes of PSRAM.
A destination can also stop being ours — an LXMF account handed to a proxy
server is the case in point — so `rnsdHostsDest()` answers "is this still hosted
*now*" against the same snapshot. Anything that remembers having announced an
address needs it: iface-lora's neighbour table builds its `us` rows from
announces the radio was heard transmitting and never retires a local one, so
without the check `lora n` would go on claiming an address this node no longer
answers on.

`rnsdHostedDestsForEach()` walks them — plus the transport probe and the
remote-management destination where those are up — as flat `{dest, aspect}`
bytes rather than µR objects. The management destination rides the ordinary
hosted-announce beat, which is what advertises the service at no extra cost;
the probe does only where `s.rnsd.announce_probe` is set (§4.1). The walk is backed by a
snapshot rebuilt under a mutex at each of the four points the set can change (an
our-dest opening or closing, the probe dial either way), because its callers are
on other tasks and `our_dest_t` holds `RNS::Destination` and `RNS::Bytes` that
only the rnsd task may touch. It exists because a peer's report of a link names
the *destination* it heard, so joining that report to a node means asking each
node which destinations are its own — see [netgraph](../netgraph/README.md).

**An our-dest the node already hosts opens outbound-only.** Transport keeps one
IN registration per destination hash and throws on a second — the right rule,
since two consumers on one hash would each believe the inbound callback and the
proving were theirs. So `ourDestConnect` computes the hash it is about to ask
for (`Destination::hash(identity, app, aspects)`), asks `rnsdHostsDest()`, and
where the answer is yes hands back the connection without a listener rather than
constructing one that cannot register. The consumer loses nothing it was using:
`ourDestTrySend` recalls the *target's* identity and builds an OUT destination of
its own, so sending never touches `listener_dest`.

`rnprobe` is the ordinary case and is not a mistake. A probe names the target's
hash on the frame it sends, but the connection it opens is one of ours — no
identity key means rnsd's own identity, and the aspect has to be the target's
because the outbound destination is built on it — so probing a peer's
`rnstransport.probe` asks to host ours, which `rnsdProbeDestUp` has already
registered on every node with `s.rnsd.respond_to_probes`. Such a connection has
no `listener_hash`, so nothing is published under `rnsd.dest.<idx>.*` for it and
its closing line reads `dest=-`; that is the whole of what it gives up, and a
probe needed none of it.

**Concurrent path searches with backpressure.** Each in-flight `OUT_PACKET` that
lacks a path occupies one slot in a per-connection pending table. While the path
resolves, rnsd narrates progress with `OUT_STATUS` aux frames
(`REQUESTING_PATH` → `PATH_KNOWN` → `EGRESS_QUEUED`, with `RETRY` on
path-timeout). When the table is full, the send is **not accepted**: rnsd emits
`OUT_STATUS:QUEUE_FULL` and the consumer holds the message and resends once a
slot frees. This is backpressure, never a silent drop.

**The per-destination accept gate** (`RNSD_DEST_SET_ACCEPT`, `rnsdDestSetAccept`).
`our_dest_t::accept_inbound` false makes `onOurDestInbound` drop the packet
**before** the consumer hand-off, and `onResAdvertised` / `chanResAdvertised`
refuse an advertisement on a link that landed on that destination. Since rnsd
proves on a successful hand-off and never on a dropped one, that leaves the
sender's receipt open and their retry loop holding the message — which is the
only way to tell an arbitrary LXMF sender "mailbox full", there being no such
thing on the wire. It is deliberately NOT persisted: a store that has run out of
room re-asserts the gate when it comes back, and a boot that has forgotten why
accepts. The gate is on the DESTINATION, not on the consumer, because the whole
point is to answer for one account while every other one on the box is fine.
[lxmproxy](../lxmproxy) is the consumer, reaching it through lxmf's
`lxmf.id.<n>.accept` because only lxmf holds the destination handle.

**Wire-format asymmetry (a correctness trap).** For a SINGLE destination the
LXMF-style wire omits the leading 16-byte destination hash, but `OUT_PACKET`/
`IN_PACKET` carry the *full* wire. So on the **opportunistic** path rnsd strips
the leading 16 bytes before the Reticulum `Packet` payload on send, and prepends
`destination.hash` on receive — consumers always see self-contained frames. The
**DIRECT / Link path does NOT strip or prepend.** Don't "unify" the two: the
opportunistic strip/prepend is required there and wrong on the Link path.

### 4.1 The announce tick

    app  → rnsd   RNSD_DEST_ANNOUNCE <app_data>      set my stored announce
    rnsd            … 60 s coalesce, then every interface
    iface→ rnsd   RNSD_IFACE_AUX_ANNOUNCE "lora/0"   air it on mine
    rnsd → iface  <announce packet>                  pinned via attached_interface

`RNSD_DEST_ANNOUNCE` **sets** an our-dest's announce (`last_announce_data` +
`want_announce`); it schedules nothing. Everything that airs one goes through
`replayOurDestAnnounces()`, which walks a bitmask of interface slots and emits
each hosted destination's stored bytes — plus the management destination, and
the probe destination where `s.rnsd.announce_probe` is set — **pinned** to that
slot's `mr_iface`. Three things arm it, all through `armDestReplay()`:

| trigger | delay | slots |
|---|---|---|
| `publishIfaceUp` — a registration | 1.5 s | the one that registered |
| `RNSD_IFACE_AUX_ANNOUNCE` — an interface's beat or button | 1.5 s | every slot whose name starts with the prefix |
| `RNSD_DEST_ANNOUNCE` — an application changed what it says | 60 s | every registered slot |

The bits accumulate and the earliest deadline wins, so a registration burst or a
scan that finds three LAN peers at once collapses into one pass.

Two separate deadlines, deliberately. `s_dest_replay_due_tick` is the urgent one
(a freshly linked peer that hears nothing hangs up in seconds — Columba's
central gives a silent link ~5 s); `s_dest_announce_due_tick` is the minute-long
application coalesce, held apart so a peer arriving mid-window still gets its own
1.5 s replay instead of dragging the whole node's sweep forward. Both are checked
on **every** wake and both pull `nextDeadline()` in — the housekeeping cadence
backs off to a minute on an idle node, which would otherwise swallow them.

**rnsd holds no interval.** How often a node says who it is is a property of the
medium, so it lives in each interface straddle (`rnsdAnnounceBeat`, ±10 % jitter)
and its own setting. Applications hold none either: `lxmf`, `rnsh` and `lxmproxy`
announce once at bring-up and thereafter only when what they advertise changes.
The management destination rides every replay; so does the probe destination,
but only where `s.rnsd.announce_probe` asks for it — the node answers probes
either way, and the management announce is what tells a community it is there.

One announce is aired outside the beat: the management announce alone, a few
seconds (2–8 s, jittered) after this node's gateway distance moves or after a
neighbour declares a distance that shows it has not heard ours
(`rnsdManagementReair`, `s_rm_early_due_tick`). §1.1.3 says why.

Addressing by **name prefix** rather than by handle is what makes one call per
straddle enough: `ble` matches every per-peer registration, `tcp` matches
`tcp/<n>` and `tcp_in/<addr>#<n>` alike, `lora/0` matches one radio, `""`
matches the lot. A prefix nothing matches is a no-op, not an error — an
interface whose beat fires while it happens to hold no registration is a normal
state, and it will announce on its next one.

### 4.2 Ratchets

    peer  → us    announce  … random_hash · ratchet(32) · signature · app_data
                                            └ context_flag = FLAG_SET
    us    → peer  DATA      ephemeral_pub · token(ECDH(ephemeral, ratchet))
    peer            tries each retained ratchet private, then its identity key

A ratchet is an ephemeral X25519 key a destination advertises in its announces
and rotates. Senders encrypt to it instead of the destination's long-term
identity key, so traffic already sent stays unreadable when that identity key
later leaks. Links need none — their own handshake is ephemeral both ways — so
this is about **opportunistic packets** and about **store-and-forward payloads**
(`rnsdEncryptFor`), which sit on someone else's node until collected and are
therefore the exposure that matters most.

**Reading a peer's ratchet.** The ratchet is a field of the announce, never part
of `app_data`, and the context flag is what says it is there. Everything that
slices an announce tail goes through `Identity::announce_ratchet()` /
`announce_app_data_offset()` — `validate_announce` (the ratchet is inside the
signature), `recall_app_data`, and the fan-out in `Transport::inbound`. Nothing
stores a ratchet separately: `Identity::get_ratchet(dest)` reads it back out of
the retained raw announce, so a peer's ratchet has exactly the lifetime of the
announce it arrived in and shares one eviction order with routing.
`Destination::encrypt` calls it for every SINGLE OUT send, which is why it costs
an unpack rather than a cache — one per opportunistic packet, never per packet
of a transfer.

**Advertising ours.** `Destination::enable_ratchets(privs, persist)` turns it on
for a hosted destination; `announce()` rotates on
`Type::Destination::RATCHET_INTERVAL`, puts the newest public half between the
random hash and the signature, covers it in the signed data, and sets the
context flag. The flag follows the bytes, not the setting — flagging an announce
that carries no ratchet would fail its signature everywhere.

mR has no storage of its own, so rnsd holds the keys: `ourDestRatchetsLoad` /
`ourDestRatchetsPersist` keep the last rotation time and the newest-first hex
at `secrets.rnsd.ratchets.<dest_hex>`, loaded before the destination goes up
and rewritten from the persist callback on every rotation. The keys survive a
reboot so mail already in flight to a pre-reboot ratchet still opens; the time
survives one so a reboot is not a rotation — the retained window is
`RATCHET_COUNT × RATCHET_INTERVAL` of wall clock, not `RATCHET_COUNT` boots.
`s.rnsd.ratchets` (default 1) gates it, live: flipping it reaches destinations
already up, and turning it off keeps the stored privates.

The clock complicates the time in two ways, both resolved toward holding the
current ratchet, because a late rotation loses nothing while an early one drops
every message encrypted to the retired key. A boot still on the pre-sync epoch
reads `now` below the stored time, and `rotate_ratchets()`'s plain
`now < last + interval` gate holds until the clock catches up. A rotation made
without a valid clock (`sys.time.valid` unset) persists 0 rather than uptime
seconds, so the next boot with a real clock rotates on its first announce, and
one without holds for an interval of uptime.

**Opening what arrives.** `Identity::decrypt(token, ratchets)` trial-decrypts —
each retained ratchet private, newest first, then the identity key. There is no
selector in the token, so the retained count is the ceiling on what a junk token
costs. `Destination::decrypt` passes the destination's own set;
`rnsdDecryptSelf(identity_key, dest_hash, …)` looks the set up by destination
hash for payloads handed to us out of band (propagation-node blobs).

**Ratchet enforcement is deliberately absent.** Upstream can refuse packets
encrypted to the identity key; doing that here would drop mail from every sender
that has not heard a current announce, and upstream leaves it off by default
too.

`RATCHET_COUNT × RATCHET_INTERVAL` is one window read two ways — how far back a
sender's stale announce can still reach us, and how far back a seized device
gives up its traffic. See `Type.h` for the numbers and the trade.

## 5. Link lifecycle

### 5.1 Outbound (`rnsdLinkOpen`)

The connect **accepts immediately** — the handle returns before the Reticulum
handshake (path request → LR → LRPROOF → key derivation) completes. The slot
moves `awaiting_path` → `establishing` → `active`/`failed`, mirrored to
`rnsd.links.<tag>.state` so the caller and browser can watch it before the
link_id exists. The link is built on the rnsd task in `linkKickoff`, which:

- recalls the remote identity (requesting a path first if unknown);
- builds the OUT `Destination` from `(identity, app_name, aspects)` and
  **asserts the result hash equals the caller's `dest_hash`** — a mismatch means
  the aspect doesn't belong to that hash (e.g. dialing a non-rnsh hash with the
  `"rnsh"` aspect), and fails terminally with `last_error = aspect_mismatch`
  rather than addressing the wrong destination;
- takes a stamped key pair for the link request (§1.1.4), returning to
  `awaiting_path` while one is searched for, and failing with
  `last_error = stamp_failed` when none is found in time;
- sets the establishment timeout: a caller-supplied `link_timeout_ms` is used
  verbatim (and pushed into µR's own watchdog); otherwise the Link's own
  budget — the next hop's first-hop timeout plus 6 s per hop — plus another 6 s
  per hop for a relay holding the request under a SUPE wait. It is published as
  `rnsd.links.<tag>.estab_timeout_s`, the budget of one attempt.

**Establishment attempts.** An attempt whose deadline passes is followed by a
fresh one — new keys, a new link id, the same slot, outboxes and consumer —
while the peer was heard from within `RNSD_ALIVE_WINDOW_S` (1800 s, the
directory's `last_alive`, §1.1.2) and fewer than `RNSD_LINK_ATTEMPTS` (3) have
been made. The window is the same at every distance, one hop included: a
neighbour's answer can sit behind its own channel access (a SUPE wait) for
longer than an attempt, and the frames it sends meanwhile are not Reticulum
packets and stamp nothing. An attempt that times out expires the path to
the destination first, as upstream does for a link that never established:
the next hop may be gone (an interface down on the far side), so the next
attempt rediscovers the route rather than re-dialling it. Each attempt gets
the full budget above, goes back through the path wait when no path is
held, and is published as `rnsd.links.<tag>.attempt` and logged
`link[<tag>]: attempt N of 3`. When no further attempt is due the link fails
with `last_error = establish_timeout` and `estab_budget = alive | unseen`, the
word saying which rule ended it: a lost handshake frame is worth another try, a
node that is off is not. µR's reaper closes the same attempt on the same
deadline; its closed callback on an establishing slot only marks the deadline
due, so the decision is `linkTick`'s alone and never reads as a close by the
initiator.

**Identify is proven.** `Link::identify` returns the `LINKIDENTIFY` packet, the
only link-control packet µR gives a receipt, and our responder proves it
(activating the link first when its RTT packet was lost, since the identify
follows that packet at once). rnsd waits the link's traffic window —
`TRAFFIC_TIMEOUT_FACTOR × rtt`, at least one per-hop timeout — and sends the
identify once more when no proof came. A Python reference responder never
proves one, so toward those peers the second copy is the cost: one packet.

**Pre-active outboxes.** A `itsSend` before the link is `active` is buffered in a
one-packet outbox and flushed on establishment (or dropped with
`last_error = send_queue_full` if a second arrives first). The same hold applies
to one pending Resource and one pending request, so a consumer can
`rnsdLinkOpen()` then immediately `rnsdLinkRequest()`/`rnsdLinkSendResource()`.

### 5.1a Handshake repair (`Transport.cpp`, `Link.cpp`)

```
I → R1 → R2 → D   LINKREQUEST   each relay keeps what it forwarded
I ← R1 ← R2 ← D   link PROOF    passing it drops the kept request, keeps the proof
I → R1 → R2 → D   RTT packet    passing it drops the kept proof

R   no proof back within 2 × per-hop × hops to D          → the same request again, once
R   no RTT packet through within 2 × per-hop × hops from I → the same proof again, once
D   no RTT packet within 2 × per-hop × hops from I         → proves again, once
I   any valid link proof, pending or active                → an RTT packet (again)
```

per-hop is `ESTABLISHMENT_TIMEOUT_PER_HOP` (6 s), hops is at least 1, and every
wait is at least `Transport::per_hop_timeout(interface)` — 6 s or the
interface's first-hop timeout (one MTU at its bitrate on top of that) where
longer (`Transport::handshake_repair_wait`).

Sent once end to end, three packets across every hop of a four-hop path on a
radio that loses a tenth of its receptions fail more often than not. So every
party that is waiting on an answer sends its own last packet again, once, with
the same link id and the same bytes, and a frame lost at one hop costs one
retransmission at that hop rather than the link. Each party waits for the round
trip its answer actually needs — out to the far end and back — so a repair goes
out only once the answer could have arrived and did not.

- **Relays** keep the raw forwarded packet in `Transport::_handshake_repairs`,
  `HANDSHAKE_REPAIR_SLOTS` (8) fixed slots beside the link table; when all are
  taken the newest handshake goes without. A slot is freed when its answer
  passes (a validated proof for a kept request; any non-proof packet over the
  link for a kept proof — the RTT packet, or the initiator's data when that was
  lost), or one wait after its resend; a link-table entry keeps its proof once
  (`_proof_kept`), so a repeat of it is forwarded and not kept again. A kept
  request waits for the hops to the destination in this relay's path table,
  on the interface it went out on; a kept proof for the hops the request had
  travelled when it arrived here (the link-table entry's `_hops`), on the
  interface it goes back on. A next hop that already had the packet drops the
  copy — a request is in its hashlist, a proof fails its hop test — so a repair
  nobody needed costs one frame.
- **The responder** (`Link::proof_repair_due`, checked in the jobs pass beside
  the half-open reaper) re-proves once, waiting for the hops the request
  carried. A signature over the same id and keys is the same bytes, so relays
  pass it exactly as they passed the first.
- **The initiator** has no timer. `Link::validate_proof` on an active link we
  initiated checks the repeat against the key it was established with and
  answers with a fresh RTT packet — fresh ciphertext, so relays that forwarded
  the lost one forward this one too. A responder takes only the first RTT
  packet; later ones are spent.
- `rnsd.stats.link.repairs_sent` (and `rnstatus`'s totals) counts every one of
  these a node sends; each is logged at debug. `rnsd.stats.link.repairs_helped`
  counts the relay and responder repairs whose answer then arrived within one
  wait of the resend: a kept request's proof or a kept proof's next packet
  passing the relay, the responder's RTT packet. A node with a repair timer
  running keeps rnsd's tick at the floor (`handshake_repairs_pending`), as a
  pending link does.

### 5.2 Lifetime: ITS handle == Link, no parking

The Link's lifetime tracks the consumer's ITS handle **1:1**. Closing the handle
(`itsDisconnect`, or the handle dying with its owning task) tears the µR Link
down and frees the slot + tag immediately — there is no teardown frame, no
orphan/parking window. `onLinkDisconnect` nulls the slot handle first so
`linkFreeSlot` won't re-disconnect, tears the Link down, and frees the slot; a
same-tag reopen issued FIFO-after sees the slot gone and a clean reclaim path
handles the brief terminal-grace overlap.

A consumer that wants a Link to survive idle gaps **keeps its handle open** and
reuses it. That is where any warm-hold / pooling policy lives — in the consumer,
not rnsd. lxmf does this with a per-(identity, peer) link pool reaped on
`s.lxmf.link.idle_s` (default 600 s); nomad keeps a per-session link for
same-node page reuse. rnsd does not park a detached link: consumers already
hold their own handles, and inbound bytes on a link nobody holds would be
silently dropped.

### 5.3 Inbound (`rnsdDestListenLinks`)

A consumer that has a hosted destination (`rnsdDestOpen`) calls
`rnsdDestListenLinks(dest_handle, target_port)` (an in-band `LINK_LISTEN` frame).
rnsd flips `accepts_links(true)` on that destination; when a remote completes the
LR/LRPROOF handshake, rnsd opens a fresh ITS connection to (owning task,
`target_port`) with a `rnsd_link_incoming_t` payload — the rnsd-generated tag
(`in.<8hex>`), link_id, the remote identity hash (zeroed until the peer
identifies), and the local destination hash. There is no target-task argument:
rnsd already knows the owning task from the dest handle, so a consumer can only
receive links for destinations it owns.

### 5.3a The link's round trip is re-measured, not frozen

Every retry timer that rides a link is a multiple of `Link::rtt()`: a channel
envelope's resend deadline (§5.6), a resource's advertisement and part timeouts,
and the `max(rtt × TRAFFIC_TIMEOUT_FACTOR, …)` a `PacketReceipt` gives a proof
before calling it late. Upstream measures that round trip once, during
establishment — on a link that was, by definition, contending for the medium at
the time. On a slow interface one unlucky sample there sets the pace of
everything for the life of the link, and on a LoRa link the difference between a
0.8 s and a 2.5 s reading is the difference between a 5 s stall and a 15 s one.

`Link::rtt_sample()` therefore folds every delivered link proof's own round trip
(`PacketReceipt::_concluded_at − _sent_at`, taken where `validate_link_proof`
concludes) into a smoothed estimate at α = ¼, moving in both directions. No
sample is discarded for having been a retransmission: `Packet::resend`
re-encrypts, so the resend's packet hash is new and the proof matching it is
unambiguously that transmission's.

The keepalive and stale intervals do not follow that estimate: they keep the
establishment reading, because both ends derive theirs from the handshake and
the reference never revises them. Agreement matters because the reference
responder answers a keepalive only when its own interval has passed since it
last sent anything (`Link.py`, `now >= last_outbound + keepalive`). The
responder's round trip is max(its measurement, the one our RTT packet
reports), and its measurement includes our proof validation, so an initiator
reporting the bare proof round trip ends up with a shorter interval than the
responder: every keepalive sent at the interval is ignored, only the one at
stale time is answered, and a link goes stale every cycle and closes whenever
that one goes out late. So the initiator reports the round trip measured
through to the RTT packet's send (plus 20 ms for the send itself), the
responder adopts that number, the interval is rounded up rather than down, and
on the move to stale the initiator always sends a keepalive.

The same responder rule ignores a keepalive sent while the responder itself is
still talking to us. The initiator owes the responder inbound traffic too, so
it sends a keepalive after an interval of its own outbound silence, and on a
link the responder streams to (a partyline room relaying a peer's audio) that
one goes out while the responder's last send is recent and draws no reply. The
reference initiator gates every keepalive to one per interval, so its next one
for inbound silence comes an interval later, at about stale time, and the link
lives on whether that single reply arrives inside the grace. `Link::link_watchdog`
keeps the two triggers apart: outbound silence sends on `_last_outbound`
alone, inbound silence sends once it reaches the interval regardless of an
earlier outbound-triggered keepalive (the responder's last send is then at
least an interval old, so it answers), and while inbound stays silent the
initiator repeats every quarter interval — an ignored keepalive does not move
the responder's outbound clock, so a responder whose interval is somewhat
longer than ours still answers well before stale.

### 5.4 Outbound delivery-proof tracking

Always on. (`s.rnsd.prove_incoming`, default 1, only governs whether *we* prove
inbound packets — PROVE_ALL vs PROVE_NONE — not outbound tracking.)

**Opportunistic (`RNSD_PORT_DEST`):** `OUT_RESULT` is emitted *twice*. `SENT`
(0) goes out immediately on egress; rnsd keeps the µR `PacketReceipt` in a
bounded 8-entry table (oldest evicted with a synthetic timeout) correlated to
`send_id`, and emits a second result:

- `DELIVERED` (1) — the cryptographic proof validated (rtt populated), fired via
  the receipt's delivery callback (resolved by packet hash — µR callbacks carry
  no userdata).
- `PROOF_TIMEOUT` (5) — no proof before the deadline (`s.rnsd.proof_timeout_s`,
  default 60, observed by polling the receipt status plus a wall-clock
  backstop). **Not a failure** — the packet may have arrived; the peer may
  simply not prove or the proof was lost.

  rnsd stamps that same window onto the µR receipt (`set_timeout`). µR's own
  default is a per-hop airtime estimate — one MTU transmission plus 6 s — which
  budgets for neither the peer's turnaround nor the CSMA backoff its proof
  waits through; if it expired first, `Transport::jobs` would cull the receipt
  from the list `Transport::inbound` validates proofs against, and a proof
  arriving after that matches nothing. One window, one owner.

**Link packets (`RNSD_PORT_LINK`):** the receipt lives in the link slot
(consumers serialize sends per link, so one suffices); `linkTick` publishes
`rnsd.links.<tag>.tx_proven` and `.proof_timeouts` counters. Consumers baseline
both at send time and watch for increments. `tx_rtt_ms` rides the same
transaction as a `tx_proven` increment and carries µR's own measurement of that
packet's round trip, so a consumer that sees the counter move reads the
measurement instead of timing the poll that noticed — `linkTick` runs at 1 Hz,
which would round a 200 ms round trip up to a second. A consumer whose peer
proves nothing (an RRC hub, a Partyline server) says so with
`rnsdLinkExpectProofs(tag, false)`; that link then tracks no receipts and
asks µR for none (`Packet::create_receipt(false)` on every send: an unsettled
receipt holds internal RAM until it times out, and a 50 packets-a-second
stream would exhaust the heap with them), its counters stay still, an unproven LINKIDENTIFY is not sent a second time, and
the peer's packets are not proved either — the Python reference's link
initiator never proves link packets, and on a link that streams (voice at 50
packets a second) proving each one would double the packets sent. Resource
transfers don't use packet
receipts — the Resource ACK (`RNSD_LINK_RESOURCE_OUTBOUND_DONE`) is already
proof-grade.

## 5.5 Resource transfer & request/response

Messages larger than one Link packet (~440 B encrypted) ride a Reticulum
**Resource**, whose data path is a shared-memory hand-off, **not** the KB-capped
ITS data path:

- **Inbound** — rnsd accepts the advertised Resource (gated by
  `s.lxmf.max_resource_size`, default 262144 (49152 with 2 MB of PSRAM), and `s.rnsd.link.max_inbound_resources_total`,
  default 4, across all links), reassembles it into a PSRAM buffer, and opens a
  one-shot ITS connection to the consumer's resource-aux port with
  `RNSD_LINK_RESOURCE_INBOUND_DONE`. The consumer then **owns `buf`** and must
  `rnsdResourceRelease()` it.
- **Outbound** — `rnsdLinkSendResource(tag, buf, len, opaque_id)` hands rnsd a
  heap buffer; rnsd takes ownership, wraps it in a Resource on the named link,
  and frees it after the engine copies it. Settlement is
  `RNSD_LINK_RESOURCE_OUTBOUND_DONE` (opaque_id echoed).

**Request/response** (`rnsdLinkRequest`) is Reticulum's `link.request(path, data)`
bridged to bytes — the NomadNet page-fetch path (`/page/<rel>.mu`, `/file/<rel>`)
and `rnstatus -R`/`rnpath -R`. The response comes back through the same
resource-aux handoff (`RNSD_LINK_REQUEST_RESPONSE`, the whole page as a
consumer-owned buffer) or `RNSD_LINK_REQUEST_FAILED`. One in-flight request per
link; path+data are sent inline in the aux so must fit `ITS_MAX_MSG_DATA`
(ample for a GET; large form uploads as a request-Resource are not yet
implemented).

**The envelope's payload slot is typed by the peer's protocol, not by the
shim.** Reference RNS puts whatever the remote handler returned straight into
the RESPONSE array's second element, so the type varies per path: a NomadNet
page body is a `bin`, an LXMF propagation node answers `/get` with an *array*
(transient ids, or message blobs) and refuses with a bare *int*. `MsgPack.h`'s
`unpack_blob_or_object` therefore hands the consumer a blob's bytes but any
structured element **verbatim, as its own msgpack encoding** — the inbound
mirror of `Link::request`'s `data_packed`, which splices an already-packed
object into the outbound envelope. Consumers that speak a structured protocol
parse the buffer they receive; page fetchers still get plain bytes. **Never
narrow that slot to one type**: the RESPONSE handler catches and logs decode
throws, so a mistyped payload never surfaces as a protocol error — the response
is dropped and the request times out as `REQUEST_FAILED` instead.

## 5.6 Channel (reliable messaging inside a Link)

A **Channel** rides inside a `Link` and turns it from a best-effort packet pipe
into a stream of **reliable, in-order, deduplicated messages**. `Link` and
`Resource` already exist; Channel fills the gap between them — continuous and
bidirectional like a Link, but with automatic retries and sequencing like a
Resource, and size-constrained to one packet per message. It is the substrate
[rnsh](../rnsh) runs on.

**The µR primitive** (`components/microreticulum/src/Channel.{h,cpp}`) is a
device-native port of upstream `RNS/Channel.py`, kept **wire-identical**:

- Each message is one `RNS::Packet(link, raw, context = CHANNEL /*0x0E*/)` whose
  plaintext is a 6-byte big-endian envelope — `>HHH` = (msgtype, sequence,
  length) — followed by the payload. `Channel::mdu()` is the Link MDU minus 6.
- One internal msgtype (`0x0100`) carries opaque consumer bytes; callers frame
  their own protocol inside the payload (rnsh does — §rnsh INTERNALS).
- **Reliability rides the Link packet's delivery proof.** A sent envelope stays
  in the TX ring until its `PacketReceipt` reads `DELIVERED`; an un-proven one is
  retransmitted (`Packet::resend`) up to 5 times, after which the Link is torn
  down. On receive, `Link::receive` proves the CHANNEL packet, decrypts it, and
  hands the plaintext to `Channel::_receive`, which window/dup-checks the
  sequence, emplaces into the RX ring, and delivers the contiguous run in order.
- **Port adaptations from the Python original:** µR's `PacketReceipt` callbacks
  are plain C function pointers with no userdata, so delivery/timeout are driven
  by **polling** each envelope's receipt status from `Channel::poll()` (the same
  idiom the link-receipt tracking in §5.4 uses) — no global receipt registry.
  The delivered-message sink is a single `void*`-carrying callback (the rnsd
  bridge sets it to its channel slot). The window moves in `poll()` for the same
  reason: upstream opens it in its delivery callback and closes it in its
  timeout callback, and those are the two branches of the poll loop here.
- **The window is `Channel.py`'s, and the link's round trip sets its ceiling.**
  It opens by one on every delivered envelope and closes by one on every retry,
  between `_window_min` and `_window_max`. The ceiling starts at
  `WINDOW_MAX_SLOW` (5) and is raised to `WINDOW_MAX_MEDIUM` (12) or
  `WINDOW_MAX_FAST` (48) only after `FAST_RATE_THRESHOLD` consecutive
  deliveries whose `Link::rtt()` sits inside `RTT_MEDIUM` (0.75 s) or
  `RTT_FAST` (0.18 s); anything slower resets that count, so a LoRa link lives
  on the slow ceiling. The window is what a round trip can hold in flight, not
  what the sender would like to send: every envelope in it is a link packet
  waiting on its own delivery proof, and one whose proof does not come back
  stops the sender for a whole retry deadline —
  `1.5^(tries-1) × max(rtt × 2.5, 0.025) × (ring + 1.5)`, tens of seconds on a
  radio link. `Channel::poll` names each resend under `rnsd` debug.
- **Cycle break:** `LinkData` owns the `Channel`, and the `Channel` holds a
  `Link` handle back — a `shared_ptr` cycle. `Link::link_closed()` shuts the
  channel down and clears `LinkData::_channel` so the graph frees.

**The rnsd bridge** (`RNSD_PORT_CHANNEL`, port 11) mirrors the Link bridge (§5)
onto a separate `chan_conn_t` slot table (`s_chan_conns`, PSRAM), reusing the
`link_state_t`/`lstName`/`sameLink`/`linkLoadIdentity` helpers. Each slot owns a
**hidden** `RNS::Link` plus its `RNS::Channel`; the consumer only ever sees the
channel.

- **Outbound (`rnsdChannelOpen`)** — same immediate-accept, `awaiting_path →
  establishing → active/failed` shape as an outbound Link, published to
  `rnsd.chan.<tag>.state`. Establishment is **gated on `has_path() &&
  recall()`**, not `recall()` alone: on a churning mesh a cached identity can
  outlive its path-table entry, and a Link request with no next hop is silently
  dropped (→ `establish_timeout`); `channelTick` keeps re-requesting the path
  while awaiting. A channel whose Link never establishes expires the path to
  its destination as it fails, so the consumer's next open rediscovers it.
  On `active` the slot calls `link.get_channel()`, registers the
  receive callback, and flushes a bounded pre-active **outbox** (up to 16
  messages — larger than the Link outbox because Channel is itself the
  reliability layer).
- **Inbound (`rnsdDestListenChannels`)** — the channel counterpart of
  `rnsdDestListenLinks` (§5.3): an in-band `CHANNEL_LISTEN` frame sets the
  destination's established callback to `onIncomingChannelEstablished`, which on
  each accepted Link connects the consumer inbox **first** (so no delivered
  message lands with a dead handle) and only then wires `get_channel()` + the
  receive callback. Reuses the `rnsd_link_incoming_t` payload. **Who the
  initiator is arrives later than that payload:** the identify packet follows the
  handshake, so the payload's `remote_identity_hash` is normally zero and
  `onChanRemoteIdentifiedCb` publishes the verified hash to
  `rnsd.chan.<tag>.remote_identity` when it lands. A consumer gating on identity
  — rnsh's passwordless list — reads the key, not the payload.
- **Data path** — `onChannelRecv` sends consumer bytes as one Channel message
  (buffering to the outbox when the window is full or the link is pre-active);
  `onChannelMsgCb` forwards each delivered message to the consumer handle.
  `channelPollAll()` drives `Channel::poll()` on every rnsd loop wake (proof
  arrivals wake the loop), so delivery detection and window-freeing are prompt;
  `channelTick()` runs the 1 Hz state machine (path/establishment timeouts,
  3 s terminal-grace reclaim).
- **Resources on the hidden Link** (`rnsdChannelSendResource`, aux
  `RNSD_CHAN_AUX_SEND_RESOURCE` on port 11) — a payload past the channel MDU has
  nowhere else to go, because the Link is never exposed. The engine callbacks
  are SHARED with the link table: `linkWireResource` is wired onto a channel's
  Link in both directions, and `onResAdvertised` / `onResConcluded` fall through
  to `chanResAdvertised` / `chanResConcluded` when the link table does not
  recognise the Link or the resource hash. Each slot carries the same
  one-in-flight `res_hash` / `res_outbound` / `res_opaque` triple, the same
  `pend_res_*` pre-active deferral (flushed from `onChanLinkEstablishedCb`), and
  the same `consumer_task` — set from `itsRemoteTask(handle)` outbound and from
  the listening destination's task inbound. Completion lands on the shared
  `RNSD_LINK_RESOURCE_AUX_PORT` (101), so a channel consumer that sends or
  receives one must open that port like any link consumer, and inbound frames
  are told apart by `rnsd.chan.byid.<link_id>` → the tag. A Resource is **not**
  ordered against the channel's own messages: the channel sequences what it
  carries and the Resource rides beside it.
- **State tree** — `rnsd.chan.<tag>.{state,direction,aspect,remote_hash,
  remote_identity,link_id,mtu,rtt_ms,opened_s,activated_s,tx_msgs,rx_msgs,
  outstanding,resource.{state,size,parts},last_error}` plus the
  reverse index `rnsd.chan.byid.<link_id>`. Closing the ITS handle tears the
  Channel + hidden Link down and deletes the subtree — same 1:1 handle==channel
  lifetime as Links (§5.2).
- **`outstanding` is a delivery receipt for the whole channel.** A Channel
  envelope ends one of exactly two ways: the far side proves it, or the retries
  run out and the Channel tears the link down (`Channel::poll`, "retry count
  exceeded … tearing down"). Nothing is lost quietly. So **zero means everything
  sent so far has been received**, and a consumer protocol needs no
  acknowledgement frame of its own to learn that — which is what let lxmproxy
  delete its `SETTLED`. Published from `channelPollAll`, not the 1 Hz tick: a
  consumer acts on this number, and a value a second stale could read zero while
  a message it just sent is still in flight. Cached in `pub_outstanding` so the
  unchanged case costs an int compare and touches storage not at all. It answers
  a question about the channel, not about one message — a per-message callback
  would have been the other design, and a consumer that reads this needs only to
  take it before its own sends, not to correlate anything.

## 5.7 The gateway indicator

**Gateway signal (`rnsd.gw.*`).** The received quality of the transport node
that last relayed a packet to us. Published centrally from
`onInboundPacketFilter` (registered as µR's `Transport` packet filter, so it
observes every inbound packet — data, link setup, link data, resource — with
rssi/hops already attached) for any packet addressed to one of our hosted
destinations or active links (`rnsdAddressedToUs`), plus the delivery-proof path
(`onOurDestReceiptDelivery`). A sample qualifies only when it arrived on a
signal-capable interface (rssi present) and transited ≥1 transport node. Note
`Transport::inbound` increments hops on every receive, so a **directly**-received
packet reports `hops()==1`; the gateway test is therefore `hops() > 1`; a
direct packet feeds nothing here. Published as `rnsd.gw.{rssi,snr,timestamp}`;
kept as the last qualifying sample.

Delivery proofs are vanilla Reticulum proofs in both directions; rnsd emits
`packet.prove()` on a successful hand-off to the consumer and reads nothing but
the proof itself back. Per-peer radio measurements — signal and path loss in
both directions — are the radio interface's business: iface-lora's SUPE
publishes them as `lora.<n>.meas.<slot>.*` (iface-lora README), and lxmf's Ping
reads them from there.

## 6. Boot barrier

Consumers wait on `rns.ready` before using rnsd. rnsd holds it unset until the
clock is valid, the network is up (`s.net.up_wait_s`, default 20), and a short
settle delay has passed. **ITS ports are not opened until the clock is valid** —
opening them earlier crashes (timestamps feed receipt/announce logic). This
ordering is load-bearing; don't move port creation ahead of the clock check.

**`s.rnsd.enable` is the master switch, read once at boot.** When `0`, `rnsdTaskMain`
brings up nothing — no Transport, no ITS ports — and **never sets `rns.ready`**,
so every interface and client waits on the barrier, times out (`waitForFlag`,
~120 s), and bails: the node stays dark. The task then idles (so the CLI still
reports state) and publishes `rnsd.enabled = 0`. **There is no live toggle —
changing `s.rnsd.enable` requires a reboot.** This is deliberate: it keeps
`rns.ready` a pure one-shot barrier (never goes false) rather than a runtime
signal everything would have to re-check. (Contrast `s.rnsd.transport_enabled`,
which *is* live — it's read at runtime for forwarding.)

### 6.1 Ecosystem lifecycle (`rns start`/`rns stop`) and what quiesce leaves behind

The whole RNS ecosystem — rnsd plus every interface and client (iface-lora/tcp/
auto/espnow, lxmf, nomad, lxmproxy, rnsh) — starts and stops as a unit, orchestrated
in one place (`rnsServiceRegister` / `rnsStart` / `rnsStop`, `rnsd.cpp`). A
component registers a start/stop hook pair from its `onInit()` instead of
self-spawning a task that waits on `rns.ready`; the rnsd task, once past the boot
window, calls `rnsStart()` which walks the hooks in registration order (deps
first). `rns stop` walks them in reverse (dependents first) and publishes
`rnsd.up = 0`, the observable up/down signal.

**Stop PARKS the task; it does not delete it.** A stop hook sets an `s_stop` flag
and notifies the task; the task breaks its work loop, tears down its *dynamic*
state (RF off, sockets closed, and — critically — **`itsDisconnect`s every rnsd
connection it holds**: our-dest, announce subs, links), then blocks on
`itsPoll(portMAX_DELAY)` until `rnsStart()` clears `s_stop` and notifies it to
re-bring-up. The task, its ITS slot, its inbox and its boost lock are **reused,
not freed** — because ITS task slots are append-only ("never freed, just inert")
and its task-death hook does **not** reap a dying task's live connections (see
its.cpp — the design assumes immortal tasks). Deleting a client task each stop
therefore leaked ~23 KB of ITS state per cycle and stranded rnsd server-port
slots (an `RNSD_PORT_ANNOUNCES` exhaustion that made rnsd reject reconnects) —
strictly worse than the ~8 KB of stack it reclaimed. Parking sidesteps all of it
and matches the platform's immortal-task model (`service.h`).

**What a stop actually reclaims.** The client's *dynamic* heap — radio
objects/sockets/page-caches that a bring-up reallocates — plus RF and routing:
each client's teardown disconnects its `RNSD_PORT_IFACE` handle, firing
`onTransportDisconnect` → `Transport::deregister_interface`, so Transport is left
with no interfaces to route over. The task stack (bounded, ~6–12 KB) and
`PSRAM_BSS` working state (lxmf's `s_ids`, etc.) stay resident by design — the
task is alive, just parked.

**The disconnect is load-bearing.** rnsd frees an announce-sub / our-dest server
slot only when `onAnnouncesDisconnect` / the our-dest disconnect fires, which
happens when the client `itsDisconnect`s the connection. A parked client MUST
disconnect its rnsd handles in teardown (not merely null them), or the slots leak
across cycles until the port is exhausted.

**What is deliberately NOT reclaimed — the residual.** microReticulum's
`Transport` is a **construct-once, process-lifetime singleton with no teardown**,
so a stop can only *quiesce*, never destruct:

- `Transport`'s state is all static class members — `_interfaces`, `_path_table`,
  `_link_table`/`_pending_links`, `_destinations`, `_control_destinations`,
  `_packet_hashlist`, `_identity`, and the static `_owner` `Reticulum`. There is
  **no `Transport::stop`/`deinit`/`reset`**; `detach_interfaces()` and
  `shared_connection_disappeared()` are commented-out no-op stubs; `exit_handler()`
  only persists the on-disk cache. These tables stay resident and bounded across a
  stop — the path/link/hashlist working set is not returned to the heap.
- `Transport::start()` is **not idempotent** (`// CBA ACCUMULATES` on the control-
  destination inserts), so it must **never** be called a second time. rnsd's own
  task, its `s_identity`/`s_reticulum`, and the five PSRAM tables (`s_ifaces`,
  `s_our_dests`, `s_link_conns`, `s_our_dest_receipts`, `s_chan_conns`) are
  therefore **kept alive** across a stop — rnsd idles rather than exits. The tables
  can't be freed anyway: `s_our_dests` holds `Destination` objects registered into
  `Transport::_destinations`, which has no removal API, so freeing them would leave
  Transport dereferencing freed memory.

So `rns stop` gives you a node that has genuinely left the mesh (no interfaces, no
TX, client tasks gone, their stacks back), and `rns start` re-attaches to the
**same** already-initialized Transport (it does not, and must not, re-`start()`
it). Fully reclaiming rnsd's core + the Transport tables would require adding a
real `Transport::deinit()` (clear every static table, a `_destinations` removal
path) and making `start()` idempotent — surgery inside vendored microReticulum,
deliberately not attempted here.

## 7. Persistence

Storage is the source of truth for the durable layer; the `rnsd.*` runtime tree
is an ephemeral 1 Hz mirror of live state. µR's own `OS::read_file/write_file`
stay no-ops: what rnsd knows about other destinations — identities, routes,
retained announces, compiled claims — persists as the directory image at
`<state>/rnsd/dir.img`, written by spangap-core's persist worker on a debounce
(§1.1.2), never through µR's filesystem shim. The hashlist and the
retransmission queue are not persisted; `rnsd persist` remains a no-op stub for
them. The default identity is `secrets.rnsd.identity`; rnsd does **not**
auto-create an application identity at boot — that is the app's call. Each
hosted destination's announce stamp is kept at `secrets.rnsd.stamps.<dest_hex>`
(§1.1.4): a minute of work on first boot that must not be repeated on every
boot.

**A relay's address is durable state, because it is in somebody else's table.**
µR mints a transport identity on `start()` when it has none and writes it to a
file, which here writes nowhere — so rnsd hands it the node identity
(`secrets.rnsd.identity`) before `start()` (`adoptTransportIdentity`). What
makes it durable is not this node: the address is what every neighbour routing
through this one names as its next hop, so coming back as somebody else
silently blackholes every path through it until each neighbour's next announce
rebuilds its table. Nothing reports that as a fault — the packets are simply
addressed to a node that no longer answers to the name.

**One identity, not two.** The relay address is the node identity, the one
`rnstransport.remote.management` is announced on. That is what lets a relay
weigh a path request by who asked: the transport id a request carries is an
identity whose management announce declared how far it is from a gateway
(§1.1.3). It also puts the address in the radio's announce join for free.
Upstream keeps them apart so a relayed packet does not name who relays it; a
community that draws its own graph from those announces gains nothing from
that.

**The image is the live set, budgeted against the partition — not the record pool.**
Three rules hold it there, and each exists because breaking it broke a board:

- **Only live records are written**, packed, counts in the header. Writing the
  record pool verbatim (holes included) would make the file the size of the
  *budget*, so a node that knew twelve destinations would write the whole pool.
- **Records go out in eviction order**, most valuable first (`dirCategory` /
  `dirOrder` — the same judgement that decides what to drop under memory
  pressure), so `rdirSnapshot`'s `cap` is a byte budget rather than a failure
  condition. Blobs follow *all* the directory records, so a tight cap gives up
  answering path requests before it gives up knowing who anyone is.
- **The cap comes from `/state`**, an eighth of it by default
  (`s.rnsd.dir.img_max_kb`). The record pool budget derives from free PSRAM, and
  PSRAM says nothing about the flash the image lands in: a T3-S3 has 2 MB of
  PSRAM and a 256 KB state partition, and sizes itself a record pool whose full
  image it could never write — `atomicWriteFile` needs the new copy and the old
  one resident at once, twice the image in a 64-block filesystem. Without the
  cap every write fails with `No more free space`, forever.

The seen-only depth is **never** persisted, and this is a trade, not a free win.
Its replay check is the fingerprint ring plus `emitted` — both absolute, so a
reloaded seen-record pool *would* suppress announces we forwarded before the reboot.
What it would not do is matter: the pool is 1000 slots at the 500-route budget, and
a node bridged to a large network hears orders of magnitude more distinct
destinations than that, so it evicts continuously and suppression tends to zero
whether or not it survives a boot. Against that, only its eviction ordering is
salvageable — `local_age` is in uptime minutes (`rnsdDirLocalMinutes`), which
restarts at boot, so a persisted record computes an age of
`(uint16_t)(now - local_age)` ≈ 45 days and sorts oldest — and it would need a
load-time reset to fix. On a small mesh, where suppression would work, the pool
refills within one announce interval. So it stays out of the image, and the
cost is one duplicate forward per destination after a reboot — the same reason
seen-record churn does not bump `rdirGeneration`.

An image whose `format_ver` differs is discarded whole — it is a cache, and a
node that discards one re-learns by path request at the cost of a round trip
per destination.

## 8. Maintainer pitfalls

- **The neighbourhood holds 32 nodes.** `RNSD_NODES_MAX` is 32 because the
  publisher tracks node slots in the 32-bit mask `s_pubNodes`. On plain LoRa a
  neighbour takes two rows, and the LoRa neighbour table declares up to 128
  rows, so a station hearing more than 16 neighbours logs `peers: node table
  full (32)` and leaves the rest out of its neighbourhood, and one of those
  leaving drops no routes. Lifting it takes a wider mask and table, or folding
  a node's two identities into one row without a SUPE announcement.
- **Run Transport-touching code on the rnsd task.** `request_path`, link
  construction, destination registration off-task silently no-op (the outbound
  packet is dropped). Defer via ITS or a `rnsd.cmd.*` command key.
- **One name, one interface.** `Transport::_interfaces` is keyed on
  `Interface::get_hash()`, a hash of the interface's *name* alone, and its
  insert keeps the entry already present. A second interface registering under
  a name already in the table would therefore be accepted by its straddle,
  appear in `rnstatus`, receive inbound packets — and never transmit, because
  Transport still holds the first one. `onTransportConnect` refuses a duplicate
  name outright, and Transport warns if one reaches it anyway.
- **A µR handle class needs its own `operator==` before it goes in a
  `std::list`.** The handles convert to `bool`, so without one `a == b`
  compiles through that conversion and every live handle equals every other.
  `PacketReceipt` has it for that reason: without it `Transport::_receipts.remove()`
  of one settled receipt empties the whole list, and every proof still on its
  way is "matched none of 0 outstanding receipt(s)".
- **Large tables go in PSRAM, FreeRTOS sync objects do not.** Internal
  DRAM/DMA is scarce on the T-Deck, so ITS metadata, the directory record pool, and recv
  buffers live in PSRAM. But queues/stream-buffers/mutexes placed in PSRAM trip
  the `S32C1I` spinlock assert — keep every FreeRTOS sync object in internal RAM.
- **A `LoadProhibited` in cJSON / `navigatePath` / `storageGetInt` during flash
  reads is MSPI timing, not heap corruption.** It's marginal 80 MHz octal-PSRAM
  timing; don't go poison-hunting it.
- **Don't enable `SPIRAM_TRY_ALLOCATE_WIFI_LWIP` on display boards** — it starves
  WiFi static RX.
- **A destination's address is a one-way hash of `(identity, app_name, aspects)`.**
  You can't recover the aspect from the hash, and µR builds OUT destinations from
  the name. So `rnsdLinkOpen` needs both the hash (to recall the identity and
  request a path) and the aspect (to construct the destination); `linkKickoff`
  asserts they agree. An app-name-only destination must expand without a trailing
  dot (§1.1).
- **Link MDU is ~440 B encrypted.** Anything larger must go as a Resource, not a
  packet send.
- **The 1 Hz tick is staggered, deliberately.** `Transport::jobs()` + our-dest
  retry run on one tick; `publishPathTable()` runs on the *alternate* tick
  (`tickPhase ^= 1`). Both in one tick parks rnsd past tcp's 100 ms `itsSend`
  timeout (symptom: `[tcp] rnsd ITS send dropped`). The cost is that
  `Transport::jobs()` effectively runs at ~2 s cadence. Don't collapse them.
- **Routes are bounded by the directory pool; the snapshot publisher is
  disabled.** The pool's slot count is the hard bound (§1.1.2); `s.rnsd.path.max`
  is a softer target enforced on top of it by `cull_path_table()` at the
  announce-insert site, and a record ages out at `s.rnsd.path.ttl`
  (`Transport::destination_timeout`) — both wired via `NOW_AND_ON_CHANGE`.
  Separately, `publishPathTable()` (which mirrored the table to `rnsd.paths` for
  the browser Nodes window) is `#if 0`'d: O(N)-snapshotting every tick tripped
  the task watchdog *inside* it under churn, even with its 64-row cap and a
  `vTaskDelay(1)` every 8 entries. So **`rnsd.paths` is not published today**;
  the `rnsd.dir.` storage provider is the paged read path, and re-enabling a
  whole-table mirror needs a bounded/yielded walk and ideally storage→SD. Don't
  re-enable it blind.
- **Resolve link callbacks by shared `LinkData`, not pointer.** µR hands callbacks
  `Link` wrapper *copies* (different address, same `shared_ptr<LinkData>`), so
  `&slot->link == &link` never matches. Use `sameLink(a,b)` (built on µR's public
  `operator<`). The packet callback gets no `Link&` — it reads `packet.link()`,
  stamped by Transport just before `link.receive()`.
- **Announce-due comparisons must be signed.** `sendXAnnounce()` rewrites
  `s_rnsd_last_announce_tick` *after* the µR call (a few ms), so it can land just
  past the loop's captured `now`; an unsigned `TickType_t` subtraction underflows
  to ~`UINT32_MAX` and re-fires immediately. The code casts to `int32_t` before
  the `>= 0` test — keep it.
- **`thread_local` is unsafe codebase-wide; use plain `static`.** libgcc's lazy
  TLS init has corrupted FreeRTOS scheduler state at boot. (Statics in ITS recv
  callbacks are fine — a port dispatches only on its registering task.) Also:
  **PSRAM-stack tasks must not `printf`** — use `info()`/`warn()`/etc.
- **Including both µR headers and spangap log macros needs the macro dance.**
  µR declares `info/warn/error/debug/msg` in `namespace RNS` (with `#define msg`);
  spangap's log *macros* corrupt them. `rnsd.cpp` `#pragma push_macro` + `#undef`s
  each name around the µR includes, then `pop_macro`s. Replicate it in any file
  that mixes the two.
- **Which `/status` keys are mandatory is not a matter of taste.** We host
  `rnstransport.remote.management` (README) and a stock `rnstatus -R` must be
  able to print the answer. Upstream's `rnstatus.py` guards most keys with an
  `in` check but not all, and an unguarded miss *raises* instead of degrading —
  so the required set is derived mechanically: the keys it subscripts, minus the
  keys it guards. Per interface that is `name`, `status`, `mode`, `clients`,
  `rxb`, `txb`, `txdrp`, `txbuffered`, `txstalled`. The guards also **cross**:
  sending `bitrate` makes `mtu` mandatory, and `rxs`/`txs` pull in
  `arxs`/`atxs`. Ship a family whole or not at all. Zero is a fine value for a
  counter we do not keep; omitting a key upstream does not guard is not. Note
  also that `rnpath -R` **misreports an empty rates table** as "The remote
  request failed. Likely authentication failure." — an upstream node with no
  announce-rate table trips the same line, so there is nothing better to answer.
- **The remote-management handlers run inline on the rnsd task**, inside
  `Link::handle_request`: µR's response generator returns synchronously and
  there is nowhere to defer to. That is why they live in `rnsd.cpp` rather than
  in [netgraph](../netgraph), which supplies only the policy — whether to serve,
  and who may ask, and which is a straddle a build may not even have.
  `rnsdRemoteManagementAllow` re-registers the handlers, because each holds a
  *copy* of the allow list.

## 9. Browser UI

The shared RNS UI lives in this straddle: `modules/rnsd.ts` (Pinia store +
`rnsd:1` DataChannel exposing the directory, identity, and announces),
`panels/NodesWindow.vue` (live nodes) and `panels/MapWindow.vue` (map of
GPS-announcing peers). The rows on the Settings → Reticulum Mesh page itself
are generated from the `settings:` block in [`straddle.yaml`](straddle.yaml), so
there is no hand-written pane. Interface-specific UI is **not** here — each interface
straddle contributes its own settings block.

## 10. Bundled components

```
esp-idf/components/
├── microreticulum/  the µR fork — README covers the pinned commit, crypto, layout
└── bzip2/           bzip2 1.0.8 — µR's Resource compression path
```

The consuming buildable straddle picks these up via the
`staging/components/*/components/` glob in its top-level `CMakeLists.txt`.
`CMakeLists.txt` in the microreticulum component is the source of truth for which
µR files are in the build.

### 10.1 Ecosystem licensing constraints

Not everything in the Reticulum ecosystem is portable here:

- **LXST** (the Reticulum voice/telephony stack) is CC BY-NC-ND 4.0 —
  non-commercial *and* no derivatives, a hard blocker for porting any of it.
- **leviculum** (Rust port) is AGPL-3.0-or-later; a C++ transcription of it
  would still be a derivative work carrying the same obligations.
- **ratdeck** (T-Deck firmware on the same µR fork) is AGPL-3.0 — read it for
  ideas, never copy code. Its sibling `ratspeak/microReticulum` library is
  Apache-2.0 and is fine as an algorithm reference (see the component's
  NOTICE.md).

## 11. Announce app_data formatting (diagnostics)

Announce `app_data` has no single layout — different clients pack it differently
— so `formatAnnounceAppData()` renders a one-line log suffix by trying known
shapes **in order**, used identically for inbound announces and our own outbound
ones so they read the same:

1. empty → `(0B)`
2. pure msgpack → `(NB) mp=…`
3. version byte `||` msgpack `||` trailing 32-byte ratchet → `v=XX mp=… ratchet=…`
4. none of the above → printable-bytes fallback `="…"`

Shape 3's trailing ratchet is one client's app_data dialect. The announce's own
ratchet is a separate field ahead of the signature (§4.2), logged on its own —
it never appears in app_data, so no shape here looks for one in front. Inbound
app_data arrives here with any stamp extension already stripped (§1.1.4).

The `mp=` rendering uses `mpDecode()`, a self-contained bounded msgpack
pretty-printer (recursion depth ≤ 8, output truncated at 800 chars, covers
fixint / fixstr+str8/16/32 / fixarray+array16/32 / fixmap+map16/32 / nil). It is
**diagnostic only** — purely for legible logs; nothing parses announce semantics
from it (LXMF's own `parseLxmfAnnounce` does the real decoding). This is the only
written record of the app_data dialects, hence its place here.

## 12. Testing

**Host-side, no device:** `make -C esp-idf/test` builds and runs the stamp tests
(§1.1.4) — stamp values and cost checks, a stamp and a link-request key made by
a stock node, the announce extension, both searches, and the key walk against
fresh scalar multiplications and relocated between buffers of different
alignment. The expected values come from upstream's `RNS/Stamps.py`, so a pass
is agreement with stock nodes. The test that exercises rnsd's table shapes
lives in [netgraph](../netgraph) —
`make -C ../netgraph/esp-idf/test` — because what it tests is the record built
over those tables. It compiles against the *real* `rnsd.h` and the real
`MsgPack.h` from this straddle, so a change to either shape breaks it: treat a
failure there as a signal about a change here.

Because µR's wire is kept byte-identical to upstream RNS, the fastest way to
exercise Links, Channels, and rnsh end-to-end is against a **host-side reference
node running stock `rns` from PyPI** — no second device required.

**In-tree peer scripts.** `hw-lilygo-tdeck/tests/peers/echo_peer.py` (+
`peer-config.template`) is the canonical peer shape: bring up `RNS.Reticulum`,
host a `Destination(identity, IN, SINGLE, app_name, *aspects)`, call
`set_proof_strategy(PROVE_ALL)` and `set_link_established_callback(...)`, then
announce on a tight cadence at startup (every 1 s for a ~10 s warm-up, backing
off to 30 s) so a freshly attached client sees an announce within ~1 s. It also
prints a `READY <dest_hash_hex>` command key on stdout so a fixture can synchronise
instead of racing on a sleep. That variant listens on a `TCPServerInterface` for
the LAN/loopback pytest path; `nomad_peer.py` is a NomadNet-node counterpart.

**Testnet rendezvous (no second device).** The T-Deck joins the *public*
Reticulum testnet — `show s.tcp.peers` lists outbound `TCPClientInterface` dials
to `rns.radical.computer:4242`, `rns.birdsnet.com.br:4242`,
`193.26.158.230:4965`, etc. The container has internet, so a host RNS node that
dials the **same** testnet TCP node shares the mesh with the device; both end up
≤ 2 hops apart and that node's cache already holds the device's announce, so
path requests resolve fast. `hw-lilygo-tdeck/scripts/lxmf-stamp-test` is the worked
example (an LXMF node dialing the testnet directly to interop against a device
already on it — no bridge). Recipe for a bare RNS node:

- `python3 -m venv <dir> && <dir>/bin/pip install rns` (PyPI is reachable from
  the container; a current-version wheel also sits at the workspace root).
- Write a config whose `[interfaces]` has a `TCPClientInterface` with
  `target_host = rns.radical.computer` / `target_port = 4242` — the same node
  the device dials.
- Drive it with the `echo_peer.py` pattern above (host the destination, prove
  all, announce, set the link-established callback).

**Channel interop.** To speak the device's Channel wire from stock RNS, register
a `MessageBase` subclass with `MSGTYPE = 0x0100` and raw `pack`/`unpack` — µR's
`Channel::MSGTYPE_RAW` (§5.6) is byte-identical to upstream, one 6-byte
`>HHH` (msgtype, sequence, length) envelope per message.

**Gotchas.**

- **Direct device ↔ container TCP does NOT work.** The container is on the
  docker bridge (172.17.0.2) and the device is on WiFi; there is no route
  between them. You *must* rendezvous through a shared public testnet node — the
  device's own outbound dials give you a common relay for free.
- **`recall()` succeeding still ≠ `has_path()` true.** Identity and route are
  now fields of the same record, so they are acquired and evicted together — but
  a route also expires on its own TTL and is dropped when its interface stops
  resolving, both of which leave the identity behind. Gate any outbound
  link/channel establishment on `has_path() && recall()` and re-`request_path()`
  while waiting — otherwise the link request has no next hop and is silently
  dropped, surfacing only as an `establish_timeout`. This is exactly why the
  device side gates §5.6 the same way.
- **`spangap cli "<cmd>"` is transient-flaky.** Occasional SSH banner timeout /
  "closed by remote host"; retry 2–3×. It also forwards piped stdin into a nested
  interactive command as long as stdin stays open, which is a feature — e.g.
  `( sleep 9; printf 'x\r'; sleep 10 ) | spangap cli "rnsh <dest>"` drives an
  interactive `rnsh` session over the loopback CLI.
