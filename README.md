# rns — Reticulum on the device

**rns** brings the [Reticulum](https://reticulum.network) network stack to the
device. Its core is **`rnsd`**, a single FreeRTOS task that owns the entire RNS
protocol state — identity, destinations, the directory, the Transport state
machine, Links, and Resources — and exposes it to the rest of the device. Other
straddles ([iface-tcp](../iface-tcp), [iface-auto](../iface-auto),
[iface-lora](../iface-lora), [iface-espnow](../iface-espnow)) plug their
interfaces in over ITS; `rnsd` itself has **zero** networking or radio
dependencies.

Reticulum is Mark Qvist's cryptography-based networking stack for resilient,
self-configuring networks over anything that can carry packets — LoRa, packet
radio, plain TCP/IP, a serial wire. There is no central authority and no
assigned addresses: every node is a self-generated cryptographic identity, links
are end-to-end encrypted by default, and the network keeps routing over cheap,
intermittently-connected links where conventional stacks fall over.

## Origins

The protocol engine is a modified fork of
[`attermann/microReticulum`](https://github.com/attermann/microReticulum) (µR),
the C++ port of Reticulum, kept under
[`esp-idf/components/microreticulum/`](esp-idf/components/microreticulum/). µR
provides `RNS::Reticulum`, `Transport`, `Interface`, `Link`, `Identity`,
`Destination`, `Packet`, and `Resource` — pathfinding, routing, link
establishment, and crypto.

On top of and inside that we added **`rnsd`** (the task that runs µR and bridges
it to the device over ITS, the in-process inter-task IPC), swapped µR's
Arduino-era dependencies for device-native ones (mbedTLS + ed25519-donna/x25519,
a hand-rolled MsgPack shim, cJSON, the central `gp_alloc` allocator, PSRAM
placement of large tables), and made a handful of correctness fixes to µR
itself. The full inventory of µR changes lives in [INTERNALS.md](INTERNALS.md);
this file is the user/operator guide.

## What this straddle owns

```
rns/
├── esp-idf/
│   ├── include/
│   │   ├── rnsd.h        public C API (rnsdLinkOpen, rnsdRecallPubkey, …)
│   │   └── ports.h       ITS port constants + frame opcodes shared with consumers
│   ├── src/
│   │   ├── rnsd.cpp            the rnsd task: identity, Transport, iface table, links
│   │   ├── rnsd_peers.cpp      the neighbourhood: nodes, their peers, the shared `n` printer
│   │   └── rnsd_stamps.cpp     the stamp worker: announce, path-request and link-key searches
│   ├── test/                   host tests for the stamp code (`make -C esp-idf/test`)
│   ├── conditional/spangap-lcd/
│   │   └── …/rnsd_pills_lcd.cpp   the status-bar pills, where there is a display
│   └── components/
│       ├── microreticulum/    our modified fork of attermann/microReticulum
│       └── bzip2/             vendored bzip2 1.0.8
└── browser/
    └── src/
        ├── modules/rnsd.ts            self-registering pinia module + RPC
        ├── lib/winZoom.ts             the shared window-zoom composable
        ├── panels/RnsdPanel.vue       Reticulum Settings panel
        ├── panels/IfacePills.vue      per-medium status-line pills
        ├── panels/NodesWindow.vue     live announce / path-table viewer
        └── panels/MapWindow.vue       status floating windows
```

The **network graph** — the drawing of the mesh, the crawl over Reticulum's
remote-management service, and the NetGraph dock app — is its own straddle,
[`reticulous/netgraph`](../netgraph/README.md). It is a client of rnsd like any
other and nothing here requires it, so a build gets it by asking:
`--with reticulous/netgraph`.

## What it does

`rnsd` has no radio or network dependencies of its own. It receives RNS-format
packets from *interface* straddles over ITS, runs Transport, and sends packets
back out the same way. Everything else — messaging, page serving, discovery — is
a consumer that talks to `rnsd` over ITS or through its byte-array C API in
[`include/rnsd.h`](esp-idf/include/rnsd.h).

```
  iface-tcp  ─┐
  iface-lora ─┤  RNS packets        ┌─ lxmf   (messaging)
  iface-espnow┼───────  rnsd  ──────┼─ nomad  (page fetch)
  iface-auto ─┘   (Transport)       └─ your app
```

Downstream tasks operate on raw byte arrays and storage keys; they **never**
include `RNS::Identity` or any other µR type. That isolation is what lets
[lxmf](../lxmf) and [nomad](../nomad) build and test without dragging µR into
their dependency graphs, and means the engine underneath could be swapped
without touching consumers.

### How interfaces talk to it

An interface straddle gets Reticulum packets to and from the outside world
(TCP, LoRa, ESP-NOW…). To plug into Transport it opens an ITS connection to
**`RNSD_PORT_IFACE`** with an `rnsd_iface_t` connect payload describing
the interface: name (`"tcp/0"`, `"lora/0"`), MTU, bitrate, mode
(full/gateway/access-point/roaming/boundary), whether it takes packets in and
sends them out, its service radius (below), and optionally IFAC credentials
for an access-coded network. Nothing in that payload says whether this node
carries other nodes' traffic — that is `s.rnsd.transport_enabled`, one answer
for the node. After that the handle
*is* the packet pipe — every `itsSend` is one outbound RNS packet leaving on
that interface, every `itsRecv` is one inbound packet arriving. Disconnecting
deregisters the interface.

Each `RNSD_PORT_IFACE` connection is a bounded ITS packet link: an interface's
`itsSend` into rnsd (and rnsd's back out) blocks only up to 100 ms, then drops
the packet and logs `ITS send dropped`. Out of rnsd, an interface that refused a
send is treated as still full for the next second: sends to it in that window
drop at once instead of each waiting its 100 ms, so a burst toward a full radio
cannot park the rnsd task. Two things cause the inbox to back up
past that window under load, and each has a knob:

- **The rnsd task is single-threaded** and runs `Transport::jobs()` — an
  unyieldy sweep whose cost grows with the path table — on a ~2 s cadence.
  While it sweeps, nothing drains the inbox, so a burst of inbound packets
  (e.g. a resource transfer) overflows the window. rnsd load-sheds this: when
  at least `CONFIG_SPANGAP_RNSD_JOBS_DEFER_PKTS` packets (default 8) arrived
  since the last sweep, it defers the sweep for up to
  `CONFIG_SPANGAP_RNSD_JOBS_DEFER_MAX` consecutive sweep-ticks (default 3) so
  the inbox keeps draining; the cap keeps keepalives/retries/timeouts firing
  within a few seconds. Set `_MAX` to 0 to always sweep.
- **The far interface is slower than rnsd produces** — LoRa airtime in
  particular. That backpressure is physical; the deferral above does not help
  it. Raise the `RNSD_PORT_IFACE` `fromCap`/`toCap` to absorb larger bursts,
  or rate-limit the source.

### How lxmf and nomad talk to it

Consumers never construct destinations or links; they call the wrappers in
`rnsd.h`:

- **lxmf** hosts its delivery destination with `rnsdDestOpen("lxmf.delivery", …)`,
  subscribes to discovery on `RNSD_PORT_ANNOUNCES` (filtered to `lxmf.delivery`),
  opens direct links with `rnsdLinkOpen()` for delivery, registers for inbound
  links with `rnsdDestListenLinks()`, and ships large messages as Resources via
  `rnsdLinkSendResource()`. It also uses the byte-array crypto helpers
  (`rnsdRecallPubkey`, `rnsdDestinationHash`, `rnsdSign`).
- **nomad** opens an outbound link with `rnsdLinkOpen()` and fetches pages with
  `rnsdLinkRequest("/page/index.mu", …)` — Reticulum request/response over a link.

A minimal consumer:

```c
// Host an inbound destination and learn its address.
int h = rnsdDestOpen("myapp.inbox", "secrets.myapp.id", /*SINGLE*/0,
                     /*ref*/0, on_recv, on_disc);

// Reach a remote: recall its key (ask the network if we haven't heard it),
// then open a link by its 16-byte destination hash.
uint8_t pub[RNSD_PUBKEY_LEN];
if (!rnsdRecallPubkey(dest_hash, pub)) rnsdRequestPath(dest_hash);   // retry later
int lh = rnsdLinkOpen(dest_hash, "myapp.inbox", "secrets.myapp.id",
                      "myapp.0", /*path_to*/0, /*link_to*/0, 0, on_recv, on_disc);
// lh returns immediately; watch rnsd.links.myapp.0.state for "active".
itsSend(lh, payload, n, timeout);     // one Link packet
```

The link's lifetime tracks your ITS handle 1:1 — close the handle and the link
tears down. A consumer that wants a warm link across idle gaps simply keeps the
handle open (this is how lxmf pools per-peer links).

### Reliable channels

A **Link** is a best-effort packet pipe: an `itsSend` on a link handle is one
Link packet, delivered at most once. When a consumer needs **reliable, in-order
messages** instead, it opens a **Channel** — a sequenced, retried,
deduplicated message stream that rides *inside* a Link (Reticulum's `Channel`,
ported to the device). The Link is owned internally; the consumer only ever
touches the channel, exactly as it would a link:

- `rnsdChannelOpen(dest_hash, aspect, …)` — outbound. Same immediate-accept
  lifecycle and `rnsd.chan.<tag>.state` as a link, but each `itsSend` is one
  message rnsd retransmits until the peer proves it, and each `itsRecv` is one
  message delivered exactly once, in send order.
- `rnsdDestListenChannels(dest_handle, port)` — inbound. Like
  `rnsdDestListenLinks`, but forwards a Channel per accepted inbound Link.

A message must fit the channel MDU (Link MDU − 6). A payload past it rides a
**Resource on the Channel's hidden Link** —
`rnsdChannelSendResource(tag, buf, len, opaque_id)`, with the same ownership
rules and the same `RNSD_LINK_RESOURCE_*` aux lifecycle as
`rnsdLinkSendResource`. It exists because the Link is never exposed: a Channel
consumer with something large has nowhere else to put it. A Resource is *not*
ordered against the channel's own messages — the channel sequences what it
carries and the Resource rides beside it — so a protocol that needs the two
ordered says so itself, the way a fetch/answer exchange does.

[rnsh](../rnsh) and [lxmproxy](../lxmproxy) are built on this. See
[INTERNALS.md §5.6](INTERNALS.md).

### Refusing inbound without acknowledging it

`rnsdDestSetAccept(dest_handle, false)` makes rnsd **drop** everything addressed
to that hosted destination — packets, and Resource advertisements on its inbound
links alike — **without proving it**. rnsd proves on successful hand-off to the
consumer and never on a dropped one, so withholding the proof leaves the message
on the sender's side, where their own retry loop holds it.

That is the whole mechanism, and it exists for one situation: a store that has
run out of room. There is no "mailbox full" on the LXMF wire, and accepting what
cannot be kept is worse than making the sender wait. A destination accepts by
default and the gate is not persisted, so a re-registration accepts again.

`rnsd` is started for you: the build's generated init brings up the identity,
µR `Reticulum` + `Transport`, the interface table, and the announce fan-out.
If the `rns` straddle is in your build, `rnsd` is running — interfaces register
themselves at runtime, so it has zero compile-time knowledge of which exist.

## ITS port map

| Port | Name | Purpose |
|---|---|---|
| 1 | `RNSD_PORT_IFACE` | Interface registration + the inbound/outbound packet pipe; aux `RNSD_IFACE_AUX_ANNOUNCE` (`rnsdIfaceAnnounceNow`). |
| 2 | `RNSD_PORT_MAP` | Browser network-map feed (announce/path/link/iface events). |
| 3 | `RNSD_PORT_CTL` | Browser/CLI control (list dests, force announce, rotate identity). |
| 4 | `RNSD_PORT_DEST` | Hosted-destination API (`rnsdDestOpen`); type-tagged frames both ways. |
| 5 | `RNSD_PORT_DGRAM` | Datagram send. |
| 6 | `RNSD_PORT_ANNOUNCES` | Announce fan-out to subscribers, with an optional aspect filter. |
| 10 | `RNSD_PORT_LINK` | Outbound links (`rnsdLinkOpen`) + request/Resource aux. |
| 11 | `RNSD_PORT_CHANNEL` | Outbound reliable channels (`rnsdChannelOpen`); inbound via `rnsdDestListenChannels`. |
| 12 | `RNSD_PORT_DIR` | Directory claims + out-of-band key seeding (aux only; `rnsdClaim` / `rnsdSeedPubkey`). |

(Port 100 is lxmf's inbound-link hand-off, not client-facing. Port 101,
`RNSD_LINK_RESOURCE_AUX_PORT`, is where rnsd reports the Resource lifecycle for
**every** link consumer, by task handle — a consumer that opens a link and does
not open that port gets "aux send to unregistered port 101" and rnsd frees the
frame's buffer.) Opcode tables for the framed ports
(`RNSD_DEST_*`, link aux, resource aux) are in
[`include/ports.h`](esp-idf/include/ports.h).

## The announce tick — who schedules saying who we are

    app  → rnsd   RNSD_DEST_ANNOUNCE <app_data>      "this is my announce now"
    rnsd            … coalesce 60 s, then every interface
    iface→ rnsd   RNSD_IFACE_AUX_ANNOUNCE "lora/0"   "say it on mine"
    rnsd → iface  <announce packet>                  pinned to that interface

An application's job is to keep its **stored announce** current; rnsd holds the
bytes. **When** those bytes go on the air is each interface's call, because only
the interface knows what airtime costs on its medium — so `lxmf`, `rnsh` and
`lxmproxy` carry no announce timer and no interval setting, and every interface pane
carries one plus an **Announce now** button.

rnsd never schedules an announce on its own. It airs one when:

- **an interface registers** — every hosted destination's stored announce is
  replayed onto it, pinned to that interface, ~1.5 s after registration. This is
  what tells a Bluetooth peer or a TCP connection who we are within seconds of
  its arriving, and why those media need nothing else per-peer;
- **an interface asks** — `rnsdIfaceAnnounceNow(prefix)`, addressed by
  registered-name prefix so one call covers however many registrations a
  straddle holds (`ble` reaches every peer, `tcp` every connection in and out,
  `lora/0` one radio). `rnsdAnnounceBeat()` is the interval on top of it;
- **an application sets a new announce** — coalesced for a minute and then aired
  on every interface, so a boot that brings up four applications spends one
  sweep rather than four.

AutoInterface is the one medium with peers underneath a single registration, so
it asks for a replay itself when a LAN peer appears. That replay reaches every
peer rather than just the new one: outbound there is already a unicast fan-out,
and a few hundred bytes each on a switched link is not worth the plumbing to
address it.

## The service radius — whom we work for

Every interface carries one number, its **service radius**
(`rnsd_iface_t.community_radius`): nodes within that many hops heard on the
interface are this node's community — the ones it works for. A community
member's announce is **stored** (the original signed bytes, so path requests
for it can be answered from what is stored), ranked to **persist** in the directory
(`RDIR_CLAIM_ANSWER_FOR`, above everything merely overheard), given the
**stored-path lifetime**, and **re-broadcast** to the rest of the community on
shared media. Path requests arriving on an interface with a community
(radius > 0) are **searched** on the requestor's behalf, out every other
interface — and on a shared radio, back onto that radio toward the nearest
gateway ("Finding the way out", below). Radius 0 is an endpoint/uplink:
everything heard there is forwarded and resolved on demand, nothing
unrequested is stored, and no relay work is spent onto it; a question arriving
on it is answered from what this node already stores, or not at all.

Three words keep the distinction honest: everyone on the mesh is **heard** (they
appear in On The Mesh whatever the radius) and **reachable** (on-demand
resolution, the direct peer's own announces, claims and active routes are kept
regardless); only the community is **served**. Membership is re-evaluated on
every announce rather than latched, so a destination that drifts beyond the
radius stops being an obligation.

Two things the radius deliberately does **not** govern. **Answering** a path
request for a destination we have already stored is never gated: a stored
announce, once taken, is served to anyone who asks — that is what makes a gateway a gateway.
And the **point-to-point** no-echo rule (`point_to_point`) is a fact about the
medium rather than a policy, so it always applies.

Searching is the asymmetric one. Relaying is decided on the egress side — a
forwarded announce is re-broadcast only within the listeners' radius, so the
uplink's full announce load is never sprayed across a radio. Searching is decided on the
**requestor** side. A request from the community is carried everywhere it might
be answered. A request arriving on a radius-0 interface is not this node's
errand: it is answered from a stored route — a community member, whose
announce this node keeps — and passed on nowhere, neither into the community
nor to this node's other uplinks, or the wider network's discovery load would
land here, which is exactly what being an uplink's customer must not mean.

A LoRa gateway with an internet uplink is therefore the defaults: radius 3 on
the radio (serve the mesh), radius 0 on the TCP peer (an uplink, on-demand
only). The hop bound is also the leak defense: another gateway relaying the
wide network onto the radio delivers those announces *deep* (they carried
their whole wide-network distance across it), so they fall outside the radius
and are never stored, while native mesh members arrive shallow and
are.

## Finding the way out — gateway distance and path requests

```
distance (every member, on its management announce beat):
  G (uplink)  → radio   management announce, distance 0
  B           → radio   management announce, distance 1      (heard G directly)
  A                     heard B directly → distance 2

outbound (A, two hops from G, wants X out on the internet):
  A → radio   rnstransport.path.request  X, asker A, tag T
  B           1 < 2: waits ~1 s × its distance, hears no nearer repeat
  B → radio   rnstransport.path.request  X, asker B, tag T
  G           gateway: asks its uplink
  G → uplink  rnstransport.path.request  X, asker G, tag T
  uplink → G  path response for X
  G → radio   path response            (G remembered who asked)
  B → radio   path response            (B remembered who asked)
  A           has a route: X via B

inbound (the uplink asks G for Y):
  uplink → G  rnstransport.path.request  Y
  G → uplink  path response            only if G stores Y (Y within G's radius)
              nothing otherwise — G does not ask its community
```

The service radius keeps a radio from carrying the wide network's announces,
and it also means a node deep in a radio-only area never hears of anything far
away. Upstream Reticulum repeats a path request only onto *other* interfaces,
never back onto the one it arrived on, so on a single radio a question travels
one hop and stops. What reaches the wider world from there is a question that
walks toward a gateway.

**Gateway distance.** A node with an uplink — a radius-0 point-to-point
interface whose far end is named, the same thing netgraph draws as an `up` line
— is a gateway, distance 0; `s.rnsd.gateway.self` makes one by hand. Every
other member is one more than the nearest neighbour it heard directly,
capped at 8, which means none. The number rides inside the community-encrypted
management announce, so only members read it and only a verified member's word
counts (`rnstatus`, `rnstatus -g`, `netgraph members`). It lives as long as
`s.rnsd.gateway.horizon_s` after the announce that carried it. When it moves,
the management announce goes out again within seconds rather than on the
half-hour beat, and a node that hears a neighbour declare more than its own
distance plus one — a neighbour that evidently missed it — says it again, at
most once a minute. Two things make a neighbour a gateway without its declaring
anything: `s.rnsd.gateway.peer.<identity hex>` = 1, and a stock
`rnstransport.discovery.interface` announce for a wired interface type
(TCP server or client, backbone, I2P) heard directly from it, whose stamp is
checked the way upstream checks it.

**Outbound: a question walks downhill.** A relay that hears a path request it
cannot answer, on a shared radio, repeats it onto that same radio when its own
distance is finite and smaller than the asker's. The asker is whoever the
request names as its transport address — the node identity, which is why a
node has one identity rather than two — and an asker that declared nothing (a
stock node) counts as infinitely far. The relay waits a second per hop of its
own distance plus a little, and drops its repeat if in that time it hears the
answer, a repeat of the same question from a node no further out than itself,
or anybody already talking to the destination (the answer came by a relay this
one cannot hear, and the asker's first packet is the only sign of it); so the
relay nearest a gateway speaks first and the question takes one path downhill. A gateway does what it always did with a question from its
community: it asks its uplink.

**Inbound: a gateway answers for what it stores.** A question arriving over an
uplink is not the gateway's to search for. It is answered from the announces
the gateway already keeps — every community member within its radius on the
radio — and otherwise not at all, and it is never carried into the community.
So the world can find a community node only when it is within some gateway's
radius: a node deeper than every gateway's radius has its announce stop short
of all of them (relays re-broadcast only within their own radius), so no
gateway holds it and a question from outside goes unanswered. Such a node can
still reach out, since its question walks to a gateway.

**The answer comes back the way the question went.** Every node that passed a
question on remembers it (the discovery table) and passes the answer back once,
keeping the route itself, since the asker's traffic will come through it — but
not an answer it heard from the node that brought it the question, which is
already on the asker's side. Every node holding the destination answers, so a
node that hears another's answer on its own medium before its own has gone out
drops its own. On a shared medium the answers are ordered so that this happens:
each holder waits upstream's short grace, then half an announce's radio window
for every hop of its route beyond the first, so holders nearer the destination
go first, then a random moment within sixteen airtimes of the answer (at most
half the asker's 15 s), so that among holders at the same distance the first
answer is heard before most of the others fall due. A point-to-point interface
answers after the grace alone, a local client at once. A path response does not
wait for the announce queue and is not held back by the service radius: it is
an answer to somebody who asked, not an announce spreading.

**Budgets.** A relay remembers a question for a round trip at 6 s a hop across
the widest gateway distance there is (8 hops, 96 s), and a link or channel
waiting for a path gets at least that long, asking again every 30 s — one
question or answer lost on a radio would otherwise be the whole budget. A relay
that is asked the same question again 45 s after it passed the first one on
takes that as a sign the answer was lost, and passes it on again.

## The neighbourhood — who is one hop away

    iface → rnsd    register (point_to_point, peer_label "AA:BB:…")   ─┐ a NODE
    iface → rnsd    RNSD_IFACE_AUX_PEER up, key, label                ─┘ is declared
    peer  → air     announce (hops 0)
    iface → rnsd    [origin key] ‖ packet
    rnsd            hops == 1, radius > 0 → a peer of that node
    cli   → rnsd    `tcp n` / `auto n` / `ble_if n` / `espnow n`
    rnsd → cli      one numbered block per node, its destinations under it

Every interface has the same question to answer — who is one hop away — and the
same evidence to answer it with, so `rnsd` answers it once for all of them. An
announce that arrives with `hops == 1` was transmitted by the node that
originated it, and `rnsd` sees every announce together with the interface it
arrived on, so the neighbourhood is built in one place and a medium added
tomorrow gets the verb for free. Every interface straddle's main command takes
`n` / `neighbors` (`-v` for announce counts and signal), and prints the same
format from the same code.

Kept only for an interface with a **community** (`community_radius > 0`): a
radius-0 interface is an uplink, whose far end is a route rather than a
neighbourhood, and whose announce load is the whole wide network. `n` says
so for such an interface instead of showing an empty list.

### Nodes and destinations

A **peer** is a destination; a **node** is the thing at the far end. They are
only the same on a medium that cannot tell them apart. Where the interface can
say *which* peer a packet came from, rnsd groups that peer's destinations under
one node and the listing shows one numbered block per node:

```
Bluetooth neighbors:

   1    c68e4bd797f6da5afd27f1f82f6b21ae rnstransport.probe  26m ago
        3520cc8cf908e6ac53d940ffc8fe4feb lxmf.delivery  "w12"  26m ago
        ( TRANSPORT )
```

Two things let an interface say that, and it declares which through
[`rnsd_iface_t`](esp-idf/include/ports.h):

- **`point_to_point`** — there is only one peer, so the interface *is* the node.
  Bluetooth registers one interface per peer and TCP one per connection, so this
  is the ordinary case, and the registration's `peer_label` (a MAC, a
  `host:port`) is who is at the far end.
- **`rx_origin`** — several peers under one registration, so each inbound frame
  is prefixed with a 16-byte **origin key** naming which of them sent it, and
  each peer is declared with `RNSD_IFACE_AUX_PEER`. An all-zero key is "the
  sender is unknown", which a medium has to be able to say per packet.
  [iface-auto](../iface-auto) is the simple case: every peer is a unicast UDP
  address, and that address is both the key and the label.
  [iface-lora](../iface-lora) is the interesting one — a shared radio cannot
  name the sender of a packet it merely overheard, but it CAN name the sender of
  an **announce**, because it verified the signature and joined the destination
  to a row in its own peer table. Announces are the only frames this
  neighbourhood is built from, so that is exactly the coverage needed, and the
  key is that row: every join the radio's table makes — an announce identity, a
  linkage frame, a SUPE association — ends in one row, so the shared listing
  groups exactly as `lora n` does.

A node exists from the moment it is **reachable**, not from its first announce —
so a peer that has attached and said nothing is a row under its transport
address rather than a silence, and a peer that goes away stops being a row,
which is the only thing that can ever say so (nothing announces a departure).
That holds on a **radius-0 uplink** too: whether this node serves a peer's mesh
is policy, but that somebody is at the other end of the wire is a fact, and an
uplink an operator dialled is exactly the peer they most want named back at
them. The radius gates only the peer's *destinations*, and the row says so.

**`( TRANSPORT )`** needs nothing extra. An announce arriving through a node
with `hops > 1` travelled through it from somewhere else, and only a node that
forwards for others produces that — so the announce proves it without anyone
being asked.

Where a medium declares no attribution at all, none of this is possible: two
identities announced into the air are indistinguishable from two nodes, and
merging on a guess would put the wrong lines on a graph. Those destinations are
listed one per row, numbered after the nodes — which is what
[iface-espnow](../iface-espnow) gets, having no node-level protocol to cluster
with. `lora n` remains the richer view of the same neighbourhood: it adds the
link ids, the identity prefixes, the negotiated SUPE budget and the derived
transmit power, none of which fits a shape every medium has to fill.

Names come from the announce's own `app_data` — the LXMF msgpack display name,
or the plain UTF-8 NomadNet and older clients send. `rnsdAnnounceName` and
`rnsdAspectLabel` (both in [`rnsd.h`](esp-idf/include/rnsd.h)) are that decoding,
shared rather than re-implemented per interface. `RNSD_PEER_ROW_FMT` /
`RNSD_PEER_ROW_PAD` are the row indent, shared for the same reason: every
medium's neighbourhood lines up in the same columns, this printer's and
iface-lora's alike.

## Remote management — the stock service, both ways

```
serving (any RNS installation → us):
  us → all    ANNOUNCE rnstransport.remote.management   on the stock beat
  them → us   LINK → IDENTIFY → REQUEST /path | /status
  us → them   RESPONSE  upstream's own shapes, from Transport's tables

asking (`rnstatus -R <hash>` / `rnpath -R <hash>`, and the netgraph crawl):
  us → node   LINK → IDENTIFY → /path ["table", nil, hops] → /status [true]
```

The address is the stock one — `rnstransport.remote.management` on this node's
identity, which is also the identity it relays under — so
`rnstatus -R <our identity hash>` from an unmodified
`pip install rns` works with nothing on the other side but that hash in a config
file. `/path` answers upstream's list of `{hash, timestamp, via, hops, expires,
interface}` and `/status` its `[stats-dict, link-count]`.

**The handlers live in rnsd** (`rnsdRemoteManagementStart` / `…Allow` /
`…AnnounceData` in [`rnsd.h`](esp-idf/include/rnsd.h)). µR's response generator
returns its answer synchronously, inside `Link::handle_request` on the rnsd
task, and the answers *are* Transport's own path table and interface statistics
— so there is nothing to marshal anywhere else. A consumer supplies the policy
(whether to serve, and who may ask); rnsd supplies the answers. netgraph is that
consumer.

**An unidentified link is refused, and so is an identity that is not on the
allow list** — upstream's `ALLOW_LIST`, with the same meaning. An empty list
leaves the service reachable and refusing everyone, which is the correct state
for a node serving with no community configured and nothing granted.

Asking is the `-R` half: `rnsdSetRemoteAsker` registers whoever does the asking,
so the CLI verbs parse the hash, hand it over and print an acknowledgement — the
answer goes to the log, because a LoRa node may take a minute to reply and the
session that asked is long gone by then. `rnsdDestinationHashFromIdentityHash`
is what turns an operator-supplied identity hash into that address, needing
neither the public key nor an announce.

## Stamps — proof of work on announces, path requests and links

```
announce       … signature ‖ app_data ‖ C1 00 stamp(14) lr_cost(2)
                 SHA-256(dest ‖ pubkey ‖ name_hash ‖ stamp)  ≥ 23.5
path request   dest(16) ‖ transport_id(16) ‖ tag(16) ‖ C1 00 stamp(14)
                 SHA-256(dest ‖ tag ‖ stamp)                  ≥ 15.8
link request   x25519_pub(32) ‖ ed25519_pub(32) ‖ [mtu]   — no extra bytes:
                 SHA-256(dest ‖ ed25519_pub ‖ x25519_pub)     ≥ lr_cost the
                 destination announced (12.5 where it announced none)
```

A stamp's value is how many leading zero bits its hash has, to 1/256 of a bit;
each extra bit doubles the work of making one and costs one hash to check. Stock
Reticulum stamps all three and enforces them by default: an announce, path
request or link request without a good enough stamp is dropped, silently, by
every stock node and relay. This node does the same, with two switches in the
Reticulum settings:

- **`s.rnsd.stamps.generate`** — stamp what this node originates. Off, it goes
  unstamped and stock nodes ignore it.
- **`s.rnsd.stamps.enforce`** — drop unstamped and under-stamped announces,
  path requests and link requests arriving here. It also sets the link-request
  cost this node announces: 12.5 while enforcing, 0 otherwise, so peers do not
  grind for a node that would not check.

**An announce stamp is made once per destination and kept.** What it covers
never changes for a destination, so the stamp is stored at
`secrets.rnsd.stamps.<dest>` and reused on every announce for good. Until it
exists the destination does not announce at all — an unstamped announce would
only be thrown away — and the moment it is made the destination announces on
every interface. On an ESP32-S3 a stamp takes about a minute on average (it is
a random search, so some take seconds and a few take several minutes), once,
on the first boot that hosts the destination.

**A path request is stamped fresh each time** — the stamp covers its random
tag — which costs well under a second. A relay passes the original stamp on
unchanged; the transport id it inserts is not covered.

**A link request's stamp is its key.** The initiator keeps choosing ephemeral
keys until one hashes low enough, so nothing on the wire grows. The link sits
in `awaiting_path` while that runs (typically under two seconds at the default
cost) and fails with `last_error = stamp_failed` if no key is found in 15 s — a
destination announcing a cost far above the default.

Inbound, the stamp is checked before the signature, and stripped from app_data
before anything reads it: consumers see the same app_data an unstamped
announce carried. LoRa short path requests (`s.lora.<n>.short_pr`) are exempt
from enforcement, having no room for a stamp. With enforcement off, an
unstamped path request this node passes on goes out marked as relayed-unstamped,
as stock Reticulum marks it, and an enforcing node beyond drops it.

Counters: `rnsd.stats.stamps.made` and `.failed` for what this node made,
`.rejected` for what arrived without a good enough stamp.

## Status-line pills

One pill per interface **class** in the top status line, on the display and in
the browser alike: a letter for the medium and how many peers are on it. `L3` is
three peers on LoRa — the same three `lora n` lists; `T0` is TCP configured and
not connected. A pill appears the moment its class is switched on, at 0 as
readily as at 3, and goes when it is switched off.

The count is each straddle's OWN notion of a peer, because what counts as one is
a property of the medium: a LoRa radio counts the nodes it hears, TCP counts
connections inbound and out. `rnsd` holds no table of media and no palette — it
composes the text, and owns only the keys both renderers read:

| Key | Meaning |
|---|---|
| `rns.pill.<id>.text` | The finished pill, e.g. `L3`. **Empty = no pill** (emptied rather than deleted, because a delete fires no change callback and the display's renderer would never learn it had gone). |
| `rns.pill.<id>.color` | `rrggbb` for the class. |
| `rns.pill.<id>.order` | Left-to-right placement — each straddle passes its own settings `order:`, so the pills read in the same sequence the Interfaces pane lists them. |
| `rns.pill.<id>.title` | The medium in an operator's words — `LoRa`, `AutoInterface (LAN)` — for the surfaces that name a medium instead of abbreviating it to a letter, such as the NetGraph legend. Empty where the class slug already reads as the operator's word, and every reader falls back to that slug. |

An interface straddle calls `rnsdPillSet(id, letter, count, color, order)` /
`rnsdPillClear(id)` and contributes nothing else; the browser component and the
on-device status-bar indicator both live here.

**A pill is about this node; a colour is about the medium.** Both renderers gate
on `text`, so `rnsdPillColor(id, color, order, title)` publishes the colour, the
placement and the name with no pill — every straddle calls it once from `onInit`, whether or
not its medium is ever switched on here. The network graph is the reason: it
draws the whole community's links, including media this node does not run, and a
class whose colour had never been published would fall back to grey and read as
some other medium.

**LoRa's entry is `rnsd`'s own**, published from `RnsdService::onInit`
(`rnsdPillPaletteInit`, `src/rnsd_peers.cpp`) — yellow `ffd400`, order 4, titled
`LoRa`. The radio straddle rides on the board that carries a modem, so a
screen-and-WiFi board has no `iface-lora` in its image at all, and the argument
above is strongest exactly there: that node still draws the community's LoRa
links. Only the medium that may be absent needs this; every straddle that IS in
the image states its own. `iface-lora` keeps the pill, which is about this node
and appears only where a radio is switched on, and its `LORA_PILL_*` carry the
same colour and order.

## The directory

Everything `rnsd` knows about *other* destinations lives in one record pool of packed
fixed-size records, sized from a byte budget at boot and persisted as an image
of the live records (`<state>/rnsd/dir.img`). There is no separate identity
cache: the public key, the aspect hash, and the route to a destination are
fields of the same record, so they are acquired together, evicted together, and
cannot disagree.

The image holds what the node currently knows, not the record pool it knows it in:
records go out in eviction order (most valuable first) and the file is bounded
by `s.rnsd.dir.img_max_kb`, so a 256 KB-`/state` board writes a few KB rather
than its whole record pool. The seen-only depth is never written — its ages are on the
uptime clock, which restarts at boot.

Three depths, each dropped before the one under it when memory runs short:

| depth | means | per record |
|---|---|---|
| seen | "I have seen this announce" | 28 B |
| + directory | "I know who this is" | 188 B |
| + blob | "I can answer a path request for this" | 508 B |

The ordering is the point: losing the ability to serve a path request for a
destination degrades a network service, while losing the ability to say who it
is degrades information — so the former goes first.

**What gets kept follows the service radius.** Every announce updates the
seen record (replay and recency suppression, which is what stops a repeat announce
re-entering the retransmission queue at ~1.5 s of LoRa airtime). Whether
anything deeper is *retained* depends on where it arrived and how far away its
origin is: within the ingress interface's service radius it is kept —
the stored announces of the mesh this node serves — and beyond it only what was resolved on
demand, originated by the direct peer, claimed, or is in active use. Each
interface straddle exposes the radius as its own `community_radius` setting —
default 3 for LoRa, ESP-NOW, the LAN interface and Bluetooth, 0 for TCP.

**Claims** are how an application says a destination matters to it, so that the
records `rnsd` drops under pressure are the ones nobody asked for. lxmf claims
your contacts, nomad claims your bookmarked nodes. A claim is a preference, not
a lifetime: retention is the maximum over all claims on a record, and `rnsd` may
still break any of them. The invariant that keeps that safe is that an unbounded
claim population may not carry a long duration — contacts are bounded by the
address book, mesh neighbours by the mesh, and network-at-large announces carry
no claim at all. See `rnsdClaim` in [`rnsd.h`](esp-idf/include/rnsd.h).

**A route is only true while the way to it exists.** "To reach X, send via Y over
Z" stops being true the moment Z goes away or Y stops answering, and neither
event touches the path table — the entry would sit there for its full TTL while
every packet aimed down it goes nowhere. So an interface going down drops the
routes learned over it, and a peer detaching on a connection-oriented medium
(`auto`, `ble`) drops the routes *to* the destinations it hosted and *through*
it: a detach is a certain, immediate fact arriving on time, and it is strictly
better evidence than any horizon. A connectionless medium such as LoRa has no
detach to hear; an interface there that keeps its own neighbour table can
still withdraw a neighbour it judges gone (`up = 0` on its peer declaration),
and that withdrawal drops the same routes. Otherwise time is the only evidence
there.
A boot is the same argument over a longer gap, which is `s.rnsd.dir.persist_routes`
above. Keys are kept throughout: a destination's key is true wherever it is, and
only the way there has gone.

`rnsd.dir.<hex32>.{pubkey,name_hash,hops,last_heard,claims,route}` reads a
single record on demand (a storage provider, not a mirrored subtree);
`rnsd memory` shows pool occupancy and `rnpath` lists the records carrying a
route.

## Storage variables

`rnsd` has no socket API for configuration — storage is the control surface.
Settings live under `s.rnsd.*` (writable by user/browser); runtime state and
telemetry are published under `rnsd.*` and `rns.ready` for anything to observe.

### Settings (read)

| Key | Default | Meaning |
|---|---|---|
| `s.rnsd.enable` | `1` | Master switch — is this node on the mesh at all. **Read once at boot**: when `0`, rnsd brings up no Transport/ports and never sets `rns.ready`, so interfaces and clients never start. **Changing it requires a reboot.** |
| `s.rnsd.transport_enabled` | `0` | Act as a Reticulum transport node (forward for others). The whole of that decision: it is per node, not per interface, and no interface setting overrides it either way — an interface's mode and service radius shape which routes are kept and advertised, never whether traffic is carried. Live (no reboot). |
| `s.rnsd.announce.table_max` | `100` | Slots in the announce retransmission queue. Read once at Transport start: the queue is one fixed ring, so raising it later clamps rather than growing. |
| `s.rnsd.hashlist_max` | `100`, `1000` with PSRAM, `300` with only 2 MB of it | Packet-hashlist (dedup) capacity cap (`Transport::hashlist_maxsize`). |
| `s.rnsd.path.max` | `500` | Soft cap on resident directory records with a route. The directory's own slot count is the hard bound; this holds the resident set below it, and the derived pool budget is sized so the slots exist for it where PSRAM allows. |
| `s.rnsd.path.request_tags_max` | `256` | Pending path-request tag cap (`Transport::max_pr_tags`). |
| `s.rnsd.path.ttl` | `86400` | Path-entry age-out, seconds (`Transport::destination_timeout`). |
| `s.rnsd.path.ttl_ap` | `21600` | Access-point path lifetime, seconds (`Transport::ap_path_time`). |
| `s.rnsd.path.ttl_roaming` | `3600` | Roaming path lifetime, seconds (`Transport::roaming_path_time`). |
| `s.rnsd.path.escalate_s` | `3` | Cheapest-first discovery: seconds a path request we originate waits on the fast interfaces before it is also asked of the slow ones. Nearly every answer arrives over the cheap link, so the radio is usually never asked at all; the cost of being wrong is that a radio-only destination resolves this many seconds later. A node with no fast interface skips the grace entirely. |
| `s.rnsd.path.cheap_bps` | `50000` | Bits/sec at or above which an interface counts as cheap for the above. Bitrate rather than interface type, so a metered or slow uplink is treated like a radio without naming either. An interface that declares no bitrate counts as cheap — an unknown cost must not delay discovery. |
| `s.rnsd.path.ttl_custody` | `86400` | Lifetime for community members — destinations within their interface's service radius. Mode gets this backwards for a gateway — it hands the *shortest* lifetime (`ttl_ap`) to the access-point radio, whose destinations cost the most to re-acquire and are the ones we answer for. |
| `s.rnsd.dir.budget_kb` | `0` | Directory record pool size in KiB. `0` derives it from free PSRAM at boot: a tenth of it, at least 40 KiB, at most 96 KiB or what `s.rnsd.path.max` routes need if that is more (one budget unit of 1504 B holds four directory records, eight seen records and two announce blobs; derived from PSRAM that holds the routes that way, a unit of 2144 B carries four blobs). Boot-time value: pools do not resize live. |
| `s.rnsd.dir.blob_slot` | `320` | Bytes per retained-announce slot. An announce whose raw form exceeds it is not retained, and a path request for that destination falls through to normal discovery. Changing it discards the stored image (it is a structural property). |
| `s.rnsd.dir.persist_s` | `900` | Seconds between directory image writes, when anything changed. The contents are a cache, so a crash costs at most one interval; the interval is minutes rather than the 60 s storage class because the directory changes on every retained announce. `0` = never persist (every destination is re-learned by path request after a reboot). |
| `s.rnsd.dir.persist_routes` | `0` | Trust the routes in a restored directory image. Off by default: a key is a fact about a destination and is true whenever we next need it, while a route is a statement about the network at one moment, and nothing in a restored image can vouch for the next hop still being there or the interface still being up. Dropping them costs one path request per destination actually used and keeps every key, which is the expensive half. A transport node serving path requests for others is the one case with an appetite for restored routes. |
| `s.rnsd.dir.img_max_kb` | `0` | Ceiling on the image file. `0` = an eighth of the `/state` partition, which is what a small-flash board needs: the image is rewritten through a temp file, so the partition must hold two copies. Above the ceiling the most valuable records are kept and the rest are re-learned by path request. |
| `s.rnsd.jobs_interval_ms` | `250` | Transport `jobs()` cadence, milliseconds (`Transport::job_interval`). Only consulted by `Transport::loop()`, which rnsd does not drive — inert on the rnsd path; the real cadence is `s.rnsd.tick_min_ms`/`tick_max_ms` below. |
| `s.rnsd.cull_interval_s` | `60` | Table-cull cadence, seconds (`Transport::tables_cull_interval`). |
| `s.rnsd.tick_min_ms` | `1000` | Busy floor for the main-loop housekeeping tick, milliseconds — the wake period while packets flow or links are up. Keep at `1000` to preserve the burst load-shed tuning; drop toward `250` only for faster housekeeping under load. |
| `s.rnsd.tick_max_ms` | `60000` | Idle ceiling the tick backs off to (×2 per idle tick) on a silent LoRa-only node. Any inbound packet, any open/pending link, or any send still waiting on its delivery proof snaps the cadence back to `tick_min_ms` — a proof window is the tick's own deadline to meet, and a backed-off tick overshoots it by longer than the window. |
| `s.rnsd.log.trace` | `0` | Add microReticulum's per-call step narration to `log rnsd verbose`. Off, verbose gives one line per event; on, it narrates the steps inside each one — a dozen lines per packet, which on a busy TCP link is the load rather than a description of it. Flips live. |
| `s.rnsd.respond_to_probes` | `1` | Host `rnstransport.probe` and answer probes (PROVE_ALL). |
| `s.rnsd.announce_probe` | `0` | Also announce `rnstransport.probe` on the interfaces' beat. Answering needs no announce — a prober without the key asks for the path and this node answers it — and the management announce is what tells a community a node is there. |
| `s.rnsd.gateway.self` | `0` | Count this node as a gateway (distance 0) though it has no uplink. |
| `s.rnsd.gateway.peer.<identity hex>` | — | The operator's word on one neighbour: `1` counts it as a gateway whatever it declares, `0` ignores its declarations. For a neighbour that runs stock Reticulum and so declares nothing. |
| `s.rnsd.gateway.horizon_s` | `5400` | How long a neighbour's declared distance counts after the announce that carried it — three of LoRa's default half-hour beats. |
| `s.rnsd.prove_incoming` | `1` | Emit delivery proofs for inbound packets we receive. |
| `s.rnsd.ratchets` | `1` | Advertise a rotating ratchet key on every hosted destination's announces, so senders encrypt to it instead of our long-term identity key and past traffic stays unreadable if that key later leaks. Costs 32 bytes per announce. Live — a change reaches destinations already up. Off is interoperable in both directions: senders fall back to the identity key, and we still encrypt to a peer's ratchet when they advertise one. |
| `s.rnsd.stamps.generate` | `1` | Stamp announces, path requests and link requests this node originates ("Stamps", above). Off, stock nodes ignore all three. Live. |
| `s.rnsd.stamps.enforce` | `1` | Drop announces, path requests and link requests arriving without a good enough stamp, and announce a link-request cost of 12.5 (0 when off). Live. |
| `s.rnsd.proof_timeout_s` | `60` | Deadline for an outbound delivery-proof receipt, stamped onto the µR receipt too so Transport keeps it validatable for exactly as long as rnsd waits. Consumers read this knob to set their own backstop above it, so raising it here moves both. |
| `s.rnsd.link.path_timeout_s` | `30` | Path-request / link-request retry budget: how long a link or channel waits for a path, asking again every 30 s. A floor — the budget is never shorter than a round trip across the widest gateway distance, 96 s (`rnsdPathBudgetS`, "Finding the way out"). |
| `s.rnsd.link.request_timeout_s` | `15` | Request/response (page fetch) timeout. |
| `s.rnsd.link.max_inbound_resources_total` | `4` | Concurrent inbound Resource cap across all links. |
| `s.rnsd.its_no_pool` | `0` | Disable the ITS server inbox pool (debug). |
| `s.lxmf.max_resource_size` | `262144`, `49152` with 2 MB of PSRAM (seeded by lxmf) | Size gate for accepting an inbound Resource. |
| `s.net.up_wait_s` | `20` | Boot barrier: how long to wait for the network at startup. |
| `s.rns.boot_min_s` | `10` | Mesh-safety boot window, floor: seconds from boot before the ecosystem may come up and first transmit. Always served — a boot-looping node must not be able to spam the shared medium with re-announces, and nothing cancels this part. |
| `s.rns.boot_max_s` | `300` | Same window, ceiling: how much longer an *unattended* node holds. Cancelled by `sys.human_detected` — the first keystroke on a console, USB host on the console, any touch/button/key on the device's screen, or click in the web UI drops the rest of the hold, since someone at the controls is not a bootloop. A node with a screen therefore serves the full ceiling only while nobody is touching it. |

### Runtime state & telemetry (written)

| Key | Meaning |
|---|---|
| `rns.ready` | Boot barrier — set once the clock, network, and a settle delay have passed; consumers wait on this before using rnsd. |
| `rnsd.up` | Task is alive and the mesh is running. |
| `rnsd.enabled` | `1` running, `0` when `s.rnsd.enable=0` held the node off (distinguishes "disabled by config" from "not up yet"). |
| `rnsd.identity_hash` | Hex hash of rnsd's identity — the node identity, which is also the transport address. |
| `rnsd.gateway.distance` | This node's hops to the nearest gateway: `0`..`7`, or `none`. |
| `rnsd.gateway.uplink` | `1` while this node holds an uplink (a radius-0 point-to-point interface whose far end is named). |
| `rnsd.iface_event_seq` | Monotonic counter bumped on interface up/down. |
| `rnsd.stats.{packets_in,packets_out,bytes_in,bytes_out,ifaces_up}` | Traffic counters. |
| `rnsd.stats.dir.{entries,blobs,guards}` | Directory pool occupancy. |
| `rnsd.stats.dir.{guard_drops,evictions,recall_miss,seq_retries}` | Announces suppressed as replays, records evicted, public keys asked for and not held, and reader/writer races on a record. |
| `rnsd.stats.announce.rate_blocked` | Announce rebroadcasts withheld by the per-destination rate limit: a destination announcing faster than its interface's rate target, past the grace, is stored but not relayed. |
| `rnsd.stats.announce.queue_drops` | Announces dropped because an interface's announce queue was full. |
| `rnsd.stats.stamps.{made,failed,rejected}` | Stamps this node made (announce, path request and link request alike) and failed to make in time, and announces, path requests and link requests dropped for want of a good enough stamp. |
| `rnsd.dir.{slots,bytes}` | Directory pool capacity and record pool size, published once at boot. |
| `rnsd.gw.{rssi,snr,timestamp}` | Gateway/infrastructure signal — the received quality (rssi dBm, snr dB) of the transport node that last relayed a packet to us: the last packet addressed to one of our destinations/links that arrived on a signal-capable interface with more than one hop. `timestamp` is device unix-seconds of that sample (UIs fade the indicator out over ~30 min from it). Kept as the last qualifying sample; not cleared on a direct packet. |
| `rnsd.links.<tag>.{state,direction,aspect,remote_hash,opened_s,last_error,…}` | Per-link state tree, keyed by the caller's `tag` — observable before the link_id exists. |
| `rnsd.links.<tag>.{mtu,mdu,rtt_ms,hops}` | Published when the link becomes active. `mdu` is the most plaintext one Link packet carries — µR's own figure, `floor((mtu − 1 − 19 − 48) / 16) × 16 − 1`, 431 at an MTU of 500 — so a consumer that packs its own packets to size reads it here rather than assuming a constant. |
| `rnsd.links.<tag>.{iface,bitrate}` | The first hop the link's outbound packets take, for inbound and outbound links: `iface` is the interface's short name, `bitrate` its registered nominal bitrate in bits/s (0 = unknown). That is the link's attached interface while it is one of the current outgoing interfaces; otherwise Transport broadcasts the link's packets on every outgoing interface, and the slowest of them is published. Set on activation and kept current by the link tick, so a re-pin or a vanished interface shows within about a second. A consumer streaming at a fixed rate watches these to keep its stream within what the hop carries. |
| `rnsd.links.<tag>.{tx_packets,rx_packets,last_outbound_s,last_inbound_s}` | Consumer packets sent and received on the link, and when the last of each went. Counted as they pass and published on rnsd's link tick (at most once a second, less often while the tick backs off), so a stream of packets costs no storage write per packet. |
| `rnsd.links.<tag>.{heard_s,keepalive_s}` | For inbound and outbound links while active: `heard_s` is when the link last heard its peer, any packet including keepalives (Unix seconds, rnsd's clock), and `keepalive_s` the keepalive interval it runs on, with `rtt_ms` republished beside it (on an inbound link both come from the initiator's RTT packet). Published on change by the link tick. A responder cannot probe a silent initiator, and the link goes stale only after two intervals (up to 720 s on a slow path), so a consumer that must judge a silent peer sooner (the phone, when a new call comes in) watches `heard_s` move. |
| `rnsd.links.<tag>.estab_timeout_s` | Seconds rnsd will spend establishing this link, published at kickoff. Scales with the next hop's interface speed and the hop count (tens of seconds on LoRa), or is the caller's own `link_timeout_ms` when one was supplied. A consumer with its own deadline on the send must outlast this, or it takes the send back from a link still inside its budget. |
| `rnsd.links.<tag>.{tx_proven,proof_timeouts,tx_rtt_ms}` | Delivery-proof accounting for consumer packets sent over the link. Consumers baseline the two counters at send time and watch for an increment; `tx_rtt_ms` is published in the same transaction as a `tx_proven` increment and is µR's own measurement of that packet's round trip, so the consumer reads a measurement rather than timing the 1 Hz poll that noticed. Both stay still on a link whose consumer called `rnsdLinkExpectProofs(tag, false)` (a peer that proves nothing). |
| `rnsd.links.byid.<link_id>` | Reverse index: link_id → tag, for inbound and outbound links. Removed with the link's tree when its slot is freed. |
| `rnsd.chan.<tag>.{state,direction,aspect,remote_hash,link_id,mtu,rtt_ms,tx_msgs,rx_msgs,outstanding,last_error,…}` | Per-channel state tree (`rnsdChannelOpen`), same shape as the link tree. `outstanding` is how many of this consumer's messages are still unproved: a Channel envelope is either proved by the far side or the link is torn down trying, so **zero means everything sent so far has been received** — a delivery receipt for the whole channel, and the reason a consumer protocol over a Channel needs no acknowledgement frame of its own. |
| `rnsd.chan.byid.<link_id>` | Reverse index: channel's hidden link_id → tag. Removed with the channel's tree when its slot is freed. |
| `rnsd.dest.<idx>.{aspect,dest}` | Hosted-destination (our-dest) observability. |
| `rnsd.ifaces.<name>.{up,mode,mtu,bitrate,rx_bytes,rx_packets,tx_bytes,tx_packets}` | Per-interface state and counters. |
| `rnsd.ifaces.<name>.{peers,nodes}` | Direct peers and the nodes they group into, on that interface; both `0` where its service radius is. |
| `rnsd.peers.count` | Direct peers across every interface with a community — the length of the list below. |
| `rnsd.peers.<i>.{iface,node,dest,aspect,name,hops,heard,announces,rssi,snr}` | One direct peer — a destination one hop away (below). |
| `rnsd.nodes.slots` | How far a reader iterates the node table. |
| `rnsd.nodes.<i>.{iface,key,label,transport,heard,peers}` | One node — the thing at the far end (below). |
| `rns.pill.<id>.{text,color,order,title}` | One interface class's status-line pill, plus the colour and operator-facing name of the medium itself; `text` empty = no pill. Written by the interface straddles through `rnsdPillSet` / `rnsdPillColor` — except LoRa's colour, order and title, which `rnsd` states itself so the network graph has them on a board with no radio straddle in its image. |

Together these are this node's own neighbourhood: **nodes** are the things one
hop away and **peers** the destinations hanging off them, in the same shape
whatever medium they arrived over. [netgraph](../netgraph) composes its record
from exactly these two tables, which is why a medium added tomorrow reaches the
community's graph without writing a line of code for it.

A peer's `iface` is the registered interface name (`lora/0`, `tcp_in/…`), `node`
the index of the node that announced it — or `-1` on a shared medium that cannot
say who transmitted a packet, which is a real answer and not a missing one.
`dest` is the 32-hex destination hash, `aspect` the aspect in words where rnsd
knows the name behind the hash and the 20-hex name hash where it does not, `name`
the display name the announce carried (empty when it carried none), `heard`
device unix-seconds of the last announce, and `rssi`/`snr` the reception where
the medium measures one — written **empty** where it does not, because that
absence is the answer and a zero would not be. Peer indices are table order, not
recency: a peer keeps its index until the membership changes, and a reader
wanting newest-first sorts on `heard`.

A node's `label` is its transport address (a Bluetooth MAC, `host:port`, a
link-local address) — what identifies it before any announce does, and on a
graph regardless; `key` is the origin key its packets carry, all-zero where the
interface itself is the node; `transport` says it forwards for others. Nodes are
published under their **table** index and a withdrawn one's subtree is deleted
rather than the rest renumbered, because a peer names its node by that index and
compaction would move the graph's edges every time a Bluetooth peer came or
went.

A medium that knows more publishes it under its own prefix
([iface-lora](../iface-lora) does); this is the floor, not the ceiling.

### Command keys (read, self-clearing)

Single-shot debug triggers — write a value and rnsd consumes it on its own task:
`rnsd.cmd.clink`, `rnsd.cmd.creq`, `rnsd.cmd.link.open`, `rnsd.cmd.request_path`,
`rnsd.debug.log_msg_content`.

### Secrets

`secrets.rnsd.identity` — the 128-hex private key of rnsd's identity: the
**node identity**. It hosts `rnstransport.remote.management` and
`rnstransport.probe` (and any consumer that passes `""` for `identity_key`),
and it is also this node's **transport address** — what it stamps on every
announce it forwards, and what its neighbours name as the next hop in every
route through it. One identity for both is what lets a relay read how far the
node that asked a path request is from a gateway ("Finding the way out",
below). It must survive a reboot: the address is in other nodes' routing
tables, and a node that comes back as somebody else blackholes every path
through it until each neighbour's next announce rebuilds its table — up to a
whole announce interval of traffic going nowhere, with nothing anywhere
reporting a fault. Deleting it re-mints the identity and costs exactly that.

`secrets.rnsd.ratchets.<dest_hex>` — one per hosted destination: the epoch
seconds of its last ratchet rotation, a space, then its retained ratchet
private keys newest first as hex. Written on every rotation and read back
before the destination goes up, because a ratchet that does not survive a
reboot black-holes every message already in flight to it, and a rotation time
that does not survive one turns every reboot into a rotation. Deleting one
costs whatever was encrypted to those ratchets and nothing else — the
destination generates a fresh set on its next announce.

`secrets.rnsd.stamps.<dest_hex>` — one per hosted destination: the 14-byte
announce stamp as hex. Checked against the destination when read, so a stale
one is simply made again. Deleting one costs the minute or so of work to remake
it, during which that destination does not announce.

## CLI

```
rns                               ecosystem status: rnsd.up, rns.ready, services, links
rns start | stop                  bring rnsd + all ifaces/clients up in order, or all down

rnsd                              identity, transport, pending/active links
rnsd identity                     identity hash + public key
rnsd persist [if-transport]       persist transport state (currently a no-op)
rnsd reload                       reload or create the identity
rnsd mem[ory]                     heap usage breakdown
rnsd link <dest_hash> [aspect]    one-shot outbound Link probe
rnsd link teardown                drop the probe link
rnsd links                        pending/active Link table sizes
rnsd clink <dest_hash> [aspect]   open a consumer-API link (debug)
rnsd clink send <text> | close
rnsd clink listen <aspect> | off  host a destination, accept inbound links
rnsd creq <dest_hash> <path> [aspect]  request/response smoke test (page fetch)

rnstatus [filter] [-t] [-j]       interfaces & traffic — node header + per-iface block
rnstatus -g                       gateway distance and the neighbour declarations behind it
rnstatus -R <identity hash>       ask that node instead (answer goes to the log)
rnpath [dest] [-n N|-a] [-s] [-j] routing path table (dest prefix-matches the hash)
rnpath -r                         name and aspect instead of the hash, where known
rnpath -R <identity hash>         ask that node instead (answer goes to the log)
rnpath -d <dest>                   DROP a path (destructive; requires the hash)
```

A hash argument (`-R`, `-d`, `rnpath`'s dest, `rnprobe`, `rnsd link`/`creq`/`clink`)
may be typed in space-separated groups and in full (64 hex, whose leading 32 are
the hash): hex words are joined up to 32, and on to 64 only if hex words alone
make exactly 64, so a following aspect or label is left alone.

`-R` takes a transport identity hash exactly as upstream's `rnstatus`/`rnpath`
do, so the muscle memory transfers; the verb queues the visit and returns, and
the answer lands in the log rather than in the session that asked. `-r` puts a
destination in words — the display name and aspect the neighbourhood table
learned from its announce, and, where a resolver is registered
(`rnsdSetNameResolver`, which [netgraph](../netgraph) fills when it is in the
build), the *device's* own name, which no announce on a node's own addresses
carries.

`rnprobe [aspect] <dest_hash> [-s size] [-n count] [-t timeout_s] [-w wait_s]`
is the Reticulum reachability probe (the `rnstatus`/`rnping` analogue): it dials
`rnstransport.probe` on the target by default and reports round-trip status. The
probe itself is `rnsdProbe()` (rnsd.h), so anything else that already knows a
node can take a round trip to it in the same words — [iface-lora](../iface-lora)'s
`lora probe <num>` does, against a neighbour it lists.

**A probe opens an outbound-only connection, and that is not a failure.** The
hash it names is the target's, but the connection it opens is one of *ours*: no
identity key means rnsd's own identity, and the aspect must be the target's,
because the outbound destination is built on it. So probing a peer's
`rnstransport.probe` asks to host ours — which a node answering probes already
does (`s.rnsd.respond_to_probes`). Transport allows one IN registration per
destination hash and rnsd will not ask for a second: it notices the hash is
hosted here and gives the consumer the connection outbound-only, which is all a
probe ever needed — sending recalls the *target's* identity and builds an OUT
destination of its own.

**The hash names an identity, not the destination the probe goes to.** The
packet is addressed to the probe aspect derived for the identity that announced
the hash given, so the hash must be one announced under the target's
*transport* identity — a `rnstransport.remote.management` or
`rnstransport.probe` address, as `ble_if n`/`lora n` list them. An
`lxmf.delivery` address belongs to the node's LXMF account identity, a
different key pair, and deriving `rnstransport.probe` from it yields a
destination nobody hosts: the far end logs `DATA arrived for dest … — no local
destination` and no proof ever comes. The verb's `sent to`/`proof from` lines
echo the hash typed, not the derived one, so the mismatch does not show in its
own output.

Run any of these on-device through `spangap cli "<command>"`.

## Browser

The shared RNS UI lives in this straddle: the Reticulum Settings panel, the
interface-class pills, the Nodes window, the Announces window, and the RNS Pinia
state. Interface-specific UI lives in each interface straddle's own `browser/`,
and the NetGraph dock app in [netgraph](../netgraph).

## Dependencies

- [spangap-core](../spangap-core) — base runtime (ITS, storage, log, CLI, fs, cron).
- No networking or radio dependency at compile time.

## What it does NOT own

- WiFi / TCP / UDP / LoRa / ESP-NOW — those are interface straddles.
- LXMF messaging — [lxmf](../lxmf). NomadNet pages — [nomad](../nomad).
- Identity policy — `rnsd` does not auto-create an app identity at boot; that's
  the app's call.

## Read next

- [INTERNALS.md](INTERNALS.md) — every µR fork patch and rnsd addition, the task
  model, link/resource lifecycle, and maintainer pitfalls.
- [esp-idf/components/microreticulum/README.md](esp-idf/components/microreticulum/README.md)
  — the pinned upstream commit (and why) + licensing.
