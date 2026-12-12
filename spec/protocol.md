# JollyDV wire protocol v0

Status: **v0, following ADR-001 (accepted 6 Nov 2026), with the amendments since: the first sign-in, codec, tile, transport and input rules, the hardening (§3 steps 1–2, §3.1, §4's profile and `bye`), file transfers, the final session ends (§3 step 5, `bye ended`), ADR-001 A2's Windows clauses (§3 steps 1, 4 and 5), the WebTransport mapping (§1, §1.1, §3, §3.1, §4's `hello`, §4.2 and §6; ADR-001 A4), audio (§1, §1.1, §2, §4, §5; ADR-001 A5) and `console_state` for a Windows host (§2, §3 step 4, §4, and one sentence of §5).** No compatibility promises before v0.1.0. Sources:
RFC 6455 (WebSocket), RFC 8949 (CBOR), RFC 8610 (CDDL), RFC 6716 (Opus), RFC 9000 to 9002 (QUIC), RFC 9114 (HTTP/3), the IETF
WebTransport over HTTP/3 draft, W3C WebCodecs and WebTransport. Nothing here comes from or
aims at any proprietary remote-desktop product. Sizes are in bytes, and KiB is 1024 bytes.

## 1. Framing

Every message starts with an 8-byte header. All multi-byte integers, in the header and in fixed bodies, are little
endian:

| Offset | Size | Field | Notes |
|---|---|---|---|
| 0 | 1 | `channel` | §1.1 |
| 1 | 2 | `message_type` | §2. Each type belongs to one channel and one direction |
| 3 | 1 | `flags` | bit 0: the body is CBOR. It must match the type's body format in §2, or the result is `bad_message`. All other bits are reserved: send 0, ignore on receipt. A bit that would change a body's meaning is used only after negotiation |
| 4 | 4 | `length` | the number of body bytes |

**On WebSocket**, one binary message carries exactly one framed message.
- A text frame closes the connection.
- `length` must equal the WebSocket payload size minus 8, or the result is `bad_message`.
- Before `auth_ok`, jdvd reads at most **78 bytes** of WebSocket data from a client (one frame header of up to 14
  bytes and a 64-byte payload) and refuses any message over **64 bytes**; a client that sends more is left unread
  until the 5 s `auth` deadline closes it. After `auth_ok`, jdvd's WebSocket library caps a message and a frame at
  the largest client-to-server body limit plus 8. TLS and the HTTP parser below it buffer only up to their own fixed
  limits, so an unauthenticated client can't make jdvd hold more than those plus 78 bytes.

**After `auth_ok`:**
- a message whose `message_type` is unknown *within a known channel* is skipped, not fatal;
- a known type on the wrong channel or in the wrong direction is `bad_message`;
- a message on an unknown, reserved or un-negotiated channel is `bad_message`.

**On WebTransport** (ADR-001 A4; a Linux host with `jdvd --webtransport on`, off by default; a Windows host is
WebSocket only in v0.2.0):
- **Session.** A WebTransport session is an HTTP/3 extended CONNECT to `https://<host>:<port>/wt` over QUIC, on the
  UDP port with the TCP listener's number: jdvd opens one UDP socket per listen address (`--listen`), on that
  address and its port, so WebTransport is reachable exactly where the TCP listener is and nowhere else. jdvd
  accepts a session only when the path is exactly `/wt` with no query (else 404) and `Origin` is present and equals
  `https://<authority>` (else 403), the WebSocket upgrade's rule. One QUIC connection carries one session; jdvd
  serves the first and no other. ALPN is `h3`, TLS 1.3 only, no early data.
- **Streams.** At most five WebTransport streams exist per session:
  - **the live stream**, the first bidirectional stream the client opens, carries channels 0 to 3 in both
    directions and channel 7 from the server, in the order a WebSocket would carry them;
  - **bulk streams:** channel 4 and channel 5 each travel on one unidirectional stream per direction, opened by the
    sender when it first has a message for that channel. A stream's first message binds it to that message's
    channel.

  It is `bad_message` when a client opens a second bidirectional stream, a second stream for a bound channel or a
  unidirectional stream whose first message is not on channel 4 or 5, when a message's channel differs from its
  stream's, or when a client closes or resets the live stream or a bound bulk stream while the session is open. A
  message on any other channel (any but 0 to 5 and 7), the extension channels 16 to 255 included, is
  `bad_message` on WebTransport: v0.2.0
  negotiates no extension, and one that needs a channel defines its stream first. The client opens no bulk stream,
  and reads none, before it has a `layout`. Datagrams are not used: neither side sends one, and jdvd never reads
  one.
- **Framing.** On a stream, messages follow one another with no gap: the 8-byte header, then `length` body bytes.
  The header rules and the per-channel, per-direction body limits of §1.1 apply as on WebSocket; a `length` over the
  channel's limit is refused when the header is read, before any body byte is buffered. Before `auth_ok` jdvd reads
  at most **64 bytes** from the live stream and nothing from any other stream, and refuses a first header whose
  `length` is over 56; a valid `auth` is 40 bytes.
- **Reading.** jdvd stops reading every stream of a client while that client's outbound control queue is full
  (§1.1). A registry failure (a local-channel type, or a known type on the wrong channel or in the wrong direction)
  leaves the connection open for the one `error` `bad_message` reply before the close, as on WebSocket.
- **Closing.** `bye` and `error` are sent on the live stream. A QUIC close discards stream data not yet sent, so
  jdvd closes in three steps, all inside **2 s**: it writes what the control queue holds (when the reason asks for a
  drain), finishes its half of the live stream and waits until the client has acknowledged every byte of it, and
  only then closes the QUIC connection, with the number the WebSocket close would carry (1000, 1002, 1008, 1009) as
  the application close code and an empty reason. At 2 s it closes whatever is still unacknowledged. The page takes
  the end of the live stream as the close and acts on the `bye` or `error` it read; it does not depend on the code.

There's no fragmentation, and WebTransport uses streams only (ADR-001 A4). A datagram mapping, if one is ever added,
defines its own sub-header.

### 1.1 Channels, priorities and per-direction body limits

| ID | Channel | Scheduler priority | Max body, client → server | Max body, server → client |
|---|---|---|---|---|
| 0 | `control` | high | 4096 | 32768 |
| 1 | `video` | highest | 0 (no client messages) | 8 MiB |
| 2 | `tiles` | high | 0 (no client messages) | 1 MiB |
| 3 | `input` | high | 64 | 0 |
| 4 | `clipboard` | bulk | 32768 + 256 | 32768 + 256 |
| 5 | `file` | bulk | 32768 + 256 | 32768 + 256 |
| 6 | `metadata` | **reserved** (issue #80), unspecified | — | — |
| 7 | `audio` | high, after control | 0 (no client messages) | 1293 |
| 8–15 | reserved for core use | — | — | — |
| 16–255 | negotiated extensions | declared in `welcome` | declared, at most 1 MiB | declared, at most 1 MiB |

**Queues and pacing:**
- jdvd keeps one queue per channel per client, and sends in the order video ≥ control > audio > tiles > bulk. A
  bulk chunk goes only when nothing of higher priority is pending. In full, the send order is: a layout; after
  each video message, one waiting control message and then every queued audio message; video; the cursor;
  control; audio; tiles; bulk.
- Video holds **at most one unsent frame per monitor, and 8 MiB per client in total**, a clarification of
  ADR-001 §2's one unsent frame per client per channel for more than one monitor (`spec/local-channel.md` §2). Every other queue is **bounded in bytes**:
  64 KiB for control, 1 MiB for each bulk channel. When a client's outbound control queue is full, jdvd stops
  reading from that client. If it stays full for 10 s, jdvd closes the connection.
- Audio holds **at most 10 unsent `audio` messages per client**. An eleventh drops the oldest; nothing
  else is ever dropped for audio. Audio is not held behind the `layout` barrier. Channel 7 carries no client body, on either
  transport: `audio` from a client is a wrong-direction error, any length over 0 is over the limit, and an unknown
  type of length 0 is skipped as on channels 1 and 2. 1293 is the 18-byte header of §5 plus RFC 6716's largest
  packet, 1275 bytes.
- The socket uses `TCP_NOTSENT_LOWAT` on Linux, and the client paces uploads on `WebSocket.bufferedAmount`.
- On TCP this is prioritisation, not isolation (ADR-001 §3).
- **On WebTransport** the queues, the order, the bulk chunk size and the 10 s rule are the same, and one writer per
  connection writes each message whole to its stream; audio's queue and order are the same, written to the live
  stream. In addition:
  - the live stream's send priority is above the bulk streams', so QUIC retransmits and schedules live bytes first;
  - jdvd keeps the connection's QUIC send window (the bytes written and not yet acknowledged) at the path's
    congestion window plus **16 KiB**, set before each write and at least every **100 ms** while a write waits. A
    write that would pass it waits, so a frame leaves its slot only when the path can take it, and the slots' full
    and drained events reach the agent as they do over TCP;
  - the client paces uploads on the bytes it has written whose write has not completed, against the same 1 MiB, in
    place of `WebSocket.bufferedAmount`.

**Rate caps, per connection.** Going over a cap is `bad_message`, and closes the connection:
- 200 control messages a second, **not counting acks**. `frame_ack` and `tile_ack` are bounded by what was actually
  sent instead: at most one `frame_ack` per `frame_seq` sent and one `tile_ack` per tile sent. An ack for something
  never sent, or a second one, is ignored, and more than 100 of those in a second is `bad_message`;
- 2000 input events a second;
- 50 clipboard messages a second, each direction;
- 100 file messages a second other than `file_chunk` and `file_accept`s that advance the offset by at least
  262144 bytes or to all the bytes sent, and more than 100 ignored file messages (naming no live offer or
  transfer, or not advancing) in a second is `bad_message` (§4.4);
- 100 skipped (unknown-type) messages a second.

**Bounded state:** everything jdvd keeps because of a client's or an agent's messages has a fixed bound: queues
(above, the audio queue of 10 among them), one audio on/off bit per connection, ack tracking (the last 256
frames and tiles sent), one live clipboard offer and one transfer in flight per
direction (§4.3), at most 64 live server file offers and one file transfer in flight per direction (§4.4), a
session's file quota of at most 10000 entries (`--file-quota-transfers`, default 1000; §4.4),
the sign-in limiter's keys (§3 step 1, Bounds), and the local channel's limits (`spec/local-channel.md` §2).
For a WebTransport peer the same holds: the QUIC windows and stream counts below; five streams;
per inbound stream, one header and one body within its channel's limit (64 bytes before `auth_ok`); and the QUIC
handshake count's map, bounded like the other per-source maps. No map is keyed by anything a peer chooses.

**QUIC and HTTP/3 limits** (set explicitly, the libraries' defaults are not relied on):

| Limit | Value |
|---|---|
| Early data (0-RTT) | none accepted |
| Connection attempts waiting for jdvd's decision | 64, each buffering at most 64 KiB, 1 MiB in all |
| Retry token lifetime | 15 s |
| Connection migration | off |
| Idle timeout; keep-alive | 15 s; none |
| Client bidirectional streams | 2 (the CONNECT stream and the live stream) |
| Client unidirectional streams, before `auth_ok` | 4 (HTTP/3 control, the two QPACK streams, one spare) |
| Client unidirectional streams, after `auth_ok` | 6 (two bulk streams more) |
| Connection receive window, before `auth_ok` | 16 KiB |
| Connection receive window, after `auth_ok` | 1 MiB |
| Stream receive window | 256 KiB |
| Datagram receive buffer | 4 KiB, never read |
| Send window | the congestion window plus 16 KiB ("Queues and pacing") |
| Congestion control | CUBIC |

`wtransport` itself caps an HTTP/3 frame it parses at 4096 bytes, advertises no QPACK dynamic table and no blocked
streams, and advertises one WebTransport session per connection; those stand. If a supported browser cannot connect
within these stream counts, the counts change by an amendment to this table, not in code alone.

**Who enforces what:**
- **The transport** (`jdv-transport`, inside jdvd) enforces the header rules, the length and body limits per
  channel and direction, the pre-auth 64-byte limit and the text-frame close.
- **jdvd** enforces everything semantic: the type registry and directions, the CBOR profile and schemas, the rate
  caps, authorisation and the validation in §5.
- **The socket layering** in jdvd: a `socket2` listener with BBR and `TCP_NOTSENT_LOWAT` set per accepted socket,
  then rustls, then the HTTP router (`/sign-in`, `/source`, static files; responses as §3.1), then the WebSocket
  upgrade.
- **On WebTransport** the transport also enforces the stream rules of §1 and the pre-auth 64 bytes; the socket
  layering is a UDP socket, then QUIC and TLS 1.3 (`quinn`, `rustls`), then HTTP/3 and the session (`wtransport`),
  with the QUIC and HTTP/3 limits above.

## 2. Type registry (channel / direction)

| Type | Name | Channel | Direction |
|---|---|---|---|
| 0x0001 | `auth` | 0 | C→S |
| 0x0002 | `auth_ok` | 0 | S→C |
| 0x0003 | `hello` | 0 | C→S |
| 0x0004 | `welcome` | 0 | S→C |
| 0x0005 | `session_select` | 0 | C→S |
| 0x0006 | `layout` | 0 | S→C |
| 0x0007 | `resize` | 0 | C→S |
| 0x0008 | `clock_sync` | 0 | both |
| 0x0009 | `stats` | 0 | both |
| 0x000B | `cursor` | 0 | S→C |
| 0x000C | `console_state` | 0 | S→C |
| 0x000E | `error` | 0 | both |
| 0x000F | `bye` | 0 | both |
| 0x0100 | `video_frame` | 1 | S→C |
| 0x0101 | `keyframe_request` | 0 | C→S |
| 0x0102 | `frame_ack` | 0 | C→S |
| 0x0200 | `tile` | 2 | S→C |
| 0x0201 | `tile_ack` | 0 | C→S |
| 0x0300 | `key` | 3 | C→S |
| 0x0301 | `pointer_move` | 3 | C→S |
| 0x0302 | `pointer_button` | 3 | C→S |
| 0x0303 | `wheel` | 3 | C→S |
| 0x0304 | `touch` | 3 | C→S |
| 0x0400 | `clipboard_offer` | 4 | both |
| 0x0401 | `clipboard_request` | 4 | both |
| 0x0402 | `clipboard_data` | 4 | both |
| 0x0500 | `file_offer` | 5 | both |
| 0x0501 | `file_accept` | 5 | both |
| 0x0502 | `file_chunk` | 5 | both |
| 0x0503 | `file_done` | 5 | both |
| 0x0504 | `file_cancel` | 5 | both |
| 0x0600 | `audio` | 7 | S→C |
| 0x0601 | `audio_request` | 0 | C→S |
| 0x7000–0x70FF | reserved: desktop and element metadata (issue #80) | 6 | — |
| 0x7F00–0x7FFF | local channel only (`spec/local-channel.md`); `bad_message` from a client | 0 | — |
| 0x8000–0xFFFF | experimental, for negotiated extensions only | 16–255 | declared |

## 3. Connection sequence

1. **Sign-in, over HTTPS POST to `/sign-in`:**
   - The request is `application/json`: `{"user": tstr, "password": tstr}`, each at most 1 KiB of UTF-8. Request
     headers are capped at 8 KiB and the body at 4 KiB, because the JSON is parsed before authentication.
   - `Origin` must be present and equal `https://<Host>`. CORS is off, and every response carries
     `Cache-Control: no-store`.
   - jdvd checks the credentials with PAM (`pam_authenticate`, then `pam_acct_mgmt`) or `LogonUserW`. PAM's own
     failure delay is switched off (a no-op `PAM_FAIL_DELAY` handler, and `nodelay` on `pam_unix`), because jdvd
     serialises PAM calls and a 2 s sleep inside that lock would let one source block every sign-in. Instead every
     outcome, success or failure, is padded to a fixed 300 ms outside the lock. Every
     failure gets the same status, body and timing: an unknown user, a wrong password, or an expired or locked
     account. It's 401 `{"error": "auth_failed"}`.
   - **Who may sign in, on a Linux host** (ADR-001 A6). Before PAM, jdvd looks the name up. The account must be a
     member, primary or supplementary, of an allowed group: `jdv-users` unless the operator names groups
     (`--allow-group`, repeatable); `--allow-all-accounts` lifts the rule and is refused together with `--allow-group`.
     An account other than root whose uid is below the host's first ordinary uid is refused whatever its groups and
     flags. Root is governed by `--allow-root` alone: refused without it, allowed with it whatever its groups. A refused
     account, and a name whose lookup fails, takes the unknown-name path: PAM is asked under a reserved name, never the
     real one, and the answer has a wrong password's status, body and timing. A Windows host refuses `--allow-group` and
     `--allow-all-accounts`.
   - **Rate limits, from the first build.** A source is an IPv4 address or an IPv6 /64.
     - **Per user**, after 5 failures in a minute (a name is lowercased first, so `Alice` and `alice` share one
       window): that user's attempts are served one at a time, round-robin
       across sources, each delayed 2 s, with at most one waiting attempt per source. A further attempt from a
       source whose slot is taken gets 429, which affects only that source, so this rule can't lock a user out (the
       failure budgets below can: a Windows host's, and a Linux host's for attempts from outside the trusted
       sources).
       jdvd also counts each per-user key's failures since its last successful sign-in, each when its attempt ends
       as a failure: attempts still in flight don't count, and an abandoned one never does. From the 10th, every
       attempt for that key goes through this rule, whatever its minute holds, and is also held from its own
       arrival for a delay taken from the count when it is queued: 4 s at 10, 8 s at 11, 16 s at 12, and 30 s, the
       cap, from 13 on. It is released at the later of its arrival plus that delay and the previous release plus
       2 s. A success sets the count to 0. This rule is never a lockout: no attempt is refused for its count, and a
       real user's attempt behind 63 waiting sources waits at most 30 s + 63 × 2 s. That bound holds for untrusted
       sources only: a trusted source may have more than one attempt waiting (see Trusted sources below).
     - **Per source**, 30 attempts a minute: over that, 429 with `Retry-After`.
     - **Globally**, 300 failures a minute: over that, every attempt is delayed 2 s, never refused.
     - **Bounds.** Each per-source map holds at most 1024 IPv4 addresses and 256 IPv4 /24s, and 1024 IPv6 /64s and
       256 /48s. At most 64 addresses of one /24, and 64 /64s of one /48, have keys of their own. A source counts
       under its most specific key already held, else the most specific with room; past that it isn't counted by the
       per-source rules, though it still meets the connection caps and the per-user
       and global rules. Sources under one /24 or /48 key share its counts. The per-user map holds at most 1024
       names and 256 buckets, a name's bucket chosen by a hash keyed per process: a name counts under its own key
       or its bucket, whichever is already held, else its own key while the map has room, else its bucket. Names in
       one bucket share its window, its failure count and its 2 s queue, so their failures are still counted and only
       ever delayed. No key is evicted: a key leaves only when its minute has run out, and a per-user key with a
       failure count only once that count is 0 or its last failure is 15 minutes old, so no source or name resets
       its limit.
     - TLS handshakes: 240 a minute per source, then a closed handshake (a page load opens several).
       WebSocket upgrades: 60 a minute per source, then 429. QUIC handshakes: 60 a minute per source,
       counted once the address is validated, then a refused handshake; it is a count of its
       own, beside the TLS and WebSocket counts, with the same source keys, although a QUIC handshake is TLS 1.3 too. jdvd logs the connections it closes over the
       handshake rate or the connection caps at most once a minute, as one warning on `jdv::net` (#1276).
     - **Unauthenticated connections:** the cap of 64 in total and 8 per source (step 2), or, when any trusted source
       is configured, 256 in total, 64 trusted connections per source and 8 untrusted ones, counts every
       unauthenticated TLS connection,
       including those for `/sign-in`, and every unauthenticated QUIC connection from
       its admission: one pool, one eviction rule. The first request's headers and body (or the
       `auth` message) must finish within 5 s of accept, and each later request's within 5 s of its first byte; an
       idle keep-alive connection closes after 5 s; a response that makes no progress for 10 s after its first byte
       closes. A queued `/sign-in` attempt is bounded by the per-user queue itself. A source may hold at most one delayed attempt across all users; a
       further one gets 429. When the cap is full, a connection from a source holding fewer connections than the
       largest holder closes that holder's oldest one, so locking everyone out needs 64 sources (more with a trusted
       source configured, and untrusted sources alone can't shut out a trusted one). For this rule,
       IPv6 sources count per /48. Only untrusted connections are ever closed this way: a source's trusted and
       untrusted connections are counted apart, an untrusted arrival applies the rule among untrusted holders and
       is refused when none qualifies, and a trusted arrival under its own cap closes the oldest connection of the
       largest untrusted holder whatever the counts. Nothing queues without a bound. When a source holds half its
       cap or more (4 of its 8 untrusted connections, or 32 of its 64 trusted ones), each plain HTTP response to it
       carries `Connection: close` and its connection closes after that response; a WebSocket upgrade's 101 doesn't.
     - **Trusted sources** (ADR-001 A6): the operator may name IPv4 and IPv6 ranges (`--trusted-source`). An address
       in one is trusted; an IPv4-mapped IPv6 address matches an IPv4 range. An attempt from a trusted address is
       exempt from the per-source attempts window, from the rule of one delayed attempt per source, and from the
       global rule's delay; the per-user rule applies to it unchanged. Its connections are exempt from the
       per-source TLS-handshake, WebSocket-upgrade and QUIC-handshake rates, and leave those keys uncounted. On a
       Windows host the failure budget below applies to it as to any other source.
     - **On a Windows host, a per-account failure budget** (ADR-001 A2), from the first attempt and before the
       per-user rule. Before each `LogonUserW` call jdvd checks the failures it has itself caused for that account;
       when the budget is spent the attempt gets 429 with `Retry-After`, and Windows isn't called. The budget is
       keyed on the case-folded user part of the name alone, whatever form it was typed in (`user`, `HOST\user`,
       `X\user`, `user@X`), so no spelling of a name gets a budget of its own and the answer is the same for an
       account that exists and one that doesn't. A check that passes holds a
       reservation until the call fails or succeeds, so attempts in flight count, and a reservation dropped
       unsettled (a cancelled request) counts as a failure. `Retry-After` is the whole seconds, rounded up, until
       that name's count clears; when reservations alone fill the budget and no failure is counted yet, it is 1. It is the host's lockout threshold less one, over the host's observation window, both read
       from the host; with no threshold there is no budget and the limits above stand alone; where the policy can't
       be read, and for an account that isn't local, it is 2 failures in 15 minutes.
       How Windows counts its window is unconfirmed, so the budget takes the
       reading that refuses sooner, a count that clears only after a whole window with no JollyDV failure for that name,
       not a sliding window in which each failure ages out on its own; and the budget guarantees only that JollyDV's
       failures alone never reach the threshold. Windows also counts failures over RDP or file sharing, which jdvd
       can't see, so when those already sit in the window a JollyDV failure can be the one that locks the account. Here
       the per-user rule's promise yields: an unauthenticated client can deny one named account JollyDV sign-in for a
       window at a time. Gated on PA-26, PA-27 and NEW-4 (ADR-001 A2): if PA-27 shows that failed checks don't count
       towards lockout, there is no budget and this step is unchanged on Windows; if NEW-4 fails, the budget is the
       fixed 2 in 15 minutes, which the operator can configure.
     - **On a Linux host, a failure budget** (ADR-001 A6), for attempts from addresses outside the trusted sources,
       checked before the per-user rule. A name is put in one of 4,096 buckets by a hash of the lowercased name as
       typed, keyed per process, the same way for a name that exists and one that doesn't. A bucket allows 10
       failures, and its count clears only after 60 minutes with no failure in it. While a bucket has no room, an
       untrusted attempt whose name falls in it gets 429 with `Retry-After`, the whole seconds until the bucket
       clears, rounded up, or 1 when reservations alone fill the bucket and no failure is counted yet, and PAM isn't
       called; a refused attempt isn't a failure. A check that passes holds a
       reservation until PAM answers, so attempts in flight count, and a reservation dropped unsettled counts as a
       failure. A trusted attempt is never refused by the budget and its failures don't count; a success clears
       nothing. The refusal is the same for every name, and jdvd logs it at most once a bucket a window, with a
       count and no name. `jdv sign-in reset <name>` clears that name's bucket. Here the per-user rule's promise yields,
       as on Windows: from outside the trusted sources an unauthenticated client can deny a named account sign-in an
       hour at a time. From inside them the promise stands.
   - Success returns `{"token": <base64url of 32 random bytes>, "expires_in_ms": <relative ms>}` in the response body,
     never in a URL or a cookie.
   - A user holds at most **16 live tokens**. Issuing another first removes that user's token that has no open
     connection and the oldest idle start (a token with an open connection is never removed; step 2's cap of 8
     connections per user leaves at least 8 without). `/sign-in` never fails because of this.
   - jdvd stores only a SHA-256 hash of the token and compares it in constant time.
   - **Expiry:** the token slides while a connection that authenticated with it is open, and for 30 minutes after the
     last one closes, up to an absolute maximum of 12 h from sign-in. At the maximum, the connection gets `bye`
     `expired`, and the user signs in again.
2. **WebSocket upgrade or WebTransport session:** `Origin` is checked. Then **exactly one message is accepted before authentication**:
   channel 0, type `auth`, flags 0, length exactly 32, with a **fixed binary body**: the 32 raw token bytes. That
   way no CBOR decoder is reachable before authentication.
   - Anything else, or no `auth` within **5 s**, closes the connection. A bad token gets `error` `auth_failed`, then
     a close.
   - A valid token whose user already holds **8** authenticated connections, or while **256** are held in total,
     gets `bye` `busy` instead of `auth_ok`, then a close; the token stays valid, and the client reconnects with
     its usual backoff. A connection counts from `auth_ok` until it closes.
   - jdvd caps unauthenticated connections as step 1 says (64 in total and 8 per source, more with trusted
     sources), with the eviction rule of step 1.
   - Server → `auth_ok`.
   - **A WebTransport session** (§1) is admitted, then follows this step unchanged:
     `Origin`, one `auth`, the 5 s, the caps. Admission, in order: an attempt whose address QUIC has not validated
     gets a stateless Retry, and jdvd keeps and counts nothing for it; a validated attempt is counted against the
     QUIC handshake rate (step 1) and refused over it, with no handshake; it then takes a slot in the
     unauthenticated pool (step 1); and the QUIC handshake, the CONNECT and the `auth` must all finish within 5 s of
     that, or the connection is closed. The slot is released at `auth_ok` or at the close.
3. **Negotiation:** client → `hello`; server → `welcome`, with the negotiated codec set and the accepted
   extensions. An extension's messages flow only if it's accepted.
   - **Codec rule:** `hello.codecs` lists the codecs the browser's probe could really decode, in preference
     order. jdvd picks the first one the **host** can encode. That's a capability fixed when jdvd starts:
     - VP9 is available on a Linux host (libvpx), and not on a Windows host in this release, whose preview is
       H.264 only. VP8 stays in the schema but isn't offered until jdv-codec adds it;
     - H.264 is available only if Cisco's OpenH264 library is present with its pinned SHA-256. Root jdvd checks
       the file and never loads it.

     The choice becomes `welcome.default_codec` and every `layout.monitors[].codec`. With no common codec the result
     is `error unsupported`, then a close. If the agent's `ready` (`spec/local-channel.md` §1) can't encode the
     chosen codec, the client also gets `error unsupported`.
   - **Version rule:** jdvd checks the version before the codecs. It compares `hello.protocol_version` with its own,
     which is 2. On a difference it answers
     `error` `unsupported` with `detail` `protocol_version`, then closes, as with no common codec. On that `detail`
     the page reloads once, which fetches the matching page from the same jdvd, and shows the error on a second
     refusal, so it can't loop. The agent's version is checked as before (`ready`, `spec/local-channel.md` §1).
4. **Session:** client → `session_select`. Without a `session_id` key it means the user's own virtual session,
   which jdvd creates if it doesn't exist yet.
   - jdvd checks that the session's **owner identity equals the token's user**: on a Linux host from v0.2.0 its
     account's name and uid, the uid PAM's entry had at `/sign-in`. It also checks that the
     requested `role` is at most the token record's role. Otherwise it sends `error` `forbidden`. A session of a
     uid other than the token's keeps running; the operator can end it with `jdv session close`. A `viewer`
     request in v0.1 gets `error` `unsupported`.
   - Server → `layout`, carrying the codec for each monitor.
   - A newer owner connection for the same user and session supersedes this one, which receives `bye`
     `superseded`.
   - **On a Windows host** (ADR-001 A2) `session_select` without a `session_id` key
     means the host's one session of kind `console`, which is attached and never created; a key that isn't that
     session's id gets the unknown-session answer. That session has no owner identity: attach has no
     binding to whoever is signed in at the console. So the owner check above reads there: the token's account
     passed the sign-in check's group test at `/sign-in` and passes the attach re-check below. A newer connection of
     any such user, not only the same one, supersedes the attached connection, which receives `bye` `superseded`.
   - **Attach:** on every attach (new, reconnecting or superseding), jdvd sends the agent `start` with a new epoch
     and the codec (`spec/local-channel.md` §3). It discards the agent's media until `started`, and the client
     discards video until a keyframe arrives. A new tab, or a switch from one browser to another, never ends the
     session.
   - **On a Windows host, every attach re-checks the token's account** (ADR-001 A2), without the password: the
     account, by the SID recorded at `/sign-in`, still exists, is enabled and is still a member of the sign-in check's
     group. If it isn't, jdvd revokes the token, as for `bye sign_out`, and the connection gets `error` `auth_failed`,
     then a close, so the client removes its stored token. v0.2.0 re-checks local accounts only; for a domain account
     the re-check is skipped, and the guide says so. Step 1's 12 h maximum is unchanged. Gated on NEW-4 (ADR-001 A2):
     if the lookups don't work from the service, there is no re-check, and the guide documents the gap and that
     restarting the service revokes every token.
   - **On a Linux host, every attach re-checks the account's group** (ADR-001 A6): the token's account must still pass
     step 1's test of who may sign in (the allowed group and the first ordinary uid, with root under `--allow-root`
     alone), looked up again, and a failed lookup is a refusal. A refusal gets `error` `forbidden`, as a select of
     another uid's session does (step 4), and is logged. A session launch re-reads the account and applies the same
     test. A running session of a user since removed from the group keeps running; the operator ends it with
     `jdv session close`.
   - **On a Windows host, `console_state`** tells the attached client what
     the console is doing (§4, "Console state"). jdvd sends one after `layout` at each attach (new, reconnecting or
     superseding, and at an agent restart's new epoch), as soon as the agent has sent its first `input_desktop` of
     that epoch (`spec/local-channel.md` §1.2), and then one on every change of `desktop`, `capture`, `reason` or
     `locked`. An unchanged state is not sent again. jdvd reads the console session's lock flag for `locked`
     at each attach before the first message, after each of ADR-001 A2's wake-ups (a
     session-change control, and every 3 s) and at each change of `desktop`, so a lock reaches the client within one
     of those. `capture` and `reason` are that agent's latest `capture_state`, which
     jdvd keeps across the agent's epochs and forgets only with the agent: the agent never repeats an unchanged
     state, so neither side resets at `start`, and a reset on jdvd's side alone would hide a wait that is still
     true. Until an agent has sent one, `capture` reads `ok`. So a new client may first read a `waiting` from the
     epoch before; it is the agent's last known state, and the new epoch's first captured frame corrects it. After
     each attention sequence the client's Ctrl+Alt+Del started, jdvd sends one more with `sas` set to the outcome,
     even when nothing else changed; no other message carries `sas`. It travels in the control queue, in order
     with the other control messages; its rate is bounded by the agent's (30 `input_desktop` and 10 `capture_state`
     a second), by one sequence in 2 s, and by the flag's reads, one per desktop change and per wake-up. A session
     that isn't the Windows console gets none, so a Linux host
     never sends it, and a client that doesn't know the type skips it (§1).
   - **On a Linux host, every select re-reads the token's account** (v0.2.0), before the session
     is looked up: if the token's name no longer has a passwd entry, or its entry has another name or uid than at
     `/sign-in` (an account deleted and created again), jdvd revokes the token, as for `bye sign_out`, and the
     connection gets `error` `auth_failed`, then a close, so the client removes its stored token. A lookup that
     fails otherwise gets `error` `internal`, and the token stays valid.
5. **Session lifetime:** a session outlives its connections, so signing out never loses unsaved work. A session
   ends on any of these:
   - `jdv session close`;
   - on Linux, the desktop ending: the user logs out of XFCE, or logind terminates the session
     (`spec/local-channel.md` §1.1, reasons `desktop` and `signal`);
   - no connection attached for the operator's `idle_timeout`, which is off by default;
   - an agent failure: a local-channel violation, the agent exiting (on a Windows host, see below), or on Linux Xorg
     exiting (`spec/local-channel.md` §1–§2).

   `bye sign_out` from the client revokes its token and detaches, and the session keeps running. Revoking a token,
   here or at a final end, also closes every other connection that authenticated with it: each gets `bye expired`.
   While nothing is attached, the agent is paused. A dropped connection is resumed by repeating
   steps 2–4 with the same token.

   **The first two ends are final:** the attached connection gets `bye ended`, jdvd revokes its token as
   for `bye sign_out`, and the client removes its stored token and doesn't reconnect, so it never lands on a new,
   empty desktop. An idle end has no connection to tell. An agent failure gets `error internal`, then `bye shutdown`,
   and the client reconnects (a new session), as before; so does jdvd stopping (`bye shutdown`).

   **On a Windows host** (ADR-001 A2 §9, decision 5), an agent exit is not by itself one of these ends. The agent
   runs only while a client is attached, or a lock is owed (lock on leave: `spec/local-channel.md` §1.2): jdvd starts it at attach, in the session that holds the
   console at that moment, and stops it after the leave, so while nothing is attached and no lock is owed there is no
   agent rather than a paused one. If it exits while a client is attached, jdvd starts it again in the current
   console session and re-attaches the client with a new epoch (step 4's attach). A console move doesn't count as a
   failure; other exits back off, and after the bound the client gets the agent-failure reply above; a
   local-channel violation ends that agent and counts as such a failed start (`spec/local-channel.md` §1.2). Gated on PA-32,
   PA-34, PA-40 and NEW-7 (ADR-001 A2): if NEW-7 fails, the agent is started at boot and kept running; if PA-40
   fails, it is restarted at sign-in. How `frame_seq` and `tile_seq` (§5) carry across a restarted agent (the bases in
   `start`), and how `spec/local-channel.md` §1's exit rule reads on Windows, are in that file's §1.2 (see
   ADR-001 A2 decision 6). The client sees a restart as an attach: video is discarded until a keyframe,
   and `frame_seq` goes on increasing. On Linux nothing changes.

### 3.1 HTTP responses
- **Every response** that jdvd's HTTP service returns carries:
  - `Content-Security-Policy: default-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'`;
  - `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`;
  - `Cross-Origin-Opener-Policy: same-origin`, `Cross-Origin-Resource-Policy: same-origin`;
  - `Permissions-Policy: camera=(), microphone=(), geolocation=(), payment=(), usb=()`;
  - `Cache-Control: no-store`.

  That covers routes, errors, the router's own refusals (413, 429, 431) and the 101. A response hyper writes
  itself on a parse error, and a timer's close (no response), are outside it.
- **The app page** (`/` and `/index.html`) gets, instead of that CSP:
  `default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self'; base-uri 'none';
  form-action 'none'; frame-ancestors 'none'`. Every other page, `/no_sign_in.html` included, gets the default.
- **HSTS:** `Strict-Transport-Security: max-age=86400` (no `includeSubDomains`, no `preload`), only when the
  operator supplied the certificate (`--tls-cert`/`--tls-key`); never with the self-signed fallback.
- **WebSocket:** the 101 never carries `Sec-WebSocket-Extensions`, so no extension (`permessage-deflate`) is
  negotiated.
- **`GET /transports`** (also `HEAD`; anything else 405 with `Allow: GET, HEAD`) answers 200
  `application/json`, with the headers above, under the HTTP timers and caps of §3 step 1:
  `{"webtransport": null}` when the WebTransport listener is off, else
  `{"webtransport": {"cert_sha256": [<tstr>]}}`, where each entry is the base64url (43 characters, no padding) of a
  certificate's SHA-256 for `serverCertificateHashes`. The list is empty with the operator's certificate. Otherwise
  it holds one entry, or two around a replacement, the served certificate's first: each names a self-signed ECDSA
  P-256 certificate valid 13 days, kept in memory, replaced when 7 days old and at every start. The next one's hash
  is named from a day before the replacement, and the old one's until 300 s after it.
- **No response carries `Alt-Svc`.**
- **Static files** come from a bundle read once at startup from `--web-dir`, into memory: regular files only, no
  symlink followed, at most 4 directories deep, 256 files and 16 MiB; only `.html .js .css .svg .png .ico .json
  .txt`, each with a fixed `Content-Type`. The directory tree and every file must be owned by root and not writable
  by group or others, or jdvd doesn't start. A request path matches a loaded name exactly (`/` is `/index.html`,
  the query is ignored, nothing is percent-decoded or normalised), else 404. `GET` and `HEAD` only, else 405 with
  `Allow: GET, HEAD`. No request touches the filesystem.

## 4. CBOR profile and schemas

**Decoding profile.** It applies to every CBOR body, and anything that breaks it is `bad_message`:
- definite lengths only, and no tags;
- simple values only as the one-byte false, true, null and undefined (`f4`–`f7`); undefined counts as null when map
  keys are compared, as both decoders read it as null;
- duplicate map keys are rejected;
- nesting at most 4 deep, at most 256 items per array or map, and text strings of at most 4096 bytes;
- byte strings within the channel's body limit.

jdvd **re-encodes validated messages** before forwarding anything to the agent. It never forwards a client's raw
bytes, so jdvd and the agent can't read one message differently.

**Schemas** (CDDL, RFC 8610). Each body is the rule named in the type→rule table below. Maps are open: unknown keys
are allowed and ignored, for forward compatibility. Optional known keys use a cut (`^`, RFC 8610 §3.5.4), so a known
key with the wrong type fails validation rather than falling through to the wildcard.

```cddl
; type -> rule: auth-ok 0x0002, hello 0x0003, welcome 0x0004, session-select 0x0005, layout 0x0006,
; resize 0x0007, clock-sync 0x0008, stats 0x0009, cursor 0x000B, console-state 0x000C, error 0x000E, bye 0x000F,
; keyframe-request 0x0101, tile-ack 0x0201, clipboard-* 0x040x, file-* 0x050x, audio-request 0x0601. (auth and
; frame_ack are the two binary control bodies, ADR-001 §4; the media and input bodies are binary, §5.)
auth-ok          = { "user": tstr, "role": role, "expires_in_ms": uint, * tstr => any }
                                                          ; expires_in_ms: relative, as /sign-in
role             = "owner" / "viewer"                     ; only "owner" is granted in v0.1
codec            = "h264" / "vp9" / "vp8"
audio-codec      = "opus"
hello            = { "protocol_version": uint, "codecs": [* tstr], "max_resolution": [uint, uint],
                     "transport": [* tstr], "extensions": { * tstr => uint }, ? "audio" ^ => [* tstr], * tstr => any }
                                                          ; codecs: names other than h264, vp9 and vp8 are
                                                          ; skipped, so a newer client's extra codec doesn't
                                                          ; refuse its hello; with none left the answer is
                                                          ; error unsupported
                                                          ; audio: what the browser can decode and play;
                                                          ; names other than opus are skipped, so a newer
                                                          ; client's extra codec doesn't refuse its hello
                                                          ; transport: ["websocket"] or ["webtransport"], the
                                                          ; connection's own; jdvd does not act on it
welcome          = { "protocol_version": uint, "codecs": [* codec], "default_codec": codec,
                     "extensions": { * tstr => ext-decl }, ? "audio" ^ => audio-codec,
                     ? "clipboard" ^ => bool, * tstr => any }
                                                          ; audio: present only if the client offered it, the host
                                                          ; has audio on and this connection's transport carries
                                                          ; channel 7
                                                          ; clipboard: false: the host's clipboard is off; a client
                                                          ; reads absent as on
ext-decl         = { "version": uint, ? "channel" ^ => 16..255, ? "types" ^ => [uint, uint], ? "priority" ^ => "high" / "bulk",
                     ? "max_body" ^ => uint, * tstr => any }
session-select   = { ? "session_id" ^ => tstr, "role": role, ? "kind" ^ => session-kind, * tstr => any }
session-kind     = "virtual" / "console"
monitor          = { "id": uint, "w": uint, "h": uint, "scale": float, "x": int, "y": int, "codec": codec,
                     * tstr => any }
layout           = { "session_id": tstr, "kind": session-kind, "monitors": [* monitor], * tstr => any }
resize           = { "monitor_id": uint, "w": uint, "h": uint, * tstr => any }
clock-sync       = { "seq": uint, "t1_us": uint, ? "t2_us" ^ => uint, ? "t3_us" ^ => uint, * tstr => any }
stats            = { ? "rtt_us" ^ => uint, ? "offset_us" ^ => int, ? "fps" ^ => float, ? "bitrate_bps" ^ => uint,
                     ? "codec" ^ => codec, ? "encode_us_p50" ^ => uint, ? "drops" ^ => uint,
                     ? "audio" ^ => "off" / "on" / "none" / "shed", ? "audio_drops" ^ => uint, * tstr => any }
                                                          ; S->C once a second; C->S keys are unspecified in v0.1
cursor           = { "w": 1..64, "h": 1..64, "hot_x": uint, "hot_y": uint, "rgba": bstr, * tstr => any }
                                                          ; rgba is exactly w*h*4 bytes, straight alpha
tile-ack         = { "tile_seq": uint, "decoded_us": uint, * tstr => any }   ; at most one per tile_seq sent
keyframe-request = { "monitor_id": uint, * tstr => any }
error            = { "code": error-code, ? "detail" ^ => tstr, * tstr => any }
error-code       = "auth_failed" / "not_authenticated" / "forbidden" / "too_large" / "bad_message" /
                   "unsupported" / "internal"
bye              = { "reason": "superseded" / "sign_out" / "idle" / "expired" / "shutdown" / "busy" / "ended" /
                                tstr,
                     * tstr => any }
; Transfers: ids are chosen by the sender, odd from the client and even from the server, so offers never collide.
; Data is sequential: each offset equals the bytes received so far, and offset + data length <= size <= policy max.
clipboard-offer   = { "id": uint, "mime": [* tstr], "size": uint, * tstr => any }
clipboard-request = { "id": uint, "mime": tstr, * tstr => any }
clipboard-data    = { "id": uint, "offset": uint, "last": bool, "data": bstr .size (0..32768),
                      ? "paste" ^ => bool, * tstr => any }  ; paste: client -> server, last chunk only (§4.3)
file-offer       = { "id": uint, "name": file-name, "size": uint, * tstr => any }
file-name        = tstr .size (1..255)                    ; basename only: see §4.1
file-accept      = { "id": uint, ? "offset" ^ => uint, * tstr => any }   ; bytes the receiver has stored; absent = 0
file-chunk       = { "id": uint, "offset": uint, "data": bstr .size (0..32768), * tstr => any }
file-done        = { "id": uint, "sha256": bstr .size 32, ? "name" ^ => file-name, * tstr => any }
                                                          ; name: only in the agent's receipt for an upload
file-cancel      = { "id": uint, "reason": tstr .size (1..64), ? "retry_after_s" ^ => 1..3600, * tstr => any }
                                                          ; retry_after_s: only in a `quota` cancel that jdvd sends
                                                          ; to the client
audio-request    = { "on": bool, * tstr => any }                       ; 0x0601
console-state    = { "desktop": "default" / "secure" / "screensaver" / "other",   ; 0x000C, a Windows host only
                     "capture": "ok" / "waiting", ? "reason" ^ => capture-reason, ? "sas" ^ => sas-result,
                     ? "locked" ^ => bool, * tstr => any }  ; reason: with "waiting", and only then; locked: sent only as true
capture-reason   = "other_desktop" / "access_denied" / "unsupported" / "session_disconnected" / "limit"
sas-result       = "confirmed" / "sent" / "no_effect" / "unavailable" / "policy"
```
jdvd drops `name` from any `file_done` other than the agent's receipt for an upload when it re-encodes it.

**Console state (a Windows host only).** When it is sent is §3 step 4.
- `desktop` is the kind of the desktop that takes input, from the agent's `input_desktop`
  (`spec/local-channel.md` §1.2): `default` is `Default`; `secure` is `Winlogon`, where Windows shows the sign-in
  screen and the Ctrl+Alt+Del screen and, by Microsoft's documentation, a UAC prompt; `screensaver` is the
  screen-saver desktop; `other` is any desktop JollyDV doesn't follow: no picture comes from it and no input goes to it.
- **`desktop` is not a lock state.** On the machines probed (Server 2025) a locked console's input desktop was
  `Default` once the lock had settled, and `Winlogon` only in passing while Windows switched
  (`spec/local-channel.md` §1.2). "Locked" means the session's lock flag. So a locked console
  reads `default`, and a lock may pass as `secure` and then `default` again, or not show at all. `locked` (below)
  says whether the console is locked. A client shows or infers neither "locked" nor "unlocked" from `desktop`.
- `locked` is the console session's lock flag as jdvd last read it: present,
  and `true`, while that read was locked; absent while it read unlocked or unknown, or failed. jdvd never writes
  `false`, and a client reads `false` as absent. With nobody signed in the flag reads locked too (the logon screen,
  where `desktop` is `secure`), so `locked` is not "a user's session is locked", and a client doesn't name it so.
  The page uses it only to hold back a paste. An older client ignores it, as any unknown key.
- `capture` and `reason` are the agent's capture state (`capture_state`, `spec/local-channel.md` §1.2). `reason`
  is present with `waiting`, and only then.
- `sas` is the outcome of one attention sequence: `confirmed` (started on `Default`, and the
  input desktop became `Winlogon` inside the sequence's wait, a draft of 2 s), `sent` (started on a secure desktop,
  where there is no switch to see), `no_effect` (sent, and the input desktop didn't change in that wait),
  `unavailable` (this Windows installation has no software attention sequence, or jdvd isn't running as a service)
  and `policy` (the machine's policy disallows it, or its value couldn't be read or written).
- **Decoding.** Unknown keys are ignored, as in every map here. A known key with a value outside its list (for
  `locked`, anything but a bool), `waiting` without a `reason`, or a `reason` with `ok`, fails the schema. Only jdvd sends this message, so a
  client that meets such a body drops that one message, counts it and keeps the connection: a newer server's
  value must not end an older page's session.
- No `protocol_version` change: the page, jdvd and the agent are one build, and an older page skips the type.

**Audio.**
- `stats.audio`: `off` (not asked for), `on` (asked for, and the session has a source), `none` (asked for, and
  the session has no audio source, or its agent's `ready` lists no audio codec), `shed` (asked for, and the agent
  is holding audio back). `audio_drops` counts the audio packets jdvd dropped for this
  connection (queue overflow and rate).
- Audio is off at every attach. The client turns it on and off with `audio_request`.
- No `protocol_version` change: the page, jdvd and the agent are one build (as §4.3's `paste`). A client that sends no
  `hello.audio` gets no `welcome.audio` and no audio. An `audio_request` when `welcome` carried no `audio` is
  ignored and counts towards the 100 skipped messages a second.

### 4.1 File and clipboard safety
- **File names:** basenames only, with no `/`, `\`, `..`, NUL or control characters, and Windows reserved names (CON,
  NUL, COM1 and so on) rejected. jdvd validates the name, and the agent validates it again.
- **Who does the I/O:** file I/O always runs **as the session user**: the unprivileged agent on Linux, or the agent
  impersonating the user's token on Windows. It never runs as root or SYSTEM in a user-writable directory, and it
  never follows a symlink.
- **Size caps:** policy maxima are 1 GiB per file and 16 MiB per clipboard transfer by default. Over a cap, or out
  of sequence, gets `error` for clipboard, and `file_cancel` naming the transfer for files (§4.4), and drops the
  transfer.

### 4.2 Clock
- **Who initiates:** the **server** initiates `clock_sync` with `seq` and `t1_us`. The client echoes `seq` and `t1_us`,
  and adds `t2_us` (receipt) and `t3_us` (send).
- **Timestamps:** each is taken when the message is written to or read from the socket, not when it's queued.
- **Ack timing:** `frame_ack.decoded_us` is in the client's clock, and the server maps it using the offset estimate.
- **Cadence and liveness:** the server sends `clock_sync` once a second, starting at `auth_ok`, so creating a session
  can't trip the client's dead-link timer.
  - jdvd closes a connection that hasn't answered for 10 s. On WebTransport the QUIC idle timeout is 15 s, so this
    rule fires first.
  - The client treats 3 s with no message from the server as a dead link. It reconnects with backoff from 0.5 s,
    doubling, with jitter, capped at 5 s.
  - The server sends `stats` (§4) once a second as well; the client's overlay only renders them.

### 4.3 Clipboard transfers
- **Ids:** the sender picks them, odd from the client and even from the server. A new offer replaces the sender's
  previous one in that direction.
- **Two orders:**
  - `clipboard_offer`, then the receiver's `clipboard_request` for one of the offered MIME types, then `clipboard_data`
    from offset 0;
  - or `clipboard_offer` immediately followed by unsolicited `clipboard_data` from offset 0. This is the paste path,
    where the client already holds the data.
- **One in flight:** at most one transfer per direction. A `clipboard_request` or `clipboard_data` must name the live
  offer of the other side (for a request) or of its own side (for data); anything else is dropped. A `clipboard_offer`
  with the wrong parity is `bad_message` from a client, and fatal from the agent.
- **Ending:** the transfer ends with `last: true` or with the next offer. The size caps and sequential offsets of
  §4.1 apply throughout.
- **Switch:** with `jdvd --clipboard off`, jdvd drops a client's clipboard messages after these checks and sends it none.
- **Text only:** v0.1 transfers `text/plain;charset=utf-8` only. Other MIME types in an offer are ignored.
- **Paste (ADR-004 Amendment 1):** on the paste path the client sets `"paste": true` on the `clipboard_data` with
  `last: true`, and sends no paste keystroke of its own. It asks the session to press paste once it holds that
  text: the agent presses Ctrl+V after it owns CLIPBOARD with it, and never for older text
  (`spec/local-channel.md` §3.1). Absent means false.
  - jdvd forwards `paste` only from a client, and only on a chunk with `last: true` that passes the checks above.
    It drops the key from any other chunk, and from every agent chunk, when it re-encodes. A `paste` that is not a
    bool fails the schema, so it is `bad_message`.
  - The server never sends `paste`, and a client ignores it.
  - No `protocol_version` change: the page, jdvd and the agent are one build. A page loaded before an upgrade sends no
    `paste` and its own Ctrl+V on the input channel, which the agent injects at once, as before.

### 4.4 File transfers
- **Ids:** a `file_offer`'s id is chosen by its sender, odd from the client and even from the server; every
  other file message names a live offer's id. A `file_offer` with the wrong parity is `bad_message` from a
  client, and fatal from the agent.
- **Offers:** a client offer is one upload. Server offers list the files a client may download; each stays live
  until its sender withdraws it with `file_cancel`, or the connection ends. At most 64 per connection.
- **One transfer in flight per direction.** An offer or accept that would start a second gets `file_cancel`
  `busy`.
- **Order:** `file_offer`; the receiver's `file_accept` with no `offset` or `offset` 0; `file_chunk`s from offset
  0, each offset equal to the bytes sent so far and each carrying exactly 32768 bytes except the last, which
  carries 1–32768 and ends at `size`; the sender's `file_done` once
  `size` bytes are sent; then the receiver's `file_done` with the same id and the SHA-256 it computed, the
  receipt. For an upload, the receipt's `name` is the name the file was stored under.
- **Window:** the receiver sends `file_accept` with `offset` = the bytes it has stored, at least every 256 KiB.
  The sender never sends data more than 768 KiB beyond the last such offset. An offset that goes backwards, or
  beyond the bytes sent, is out of sequence; one that doesn't advance is ignored. An advancing `file_accept` that moves the offset by
  less than 262144 bytes without reaching the bytes sent counts toward the rate cap of §1.1.
- **Cancel:** either side may send `file_cancel` at any time, and an offer's sender uses it to withdraw the offer.
  A client sends no `file_cancel` for an upload after its own `file_done`.
  Reasons: `cancelled`, `bad_name`, `too_large`, `exists`, `no_space` (the disk is full), `space_floor` (the upload
  would leave the host under its free-space floor, 1 GiB; sent by the agent, for uploads only), `busy`, `sequence`,
  `bad_hash`, `timeout`, `gone`, `io`, `denied`, `unavailable`, `quota` (the session's quota, below; never sent in
  v0.1.0); any other reads as `cancelled`. A client that doesn't know `space_floor` reads it as `cancelled`, as any
  unknown reason; jdvd's relay passes it like the other listed reasons and its `jdv::file` line has
  `outcome=space_floor`. A client's `file_cancel` for a
  server offer it hasn't accepted is ignored. Any `file_cancel` of a download, whether the server's, the client's
  or jdvd's own, ends the transfer and withdraws its offer on all three sides; the agent offers the file again,
  under a new id, at its next rescan (within 2 s) if it is still there. After a download's receipt its offer
  stays live and may be accepted again.
- **Stall and detach:** jdvd cancels (`timeout`) a transfer with no message for 60 s. A connection's transfers
  and offers end with it; there is no resume in v0.1.
- **Quota, per session (v0.2.0):** jdvd counts each client offer, except one it refuses `denied` or `quota`, and
  each download start, for an hour from when each is counted: at most `--file-quota-transfers` of them (default
  1000) and at most `--file-quota-gib` GiB of their `size`s (default 16) (an offer
  refused for another reason counts 0 bytes). The count is the session's, kept across its
  connections. Over either limit, a client offer gets `file_cancel` `quota`, and an accept that would start a
  download is cancelled `quota` to both sides, withdrawing its offer as any download's cancel does
  (above). jdvd's `quota` cancel to the client carries `retry_after_s`, the whole seconds until
  the refused transfer would fit if nothing more were counted. jdvd writes it on no other cancel and forwards no
  peer's (re-encoding drops it). A client reads it only with `reason` `quota`, and ignores a value outside
  1..3600.

## 5. Fixed binary bodies (little endian)

**Codec IDs:** 1 = h264, 2 = vp9, 3 = vp8. **`frame_seq`** is unique per connection, across all monitors.
**Audio codec IDs:** 1 = opus: one Opus packet (RFC 6716) holding one 20 ms frame at 48 kHz, 2 channels, in
WebCodecs `EncodedAudioChunk` form for the codec string `opus` with no `description`.

| Type | Body |
|---|---|
| `video_frame` | `frame_seq` u64, `capture_us` u64 (server monotonic), `monitor_id` u16, `codec` u8, `keyframe` u8, `region_count` u16, regions (x, y, w, h: u16 each), then the codec payload in WebCodecs `EncodedVideoChunk` format |
| `frame_ack` | CBOR-free fixed body: `frame_seq` u64, `decoded_us` u64. jdvd ignores an ack for a `frame_seq` beyond the last one it sent |
| `tile` | `tile_seq` u64 (strictly increasing per session), `frame_seq` u64 (the video frame the tile refines), `monitor_id` u16, `x` u16, `y` u16, `w` u16, `h` u16, `encoding` u8 (1 = zstd over raw BGRA, row-major, `w*h*4` bytes when decompressed, at most 1 MiB), then the payload. At most 1 MiB in total. A client refuses a tile that decompresses to anything but `w*h*4` bytes |
| `audio` | `audio_seq` u64 (strictly increasing per session; a gap means packets were dropped), `capture_us` u64 (server monotonic, the clock of `video_frame.capture_us`, for the packet's first sample), `codec` u8 (1 = opus), `flags` u8 (bit 0 `first`: the first packet after capture started or resumed, so the timeline restarts; other bits are sent 0 and ignored), then the payload, 1 to 1275 bytes |
| `key` | `monitor_id` u16, `pressed` u8 (1 down, 0 up), `mods` u8 (bit 0 Shift, 1 Control, 2 Alt, 3 Meta, 4 AltGraph, 5 CapsLock; others 0), `code_len` u8 (≤ 32), then `code` (UTF-8 W3C `KeyboardEvent.code`) |
| `pointer_move` | `monitor_id` u16, `x` i32, `y` i32 (physical pixels; may be negative at monitor edges) |
| `pointer_button` | `monitor_id` u16, `button` u8 (0 primary, 1 middle, 2 secondary, 3–7 extra), `pressed` u8, `x` i32, `y` i32 |
| `wheel` | `monitor_id` u16, `dx` i32, `dy` i32, `mode` u8 (the W3C `WheelEvent.deltaMode`: 0 pixel, 1 line, 2 page). The deltas are in that mode's units, times 120, so fractions survive |
| `touch` | `monitor_id` u16, `id` u16, `phase` u8 (0 start, 1 move, 2 end, 3 cancel), `x` i32, `y` i32 |

jdvd validates every input event (`monitor_id` exists, coordinates are in range, codes are allowed) before it
forwards it to the agent. The allowed `code` values are the table in `jdv_proto::input`. On a Windows host a
`Delete` key-down that arrives while a Control key and an Alt key are held is not forwarded, and neither is that
`Delete`'s key-up: it starts the attention sequence instead (`console_state`'s `sas`, §4). Every
other key, that Control and Alt included, is forwarded as before.

**Tiles over video:**
- The client keeps lossless tiles as an overlay above the video plane.
- A `video_frame` whose regions intersect an overlay tile clears that tile. A keyframe clears every overlay tile on
  its monitor.
- A `tile` whose `frame_seq` is older than the newest decoded frame touching its rectangle is dropped.

## 6. Still open (specified as the crates need them)
- **Golden test vectors**, in `jdv-proto` (`.cbor` files, each with a `.json` sidecar holding base64 and the
  expected decode), consumed by both the Rust and the TypeScript tests.
- **Metadata (issue #80):** messages on channel 6 will reference the `frame_seq` or `capture_us` of the frame they
  describe.
- **Done since v0:** the local channel (`spec/local-channel.md`), the `tile` layout (§5), the `stats` keys (§4),
  clipboard transfers (§4.3), file transfers (§4.4), the WebTransport mapping (§1, ADR-001 A4;
  datagrams: not planned) and audio (channel 7, ADR-001 A5).
