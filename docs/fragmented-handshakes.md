# Fragmented handshakes

A handshake message carries the sender's certificate, and a certificate with many groups, names
or networks can outgrow one packet. Until now such a message went out as one oversized UDP
datagram and relied on IP fragmentation, which too many paths drop: firewalls that discard
fragments, NATs that cannot map them, and IPv6 paths where only the sender may fragment. The
handshake then failed with nothing in the logs but a timeout.

A fragmented handshake sends the message as Reed-Solomon coded symbols instead, each in a packet
small enough for the IPv6 minimum MTU even when relayed. The handshake itself does not change:
the receiver reassembles the message and hands the handshake `Machine` exactly the packet it
would have received unfragmented. The transport was built for post-quantum handshakes, whose
messages are always several packets long, and works the same for classical ones.

## When a message is fragmented

`handshakes.fragment` says when a node sends its own handshake messages as fragments:

- `auto` (the default): a message too big for one packet (over 1200 bytes) goes as fragments,
  and so does a response to a msg1 that came as fragments, since its sender can reassemble them.
  Every other message goes as one packet, as before, so today's certificates see no change.
- `always`: every handshake message goes as fragments.
- `never`: every message goes as one packet however big, and fragments from others are dropped
  unread: the node has no fragment support, as before this change. A node whose certificate is on
  a curve with a handshake message bigger than any packet nebula reads refuses to start with
  `never`, and refuses a reload that sets it.

Under `auto` and `always` a node reassembles fragments from others. `handshakes.repair_delay` is
how long repair fragments trail the data fragments; unset, it is a tenth of
`handshakes.try_interval` (10ms by default). Both settings reload. With message metrics on
(`stats.message_metrics`), fragment packets and cookie replies are counted in
`messages.{tx,rx}.handshake_ixpsk0_fragmented` (and `handshake_xxpsk0_fragmented`), apart from
the single-packet `handshake_ixpsk0`, and hybrid handshakes in `handshake_ixhybrid_fragmented` and
`handshake_ixhybrid` likewise.

`handshakes.fragment` governs hybrid handshakes as it does classical ones. Their first two messages
are several kilobytes, so under `auto` they always travel as fragments, and under `never` each
goes as one packet that size.

A peer running an older nebula, or set to `never`, can not reassemble fragments. A message too
big for one packet goes to it as fragments anyway: the oversized datagram it could have read
depended on IP fragmentation, which is what fails, so nothing that worked reliably is lost. Such a
handshake times out as it may have before; `never` on both sides keeps the old behaviour where it
was working.

## Wire format

Each handshake pattern has a fragmented subtype of its own, its value with 0x80 added:
`header.HandshakeIXPSK0Fragmented` (0x80, shown as `ix_psk0_fragmented`) for classical IX,
`header.HandshakeXXPSK0Fragmented` (0x81) reserved alongside XX, and
`header.HandshakeIXHybridFragmented` (0x83, `ix_hybrid_fragmented`) for hybrid IX. Every packet of
a fragmented message is:

```
Nebula header (16)   Version | Type=Handshake | Subtype (fragmented) | Reserved=0 | RemoteIndex | Counter
Fragment header (8)  FragID u32 | MsgLen u16 | Index u8 | Flags u8
Cookie (16)          only when Flags has 0x01
Symbol               SymbolSize bytes
```

- `Counter` is the handshake message number (1, 2). `RemoteIndex` is 0 for msg1, as for an
  unfragmented msg1.
- `FragID` is the sender's local index (random, non-zero).
- `MsgLen` is the length of the whole message. Being a u16, it bounds every message a node
  reassembles to 65535 bytes; there is no other size limit.
- `SymbolSize` is the sender's choice and is not sent. A receiver takes it from the first
  fragment of a message and derives `K = ceil(MsgLen / SymbolSize)`. It accepts a size only if
  `K` is at most 64, which bounds the work of decoding an unauthenticated msg1, and the layout is
  balanced, `SymbolSize = ceil(MsgLen / K)`, so the sender's one choice is `K`. Every fragment
  of a message carries a symbol of the same size; one that does not ends the reassembly,
  as a different `MsgLen` does. This sender balances its symbols, `K = ceil(MsgLen / 1160)` and
  `SymbolSize = ceil(MsgLen / K)`, and reserves room for a cookie, so a packet is at most
  16 + 8 + 16 + 1160 = 1200 bytes with or without one, and 1232 relayed (a 16 byte header and a
  16 byte tag), the IPv6 minimum MTU budget also used by DNS Flag Day 2020.
- `Index < K` is a data symbol (a slice of the message, the last one zero padded);
  `Index >= K` is a repair symbol.
- `Flags` bit 0x01 means a cookie follows the fragment header. Other bits are sent as zero and ignored when received.

A cookie reply is a bare 32 byte packet:

```
Nebula header (16)   Version | Type=Handshake | Subtype (fragmented) | Reserved=0 | RemoteIndex=FragID | Counter=0
Cookie (16)
```

It names the initiator by its index, as its FragID does, so the initiator finds its handshake the
same way it finds msg2.

## Forward error correction

Messages are protected with a systematic Reed-Solomon code over GF(2^8), implemented in
`handshake/fec`:

- The repair rows form a Cauchy matrix, `coefficient(row, col) = 1 / (row XOR col)` with
  `row >= K > col`, so every square submatrix is invertible and **any K distinct symbols
  reconstruct the message**. Naive identity-over-Vandermonde constructions are not MDS (the PAR1
  flaw and the 1997 Plank tutorial erratum).
- A repair row depends only on its index, so repair symbols are generated on demand and their
  indexes never need to be agreed in advance. Up to 256 symbols exist per message.
- Known-answer vectors in `fec_test.go` pin the encoding and were cross-checked against an
  independent implementation; changing them is a wire format change.

**The sender chooses m**, the number of repair symbols per attempt, `m = max(2, ceil(K/3))`. The
receiver only needs any K symbols, so this is policy and can change without a protocol change.

**Retries send fresh symbols.** Attempt 0 sends indexes `0 .. K+m-1`; each retry sends the next
`K+m` unused indexes. The receiver merges all distinct symbols across attempts, so no received
fragment is wasted. Indexes are a deterministic function of the message, so retransmits stay
idempotent: the responder caches msg2 itself and regenerates any symbol.

**Repair symbols trail the data.** Data symbols go out back to back; repair symbols follow after
`repair_delay`, so a queue tail drop at the end of the data run does not also take the repair.

## Receiver rules

Implemented in `handshake/fragment` (`Sender`, `Assembly`, and the capped `Table`).

- Fragments are stored individually as they arrive and charged against a memory cap. Nothing is
  allocated from a claimed size alone (FragmentSmack, game-engine "fragment bombs").
- `MsgLen` must be identical for every fragment of a `FragID`; a mismatch drops the whole entry.
- The decoder keeps at most K distinct symbols, so an entry never exceeds about MsgLen bytes
  however many repair symbols arrive.
- When K symbols are present the message is decoded and handed to the handshake `Machine` as a
  synthetic `[header | message]`, with the fragmented flag cleared. The Machine never sees
  fragments.
- Once a msg1 is handled, its fragments are never reassembled again. The tunnel it made keeps
  the msg1 and is found by the FragID, the initiator's index; a fragment whose symbol matches
  that msg1 is a copy of it, whether a repair fragment trailing the attempt that completed it or
  part of a retry. Copies are counted per path and answered as described under retransmission.
  A fragment that does not match goes on to be reassembled as a message of its own. Nothing here
  depends on timing: a path's packets are read in order by one reader and the tunnel is made
  before the next is read.
- If the handshake rejects a decoded message, the entry is discarded and the next attempt
  supplies fresh symbols.
- msg1 entries, from senders not yet authenticated, live in a table keyed by (source address or
  relay index, FragID) with a total memory cap of 4 MiB and 1024 entries, per-source quotas of 32
  (/32 for IPv4, /64 for IPv6, one relay channel; a sender with a valid cookie counts against its
  own address and port instead), a sliding TTL of 3 s refreshed by progress, and random eviction
  under pressure.
- msg2 reassembly attaches to the pending handshake found by RemoteIndex, in two slots keyed by
  the responder's FragID. When a stale lighthouse address for the peer belongs to another host
  now, both hosts answer the same msg1, and their interleaved bursts would wipe each other out
  of a single slot that emptied on every FragID change; with a slot each, whichever completes
  first is processed, and a wrong host's answer takes the usual block-and-retry path.

## Retransmission and amplification

- Only timers cause transmission, with one reactive exception: the responder resends its cached
  msg2 for every K fragments of an already handled msg1 that arrive on a path, a whole copy's
  worth, as an unfragmented repeat of msg1 gets it, in symbols it has not sent before, on the
  path the copy came by. An initiator sends msg1 to every address it knows and through its
  relays, the responder counts each path separately, and each path is answered on its own, so a
  path that only works one way is covered by the others in the same attempt. Counting never
  misses a retry that delivers K fragments. A retry sends K+m, so the m beyond K carry into the
  next count and a path gets about (K+m)/K answers per retry: with the default m about one retry
  in three is answered twice, and a small message's trailing repair can reach K on its own. That
  costs bandwidth within the amplification budget and nothing else: the initiator drops what it
  no longer needs. Telling the two apart exactly would need the initiator to number its attempts
  on the wire.
- Before an address is validated, a responder sends at most 3x the bytes it received from it as
  fragments (QUIC's rule). Normal handshakes sit near 1x. A response that would need more, a
  responder whose certificate is several times the initiator's, is held back: the responder
  answers with a cookie reply instead, the initiator resends msg1 as fragments carrying the
  cookie, which proves its address, and gets the cached response in full as soon as K of its
  fragments arrive. The cookie reply is the same one a responder under load sends. The budget
  for a copy is 3x the bytes of the fragments counted toward it on that path.
- A response that fits one packet goes as one, as before, with no budget beyond that.

## Denial of service

The responder can no longer complete statelessly on msg1, since msg1 arrives in pieces. Defenses
are the capped table above plus a **cookie under load**, in the style of WireGuard's mac2, QUIC
Retry and the SCTP state cookie:

- Once the msg1 table is at least half full (by bytes or by entries), every msg1 fragment must
  carry a valid cookie. One without is answered with a cookie reply and leaves no state.
  Fragments that already belong to an entry need one too, so an attacker can not hold old entries
  open.
- A fragment without a cookie from a prefix whose quota is full gets a cookie reply too, however
  empty the table. Anyone sharing a prefix (a carrier NAT, an office NAT, a provider's /64), or
  spoofing one, can fill its quota with a few junk fragments every few seconds; a cookie moves a
  real sender onto a quota of its own address and port, which the junk can not reach.
- A cookie is `HMAC-SHA-512(secret, source address and port, relay channel, FragID)` truncated to
  16 bytes. The secret rotates every 2 minutes, on the handshake manager's clock whether or not
  cookies are in use, and the previous one is still accepted, so a cookie is good for 2 to 4
  minutes.
- Replies are never larger than the packet that prompted them, 32 bytes against a fragment of up
  to 1200, so a spoofed flood reflects less than it sends. They are not rate limited: a limit
  would only cap the HMAC, and a flood could use it up and starve the initiators that need a
  cookie.
- The initiator attaches the cookie to its msg1, switching it to fragments if it was going as one
  packet, since only a fragment carries a cookie, so every later packet carries it. When the
  reply came from an address the last attempt was sent to, or through a relay, it also resends
  fresh symbols to it at once, at most once per retry interval. A reply from any other address
  only sets the cookie for the next attempt: anyone who knows the initiator's index can forge one,
  and resending to its source would aim the whole msg1 at an address of the forger's choosing.
- An attacker on the path can forge a cookie reply; the bogus cookie is simply rejected and
  answered with a real one.

### Injected symbols

The decoder keeps the first K distinct symbols it sees, so one forged symbol in those K spoils
that attempt's decode; the handshake rejects the result and the next attempt brings fresh symbols.
Forging one needs the attempt's FragID or index, which are random 32 bit values, and for msg1 the
initiator's exact address and port too, so in practice only an attacker who sees the traffic can
do it. An attacker who can also drop packets gains nothing new. One who can only inject, and races
a forged symbol into every attempt, can stop a fragmented handshake where it could not stop an
unfragmented one; symbols can not be authenticated before a key exists, and keeping spare symbols
to find a consistent subset only raises the number of forgeries needed. `never` avoids fragments
where that matters more than IP fragmentation does.
