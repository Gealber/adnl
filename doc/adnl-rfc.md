# Abstract Datagram Network Layer (ADNL) Protocol Specification

**Status:** Informational  
**Source:** Derived from the TON reference implementation  
**Scope:** Core ADNL protocol only — excludes DHT, overlay, RLDP, and Lite Client

---

## Table of Contents

1. Introduction  
2. Terminology  
3. Node Identity  
4. Network Addresses  
5. Wire Encoding  
6. Packet Structure  
7. Encryption  
8. Channel Establishment  
9. Sequence Numbers and Duplicate Detection  
10. Session Management (Reinit)  
11. Message Types  
12. Message Fragmentation  
13. Address Management  
14. Rate Limiting and Inbound Protection  
15. Constants and Size Limits  
16. Security Considerations  

---

## 1. Introduction

ADNL is a datagram-oriented, encrypted, peer-to-peer networking layer designed for the TON network. It provides:

- Cryptographic node identity decoupled from IP addresses
- Authenticated and encrypted datagrams
- Optional lightweight bidirectional channels with symmetric encryption
- A request/response (query/answer) abstraction on top of unreliable datagrams
- Fragmentation for payloads that exceed a single datagram

The primary transport is UDP. ADNL does not guarantee delivery or ordering. Higher-level protocols (e.g., RLDP) are responsible for reliability when needed.

---

## 2. Terminology

- **Node**: A participant in the ADNL network, identified by a key pair.
- **Local ID** (`AdnlNodeIdFull`): The full Ed25519 public key of a node. A single process may run multiple local IDs.
- **Short ID** (`AdnlNodeIdShort`): The SHA-256 hash of the serialized `pub.ed25519` TL object. Used as the wire-level address.
- **Peer**: A remote node a local ID communicates with.
- **Peer Pair**: The stateful association between one local ID and one peer short ID.
- **Channel**: A symmetric-key encrypted session established between two peer pairs.
- **Reinit Date**: A Unix timestamp recorded at the moment an ADNL instance starts. Used to detect and recover from node restarts.
- **TL**: Type Language — a binary serialization format used for all wire structures. All integers are little-endian unless noted.

---

## 3. Node Identity

### 3.1 Full Identity

A node's full identity is an Ed25519 public key serialized in TL as:

```
pub.ed25519 key:int256 = PublicKey;
```

### 3.2 Short Identity

The short ID is computed as the SHA-256 of the TL-serialized `pub.ed25519` object (including the 4-byte type tag). The result is a 256-bit value used as the node's network address.

```
adnl.id.short id:int256 = adnl.id.Short;
```

A node MUST only accept incoming packets addressed to a short ID that it owns the corresponding private key for.

### 3.3 Validity Constraint

ADNL only supports Ed25519 keys for node identity. Keys of other types (AES, overlay, unencrypted) are rejected on receipt.

---

## 4. Network Addresses

### 4.1 Address Types

A node may be reachable through one or more addresses. The following address types are defined:

| Type | Description |
|------|-------------|
| `adnl.address.udp` | IPv4 UDP — `ip:int` (4-byte LE; value encodes octets MSB-first, e.g. 1.2.3.4 → `0x01020304`), `port:int` (4-byte LE; value is a u16) |
| `adnl.address.udp6` | IPv6 UDP — `ip:int128` (16-byte raw), `port:int` (4-byte LE; value is a u16) |
| `adnl.address.tunnel` | Indirect via another ADNL node — carries the tunnel node's short ID and its public key |
| `adnl.address.reverse` | Signals that the node requires a reverse ping initiated by the peer |
| `adnl.address.quic` | IPv4 QUIC — `ip:int` (4-byte LE; value encodes octets MSB-first), `port:int` (4-byte LE; value is a u16) |

TCP is currently disabled at the address level.

### 4.2 Address List

Addresses are grouped into a versioned list:

```
adnl.addressList
  addrs:(vector adnl.Address)
  version:int
  reinit_date:int
  priority:int
  expire_at:int
    = adnl.AddressList;
```

- `version`: Unix timestamp set when the list was last updated. Only a list with a strictly greater version replaces the current one.
- `reinit_date`: The reinit date of the node that published this list. Used for session reconciliation.
- `priority`: Non-zero values indicate a priority address list (preferred over the standard list).
- `expire_at`: Unix timestamp after which the list must be discarded. Zero means no expiry.

A maximum serialized size of 128 bytes is enforced on received address lists.

### 4.3 Node Record

A full node record combines identity and address list:

```
adnl.node id:PublicKey addr_list:adnl.addressList = adnl.Node;
```

---

## 5. Wire Encoding

All structures are serialized using TL (Type Language) with 4-byte type tags prefixed to each object. All multi-byte integers are encoded in little-endian byte order. Variable-length byte arrays (`bytes`) are length-prefixed and padded to a 4-byte boundary.

The `rand1` and `rand2` fields present in packet contents are random byte strings of either 7 or 15 bytes, chosen randomly. They serve as padding to prevent deterministic packet sizes.

---

## 6. Packet Structure

### 6.1 Logical Packet Contents

Every ADNL packet carries a `adnl.packetContents` structure as its inner payload:

```
adnl.packetContents
  rand1:bytes
  flags:#
  from:flags.0?PublicKey
  from_short:flags.1?adnl.id.short
  message:flags.2?adnl.Message
  messages:flags.3?(vector adnl.Message)
  address:flags.4?adnl.addressList
  priority_address:flags.5?adnl.addressList
  seqno:flags.6?long
  confirm_seqno:flags.7?long
  recv_addr_list_version:flags.8?int
  recv_priority_addr_list_version:flags.9?int
  reinit_date:flags.10?int
  dst_reinit_date:flags.10?int
  signature:flags.11?bytes
  rand2:bytes
    = adnl.PacketContents;
```

Field semantics:

| Field | Flag bit | Description |
|-------|----------|-------------|
| `from` | 0 | Full Ed25519 public key of sender |
| `from_short` | 1 | Short ID of sender. Mutually exclusive with `from`. If both are present, the short ID derived from `from` MUST equal `from_short`; otherwise the packet is rejected. |
| `message` | 2 | Exactly one ADNL message |
| `messages` | 3 | Multiple ADNL messages in a single packet. Flags 2 and 3 MUST NOT both be set. |
| `address` | 4 | Sender's standard address list |
| `priority_address` | 5 | Sender's priority address list |
| `seqno` | 6 | Monotonically increasing outbound sequence number (uint64) |
| `confirm_seqno` | 7 | Highest inbound sequence number observed (acknowledgement) |
| `recv_addr_list_version` | 8 | Version of the sender's standard address list last received from the peer |
| `recv_priority_addr_list_version` | 9 | Version of the priority address list last received from the peer |
| `reinit_date` + `dst_reinit_date` | 10 | Sender's reinit date and the sender's last known reinit date for the destination |
| `signature` | 11 | Ed25519 signature over the packet contents (see Section 7.1) |

### 6.2 Wire Frame (Direct Packet)

A direct packet sent to a peer over UDP has the following layout:

```
[ 32 bytes: destination short ID ]
[ N bytes:  encrypted adnl.packetContents ]
```

The first 32 bytes identify the destination local ID on the receiving node. The receiving node looks up the corresponding private key to decrypt the payload.

### 6.3 Wire Frame (Channel Packet)

Once a channel is established (Section 8), packets use a lighter format:

```
[ 32 bytes: channel outbound ID ]
[ N bytes:  AES-encrypted adnl.packetContents ]
```

The 32-byte channel outbound ID allows the receiving node to identify which channel's symmetric key to use for decryption.

### 6.4 Maximum Packet Size

The network-level MTU is 1440 bytes. The breakdown:

- **Direct packet overhead**: 272 bytes (32 dst + 64 encryption overhead + 4 magic + 36 pubkey + 68 signature + 32 random + misc fields)
- **Channel packet overhead**: 128 bytes (32 channel ID + 32 encryption overhead + 32 random + misc fields)
- **Application MTU**: 1024 bytes (maximum useful payload per packet)

---

## 7. Encryption

### 7.1 Direct Packet Encryption

Direct packets are encrypted using the destination node's Ed25519 public key via a hybrid scheme:

1. A random ephemeral key is generated.
2. A shared secret is derived via X25519 between the ephemeral private key and the destination's public key.
3. The plaintext (serialized `adnl.packetContents`) is encrypted with AES-256-CTR using keys derived from the shared secret.
4. The ephemeral public key is prepended so the recipient can reproduce the shared secret.

The packet carries an Ed25519 `signature` field. The signature is computed over the serialized `adnl.packetContents` with the `signature` field cleared and its flag bit unset. On receipt, the signature is verified against the public key in `from` before the packet is processed. Packets with an invalid or missing signature from a known peer are dropped.

### 7.2 Channel Packet Encryption

Channel packets use AES-256-CTR with a symmetric key derived during channel establishment. The encryption overhead is 32 bytes. No per-packet signature is included; authenticity is bound to the channel key agreement.

---

## 8. Channel Establishment

A channel provides symmetric-key encryption between a specific local ID and a specific peer, reducing per-packet overhead and eliminating the need for signatures on every packet.

### 8.1 Key Generation

When a peer pair is created, a fresh Ed25519 key pair is generated specifically for channel use. This key is independent of the node's identity key. A creation timestamp (`channel_pk_date`) is recorded.

### 8.2 Initiation

The initiating side embeds a `adnl.message.createChannel` message into the first direct packet it sends:

```
adnl.message.createChannel key:int256 date:int = adnl.Message;
```

- `key`: The initiator's channel Ed25519 public key.
- `date`: The `channel_pk_date` of the initiator.

A `createChannel` for a key that is already established (same public key and date) is silently ignored. A `createChannel` with a newer date replaces the existing channel.

### 8.3 Confirmation

Upon receiving `createChannel`, the responder:

1. Stores the initiator's channel public key.
2. Creates a channel object using its own channel key pair and the received public key.
3. Replies with `adnl.message.confirmChannel` in a direct packet:

```
adnl.message.confirmChannel key:int256 peer_key:int256 date:int = adnl.Message;
```

- `key`: The responder's own channel public key.
- `peer_key`: The initiator's channel public key (echo back for verification).
- `date`: The `channel_pk_date` of the responder.

If the echoed `peer_key` does not match the initiator's current channel public key, the confirmation is rejected.

### 8.4 Shared Secret Derivation

The shared secret is computed via X25519 between one side's channel private key and the other side's channel public key. Both sides arrive at the same 32-byte secret.

Two 32-byte values are derived from the secret:

- `forward_secret = shared_secret`
- `reverse_secret = bytes_reversed(shared_secret)`  (byte 0 swapped with byte 31, etc.)

Assignment of keys to directions depends on the lexicographic comparison of the two short IDs:

- If `local_short_id < peer_short_id`:
  - Local outbound key: `forward_secret`
  - Local inbound key: `reverse_secret`
- If `local_short_id > peer_short_id`:
  - Local outbound key: `reverse_secret`
  - Local inbound key: `forward_secret`
- If equal (self-loop): both directions use `forward_secret`.

The channel inbound ID is derived from the inbound AES key; the channel outbound ID is derived from the outbound AES key. These IDs are SHA-256 hashes of the TL-serialized key objects.

### 8.5 Readiness

The initiating side marks the channel as ready upon receiving a valid `confirmChannel`. The responding side marks the channel as ready upon receiving the first successfully decrypted channel packet. Until the channel is ready, all outbound packets are sent as direct (signed) packets.

---

## 9. Sequence Numbers and Duplicate Detection

### 9.1 Outbound Sequence Numbers

Each peer pair maintains an outbound sequence counter `out_seqno` that increments by one with every packet sent. The sequence number is included in the packet via the `seqno` field (flag bit 6). Sequence numbers start at 1.

### 9.2 Inbound Sequence Numbers

Each peer pair maintains `in_seqno`, the highest sequence number received from the peer, and a 64-bit sliding window bitmask `recv_seqno_mask`.

A packet with sequence number `s` is considered a duplicate if:

- `s + 64 <= in_seqno_`: the packet is older than the window; always considered delivered.
- `s <= in_seqno_` and bit `(in_seqno_ - s)` is set in `recv_seqno_mask`: already received.

On receipt of a new (non-duplicate) packet with sequence number `s`:

- If `s > in_seqno_`: the window is shifted left by `(s - in_seqno_)` positions, the new bit is set, and `in_seqno_` is updated to `s`.
- If `s <= in_seqno_`: bit `(in_seqno_ - s)` is set.

Duplicate packets are silently dropped.

### 9.3 Acknowledgement

The `confirm_seqno` field (flag bit 7) carries the highest inbound sequence number the sender has accepted. The peer pair tracks `ack_seqno` from the remote side; if `confirm_seqno > out_seqno`, the packet is rejected.

### 9.4 Recv Address List Version

The `recv_addr_list_version` and `recv_priority_addr_list_version` fields inform the peer of which version of its address list has been received. The peer uses this to decide whether to retransmit the address list.

---

## 10. Session Management (Reinit)

### 10.1 Reinit Date

Every ADNL instance records a `reinit_date` equal to the Unix timestamp at startup. This value is stable for the lifetime of the process. The reinit date is embedded in packets via the `reinit_date` field (flag bit 10).

### 10.2 Session State

The per-peer-pair session state includes:

- Inbound and outbound sequence counters
- Duplicate detection bitmask
- Channel state (key material, readiness)
- Cached address lists
- Outstanding query table

### 10.3 Reinit Procedure

When a packet is received with a `reinit_date` newer than the known reinit date for that peer, the receiver performs a full state reset:

1. Sequence counters are reset to zero.
2. The channel is torn down.
3. Cached fragmented message state is discarded.
4. The `reinit_date` for the peer is updated.

The `dst_reinit_date` field carries the sender's last known reinit date for the receiver. If `dst_reinit_date` is present, non-zero, and older than the receiver's current reinit date, the packet is dropped and a Nop is sent back to prompt a fresh handshake from the sender.

### 10.4 Idle Reinit

If no packet has been received from a peer for 120 seconds, the next outbound packet triggers a re-initialization by including the full source identity (`from`) and reinit date, as if starting fresh.

### 10.5 Address List Expiry

If no packet has been received for 9 minutes, the address list for the peer is scheduled for deletion (after a 60-second grace period). Once deleted, the peer becomes unreachable until a new address list is obtained.

---

## 11. Message Types

Multiple messages may be bundled into a single packet (using the `messages` field). All message types are defined as variants of `adnl.Message`.

### 11.1 `adnl.message.nop`

Carries no payload. Used to trigger acknowledgement mechanisms (send `confirm_seqno` to the peer) or to respond to packets that do not require a data reply. Sent periodically when the channel or session state needs maintenance.

### 11.2 `adnl.message.reinit`

```
adnl.message.reinit date:int = adnl.Message;
```

Explicitly requests the receiver to process the given reinit date. Handled identically to encountering a new `reinit_date` in the packet header.

### 11.3 `adnl.message.createChannel`

```
adnl.message.createChannel key:int256 date:int = adnl.Message;
```

Initiates channel establishment. See Section 8.2.

### 11.4 `adnl.message.confirmChannel`

```
adnl.message.confirmChannel key:int256 peer_key:int256 date:int = adnl.Message;
```

Confirms channel establishment. See Section 8.3.

### 11.5 `adnl.message.custom`

```
adnl.message.custom data:bytes = adnl.Message;
```

Carries an opaque application-level payload. The receiver dispatches the payload to a registered subscriber based on a prefix match of the data bytes. A Nop is sent in response to signal receipt.

### 11.6 `adnl.message.query`

```
adnl.message.query query_id:int256 query:bytes = adnl.Message;
```

An RPC request. `query_id` is a 256-bit random identifier. `query` is an opaque TL-encoded payload. The receiver dispatches the query to a registered handler and MUST reply with a matching `adnl.message.answer`. A Nop is sent alongside the answer to acknowledge receipt.

### 11.7 `adnl.message.answer`

```
adnl.message.answer query_id:int256 answer:bytes = adnl.Message;
```

The response to a query. `query_id` MUST match an outstanding query. If no matching outstanding query exists, the answer is silently dropped. Answers larger than the maximum huge packet size are dropped.

### 11.8 `adnl.message.part`

```
adnl.message.part hash:int256 total_size:int offset:int data:bytes = adnl.Message;
```

A fragment of a message that exceeds the application MTU. See Section 12.

---

## 12. Message Fragmentation

### 12.1 Sending Large Messages

A message whose TL-serialized size exceeds the application MTU (1024 bytes) is split into sequential parts. Each part carries:

- `hash`: SHA-256 of the complete serialized message.
- `total_size`: total byte length of the complete message.
- `offset`: byte offset of this fragment within the reassembly buffer.
- `data`: the fragment bytes.

The maximum message size for fragmentation is 8192 bytes. Messages larger than this limit are discarded at the sender.

### 12.2 Receiving and Reassembly

The receiver maintains a single reassembly buffer per peer pair. Reassembly rules:

1. If `hash` does not match the current buffer's hash, any in-progress reassembly is discarded. A new buffer is started only if `offset == 0`.
2. Parts must arrive in strict sequential order (each part's offset must equal the current fill level). Out-of-order parts are dropped.
3. `total_size` must be consistent across all parts of the same transfer.
4. When `offset + len(data) == total_size`, the message is complete. The SHA-256 of the reassembled buffer is verified against `hash`. If it does not match, the message is dropped.
5. The reassembled bytes are deserialized as a TL `adnl.Message` and delivered.

Only one in-flight fragmented transfer is tracked at a time per peer pair.

---

## 13. Address Management

### 13.1 Address List Exchange

A node's address list is included in outbound packets via the `address` field. The `recv_addr_list_version` field tells the peer which version of their address list the sender has already seen, allowing the peer to skip re-sending a known version.

An address list is included when:

- The peer's recorded `recv_addr_list_version` is less than the local address list's current version, OR
- The packet is the first in a new session (before any acknowledgement has been received).

### 13.2 Implicit Address

If an inbound packet carries an empty address list but was received from a valid UDP source, that source address may be implicitly added as a UDP address for the peer. This provides a minimum-viable address for reply.

### 13.3 Address List Validation

On receipt, an address list is applied only if:

- Its `reinit_date` matches or is newer than the currently known reinit date for that peer (if newer, a reinit is performed first).
- Its `version` is strictly greater than the current address list version for that peer.
- Its serialized size does not exceed 128 bytes.
- Its `reinit_date` is not more than 60 seconds in the future (clock skew guard).

### 13.4 Address List Publication

Each local ID publishes its address list to the DHT under the key `(short_id_hash, "address", 0)`. The DHT entry is signed with the node's identity key and carries a TTL of 1 hour. The address list is republished periodically.

---

## 14. Rate Limiting and Inbound Protection

### 14.1 Per-IP Inbound Rate Limit

Inbound packets are subject to a per-source-IP rate limit applied before decryption. The limit is **75 packets per 0.33-second window**. Packets that exceed the limit are dropped without any processing.

### 14.2 Unique Peer Limit per IP

Within a rolling time window, each source IP is limited to **60 distinct peer short IDs**. Packets from short IDs beyond this limit from the same IP are dropped after decryption. This prevents a single IP from impersonating an unbounded number of nodes.

### 14.3 Non-Channel Rate Limit

Per peer pair, direct (non-channel) outbound packets are rate-limited to 50 packets per 0.5-second window. Packets that cannot be sent immediately are queued. Channel packets are not subject to this limit.

### 14.4 Outbound Queue Limits

The outbound message queue per peer pair is bounded at 10 MiB total. Messages that overflow the queue are dropped from the tail. Each queued message has a TTL of 10 seconds; expired messages are dropped before transmission.

---

## 15. Constants and Size Limits

| Constant | Value | Description |
|----------|-------|-------------|
| Network MTU | 1440 bytes | Maximum UDP datagram payload |
| Application MTU | 1024 bytes | Maximum single-message payload |
| Huge message max size | 8192 bytes | Maximum payload for fragmented messages |
| Direct packet header | 272 bytes | Fixed overhead for non-channel packets |
| Channel packet header | 128 bytes | Fixed overhead for channel packets |
| Address list max size | 128 bytes (serialized) | Per address list |
| Address list entry (UDP) | ~12 bytes | Per IPv4 UDP address entry |
| Seqno window | 64 packets | Sliding window for duplicate detection |
| Idle reinit timeout | 120 seconds | Time without inbound packet before triggering re-init |
| Idle mark timeout | 130 seconds | Time before a peer pair is marked idle |
| Address drop timeout | 9 minutes | Time without inbound packet before address list expiry |
| Non-channel rate limit | 50 packets / 0.5 s | Per peer pair |
| DHT address TTL | 3600 seconds | Address list entry lifetime in DHT |
| Out-queue TTL | 10 seconds | Maximum time a message waits in the outbound queue |
| Out-queue max size | 10 MiB | Total outbound queue per peer pair |
| rand1 / rand2 size | 7 or 15 bytes | Chosen randomly per packet |

---

## 16. Security Considerations

### 16.1 Authentication

Direct packets MUST carry a valid Ed25519 signature over the packet contents. The signature is verified against the public key in the `from` field before any message is processed. Packets with invalid signatures are silently dropped.

Channel packets are not individually signed. Their authenticity is bound to the channel key agreement (Section 8) which is itself protected by the signed direct packets that established it.

### 16.2 Replay Protection

Sequence numbers and the 64-bit sliding window bitmask prevent replay of packets within the window. Packets older than 64 steps behind the highest observed sequence number are unconditionally dropped.

Reinit dates provide replay protection across process restarts: a packet with a stale `dst_reinit_date` is dropped, preventing an attacker from replaying old session packets after a node restarts.

### 16.3 Channel Key Freshness

Channel keys are ephemeral (generated fresh per peer pair instantiation). A channel is replaced if a `createChannel` message arrives with a newer `date`. This bounds the lifetime of any given symmetric key.

### 16.4 Address List Freshness

Address lists carry a version timestamp and a `reinit_date`. The receiving side accepts only strictly newer versions. The 60-second future-skew guard prevents an attacker from pre-publishing future address lists to lock out legitimate updates.

### 16.5 Rate Limiting

Per-IP rate limiting and the per-IP unique peer limit mitigate amplification and Sybil attacks from a single network origin. They do not provide protection against distributed attacks.

### 16.6 Fragmentation Integrity

Reassembled messages are verified against a SHA-256 hash carried in each part. A corrupt or tampered fragment causes the entire message to be discarded.
