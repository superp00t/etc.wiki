EtcNet aims to be a fast, secure and cross-platform transport-layer protocol, ideal for gaming and fast data transfer.

It works either by establishing a connection via UDP packets, or by using a WebSocket layer.

Since there are no guarantees that this is actually secure, you are highly encouraged to comment on the design and suggest alternative methods of doing things.

# Table of Contents

1.  [URLs](#urls)
2. [Abstract goals](#abstract-goals)
3. [Crypto primitives](#cryptographic-primitives)
4. [Constants](#constants)
5. [Phase 1: Handshake](#phase-1-handshake)
6. [Phase 2: Control packets](#phase-2-control-packets)

# URLs
`etcnet://example.com:34152/path?t=1&key=d4ef938d27a51d0508ef7d3d36d64b084b541def98273f8a4fd38df991114884`

This url means:
- `example.com` - the hostname of the EtcNet listener
- `34152` - the TCP port serving a WebSocket gateway at `/etcnet`, and the UDP port awaiting datagrams.
- `key=d4ef938d27a51d0508ef7d3d36d64b084b541def98273f8a4fd38df991114884` - the static ed25519 public key of this service. (optional)
- `t=1` use TLS if on WebSocket
- `path` WebSocket path

# Abstract goals

- Simple design, ease of implementation (less is more)
- Event-based and concurrent programming patterns
- Authenticity (data can be assured to come from verified participants)
- Confidentiality (no third parties can see the content of the messages)
- Utilization of high speed internet (low latency)
- Utilization of high bandwidth (high throughput)
- Versatility (being usable in a wide-range of circumstances, from web pages to datacenters)

# Cryptographic primitives
```rust
 // Generate a signing keypair (ed25519)
 GEN_SIG_KEYPAIR() -> uint8 public[32], private[64]

 // Sign some data (ed25519)
 SIGN_DATA(uint8 data[...], uint8 private[64]) -> uint8 signature[64]

 // Verify some signature (ed25519)
 VERIFY_SIG(uint8 data[...], uint8 sig[64], uint8 public[32]) -> bool

 // Generate a key agreement keypair (Curve25519)
 GEN_DH_KEYPAIR() -> uint8 public[32], private[32]

 // Calculate key agreement 
 DH_AGREEMENT(
   uint8 public1[32],
   uint8 private2[32]) -> uint8 secret[32]

 // Get time in Unix milliseconds
 GET_TIME_MS() -> uint64 time_ms

 // Concatenate values into a uint8 array based on their appropriate Etc encoding
 CONCAT(...) -> uint8 array[...]

 // Encrypt a message, return a randomly-generated nonce and encrypted data (poly1305-salsa20)
 ENCRYPT_AND_AUTH(uint8 key[32], uint8 data[...]) -> uint8 nonce[24], uint8 box[...]
```
# Constants

## Opcodes

| Code            | Value | 
|-----------------|-------|
| CONN_INIT       | 1     |
| CONN_ACCEPT     | 2     |
| CONN_REJECT     | 3     |
| CONN_DATA       | 4     |
| REJECT_SIGNING  | 0     |
| REJECT_SESSION  | 1     |
| REJECT_CLOCK    | 2     |

## Control packet bit flags
| Code            | Value |
|-----------------|-------|
|CONTROL_DONT_ACK          | 1      |
|CONTROL_PING              | 1 << 1 |
|CONTROL_PONG              | 1 << 2 |
|CONTROL_PAYLOAD           | 1 << 3 |
|CONTROL_INITIALIZE_STREAM | 1 << 4 |
|CONTROL_HANGUP_STREAM     | 1 << 5 |
|CONTROL_ACK               | 1 << 6 |

## Parameters
| Code                 | Value | Description | 
|----------------------|-------|-------------|
| MAX_CLOCK_DIFFERENCE | 5000  | Maximum millisecond difference in remote packet creation time and local clock |

# Phase 1: Handshake

Two roles are needed in the handshake.
One is an agent that initializes (IN) the connection, and one is the agent that receives it (RE).

*IN* and *RE* must generate respective ed25519 keypairs.

These can be reused, and they may be checked for authenticity depending on the application.

Let IN_sig_public, IN_sig_private = GEN_SIG_KEYPAIR()

*IN* must generate a Curve25519 keypair also *explicitly* for this session.

If *IN* tries to reused a keypair, *RE* must immediately terminate the connection. (CONN_REJECT)

```rust
Let IN_session_public, IN_session_private = GEN_DH_KEYPAIR()
```

To avoid replay attacks, *IN* must make a timestamp and sign it.

```rust
Let *IN_time_initialized* = GET_TIME_MS()
```
Now, make a signature:

```rust
Let IN_init_signature = SIGN_DATA(
    CONCAT(IN_time_initialized,
     IN_session_public), // data
     In_sig_private) // key   
```

*IN* will construct and transmit the following packet (we will be using EtcSchema pseudocode):
```r
struct {
 uint   opcode:         CONN_INIT
 uint8  flags:          0
 uint   initialized:    IN_time_initialized
 uint8  signkey[32]:    IN_sig_public
 uint8  sessionkey[32]: IN_session_public
 uint8  signature[64]:  IN_init_signature
 string path:           IN_path
}
```

If *IN* does not get a reply for any reason, *IN* should resend the message. *IN* should give up after a few times and give the user a error message.

Upon receiving the packet, *RE* must check if this *IN_session_public* has been used before. If so, send a rejection with `REJECT_SESSION`, and halt.

Then, *RE* must verify the packet signature.

If SIG_VERIFY(
    CONCAT(IN_time_initialized, IN_session_public),
    IN_sig_public)) == false, then

*RE* must send the following rejection:

```r
struct {
 uint  opcode: CONN_REJECT
 uint8 reason: REJECT_SIGNING
}
```
Then, to check the clock:

If (GET_TIME_MS() - *IN_time_initialized*) is greater than [MAX_CLOCK_DIFFERENCE](#parameters),

*RE* must send the following rejection:
```r
struct {
 uint  opcode: CONN_REJECT
 uint8 reason: REJECT_CLOCK
}
```

If the signature IS good, *RE* can proceed in largely the same fashion as *IN*:

```rust
Let RE_sig_public, RE_sig_private = GEN_SIG_KEYPAIR()         // <- Also can be loaded from a file
Let RE_session_public, RE_session_private = GEN_DH_KEYPAIR()

Let RE_time_initialized = GET_TIME_MS()
Let RE_accept_signature = SIGN_DATA(CONCAT(RE_time_initialized, RE_session_public), IN_sig_private)
```

*RE* should now send:
```r
struct {
 uint  opcode:                 CONN_ACCEPT
 uint8 accepted_peer_key[32]:  IN_session_public
 uint  initialized:            RE_time_initialized
 uint8 signkey[32]:            RE_sig_public
 uint8 sessionkey[32]:         RE_session_public
 uint8 signature[64]:          RE_accept_signature
}
```

If this packet is lost, the process will simply be restarted by *IN*.

Regardless, the session state should discarded by *RE* unless it receives the first CONTROL_ACK via an encrypted control packet.

# Phase 2: Control Packets

Each control packet will have this raw message structure:

```r
struct {
  uint  opcode:    CONN_DATA
  uint8 nonce[24]: (random data)
  uint8 box[...]:  (will take up the remainder of the packet)
}
```

```rust
Let message_decrypted, authenticated = DECRYPT_AND_AUTH(nonce, box)
```

if authenticated, then we have an encrypted control message.

The packet will contain conditionally-included content based on what bit flags are present.

Encrypted control message structure:
```r
struct {
  uint  message_id: The ID of this encrypted control message.
  uint8 flags:      Control bit flags
  uint  timestamp:  Time that the packet was created

  if flags & CONTROL_INITIALIZE_STREAM {
    string stream_key: What the stream handler is called.
    uint   stream_id:  What the stream will be referred to by EtcNet henceforth
  }

  if flags & CONTROL_HANGUP_STREAM {
    uint stream_id: stream to terminate
  }

  if flags & CONTROL_ACK {
    uint acknowledging: Reference to peer's message_id
  }

  if flags & CONTROL_ACK {
    uint acknowledging: Reference to peer's message_id
  }

  if flags & CONTROL_PAYLOAD {
    uint  stream_ref
    uint8 payload[...] // Will take up the rest of the packet's length (no length int)
  }
}
```

To confirm the existence an encrypted connection, *IN* must transmit the following encrypted control packet.
```r
struct {
  uint  message_id:    0
  uint8 flags:         CONTROL_ACK
  uint  timestamp:     GET_TIME_MS()

  uint  acknowledging: 0 // Self-ack
}
```

Message IDs are only for a particular agent. Each participant must have their own counters.

Stream IDs must be considered by both participants. Streams are bi-directional, so Stream IDs must be synchronized.

For example, suppose *IN* were to now send the following data.
```rust
struct {
  uint  message_id: 1
  uint8 flags:      CONTROL_INITIALIZE_STREAM | CONTROL_PAYLOAD
  uint  timestamp:  GET_TIME_MS()

  string stream_key: "he" // It's advised to keep these short, in order to preserve bandwidth.
  uint stream_id:  0    // This must now be agreed upon by both parties. Any attempts to initialize a new connection with this id must result in a conn rejection.

  uint stream_ref: 0
  uint8 payload[]:  "hello world"
}
```