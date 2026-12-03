# Security model

[README](../README.md) · [How it works](how-it-works.md) · [Options](options.md) · [Security](security.md) · [Development](development.md)

## Encryption layers

![Encryption boundaries for conversation, hub control, relay envelope, TLS and stored secrets](assets/encryption-layers.svg)

### 1. Phone-to-phone conversation

Peers use `Noise_IK_25519_ChaChaPoly_SHA256`: X25519 key agreement, ChaCha20-Poly1305 authenticated encryption, and SHA-256/HMAC-based handshake key derivation. The prologue is `Pilotflame-P2P/1 || instance_id`.

Peer identity keys come from the authenticated roster, but the app requires an additional user verification step before communication. Scanning matching QR codes or comparing the safety number establishes trust in the peer key independently of what the hub reports. A detected change to a previously verified identity removes verification.

Only the two peer endpoints hold this conversation’s session keys. The ESP32 forwards its ciphertext. These are Noise sessions, not Signal Double Ratchet sessions; no Double Ratchet or post-compromise recovery guarantee is claimed.

### 2. Phone-to-hub session

Each phone establishes a separate Noise IK session with the hub’s X25519 static key pinned from the invitation or setup identity. Its prologue is `Pilotflame/1 || instance_id`.

This layer protects leases, membership operations, the roster, and routing commands. The hub can read those commands because it is an endpoint of this layer. Ed25519 is used separately for hub-issued membership certificates.

The instance identifier is the first 16 bytes of:

```text
SHA-256("Pilotflame-Instance-v1" || hub_ed25519_public_key)
```

### 3. MQTT/Nostr relay envelope

Relay v2 uses ChaCha20-Poly1305 with a fresh 12-byte nonce, direction-specific packet keys, and the topic as authenticated associated data. Both directions use exactly **4,352 binary bytes** per envelope.

![Relay v2 packet fields and encrypted payload layout](assets/relay-packet.svg)

```text
K_rv       = SHA-256("GH-RV-1" || instance_id || hub_x25519_pk || hub_ed25519_pk)
epoch      = floor(UTC_unix_seconds / 300)
device     = hex(HMAC-SHA256(K_rv, "dev" || BE64(epoch)))[0:32]
client     = hex(HMAC-SHA256(K_rv, "cli" || session_id_8 || BE64(epoch)))[0:32]
packet_key = HMAC-SHA256(K_rv, direction_label || ASCII(topic))
```

The direction labels are `GH-RELAY-2/c2d` and `GH-RELAY-2/d2c`. Receivers subscribe to the previous, current and next epoch to tolerate rollover. The encrypted region contains the protocol version, session identifier, actual frame length, inner frame and zero padding. An empty inner frame is an authenticated close signal. Maximum inner frames are 2,048 bytes toward the hub and 4,096 bytes toward the phone.

**Invitation holders can derive `K_rv`.** This outer envelope is not the confidentiality boundary against other members or anyone who obtains the invitation’s public identity material. Peer Noise encryption continues to protect message contents. MQTT uses QoS 0 without retained messages; Nostr uses ephemeral events. Operators can still record traffic regardless of these protocol settings.

Fixed binary size hides the actual inner-frame length. Nostr’s Base64/JSON encoding and network protocols add overhead, so an on-wire Nostr event is larger than 4,352 bytes.

### 4. Network transport

MQTT uses `mqtts://` and Nostr uses `wss://`. TLS protects the connection to the operator; it terminates there. Local `ws://` connections rely on the inner Noise protocol for application confidentiality and authentication.

### 5. Secrets at rest

**On the ESP32:** a random 256-bit data encryption key (DEK) encrypts the configuration bundle using XChaCha20-Poly1305 and 24-byte nonces. The bundle contains the hub’s private identity, membership and saved networking/configuration secrets. A key encryption key (KEK) derived with HKDF-SHA256 from a device secret and the owner’s holder secret wraps the DEK. Instance and holder identity are bound through derivation/associated data. Optional recovery has a separate DEK wrap. After sealing, corresponding plaintext secret entries are removed from the NVS allowlist storage.

**On iOS:** profiles, client private keys and owner secrets are encrypted with AES-256-GCM under an app master key. Native KeyGuard wraps that master key using a device-bound key, backed by Secure Enclave on supported physical devices. Password and optional current-biometric-set access controls protect unwrapping. Ciphertext is stored in this-device-only, non-synchronizing Keychain entries. The app discards its active master-key reference and live sessions when it locks.

Vault sealing complements platform protection; it does not replace Secure Boot, flash encryption, or secure physical hardware.

## Leases and failure behavior

A connected socket is not proof that the ESP32 is still available, especially when an MQTT broker remains online after the hub loses power.

| Rule | Current behavior |
| --- | --- |
| Lease authentication | Fresh client challenge, hub boot ID and increasing session sequence |
| Lease time base | Monotonic time, measured from challenge transmission; delayed delivery cannot extend the advertised lease |
| Protocol lease ceiling | 15 seconds |
| App heartbeat | Every 2 seconds on the local network, every 4 seconds over MQTT/Nostr |
| App response deadline | 6 seconds (local) or 12 seconds (relay) from the challenge associated with the latest accepted lease response |
| Deadline check | Every 250 ms while the app runs |
| Transport closes | Immediately expire the lease and clear chat/peer state (chats are kept if *Keep chats when offline* is on) |
| Silent loss | On deadline detection, clear chats, peer state and roster, disable sending, and reconnect |
| Reconnect retry | After 2 seconds; local and configured remote paths compete |
| App leaves foreground | Lock app and discard live connections and ephemeral chats |

These are application policies, not hard real-time guarantees: OS suspension and scheduling can delay detection. Stored profiles and verification records remain available after unlocking. Session keys and chat history do not.

A power switch cannot erase plaintext already copied by a recipient or force a modified client to delete its own data. A compromised hub can also misbehave as the lease authority. The model assumes compliant endpoints and trusted hub execution for authorization.

## Storage and visibility

| Observer or location | Can access / retain | Protected from that layer |
| --- | --- | --- |
| Sender and recipient apps | Their plaintext chats while unlocked; encrypted persistent profiles | Other conversations’ peer keys are separate |
| ESP32 while unlocked | Member identities/names, online sessions, routing and timing; active hub secrets | Peer message plaintext, assuming verified peers and intact cryptography |
| Sealed ESP32 flash | Encrypted configuration bundle and wrapped DEK, plus required metadata/device-side material | Bundle opening requires the holder-secret workflow; physical resistance also depends on platform hardening |
| MQTT/Nostr operator | IP addresses, subscriptions/topics, timing, packet counts and opaque envelopes | Inner hub and peer plaintext without their keys |
| ntfy service, if enabled | Topic, availability notification and delivery metadata | Chat messages are never submitted to ntfy |
| Contact, with *Direct connection* | Your public and local IP addresses | Other conversations |
| STUN server, with *Direct connection* | Your public IP address and port | Everything else |

There is no anonymity network or cover traffic. Rotating topics and padding reduce some metadata exposure; they do not hide that communication takes place. Participants and invitation holders know more than an unrelated observer. Traffic can be correlated, dropped or delayed by network operators.

The optional ntfy worker sends two kinds of fixed-text pushes, both with rate limiting: “The group server is back online.” to the owner's shared topic (the publish token stays in hub configuration; changing membership does not revoke knowledge of an already shared topic), and “New message” to a member's own random topic when a message waits for them in the offline mailbox. Neither carries a sender, a group name or message content.

## Current limits

- The hub supports **20 members**, **24 sessions**, **8 active invitations** and **4 pending approvals**, with explicit frame and rate limits in [`gh_hub.h`](../firmware/components/ghcore/include/gh_hub.h).
- Messaging is pairwise, ephemeral and **text only**: no photos, voice or files, no persistent chat history. Offline delivery is limited to the hub's RAM mailbox (24 h).
- The direct path is IPv4 UDP hole punching without a TURN relay; it falls back to the hub when the network blocks it.
- iOS has the native KeyGuard integration. Android Keystore/StrongBox integration is not implemented.
- Nostr transport has automated interoperability and synthetic public-relay checks; complete firmware-on-hardware validation is less extensive than the tested MQTT path.
- Membership migration primitives exist in the core; a complete migration UI is not implemented. Signed OTA delivery is not implemented.
- Recovery requires safeguarding the offline recovery material. A factory reset removes the instance instead of recovering its keys or conversations.
- Data removal from managed-language memory is best effort; closing sessions and clearing history is not a forensic memory-erasure guarantee.
- Development firmware may emit diagnostic state and identity information. Do not infer production logging guarantees from a development build.
