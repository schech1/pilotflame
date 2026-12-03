# How Pilotflame works

[README](../README.md) · [How it works](how-it-works.md) · [Options](options.md) · [Security](security.md) · [Development](development.md)

## Architecture and responsibilities

The ESP32 is the group’s authority and routing point. It knows membership and routing metadata, but does not receive the plaintext of correctly verified peer conversations. Internet relays provide network reachability; they do not decide who belongs to the group.

| Component | Responsibility | Implementation |
| --- | --- | --- |
| Mobile UI | Setup, server status, invitations, identity verification, chat and recovery | [`mobile/lib/ui/`](../mobile/lib/ui/) |
| Mobile connection controller | Hub authentication, lease validation, roster, peer sessions, ephemeral chats and reconnection | [`hub.dart`](../mobile/lib/core/hub.dart) |
| Mobile transports | Local WebSocket, MQTT and Nostr; rotating relay channels and packet envelopes | [`links.dart`](../mobile/lib/core/links.dart) |
| Mobile cryptography | Noise IK handshake and ordered authenticated encryption | [`noise.dart`](../mobile/lib/crypto/noise.dart) |
| Mobile profile protection | Encrypted server profiles and app locking; native iOS key protection | [`store.dart`](../mobile/lib/core/store.dart), [`keyguard.dart`](../mobile/lib/core/keyguard.dart), [`KeyGuard.swift`](../mobile/ios/Runner/KeyGuard.swift) |
| ESP orchestration | Boot, locked state, setup, network services, configuration and vault persistence | [`firmware/main/main.c`](../firmware/main/main.c) |
| ESP protocol core | Membership, invitations, sessions, leases, revocation and ciphertext forwarding | [`gh_hub.c`](../firmware/components/ghcore/gh_hub.c) |
| ESP cryptography | Noise, vault wrapping/unlock and relay-envelope codec | [`ghcore/`](../firmware/components/ghcore/) |
| ESP networking | RAM-only Wi-Fi driver configuration, Security-2 provisioning and BLE unlock service | [`gh_net/`](../firmware/components/gh_net/) |
| ESP transports | Local WebSocket server and outgoing MQTT/Nostr connections | [`gh_transport/`](../firmware/components/gh_transport/) |
| ESP persistence and checks | Allowlisted NVS writes and hardware/build security checks | [`gh_persist/`](../firmware/components/gh_persist/), [`privacy_guard/`](../firmware/components/privacy_guard/) |
| Device UI | OLED status, button handling and reset interaction | [`gh_ui/`](../firmware/components/gh_ui/) |
| Reference clients and tests | Python protocol client, real C-core simulator, interoperability vectors and fuzzing | [`dev/`](../dev/) |

The firmware protocol core is platform independent and single threaded. Network frames and Bluetooth setup configuration are dispatched through the hub task. This keeps cryptographic session state and membership mutations on one execution path. The app similarly serializes encrypted sends and received frames to preserve Noise nonce order.

## Connection paths

| Path | How it works | Requirements |
| --- | --- | --- |
| Local | Phone connects to `ws://<hub-ip>:8080/v1/ws` | Local IP reachability; the Noise session supplies application-layer encryption |
| MQTT | Phone and ESP32 connect outward to a TLS MQTT broker and exchange padded envelopes on rotating topics | Broker reachable from both devices; no inbound port forwarding |
| Nostr | Phone and ESP32 exchange encrypted envelopes through TLS WebSocket relays using ephemeral kind `25050` events | A compatible reachable Nostr relay |
| Direct (optional) | Message text only, phone to phone over UDP; control traffic keeps using one of the paths above | *Direct connection* on both phones; a network that allows UDP hole punching |

MQTT and Nostr address lists can contain multiple endpoints. The app checks configured local and remote endpoints concurrently and selects the first authenticated hub response. Connecting to a broker alone does **not** make the ESP32 online. Unselected connections are closed.

## Setup and owner unlock

### First-time setup

1. Power the ESP32 and enter setup mode (a new hub starts in it; later hold the button for 3 seconds). Its display shows **Setup** and a large setup code; the BLE setup name follows `PROV_PF-xxxx`.
2. In the app, choose **Set up a new hub** and enter that code. Security 2 authenticates the setup connection using SRP6a and protects provisioning data with AES-GCM.
3. Choose a 2.4 GHz Wi-Fi network or phone hotspot. Decide whether to remember the network, name the hub, and optionally configure MQTT or Nostr.
4. The app generates or reuses its owner identity, saves its owner profile encrypted on the phone, then sends `finish_owner` through the authenticated Bluetooth setup endpoint. The firmware claims ownership and seals the vault, or applies explicitly selected Automatic Mode.
5. Save the optional offline recovery code. Setup is marked complete only after ownership succeeds and the phone profile is stored.

**The phone can provide the hotspot itself.** Ownership and sealing do not require the phone to join the ESP32’s Wi-Fi network. After setup, MQTT can provide the connection while the phone uses cellular data. Both app and firmware need the Bluetooth completion implementation.

Setup runs over Bluetooth only (the optional SoftAP path is off by default because it costs the radio time Bluetooth needs on the classic ESP32). During setup the hub asks the phone for a 6 s Bluetooth supervision timeout so Wi-Fi association does not drop the link, and MQTT/Nostr connections wait until setup has finished. If a remembered network becomes reachable while the hub sits in setup mode only because no network was found, it leaves setup on its own.

**Several places.** The hub remembers up to three Wi-Fi networks. When it starts or loses its network, it scans once and joins the strongest remembered network in range, so you can carry it from home to another place. The owner adds and removes networks under **Hub settings → Wi-Fi networks** while on the same Wi-Fi as the hub; passwords are stored in the vault and never shown again.

**A hub without any known network** is set up over Bluetooth for every board: in the app open **Hub settings → Hub has no network? Set it up over Bluetooth** and hold the hub's button for 3 seconds. A sealed hub restarts locked and the owner phone unlocks it; the app then connects to the setup service (display code, or none on boards without a display), checks that it is the same hub, and sends the new network, which is stored in the vault. If the hub lost its network on its own, it opens setup by itself after unlocking, without the button.

Configuration and ownership writes run as short, polled ESP32 jobs rather than blocking the BLE host while flash is written. The app serializes Security-2 exchanges, checks Wi-Fi state during configuration and before completion, and resumes the same job after a lost response. Retries use the same owner key and unlock secret. A lost final Bluetooth response can be retried without replacing the existing owner. Incomplete phone profiles are marked as pending setup.

### Subsequent boots

```mermaid
stateDiagram-v2
    [*] --> Boot
    Boot --> Locked: Sealed vault exists
    Boot --> Setup: New device without saved network
    Boot --> Networking: Automatic mode with saved network
    Locked --> Unlocking: Owner connects over BLE
    Unlocking --> Locked: Authentication or vault open fails
    Unlocking --> Networking: Owner or recovery proof accepted
    Setup --> Networking: Wi-Fi provisioned
    Networking --> Available: Services ready
    Available --> Boot: Power cycle
```

In Owner Unlock mode, the locked device exposes the Bluetooth unlock service while Wi-Fi and group services remain unavailable. A separate Noise IK exchange authenticates the owner or recovery key and binds the unlock request to a fresh boot challenge. The supplied holder secret allows the device to unwrap its vault key and start networking. The unlock message also carries the phone’s clock, so the hub joins the time-based MQTT/Nostr channels immediately instead of waiting for NTP; NTP still corrects the clock afterwards.

**Automatic Mode** deliberately removes this boot-time owner requirement. It allows the device to start without the phone and weakens protection against someone taking the hub. It is an explicit setup choice, not the default sealed workflow.

## Message data flow

A conversation is pairwise, even though membership is managed as a group. The implementation is not a shared group-message encryption protocol.

```mermaid
sequenceDiagram
    participant A as Alice's app
    participant R as Optional MQTT / Nostr relay
    participant H as ESP32 hub
    participant B as Bob's app
    A->>H: Authenticate hub link with Noise IK
    B->>H: Authenticate hub link with Noise IK
    A->>H: Fresh lease challenge, inside hub encryption
    H-->>A: Boot-bound lease response
    B->>H: Fresh lease challenge, inside hub encryption
    H-->>B: Boot-bound lease response
    Note over A,B: Verify peer keys via QR code or safety number
    A->>R: Optional outer envelope containing encrypted hub frame
    R->>H: Forward opaque packet
    Note over H: Open relay and hub layers; read routing metadata
    H->>B: Forward Alice's opaque peer Noise frame through Bob's hub link
    Note over A,B: Peer Noise handshake establishes conversation keys
    A->>H: Hub-encrypted forward request containing peer-encrypted chat
    H->>B: Peer ciphertext, wrapped in Bob's hub session
    Note over B: Decrypt peer layer; display plaintext in RAM
```

The diagram shows logical hub links for control traffic and expands one optional relay hop. In remote operation, each phone-to-hub leg can use an MQTT or Nostr relay.

For an established conversation:

1. The sender checks its lease, app-unlocked state, membership and peer verification.
2. Its peer session encrypts the message body. If necessary, messages wait in a RAM outbox while the peer Noise handshake completes.
3. A `fwd` request wraps the peer frame with routing information and is encrypted again using the sender’s hub session.
4. For MQTT/Nostr, a fixed-size relay envelope wraps that hub frame; TLS protects each connection to the relay operator.
5. The ESP32 opens the relay envelope and its own hub session, checks forwarding permissions, and routes the **still-encrypted peer frame** to the recipient.
6. The recipient opens its hub layer and peer layer, then displays the message. Nothing is stored on the hub or app, except the optional RAM mailbox for absent contacts (see [Offline messages](options.md#offline-messages)).

## Direct phone-to-phone path

With *Direct connection* on at both ends, the hub introduces the phones and then steps out of the message path:

```text
Control (always through the hub)
  Phone A ──lease / heartbeat──► Hub ◄──lease / heartbeat── Phone B

Setup, once per contact (through the hub, end-to-end encrypted)
  A ──peer Noise handshake──► Hub ──► B
  A ──{random value, addresses}──► Hub ──► B      the hub only sees ciphertext
  B ──{random value, addresses}──► Hub ──► A
  Each phone first asks a STUN server for its public IP and port.

Messages
  A ──UDP, ChaCha20-Poly1305──────────────► B     no hub or broker
  A ◄────────────── acknowledgement (UDP) ── B
  no acknowledgement within 2 s → the same message goes through the hub
```

- **Key:** `SHA-256("GH-DIRECT-1" || r_low || r_high)` from the two random values, ordered by the phones’ public keys. Each packet carries a 64-bit counter used as nonce; a sliding window rejects replays.
- **Gating:** a phone sends or accepts a direct packet only while its own lease is valid, the contact is verified and the app is unlocked. The path is torn down with the peer session (rekey, member removed, disconnect, app lock).
- **Reachability:** IPv4 hole punching with public (STUN) and local addresses. It works on the same Wi-Fi or hotspot and behind most home routers; symmetric NATs on mobile networks often block it. There is no TURN relay: if punching fails, messages simply stay on the hub path.
- **Checking it:** the chat header shows *Direct* or *Via hub*. In the app, *Menu → Diagnostics* logs `msg → direct, acked in N ms` or `msg → hub` per message. A development hub prints `GH:FWD +n relayed peer frames` for every frame it relays between members; that line stays silent while messages go direct.
