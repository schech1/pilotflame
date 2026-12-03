# Options and their trade-offs

[README](../README.md) · [How it works](how-it-works.md) · [Options](options.md) · [Security](security.md) · [Development](development.md)

Every choice below trades convenience against protection. The defaults are the secure choice; turning an option on is always explicit.

## Overview

| Setting | Where | Default | What changes |
| --- | --- | --- | --- |
| Hub boot mode | Setup → Advanced → *Start without unlocking* | **Owner Unlock** | Whether the hub needs your phone after every restart |
| Recovery key | Setup → *Create recovery key* | **On** | Whether you can take the hub back after losing your phone |
| Remember network | Wi-Fi password dialog | **On** | Whether Wi-Fi credentials survive a power loss |
| Internet access | Setup or *Hub settings → Internet access* | Your server if set up, else public MQTT | Who carries your traffic outside your network |
| Direct connection | App *Settings* | Off | Whether message text can bypass the hub |
| Keep chats when offline | App *Settings* | Off | Whether chats survive a lost connection |
| Offline messages | *Hub settings* (owner, group rule) | Off | Whether the hub may hold encrypted messages for absent contacts |
| Self-hosted server | App *Settings* (shown to hub owners) | Off | Whether the MQTT relay and ntfy run on your own server instead of public services |
| Face ID / Touch ID | App *Settings* | Off | How the app unlocks |
| Notifications (ntfy) | *Hub settings → Notifications* | Off | Whether a third-party service learns when the hub is online |
| Firmware profile | Build configuration | Development | Hardware protections of the ESP32 itself |

## Hub boot mode

**Owner Unlock (default, recommended).** After every power-up the hub stays *Locked*: no Wi-Fi, no group services, only a Bluetooth unlock service. Its identity, member list, saved Wi-Fi and notification settings are sealed in an encrypted vault. Only the owner phone (or the recovery key) holds the second half of the vault key and can open it, over an authenticated Noise IK exchange bound to that boot.

- Someone who steals the powered-off hub cannot start your group, impersonate the hub or read the member list from flash without also having your phone or recovery key.
- Cost: after a power cut you must be near the hub with your phone and tap **Unlock**.

**Start without unlocking (Automatic Mode).** The hub boots straight into service.

- Identity, member list and Wi-Fi credentials are stored so the hub can read them alone. Anyone who takes the hub can run your group as if they were you, and (without flash encryption, see *Firmware profile*) read those secrets from flash.
- Message contents stay end-to-end encrypted either way; what you lose is control over *who runs your hub*.
- Use it only for an always-on hub in a place you physically control.

## Recovery key

A random key shown once at setup, as QR code and text, to print and store offline.

- **On:** if you lose the owner phone, the key unlocks the hub and lets a new phone become owner. Whoever holds the key *and* reaches the hub physically can do the same, so store it like a house key.
- **Off:** losing the owner phone means the hub can only be reset to factory settings. Nothing to steal, nothing to recover.

## Remember network

- **On:** Wi-Fi credentials are kept in the hub’s vault (encrypted while sealed) and the hub reconnects by itself after unlocking.
- **Off:** credentials live only in RAM. After every power loss the hub needs Bluetooth setup again. Nothing about your network is stored on the device.

## Internet access

Always on: phones reach the hub from anywhere through an outbound connection; no port forwarding is needed. Phones on the hub's own Wi-Fi still connect directly. Invites always carry the internet address. If the owner changes it later, earlier members need a new invite; the app offers one right after saving.

| Mode | Who carries traffic | What they can see | What they cannot see |
| --- | --- | --- | --- |
| MQTT (public brokers) | MQTT broker operators | Your IP addresses, timing, packet count, random channel names that change every 5 minutes | Message text, member names, hub commands |
| Nostr (public relays) | Nostr relay operators | Same as MQTT; events are ephemeral | Same as MQTT |

All relay traffic is TLS to the operator and additionally end-to-end encrypted to the hub and to the contact. Every MQTT/Nostr packet is padded to the same size so its content length is hidden; this costs bandwidth (roughly 8 MB per hour per phone connected over a relay). People who have an invite can derive the channel names; they still cannot read other members’ messages.

## Direct connection

Off by default. When both phones turn it on, they exchange their addresses inside the end-to-end encrypted contact session (the hub only relays ciphertext) and try to open a UDP path to each other.

- Message text then goes phone to phone, encrypted with a per-contact key (ChaCha20-Poly1305, replay-protected). The hub and broker no longer see those messages at all.
- **The hub stays in charge:** each phone sends and accepts direct packets only while its own hub lease is valid, the contact is verified and the app is unlocked. Switch the hub off or remove a member, and direct traffic stops within seconds.
- **Your contact learns your IP addresses**, and a public STUN server (Google or Cloudflare) learns your public IP when the phone looks up its own address.
- Strict mobile networks often block the path; then everything keeps working through the hub. See [Direct phone-to-phone path](how-it-works.md#direct-phone-to-phone-path).

## Keep chats when offline

- **Off (default):** any connection loss to the hub (power off, network drop, lease timeout) erases all chats on both phones immediately. That is what makes the power switch meaningful.
- **On:** chats stay in RAM across connection drops and are erased only when the app locks. Sending and receiving still stop while the hub is unreachable. Choose this when a flaky network matters more to you than instant erasure.

## Offline messages

A group rule the owner sets in **Hub settings**; off by default. When on, a message to a contact whose app is closed waits on the hub until they come back (at most 24 hours, up to 10 per contact, 16 KB in total).

- **Content stays end-to-end encrypted.** Each phone leaves five one-time prekeys on the hub. The sender encrypts with a key derived from three X25519 exchanges: its ephemeral key with the recipient's identity key, both identity keys, and its ephemeral key with one prekey. A hub that hands out a fake prekey still lacks the recipient's identity key and cannot read or forge the message; the identity keys are the ones you verified in person.
- **Forward secrecy:** the recipient deletes the prekey after reading, so a phone stolen later cannot decrypt earlier offline messages.
- **The hub keeps it in RAM only.** Power off, a removed member or the 24 h limit and it is gone. Delivery still requires a valid lease, like every other message.
- The hub learns that A wrote to B while B was away (it already sees who talks to whom). Sending stays blocked while the hub itself is offline.
- Members follow the rule automatically: the hub announces it with the member list, and apps publish prekeys only while it is on. Turning it off drops everything the hub was holding.

## Self-hosted server

One code from [`server/`](../server/) moves the MQTT relay and ntfy to your own machine, so public brokers and ntfy.sh are no longer involved. It runs either on a server with open ports (MQTT over TLS, Let's Encrypt via Caddy) or at home behind a **Cloudflare Tunnel** without any open port (MQTT over WebSocket). With the tunnel, Cloudflare terminates TLS: it sees the relay password, the rotating topic names, padded packet sizes, timing and every client's IP address, but not message content. *Direct connection* keeps using public STUN servers. The relay is password-protected and stores nothing; the code is shared with members through invites, which lets them use your relay but not read anything. The relay address is kept in the hub's settings storage, not in the sealed vault.

## Boards without a display

Builds for the ESP32-C3 (`GH_HEADLESS`) have no screen for a setup or claim code. Bluetooth setup then uses the fixed code `pilotflame`, and **taking ownership requires a short press of the hub's button**, which the app asks for; recovery works the same way instead of typing the display code.

- SRP still protects the setup session against passive listeners, but someone actively impersonating the hub within Bluetooth range during your setup could read the Wi-Fi password you send. Set up headless hubs somewhere private.
- Ownership itself cannot be taken remotely: without the button press the hub refuses it.

## App lock

The app always needs its passcode after leaving the foreground; keys sit behind the iPhone’s Secure Enclave. Face ID or Touch ID can replace typing the passcode and stops working if the enrolled faces or fingers change. After 20 wrong passcodes all Pilotflame data on the phone is erased.

## Contact verification

Not optional: you can only chat with a contact after scanning each other’s QR code or comparing the 60-digit security code. This protects against a hub or relay presenting a fake key. If a verified contact’s key changes, verification is removed and you are warned.

## Notifications (ntfy)

Off by default. When on, the hub posts *“The group server is back online.”* to an ntfy topic you choose. ntfy learns that and when your hub came back, never names or messages. Anyone who knows an unprotected topic URL can read or post to it.

**New-message push (per member, off by default).** *Notifications → Notify me about new messages* creates a random topic for this phone (`gh-` plus 32 hex characters) on the hub's ntfy server, your own server or ntfy.sh, and tells the hub. When someone leaves you a message while you are away (needs *Offline messages*), the hub posts the fixed text *“New message”* to that topic: no sender, no content, no group name, at most one push per minute. The hub keeps the topic in RAM only; it is forgotten on reboot (your app sends it again on the next connect), when you turn the option off, or when you leave or are removed. The ntfy server learns that *some* message arrived for that topic, and when. On iPhone, a self-hosted ntfy forwards a content-free poll to ntfy.sh (a hash of the topic, plus the timing) so Apple can deliver it instantly; set `GH_NTFY_UPSTREAM=` empty in `server/.env` to turn that off.

## Firmware profile

The **development** profile (current hardware) prints diagnostics on USB serial and leaves debug access open; the hub’s own security check shows these as failures. The **production** profile enables Secure Boot, flash encryption and locked debug ports, which need an ESP32-S3 and burn irreversible eFuses. Only production hardware protects the vault against someone who desolders the flash; see [Development](development.md).
