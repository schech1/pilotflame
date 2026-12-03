# Pilotflame

**A private messenger for your group, with a €5 ESP32 as the off switch.**

A small ESP32 board at home is your group's server. Phones talk end-to-end encrypted, and only while the hub says they may: pull its plug and every chat stops and disappears from all phones within seconds. No accounts, no phone numbers, no cloud.

![Two phones talk through an ESP32 hub, optionally via internet relays](docs/assets/architecture.svg)

> **Prototype.** Not audited. The current firmware is a development build without the ESP32's hardware protections (Secure Boot, flash encryption). The app runs on iPhone; there is no App Store build yet. Built with AI assistance.

![The app: group members, an in-person verified contact, a chat, and the same group after the hub was switched off](docs/assets/screenshots/overview.png)

<sub>Group members · contact verified in person · chat · hub switched off: members and chats are gone. More in [`docs/assets/screenshots/`](docs/assets/screenshots/).</sub>

## What makes it different

- **The hub is the kill switch.** Phones need a fresh permission ("lease") from the hub every few seconds. Hub off → no messages, chats wiped.
- **Ephemeral by default.** Text only, kept in RAM, never in a chat database.
- **You verify people in person.** Scan each other's QR code before the first message; a hub or relay cannot slip in a fake key.
- **Works from anywhere.** At home over Wi-Fi, elsewhere through public MQTT/Nostr relays or [your own server](server/). No port forwarding.
- **Locked when stolen.** After a power cut the hub stays locked until the owner's phone unlocks it over Bluetooth.

## What you need

- An **ESP32** (classic, 4 MB flash; an SSD1306 OLED is optional) or an **ESP32-C3** board (e.g. SuperMini, no display)
- An **iPhone** per person, and a Mac with Xcode to build the app
- 2.4 GHz Wi-Fi, or a phone hotspot
- Optional: a small Linux server or a home box for [your own relay and push server](server/)

<img src="docs/assets/setup.jpg" width="260" alt="An iPhone showing the hub as online, next to an ESP32-C3 hub in a small orange case, both on USB power">

<sub>The whole setup: an iPhone and an ESP32-C3 hub in a small case, powered over USB.</sub>

## Quick start

1. **Flash the hub.** Use the web flasher linked on the [Releases page](../../releases) (Chrome or Edge, USB cable; when updating a hub, don't erase it), or build it yourself ([Development](docs/development.md)).
2. **Install the app.** Build [`mobile/`](mobile/) with Xcode on your iPhone ([how](docs/development.md#ios-app)).
3. **Set up the hub.** In the app tap **Set up a new hub** and enter the code shown on the hub's display (boards without a display: `pilotflame` and a press of the hub's button). Choose a Wi-Fi network, name the hub, done. Save the recovery key it offers.
4. **Invite people.** On the hub screen tap the invite icon and share the code. They join with their app, then you scan each other's verify code once, in person. Then chat.

## Learn more

| | |
| --- | --- |
| [How it works](docs/how-it-works.md) | Architecture, connection paths, setup and unlock, message flow, direct phone-to-phone path |
| [Options](docs/options.md) | Every setting that changes privacy or security, and what it costs |
| [Security model](docs/security.md) | Encryption layers, leases, who can see what, current limits |
| [Self-hosting](server/README.md) | Your own MQTT relay and ntfy push server (Docker, optional Cloudflare Tunnel) |
| [Development](docs/development.md) | Building firmware and app, tests, simulator |
| [Reporting a vulnerability](SECURITY.md) | |

## Licensing

Pilotflame is licensed under the **MIT License** ([`LICENSE`](LICENSE)).

Third-party code keeps its own license: ESP-IDF and Espressif components (Apache-2.0), libsodium (ISC), secp256k1 (MIT, included as a Git submodule in [`firmware/components/secp256k1/`](firmware/components/secp256k1/)), and the Dart packages listed in [`pubspec.yaml`](mobile/pubspec.yaml) (MIT, BSD and Apache-2.0).

**Note on app builds:** the app's Bluetooth plugin `flutter_blue_plus` has its own license that allows free use only for non-commercial purposes (the app selects `License.nonprofit`). Built apps include the plugin, so they fall under its terms too: commercial use needs a commercial license from its authors, or the plugin replaced with a permissively licensed one.
