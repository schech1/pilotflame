# Development

[README](../README.md) · [How it works](how-it-works.md) · [Options](options.md) · [Security](security.md) · [Development](development.md)

Clone with the secp256k1 submodule (used for Nostr signatures):

```sh
git clone --recursive <repository URL>
# or, in an existing clone:
git submodule update --init
```

Everything only needed for development lives in [`dev/`](../dev/): the Python reference client and hub simulator (`dev/tools/`), the test suites and fuzzer (`dev/tests/`), interoperability vectors (`dev/test_vectors/`), the ESP-IDF wrapper `dev/idf.sh` and a Docker build environment (`dev/docker/`).

Without a local ESP-IDF, build in Docker:

```sh
docker compose -f dev/docker/docker-compose.yml run --rm firmware-builder
```

## Hardware and tools

The development setup uses an ESP32 with 4 MB flash, an SSD1306 OLED on I²C SDA 21 / SCL 22, and the BOOT button on GPIO 0. LED, button and OLED pins are configurable in [`Kconfig.projbuild`](../firmware/main/Kconfig.projbuild). The status LED is held off by default; `GH_LED_ENABLED` enables its status patterns when explicitly selected. Wi-Fi provisioning targets 2.4 GHz networks.

**ESP32-C3 (e.g. SuperMini, no display):** build the headless variant in its own build folder; its settings come from [`sdkconfig.defaults.esp32c3`](../firmware/sdkconfig.defaults.esp32c3). It uses the BOOT button (GPIO 9) and the blue LED (GPIO 8), supports Secure Boot V2 and flash encryption, and has more RAM than the classic ESP32.

```sh
cd firmware
idf.py -B build-c3 -D SDKCONFIG=sdkconfig.c3 set-target esp32c3
idf.py -B build-c3 -D SDKCONFIG=sdkconfig.c3 -p <serial-port> flash
```

On the classic ESP32 the display is optional and detected at boot. Without one the hub runs normally, but you need another way to read the **setup code** (and the claim code used during recovery): development builds print it on USB serial as `GH:DEV_SETUP_PW`. Enabling `GH_LED_ENABLED` gives at least status blink patterns (setup, Wi-Fi, ready, locked).

The code has been developed with ESP-IDF **5.5.1**, Flutter **3.51 master / Dart 3.12 prerelease**, Xcode **27.2**. The Dart SDK constraint is recorded in [`pubspec.yaml`](../mobile/pubspec.yaml). These describe the tested development environment, not compatibility guarantees for every toolchain release.

## ESP32 development firmware

With ESP-IDF 5.5.1 activated, from the repository root:

```sh
cd firmware
idf.py build
idf.py -p <serial-port> -b 921600 flash
```

For the local EIM installation, [`dev/idf.sh`](../dev/idf.sh) loads the ESP-IDF environment; `IDF_ACTIVATE` can override its activation-script path. A fresh development configuration can be selected using:

```sh
cd firmware
idf.py -D SDKCONFIG_DEFAULTS="sdkconfig.defaults;sdkconfig.defaults.development" menuconfig
idf.py build
```

An existing `sdkconfig` takes precedence over defaults; inspect the selected security profile in `menuconfig`. Development configuration does not provision production security.

The production defaults enable security features that can irreversibly burn eFuses. The current ESP32 rev 1 development hardware lacks Secure Boot V2 support. Production provisioning has not been validated on hardware and there is no provisioning script yet. Do not treat those defaults as a ready-to-run production installation procedure.

## iOS app

```sh
cd mobile
flutter pub get
cp ios/Flutter/Local.xcconfig.example ios/Flutter/Local.xcconfig   # put your Apple team ID here (untracked)
open ios/Runner.xcworkspace
```

Choose your physical iPhone in Xcode, select the **Runner** scheme, then build and run. Its Run action uses **Release** with the debugger disabled, so the installed app can also launch directly from the iPhone Home Screen after Xcode disconnects. Rebuild and install once after switching schemes; an already installed Debug build remains a Debug build.

Use the separate **Runner Debug** scheme for breakpoints and simulator development. Flutter Debug builds on physical iOS devices require the development/debugger launch path and are unsuitable for standalone Home Screen use. See [Flutter build modes](https://docs.flutter.dev/testing/build-modes). Test actions still use Debug, and archives use Release.

Allow Bluetooth, local-network and camera access when needed. A simulator can exercise local networking and protocol/UI development; it cannot substitute for physical Bluetooth and Secure Enclave validation.

## Self-hosted server

[`server/`](../server/) contains a small Docker Compose setup for your own MQTT relay (Mosquitto, password, no storage, no logs) and ntfy (only `gh-` topics open). Either set your domain and e-mail in `.env` (open ports, Let's Encrypt via Caddy) or your domain and a Cloudflare Tunnel token (no open ports), or `GH_TUNNEL=external` if cloudflared already runs on another machine. Run `./setup.sh` and scan the printed code in the app under **Settings → Self-hosted server**. See [`server/README.md`](../server/README.md).

## Automated verification

The host build needs a C compiler, libsodium, `pkg-config`, and ESP-IDF’s cJSON sources. Set `CJSON_DIR` if they are not found automatically. The Python suites use `pytest`, `cryptography`, `noiseprotocol`, and `websockets`; the simulator uses the repository-local `.venv`.

```sh
python3 -m venv .venv
.venv/bin/pip install pytest cryptography noiseprotocol websockets

# Actual firmware core compiled for the host, plus ASan/UBSan fuzzer
./dev/tests/host/build.sh
./build/host/fuzz_hub 40000
.venv/bin/pytest -q dev/tests

# Dart cryptography, relay interoperability, connection lifecycle and C-hub E2E
cd mobile
flutter test
```

Public relay tests are opt-in and send synthetic data to external infrastructure:

```sh
cd mobile
flutter test --tags network --run-skipped test/public_relay_test.dart
```

The latest recorded local checks passed **67 Flutter tests**, **66 Python tests**, and 40,000 fuzz iterations; public-network cases were skipped where configured. The opt-in network suite also covers MQTT channel rotation on all three default brokers (`test/mqtt_rotation_test.dart`). These results validate tested behavior, not an independent security certification. Bluetooth setup and owner completion were run on a physical iPhone with its hotspot; the direct path has been tested with real UDP sockets on one machine, not yet between two phones on different networks.

## Continuous integration and releases

[`.github/workflows/ci.yml`](../.github/workflows/ci.yml) runs on every push: the host build of the firmware core, the fuzzer, the Python and Flutter suites, and firmware builds for ESP32 and ESP32-C3.

Pushing a tag such as `v0.2.0` runs [`release.yml`](../.github/workflows/release.yml): it builds the development firmware for both chips as single images (`pilotflame-esp32.bin`, `pilotflame-esp32c3.bin`, flashed at offset `0x0`), attaches them with checksums to a GitHub release, and publishes the browser flasher from [`dev/flasher/`](../dev/flasher/) ([ESP Web Tools](https://esphome.github.io/esp-web-tools/)) on GitHub Pages. Enable Pages once under *Settings → Pages → Source: GitHub Actions*.
