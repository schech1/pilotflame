/*
 * Rendezvous channels for pub/sub tunnels (MQTT topics, Nostr "t" tags).
 *
 *   K_rv        = SHA-256("GH-RV-1" || inst || x_pk || ed_pk)          (members only:
 *                 x_pk/ed_pk are distributed in invites, never published)
 *   device(e)   = hex(HMAC-SHA256(K_rv, "dev" || be64(e)))[0:32]       e = unix_time / 300
 *   client(sid,e) = hex(HMAC-SHA256(K_rv, "cli" || sid[8] || be64(e)))[0:32]
 *
 * A broker/relay only sees random-looking channel names; the device channel
 * changes every 5 minutes (devices listen on e-1, e, e+1 for clock skew).
 *
 * Relay v2, both directions, exactly GH_RV_PACKET_LEN bytes:
 *   [random nonce 12][ChaCha20-Poly1305 ciphertext + tag 16]
 *   plaintext = [version 2][sid 8][frame length be16][frame][zero padding]
 *   key = HMAC-SHA256(K_rv, "GH-RELAY-2/c2d" or "GH-RELAY-2/d2c" || topic)
 *   associated data = topic (32 ASCII bytes). Empty frame = close.
 * MQTT uses the bare rendezvous name without a protocol-specific prefix.
 * Both channels rotate; the SID and real length are never sent in the clear.
 * Noise still authenticates peers. Invite holders know K_rv; timing, packet
 * counts, MQTT connections and Nostr metadata remain observable.
 */
#pragma once
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define GH_RV_EPOCH_S 300
#define GH_RV_TOPIC_LEN 32 /* hex chars */
#define GH_RV_VERSION 0x02
#define GH_RV_PACKET_LEN 4352
#define GH_RV_MAX_FRAME 4096
#define GH_RV_MAX_FRAME_IN 2048

void gh_rv_key(const uint8_t inst[16], const uint8_t x_pk[32], const uint8_t ed_pk[32], uint8_t key[32]);
void gh_rv_device_topic(const uint8_t key[32], uint64_t epoch, char out[GH_RV_TOPIC_LEN + 1]);
void gh_rv_client_topic(const uint8_t key[32], const uint8_t sid[8], uint64_t epoch, char out[GH_RV_TOPIC_LEN + 1]);

/* Fixed-size authenticated envelope. Output buffers require PACKET_LEN / frame_cap
 * bytes respectively. Rejects legacy packets; returns 0 on success, -1 otherwise.
 * On open failure, sid/frame/len are cleared. Nonces come from libsodium's CSPRNG. */
int gh_rv_seal(const uint8_t key[32], const char *topic, bool to_device, const uint8_t sid[8],
               const uint8_t *frame, size_t len, uint8_t out[GH_RV_PACKET_LEN]);
int gh_rv_open(const uint8_t key[32], const char *topic, bool to_device, const uint8_t *packet,
               size_t packet_len, uint8_t sid[8], uint8_t *frame, size_t frame_cap, size_t *len);
