#include "gh_rendezvous.h"

#include <string.h>
#include <stdlib.h>
#include <sodium.h>

void gh_rv_key(const uint8_t inst[16], const uint8_t x_pk[32], const uint8_t ed_pk[32], uint8_t key[32])
{
    crypto_hash_sha256_state st;
    crypto_hash_sha256_init(&st);
    crypto_hash_sha256_update(&st, (const uint8_t *)"GH-RV-1", 7);
    crypto_hash_sha256_update(&st, inst, 16);
    crypto_hash_sha256_update(&st, x_pk, 32);
    crypto_hash_sha256_update(&st, ed_pk, 32);
    crypto_hash_sha256_final(&st, key);
}

static void topic(const uint8_t key[32], const char *label, const uint8_t *d, size_t dl, char out[GH_RV_TOPIC_LEN + 1])
{
    uint8_t mac[32];
    crypto_auth_hmacsha256_state st;
    crypto_auth_hmacsha256_init(&st, key, 32);
    crypto_auth_hmacsha256_update(&st, (const uint8_t *)label, 3);
    crypto_auth_hmacsha256_update(&st, d, dl);
    crypto_auth_hmacsha256_final(&st, mac);
    sodium_bin2hex(out, GH_RV_TOPIC_LEN + 1, mac, GH_RV_TOPIC_LEN / 2);
}

void gh_rv_device_topic(const uint8_t key[32], uint64_t epoch, char out[GH_RV_TOPIC_LEN + 1])
{
    uint8_t be[8];
    for (int i = 0; i < 8; i++) {
        be[i] = (uint8_t)(epoch >> (56 - 8 * i));
    }
    topic(key, "dev", be, 8, out);
}

void gh_rv_client_topic(const uint8_t key[32], const uint8_t sid[8], uint64_t epoch, char out[GH_RV_TOPIC_LEN + 1])
{
    uint8_t d[16];
    memcpy(d, sid, 8);
    for (int i = 0; i < 8; i++) {
        d[8 + i] = (uint8_t)(epoch >> (56 - 8 * i));
    }
    topic(key, "cli", d, sizeof(d), out);
}

#define NONCE_LEN crypto_aead_chacha20poly1305_ietf_NPUBBYTES
#define PLAIN_LEN (GH_RV_PACKET_LEN - NONCE_LEN - crypto_aead_chacha20poly1305_ietf_ABYTES)
#define HEADER_LEN 11

static int packet_key(const uint8_t key[32], const char *t, bool to_device, uint8_t out[32])
{
    if (!t || strlen(t) != GH_RV_TOPIC_LEN) {
        return -1;
    }
    const char *label = to_device ? "GH-RELAY-2/c2d" : "GH-RELAY-2/d2c";
    crypto_auth_hmacsha256_state st;
    crypto_auth_hmacsha256_init(&st, key, 32);
    crypto_auth_hmacsha256_update(&st, (const uint8_t *)label, strlen(label));
    crypto_auth_hmacsha256_update(&st, (const uint8_t *)t, GH_RV_TOPIC_LEN);
    crypto_auth_hmacsha256_final(&st, out);
    return 0;
}

int gh_rv_seal(const uint8_t key[32], const char *t, bool to_device, const uint8_t sid[8],
               const uint8_t *frame, size_t len, uint8_t out[GH_RV_PACKET_LEN])
{
    uint8_t k[32];
    if (len > (to_device ? GH_RV_MAX_FRAME_IN : GH_RV_MAX_FRAME) || (len && !frame) ||
        packet_key(key, t, to_device, k) != 0) {
        return -1;
    }
    /* Heap, not the ESP32 task stack (this buffer is larger than 4 KiB). */
    uint8_t *plain = calloc(1, PLAIN_LEN);
    int r = -1;
    if (plain) {
        plain[0] = GH_RV_VERSION;
        memcpy(plain + 1, sid, 8);
        plain[9] = (uint8_t)(len >> 8);
        plain[10] = (uint8_t)len;
        if (len) {
            memcpy(plain + HEADER_LEN, frame, len);
        }
        randombytes_buf(out, NONCE_LEN);
        r = crypto_aead_chacha20poly1305_ietf_encrypt(out + NONCE_LEN, NULL, plain, PLAIN_LEN,
                (const uint8_t *)t, GH_RV_TOPIC_LEN, NULL, out, k);
        sodium_memzero(plain, PLAIN_LEN);
        free(plain);
    }
    sodium_memzero(k, sizeof(k));
    return r;
}

int gh_rv_open(const uint8_t key[32], const char *t, bool to_device, const uint8_t *packet,
               size_t packet_len, uint8_t sid[8], uint8_t *frame, size_t frame_cap, size_t *len)
{
    *len = 0;
    sodium_memzero(sid, 8);
    sodium_memzero(frame, frame_cap);
    uint8_t k[32];
    if (packet_len != GH_RV_PACKET_LEN || packet_key(key, t, to_device, k) != 0) {
        return -1;
    }
    uint8_t *plain = malloc(PLAIN_LEN);
    int r = -1;
    if (plain) {
        if (crypto_aead_chacha20poly1305_ietf_decrypt(plain, NULL, NULL, packet + NONCE_LEN,
                packet_len - NONCE_LEN, (const uint8_t *)t, GH_RV_TOPIC_LEN, packet, k) == 0) {
            size_t fl = ((size_t)plain[9] << 8) | plain[10];
            if (plain[0] == GH_RV_VERSION && fl <= (to_device ? GH_RV_MAX_FRAME_IN : GH_RV_MAX_FRAME) && fl <= frame_cap) {
                memcpy(sid, plain + 1, 8);
                memcpy(frame, plain + HEADER_LEN, fl);
                *len = fl;
                r = 0;
            }
        }
        sodium_memzero(plain, PLAIN_LEN);
        free(plain);
    }
    sodium_memzero(k, sizeof(k));
    return r;
}
