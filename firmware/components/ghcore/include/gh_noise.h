/*
 * Pilotflame – Noise Protocol Framework, pattern IK only.
 *   Noise_IK_25519_ChaChaPoly_SHA256  (https://noiseprotocol.org/noise.html, rev 34)
 *
 * Implemented strictly after the specification on top of libsodium primitives
 * (X25519, ChaCha20-Poly1305 IETF, SHA-256, HMAC-SHA-256). No custom crypto.
 * Validated against the independent "noiseprotocol" Python implementation
 * (dev/tests/security/test_noise_interop.py).
 *
 * Platform independent: builds for ESP-IDF and for the host (unit tests).
 */
#pragma once
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define GH_NOISE_KEYLEN 32
#define GH_NOISE_TAGLEN 16
#define GH_NOISE_MAXMSG 65535
/* msg1 = e(32) + enc(s)(48) + enc(payload)(+16) */
#define GH_NOISE_MSG1_OVERHEAD (32 + 48 + 16)
/* msg2 = e(32) + enc(payload)(+16) */
#define GH_NOISE_MSG2_OVERHEAD (32 + 16)

enum {
    GH_NOISE_OK = 0,
    GH_NOISE_ERR_STATE = -1,
    GH_NOISE_ERR_LEN = -2,
    GH_NOISE_ERR_DECRYPT = -3,
    GH_NOISE_ERR_DH = -4,
    GH_NOISE_ERR_NONCE = -5,
};

typedef struct {
    uint8_t k[GH_NOISE_KEYLEN];
    uint64_t n;
    bool has_key;
} gh_cipher_t;

typedef struct {
    gh_cipher_t cs;
    uint8_t ck[32];
    uint8_t h[32];
    bool initiator;
    int step; /* 0: expect msg1, 1: expect msg2, 2: done */
    uint8_t s_sk[32], s_pk[32];
    uint8_t e_sk[32], e_pk[32];
    uint8_t rs[32], re[32];
    bool e_fixed; /* test vectors only */
} gh_hs_t;

/* Returns 0 on success. Must be called once before any other function. */
int gh_noise_global_init(void);

/* Initiator: rs = responder static public key (known in advance, IK).
 * Responder: rs must be NULL. */
int gh_hs_init(gh_hs_t *hs, bool initiator, const uint8_t *prologue, size_t prologue_len,
               const uint8_t s_sk[32], const uint8_t *rs);

/* Test-vector support: fix the ephemeral private key. Never use in production code. */
void gh_hs_set_ephemeral_for_test(gh_hs_t *hs, const uint8_t e_sk[32]);

int gh_hs_write_msg1(gh_hs_t *hs, const uint8_t *payload, size_t plen,
                     uint8_t *out, size_t cap, size_t *olen);
int gh_hs_read_msg1(gh_hs_t *hs, const uint8_t *in, size_t ilen,
                    uint8_t *payload, size_t cap, size_t *plen);
int gh_hs_write_msg2(gh_hs_t *hs, const uint8_t *payload, size_t plen,
                     uint8_t *out, size_t cap, size_t *olen);
int gh_hs_read_msg2(gh_hs_t *hs, const uint8_t *in, size_t ilen,
                    uint8_t *payload, size_t cap, size_t *plen);

/* After the handshake: derive transport ciphers. Wipes handshake secrets.
 * handshake_hash (32 bytes, optional) receives h for channel binding. */
int gh_hs_split(gh_hs_t *hs, gh_cipher_t *send, gh_cipher_t *recv, uint8_t *handshake_hash);

/* Peer static key learned by the responder (after read_msg1). */
const uint8_t *gh_hs_remote_static(const gh_hs_t *hs);

int gh_cipher_encrypt(gh_cipher_t *c, const uint8_t *ad, size_t adlen,
                      const uint8_t *pt, size_t ptlen, uint8_t *out /* ptlen+16 */);
int gh_cipher_decrypt(gh_cipher_t *c, const uint8_t *ad, size_t adlen,
                      const uint8_t *ct, size_t ctlen, uint8_t *out /* ctlen-16 */);
void gh_cipher_rekey(gh_cipher_t *c);

void gh_hs_wipe(gh_hs_t *hs);
void gh_cipher_wipe(gh_cipher_t *c);

/* X25519 keypair from the platform CSPRNG (libsodium randombytes). */
void gh_x25519_keypair(uint8_t pk[32], uint8_t sk[32]);
void gh_x25519_public(uint8_t pk[32], const uint8_t sk[32]);

#ifdef __cplusplus
}
#endif
