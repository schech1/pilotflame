/*
 * Pilotflame vault: Owner Unlock + sealed operating secrets (platform independent).
 *
 * Envelope encryption:
 *   DEK                      random 32 bytes, only ever in RAM while unlocked
 *   sealed   = XChaCha20-Poly1305(DEK, bundle, ad="GH-SEAL-1"||inst)
 *   KEK_x    = HKDF-SHA256(salt="GH-KEK-1", ikm = device_secret || holder_secret, info = inst)
 *   wrap_x   = XChaCha20-Poly1305(KEK_x, DEK, ad="GH-WRAP-1"||inst||holder_pk)
 * holder = owner smartphone (secret kept in the phone's hardware-protected store)
 *          or an optional offline recovery key.
 * device_secret lives in NVS (flash-encrypted in production). Neither the device
 * alone nor the holder secret alone can open the vault.
 *
 * Unlock protocol (BLE endpoint "gh-unlock", carried as opaque frames):
 *   app -> dev  [0x01][ver][Noise IK msg1]      prologue "Pilotflame-Unlock/1"||inst
 *   dev -> app  [0x02][Noise IK msg2]           payload {"boot":<b64u boot id>}
 *   app -> dev  [0x03][Noise ct]                payload {"boot":..,"secret":<b64u 32>}
 *   dev -> app  [0x03][Noise ct]                payload {"ok":true}
 * The initiator static key must equal the registered owner or recovery key.
 * Fresh ephemerals on both sides + boot binding => old unlock transcripts
 * cannot be replayed (not even within the same boot).
 */
#pragma once
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define GH_VAULT_WRAP_LEN (24 + 32 + 16)
#define GH_VAULT_OVERHEAD (24 + 16)
#define GH_UNLOCK_MAX_FAILS 5

enum { GH_HOLDER_OWNER = 0, GH_HOLDER_RECOVERY = 1 };

/* Seal bundle under a fresh DEK and wrap the DEK for the holder.
 * dek_out (32) receives the DEK (keep in RAM to re-seal while unlocked). */
int gh_vault_seal_new(const uint8_t inst[16], const uint8_t device_secret[32],
                      const uint8_t holder_secret[32], const uint8_t holder_pk[32],
                      const uint8_t *bundle, size_t blen,
                      uint8_t *sealed_out, size_t sealed_cap, size_t *sealed_len,
                      uint8_t wrap_out[GH_VAULT_WRAP_LEN], uint8_t dek_out[32]);
/* additional holder (recovery key) for an existing DEK */
int gh_vault_wrap(const uint8_t inst[16], const uint8_t device_secret[32], const uint8_t holder_secret[32],
                  const uint8_t holder_pk[32], const uint8_t dek[32], uint8_t wrap_out[GH_VAULT_WRAP_LEN]);
/* re-seal a changed bundle with the existing DEK (fresh nonce) */
int gh_vault_reseal(const uint8_t inst[16], const uint8_t dek[32], const uint8_t *bundle, size_t blen,
                    uint8_t *sealed_out, size_t sealed_cap, size_t *sealed_len);
int gh_vault_unwrap(const uint8_t inst[16], const uint8_t device_secret[32], const uint8_t holder_secret[32],
                    const uint8_t holder_pk[32], const uint8_t wrap[GH_VAULT_WRAP_LEN], uint8_t dek_out[32]);
int gh_vault_open(const uint8_t inst[16], const uint8_t dek[32], const uint8_t *sealed, size_t slen,
                  uint8_t *bundle_out, size_t cap, size_t *blen);

/* ---- unlock responder (device side) ---- */
typedef struct gh_unlock gh_unlock_t;

typedef struct {
    uint8_t inst[16];
    uint8_t boot[16];
    uint8_t unlock_sk[32];   /* device unlock static key (X25519) */
    uint8_t owner_pk[32];
    uint8_t recovery_pk[32];
    bool has_recovery;
} gh_unlock_cfg_t;

typedef enum {
    GH_UNLOCK_CONTINUE = 0,  /* reply in out, wait for next frame          */
    GH_UNLOCK_DONE = 1,      /* secret available, reply in out             */
    GH_UNLOCK_REJECT = -1,   /* protocol / auth failure (counted)          */
    GH_UNLOCK_LOCKED_OUT = -2,
} gh_unlock_result_t;

gh_unlock_t *gh_unlock_new(const gh_unlock_cfg_t *cfg);
void gh_unlock_free(gh_unlock_t *u);
/* now_ms: monotonic time for lockout handling */
gh_unlock_result_t gh_unlock_handle(gh_unlock_t *u, uint64_t now_ms, const uint8_t *in, size_t ilen,
                                    uint8_t *out, size_t cap, size_t *olen);
/* after DONE: holder secret (32) + which holder; wiped by gh_unlock_free */
const uint8_t *gh_unlock_secret(const gh_unlock_t *u, int *holder);
const uint8_t *gh_unlock_holder_pk(const gh_unlock_t *u);
/* Wall-clock time (unix seconds) the authenticated holder sent with the unlock,
 * 0 if none. Lets the hub join the time-based relay channels before NTP. */
int64_t gh_unlock_holder_time(const gh_unlock_t *u);

#ifdef __cplusplus
}
#endif
