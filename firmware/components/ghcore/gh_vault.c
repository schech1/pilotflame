/* Pilotflame vault – see gh_vault.h. No logging by design. */
#include "gh_vault.h"
#include "gh_noise.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sodium.h>
#include "cJSON.h"

#define XN 24 /* XChaCha20 nonce */
#define UNLOCK_PROLOGUE "Pilotflame-Unlock/1"

static void hkdf_kek(uint8_t out[32], const uint8_t inst[16], const uint8_t ds[32], const uint8_t hs[32])
{
    /* HKDF-SHA256 (RFC 5869): PRK = HMAC(salt, ikm); OKM = HMAC(PRK, info || 0x01) */
    static const uint8_t salt[] = "GH-KEK-1";
    uint8_t prk[32], ikm[64];
    memcpy(ikm, ds, 32);
    memcpy(ikm + 32, hs, 32);
    crypto_auth_hmacsha256_state st;
    crypto_auth_hmacsha256_init(&st, salt, sizeof(salt) - 1);
    crypto_auth_hmacsha256_update(&st, ikm, 64);
    crypto_auth_hmacsha256_final(&st, prk);
    const uint8_t one = 1;
    crypto_auth_hmacsha256_init(&st, prk, 32);
    crypto_auth_hmacsha256_update(&st, inst, 16);
    crypto_auth_hmacsha256_update(&st, &one, 1);
    crypto_auth_hmacsha256_final(&st, out);
    sodium_memzero(prk, sizeof(prk));
    sodium_memzero(ikm, sizeof(ikm));
    sodium_memzero(&st, sizeof(st));
}

static void ad_seal(uint8_t ad[25], const uint8_t inst[16])
{
    memcpy(ad, "GH-SEAL-1", 9);
    memcpy(ad + 9, inst, 16);
}

static void ad_wrap(uint8_t ad[57], const uint8_t inst[16], const uint8_t pk[32])
{
    memcpy(ad, "GH-WRAP-1", 9);
    memcpy(ad + 9, inst, 16);
    memcpy(ad + 25, pk, 32);
}

int gh_vault_wrap(const uint8_t inst[16], const uint8_t ds[32], const uint8_t hs[32], const uint8_t hpk[32],
                  const uint8_t dek[32], uint8_t wrap[GH_VAULT_WRAP_LEN])
{
    uint8_t kek[32], ad[57];
    hkdf_kek(kek, inst, ds, hs);
    ad_wrap(ad, inst, hpk);
    randombytes_buf(wrap, XN);
    unsigned long long cl;
    crypto_aead_xchacha20poly1305_ietf_encrypt(wrap + XN, &cl, dek, 32, ad, sizeof(ad), NULL, wrap, kek);
    sodium_memzero(kek, sizeof(kek));
    return 0;
}

int gh_vault_unwrap(const uint8_t inst[16], const uint8_t ds[32], const uint8_t hs[32], const uint8_t hpk[32],
                    const uint8_t wrap[GH_VAULT_WRAP_LEN], uint8_t dek[32])
{
    uint8_t kek[32], ad[57];
    hkdf_kek(kek, inst, ds, hs);
    ad_wrap(ad, inst, hpk);
    unsigned long long pl;
    int r = crypto_aead_xchacha20poly1305_ietf_decrypt(dek, &pl, NULL, wrap + XN, 48, ad, sizeof(ad), wrap, kek);
    sodium_memzero(kek, sizeof(kek));
    return (r == 0 && pl == 32) ? 0 : -1;
}

int gh_vault_reseal(const uint8_t inst[16], const uint8_t dek[32], const uint8_t *b, size_t blen,
                    uint8_t *out, size_t cap, size_t *olen)
{
    if (cap < blen + GH_VAULT_OVERHEAD) {
        return -1;
    }
    uint8_t ad[25];
    ad_seal(ad, inst);
    randombytes_buf(out, XN);
    unsigned long long cl;
    crypto_aead_xchacha20poly1305_ietf_encrypt(out + XN, &cl, b, blen, ad, sizeof(ad), NULL, out, dek);
    *olen = XN + (size_t)cl;
    return 0;
}

int gh_vault_seal_new(const uint8_t inst[16], const uint8_t ds[32], const uint8_t hs[32], const uint8_t hpk[32],
                      const uint8_t *b, size_t blen, uint8_t *sealed, size_t cap, size_t *slen,
                      uint8_t wrap[GH_VAULT_WRAP_LEN], uint8_t dek[32])
{
    randombytes_buf(dek, 32);
    if (gh_vault_reseal(inst, dek, b, blen, sealed, cap, slen) != 0) {
        sodium_memzero(dek, 32);
        return -1;
    }
    return gh_vault_wrap(inst, ds, hs, hpk, dek, wrap);
}

int gh_vault_open(const uint8_t inst[16], const uint8_t dek[32], const uint8_t *s, size_t slen,
                  uint8_t *out, size_t cap, size_t *olen)
{
    if (slen < GH_VAULT_OVERHEAD || cap < slen - GH_VAULT_OVERHEAD) {
        return -1;
    }
    uint8_t ad[25];
    ad_seal(ad, inst);
    unsigned long long pl;
    if (crypto_aead_xchacha20poly1305_ietf_decrypt(out, &pl, NULL, s + XN, slen - XN, ad, sizeof(ad), s, dek) != 0) {
        return -1;
    }
    *olen = (size_t)pl;
    return 0;
}

/* ------------------------------------------------------------ unlock */

struct gh_unlock {
    gh_unlock_cfg_t cfg;
    gh_hs_t hs;
    gh_cipher_t tx, rx;
    int step; /* 0 idle, 1 handshake done (expect secret), 2 done */
    int holder;
    uint8_t holder_pk[32];
    uint8_t secret[32];
    int64_t holder_time; /* holder's wall clock (unix s) from the unlock message, 0 if absent */
    uint32_t fails;
    uint64_t locked_until;
};

gh_unlock_t *gh_unlock_new(const gh_unlock_cfg_t *cfg)
{
    if (gh_noise_global_init() != 0) {
        return NULL;
    }
    gh_unlock_t *u = calloc(1, sizeof(*u));
    if (u) {
        u->cfg = *cfg;
    }
    return u;
}

void gh_unlock_free(gh_unlock_t *u)
{
    if (u) {
        sodium_memzero(u, sizeof(*u));
        free(u);
    }
}

static gh_unlock_result_t fail(gh_unlock_t *u, uint64_t now)
{
    gh_hs_wipe(&u->hs);
    gh_cipher_wipe(&u->tx);
    gh_cipher_wipe(&u->rx);
    u->step = 0;
    if (++u->fails >= GH_UNLOCK_MAX_FAILS) {
        /* exponential lockout: 60 s, 120 s, ... capped at 1 h */
        uint32_t ex = u->fails - GH_UNLOCK_MAX_FAILS;
        uint64_t d = 60000ULL << (ex > 6 ? 6 : ex);
        u->locked_until = now + (d > 3600000ULL ? 3600000ULL : d);
    }
    return GH_UNLOCK_REJECT;
}

gh_unlock_result_t gh_unlock_handle(gh_unlock_t *u, uint64_t now, const uint8_t *in, size_t ilen,
                                    uint8_t *out, size_t cap, size_t *olen)
{
    *olen = 0;
    if (now < u->locked_until) {
        return GH_UNLOCK_LOCKED_OUT;
    }
    if (ilen < 1 || ilen > 1024 || u->step == 2) {
        return fail(u, now);
    }
    uint8_t prologue[sizeof(UNLOCK_PROLOGUE) - 1 + 16];
    memcpy(prologue, UNLOCK_PROLOGUE, sizeof(UNLOCK_PROLOGUE) - 1);
    memcpy(prologue + sizeof(UNLOCK_PROLOGUE) - 1, u->cfg.inst, 16);
    uint8_t tmp[1024];
    size_t pl = 0;

    if (in[0] == 0x01) {
        /* a new handshake always restarts the state machine */
        gh_cipher_wipe(&u->tx);
        gh_cipher_wipe(&u->rx);
        u->step = 0;
        if (ilen < 2 || in[1] != 1) {
            return fail(u, now);
        }
        gh_hs_init(&u->hs, false, prologue, sizeof(prologue), u->cfg.unlock_sk, NULL);
        if (gh_hs_read_msg1(&u->hs, in + 2, ilen - 2, tmp, sizeof(tmp), &pl) != 0) {
            return fail(u, now);
        }
        const uint8_t *rs = gh_hs_remote_static(&u->hs);
        bool owner = sodium_memcmp(rs, u->cfg.owner_pk, 32) == 0;
        bool rec = u->cfg.has_recovery && sodium_memcmp(rs, u->cfg.recovery_pk, 32) == 0;
        if (!owner && !rec) {
            return fail(u, now);
        }
        u->holder = owner ? GH_HOLDER_OWNER : GH_HOLDER_RECOVERY;
        memcpy(u->holder_pk, rs, 32);
        char boot[32], js[64];
        sodium_bin2base64(boot, sizeof(boot), u->cfg.boot, 16, sodium_base64_VARIANT_URLSAFE_NO_PADDING);
        int jl = snprintf(js, sizeof(js), "{\"boot\":\"%s\"}", boot);
        size_t ml = 0;
        if (cap < 1 + 32 + 16 + (size_t)jl ||
            gh_hs_write_msg2(&u->hs, (const uint8_t *)js, (size_t)jl, out + 1, cap - 1, &ml) != 0 ||
            gh_hs_split(&u->hs, &u->tx, &u->rx, NULL) != 0) {
            return fail(u, now);
        }
        out[0] = 0x02;
        *olen = ml + 1;
        u->step = 1;
        return GH_UNLOCK_CONTINUE;
    }
    if (in[0] != 0x03 || u->step != 1 || ilen < 1 + 16 || ilen - 1 - 16 > sizeof(tmp) - 1) {
        return fail(u, now);
    }
    pl = ilen - 1 - 16;
    if (gh_cipher_decrypt(&u->rx, NULL, 0, in + 1, ilen - 1, tmp) != 0) {
        return fail(u, now);
    }
    cJSON *j = cJSON_ParseWithLength((const char *)tmp, pl);
    sodium_memzero(tmp, sizeof(tmp));
    const cJSON *b = cJSON_GetObjectItemCaseSensitive(j, "boot");
    const cJSON *s = cJSON_GetObjectItemCaseSensitive(j, "secret");
    const cJSON *now_s = cJSON_GetObjectItemCaseSensitive(j, "now");
    u->holder_time = cJSON_IsNumber(now_s) && now_s->valuedouble > 0 ? (int64_t)now_s->valuedouble : 0;
    uint8_t bootb[32], sec[40];
    size_t bl = 0, sl = 0;
    bool ok = cJSON_IsString(b) && cJSON_IsString(s) &&
              sodium_base642bin(bootb, sizeof(bootb), b->valuestring, strlen(b->valuestring), NULL, &bl, NULL,
                                sodium_base64_VARIANT_URLSAFE_NO_PADDING) == 0 && bl == 16 &&
              sodium_memcmp(bootb, u->cfg.boot, 16) == 0 &&
              sodium_base642bin(sec, sizeof(sec), s->valuestring, strlen(s->valuestring), NULL, &sl, NULL,
                                sodium_base64_VARIANT_URLSAFE_NO_PADDING) == 0 && sl == 32;
    if (cJSON_IsString(s)) {
        sodium_memzero(s->valuestring, strlen(s->valuestring));
    }
    cJSON_Delete(j);
    if (!ok) {
        sodium_memzero(sec, sizeof(sec));
        return fail(u, now);
    }
    memcpy(u->secret, sec, 32);
    sodium_memzero(sec, sizeof(sec));
    static const char resp[] = "{\"ok\":true}";
    if (cap < 1 + sizeof(resp) - 1 + 16) {
        return fail(u, now);
    }
    gh_cipher_encrypt(&u->tx, NULL, 0, (const uint8_t *)resp, sizeof(resp) - 1, out + 1);
    out[0] = 0x03;
    *olen = 1 + sizeof(resp) - 1 + 16;
    u->step = 2;
    return GH_UNLOCK_DONE;
}

const uint8_t *gh_unlock_secret(const gh_unlock_t *u, int *holder)
{
    if (u->step != 2) {
        return NULL;
    }
    if (holder) {
        *holder = u->holder;
    }
    return u->secret;
}

const uint8_t *gh_unlock_holder_pk(const gh_unlock_t *u) { return u->holder_pk; }

int64_t gh_unlock_holder_time(const gh_unlock_t *u) { return u->step == 2 ? u->holder_time : 0; }
