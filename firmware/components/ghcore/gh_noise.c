/*
 * Noise_IK_25519_ChaChaPoly_SHA256 – see gh_noise.h.
 * Section references refer to the Noise specification revision 34.
 */
#include "gh_noise.h"

#include <string.h>
#include <sodium.h>

#define PROTOCOL_NAME "Noise_IK_25519_ChaChaPoly_SHA256"

int gh_noise_global_init(void)
{
    return sodium_init() < 0 ? -1 : 0;
}

/* ---------- 4.2 crypto functions ---------- */

static int dh(uint8_t out[32], const uint8_t sk[32], const uint8_t pk[32])
{
    /* libsodium rejects low-order points (all-zero output) with -1 */
    return crypto_scalarmult(out, sk, pk) == 0 ? 0 : GH_NOISE_ERR_DH;
}

static void nonce12(uint8_t out[12], uint64_t n)
{
    memset(out, 0, 4);
    for (int i = 0; i < 8; i++) {
        out[4 + i] = (uint8_t)(n >> (8 * i)); /* little endian */
    }
}

static void hmac(uint8_t out[32], const uint8_t key[32], const uint8_t *d1, size_t l1,
                 const uint8_t *d2, size_t l2)
{
    crypto_auth_hmacsha256_state st;
    crypto_auth_hmacsha256_init(&st, key, 32);
    if (l1) {
        crypto_auth_hmacsha256_update(&st, d1, l1);
    }
    if (l2) {
        crypto_auth_hmacsha256_update(&st, d2, l2);
    }
    crypto_auth_hmacsha256_final(&st, out);
    sodium_memzero(&st, sizeof(st));
}

/* HKDF(chaining_key, input_key_material, 2) */
static void hkdf2(const uint8_t ck[32], const uint8_t *ikm, size_t ikmlen,
                  uint8_t o1[32], uint8_t o2[32])
{
    uint8_t temp[32], one = 0x01, two = 0x02, t1[32];
    hmac(temp, ck, ikm, ikmlen, NULL, 0);
    hmac(t1, temp, &one, 1, NULL, 0);
    hmac(o2, temp, t1, 32, &two, 1);
    memcpy(o1, t1, 32);
    sodium_memzero(temp, sizeof(temp));
    sodium_memzero(t1, sizeof(t1));
}

/* ---------- 5.1 CipherState ---------- */

int gh_cipher_encrypt(gh_cipher_t *c, const uint8_t *ad, size_t adlen,
                      const uint8_t *pt, size_t ptlen, uint8_t *out)
{
    if (!c->has_key) {
        if (pt != out) {
            memmove(out, pt, ptlen);
        }
        return GH_NOISE_OK;
    }
    if (c->n == UINT64_MAX) {
        return GH_NOISE_ERR_NONCE; /* 2^64-1 is reserved */
    }
    uint8_t nonce[12];
    nonce12(nonce, c->n);
    unsigned long long clen = 0;
    crypto_aead_chacha20poly1305_ietf_encrypt(out, &clen, pt, ptlen, ad, adlen, NULL, nonce, c->k);
    c->n++;
    return GH_NOISE_OK;
}

int gh_cipher_decrypt(gh_cipher_t *c, const uint8_t *ad, size_t adlen,
                      const uint8_t *ct, size_t ctlen, uint8_t *out)
{
    if (!c->has_key) {
        if (ct != out) {
            memmove(out, ct, ctlen);
        }
        return GH_NOISE_OK;
    }
    if (ctlen < GH_NOISE_TAGLEN) {
        return GH_NOISE_ERR_LEN;
    }
    if (c->n == UINT64_MAX) {
        return GH_NOISE_ERR_NONCE;
    }
    uint8_t nonce[12];
    nonce12(nonce, c->n);
    unsigned long long plen = 0;
    if (crypto_aead_chacha20poly1305_ietf_decrypt(out, &plen, NULL, ct, ctlen, ad, adlen, nonce, c->k) != 0) {
        return GH_NOISE_ERR_DECRYPT; /* nonce not incremented on failure */
    }
    c->n++;
    return GH_NOISE_OK;
}

void gh_cipher_rekey(gh_cipher_t *c)
{
    /* REKEY(k) = ENCRYPT(k, maxnonce, zerolen, zeros)[0:32] (spec 4.2) */
    uint8_t zeros[32] = {0}, out[48], nonce[12];
    nonce12(nonce, UINT64_MAX);
    unsigned long long clen = 0;
    crypto_aead_chacha20poly1305_ietf_encrypt(out, &clen, zeros, 32, NULL, 0, NULL, nonce, c->k);
    memcpy(c->k, out, 32);
    sodium_memzero(out, sizeof(out));
}

void gh_cipher_wipe(gh_cipher_t *c)
{
    sodium_memzero(c, sizeof(*c));
}

/* ---------- 5.2 SymmetricState ---------- */

static void mix_hash(gh_hs_t *hs, const uint8_t *data, size_t len)
{
    crypto_hash_sha256_state st;
    crypto_hash_sha256_init(&st);
    crypto_hash_sha256_update(&st, hs->h, 32);
    if (len) {
        crypto_hash_sha256_update(&st, data, len);
    }
    crypto_hash_sha256_final(&st, hs->h);
}

static void mix_key(gh_hs_t *hs, const uint8_t ikm[32])
{
    uint8_t tk[32];
    hkdf2(hs->ck, ikm, 32, hs->ck, tk);
    memcpy(hs->cs.k, tk, 32);
    hs->cs.n = 0;
    hs->cs.has_key = true;
    sodium_memzero(tk, sizeof(tk));
}

static int mix_dh(gh_hs_t *hs, const uint8_t sk[32], const uint8_t pk[32])
{
    uint8_t shared[32];
    int r = dh(shared, sk, pk);
    if (r == 0) {
        mix_key(hs, shared);
    }
    sodium_memzero(shared, sizeof(shared));
    return r;
}

static int encrypt_and_hash(gh_hs_t *hs, const uint8_t *pt, size_t len, uint8_t *out, size_t *olen)
{
    int r = gh_cipher_encrypt(&hs->cs, hs->h, 32, pt, len, out);
    if (r) {
        return r;
    }
    *olen = len + (hs->cs.has_key ? GH_NOISE_TAGLEN : 0);
    mix_hash(hs, out, *olen);
    return GH_NOISE_OK;
}

static int decrypt_and_hash(gh_hs_t *hs, const uint8_t *ct, size_t len, uint8_t *out, size_t *olen)
{
    /* h must be mixed with the ciphertext, keep a copy (ct may alias out) */
    uint8_t h_before[32];
    memcpy(h_before, hs->h, 32);
    size_t pl = hs->cs.has_key ? (len < GH_NOISE_TAGLEN ? 0 : len - GH_NOISE_TAGLEN) : len;
    if (hs->cs.has_key && len < GH_NOISE_TAGLEN) {
        return GH_NOISE_ERR_LEN;
    }
    mix_hash(hs, ct, len);
    int r = gh_cipher_decrypt(&hs->cs, h_before, 32, ct, len, out);
    if (r) {
        return r;
    }
    *olen = pl;
    return GH_NOISE_OK;
}

/* ---------- 5.3 HandshakeState (pattern IK) ---------- */

int gh_hs_init(gh_hs_t *hs, bool initiator, const uint8_t *prologue, size_t prologue_len,
               const uint8_t s_sk[32], const uint8_t *rs)
{
    memset(hs, 0, sizeof(*hs));
    if (initiator && rs == NULL) {
        return GH_NOISE_ERR_STATE;
    }
    hs->initiator = initiator;
    /* protocol name is exactly 32 bytes == HASHLEN -> h = name */
    _Static_assert(sizeof(PROTOCOL_NAME) - 1 == 32, "protocol name length");
    memcpy(hs->h, PROTOCOL_NAME, 32);
    memcpy(hs->ck, hs->h, 32);
    mix_hash(hs, prologue, prologue_len);
    memcpy(hs->s_sk, s_sk, 32);
    crypto_scalarmult_base(hs->s_pk, hs->s_sk);
    /* pre-message: <- s */
    if (initiator) {
        memcpy(hs->rs, rs, 32);
        mix_hash(hs, hs->rs, 32);
    } else {
        mix_hash(hs, hs->s_pk, 32);
    }
    hs->step = 0;
    return GH_NOISE_OK;
}

void gh_hs_set_ephemeral_for_test(gh_hs_t *hs, const uint8_t e_sk[32])
{
    memcpy(hs->e_sk, e_sk, 32);
    crypto_scalarmult_base(hs->e_pk, hs->e_sk);
    hs->e_fixed = true;
}

static void gen_e(gh_hs_t *hs)
{
    if (!hs->e_fixed) {
        gh_x25519_keypair(hs->e_pk, hs->e_sk);
    }
}

/* -> e, es, s, ss */
int gh_hs_write_msg1(gh_hs_t *hs, const uint8_t *payload, size_t plen,
                     uint8_t *out, size_t cap, size_t *olen)
{
    if (!hs->initiator || hs->step != 0) {
        return GH_NOISE_ERR_STATE;
    }
    if (cap < plen + GH_NOISE_MSG1_OVERHEAD || plen + GH_NOISE_MSG1_OVERHEAD > GH_NOISE_MAXMSG) {
        return GH_NOISE_ERR_LEN;
    }
    size_t off = 0, l = 0;
    int r;
    gen_e(hs);
    memcpy(out, hs->e_pk, 32);
    off += 32;
    mix_hash(hs, hs->e_pk, 32);
    if ((r = mix_dh(hs, hs->e_sk, hs->rs))) {
        return r;
    }
    if ((r = encrypt_and_hash(hs, hs->s_pk, 32, out + off, &l))) {
        return r;
    }
    off += l;
    if ((r = mix_dh(hs, hs->s_sk, hs->rs))) {
        return r;
    }
    if ((r = encrypt_and_hash(hs, payload, plen, out + off, &l))) {
        return r;
    }
    off += l;
    *olen = off;
    hs->step = 1;
    return GH_NOISE_OK;
}

int gh_hs_read_msg1(gh_hs_t *hs, const uint8_t *in, size_t ilen,
                    uint8_t *payload, size_t cap, size_t *plen)
{
    if (hs->initiator || hs->step != 0) {
        return GH_NOISE_ERR_STATE;
    }
    if (ilen < GH_NOISE_MSG1_OVERHEAD || ilen > GH_NOISE_MAXMSG || cap < ilen - GH_NOISE_MSG1_OVERHEAD) {
        return GH_NOISE_ERR_LEN;
    }
    size_t l = 0;
    int r;
    memcpy(hs->re, in, 32);
    mix_hash(hs, hs->re, 32);
    if ((r = mix_dh(hs, hs->s_sk, hs->re))) {
        return r;
    }
    uint8_t s_dec[32];
    if ((r = decrypt_and_hash(hs, in + 32, 48, s_dec, &l))) {
        return r;
    }
    memcpy(hs->rs, s_dec, 32);
    if ((r = mix_dh(hs, hs->s_sk, hs->rs))) {
        return r;
    }
    if ((r = decrypt_and_hash(hs, in + 80, ilen - 80, payload, plen))) {
        return r;
    }
    hs->step = 1;
    return GH_NOISE_OK;
}

/* <- e, ee, se */
int gh_hs_write_msg2(gh_hs_t *hs, const uint8_t *payload, size_t plen,
                     uint8_t *out, size_t cap, size_t *olen)
{
    if (hs->initiator || hs->step != 1) {
        return GH_NOISE_ERR_STATE;
    }
    if (cap < plen + GH_NOISE_MSG2_OVERHEAD || plen + GH_NOISE_MSG2_OVERHEAD > GH_NOISE_MAXMSG) {
        return GH_NOISE_ERR_LEN;
    }
    size_t l = 0;
    int r;
    gen_e(hs);
    memcpy(out, hs->e_pk, 32);
    mix_hash(hs, hs->e_pk, 32);
    if ((r = mix_dh(hs, hs->e_sk, hs->re))) {
        return r;
    }
    if ((r = mix_dh(hs, hs->e_sk, hs->rs))) {
        return r;
    }
    if ((r = encrypt_and_hash(hs, payload, plen, out + 32, &l))) {
        return r;
    }
    *olen = 32 + l;
    hs->step = 2;
    return GH_NOISE_OK;
}

int gh_hs_read_msg2(gh_hs_t *hs, const uint8_t *in, size_t ilen,
                    uint8_t *payload, size_t cap, size_t *plen)
{
    if (!hs->initiator || hs->step != 1) {
        return GH_NOISE_ERR_STATE;
    }
    if (ilen < GH_NOISE_MSG2_OVERHEAD || ilen > GH_NOISE_MAXMSG || cap < ilen - GH_NOISE_MSG2_OVERHEAD) {
        return GH_NOISE_ERR_LEN;
    }
    int r;
    memcpy(hs->re, in, 32);
    mix_hash(hs, hs->re, 32);
    if ((r = mix_dh(hs, hs->e_sk, hs->re))) {
        return r;
    }
    if ((r = mix_dh(hs, hs->s_sk, hs->re))) {
        return r;
    }
    if ((r = decrypt_and_hash(hs, in + 32, ilen - 32, payload, plen))) {
        return r;
    }
    hs->step = 2;
    return GH_NOISE_OK;
}

int gh_hs_split(gh_hs_t *hs, gh_cipher_t *send, gh_cipher_t *recv, uint8_t *handshake_hash)
{
    if (hs->step != 2) {
        return GH_NOISE_ERR_STATE;
    }
    uint8_t k1[32], k2[32];
    hkdf2(hs->ck, NULL, 0, k1, k2);
    gh_cipher_t *c1 = hs->initiator ? send : recv;
    gh_cipher_t *c2 = hs->initiator ? recv : send;
    memset(c1, 0, sizeof(*c1));
    memset(c2, 0, sizeof(*c2));
    memcpy(c1->k, k1, 32);
    c1->has_key = true;
    memcpy(c2->k, k2, 32);
    c2->has_key = true;
    if (handshake_hash) {
        memcpy(handshake_hash, hs->h, 32);
    }
    sodium_memzero(k1, 32);
    sodium_memzero(k2, 32);
    /* keep rs (identity) but wipe all secrets */
    uint8_t rs[32];
    memcpy(rs, hs->rs, 32);
    gh_hs_wipe(hs);
    memcpy(hs->rs, rs, 32);
    hs->step = 3;
    return GH_NOISE_OK;
}

const uint8_t *gh_hs_remote_static(const gh_hs_t *hs)
{
    return hs->rs;
}

void gh_hs_wipe(gh_hs_t *hs)
{
    sodium_memzero(hs, sizeof(*hs));
}

void gh_x25519_keypair(uint8_t pk[32], uint8_t sk[32])
{
    randombytes_buf(sk, 32);
    crypto_scalarmult_base(pk, sk);
}

void gh_x25519_public(uint8_t pk[32], const uint8_t sk[32])
{
    crypto_scalarmult_base(pk, sk);
}
