/*
 * Pilotflame hub core – see gh_hub.h and protocol/specification.md.
 *
 * Privacy rules enforced here:
 *  - no logging at all (this file has no log statements by design)
 *  - all session state, invites, pending approvals, rate limits live in RAM
 *  - relay payloads are opaque peer-to-peer Noise ciphertext; never stored,
 *    forwarded synchronously or dropped
 */
#include "gh_hub.h"
#include "gh_noise.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sodium.h>
#include "cJSON.h"

#define PROLOGUE_TAG "Pilotflame/1"

typedef enum { S_FREE = 0, S_HANDSHAKE, S_OPEN } sstate_t;

typedef struct {
    sstate_t state;
    uint8_t transport;
    uint32_t conn;
    gh_hs_t hs;
    gh_cipher_t tx, rx;
    uint8_t peer[32];
    int member;          /* index into members or -1 (guest) */
    uint64_t opened_ms;
    uint64_t last_lease_ms;
    uint32_t lease_seq;
    uint64_t tok_ms;
    int32_t tokens_milli;
    uint8_t violations;
} sess_t;

typedef struct {
    bool used;
    uint8_t pk[32];
    uint8_t role;
    uint32_t serial;
    char name[GH_NAME_MAX + 1];
} member_t;

typedef struct {
    bool used;
    uint8_t tok_hash[32];
    uint64_t exp_ms;
    bool need_approval;
} invite_t;

typedef struct {
    bool used;
    uint8_t pk[32];
    char name[GH_NAME_MAX + 1];
    uint64_t exp_ms;
} pending_t;

static struct {
    const gh_platform_t *p;
    gh_identity_t id;
    uint8_t inst[16];
    uint8_t boot[16];
    uint8_t prologue[sizeof(PROLOGUE_TAG) - 1 + 16];
    sess_t s[GH_MAX_SESSIONS];
    member_t m[GH_MAX_MEMBERS];
    invite_t inv[GH_MAX_INVITES];
    pending_t pend[GH_MAX_PENDING];
    char claim[7];
    char ntfy_url[256]; /* subscription endpoint only; never the publish token */
    bool mbox_on;       /* group rule: offline messages allowed */
    uint8_t claim_fails;
    uint32_t auth_fails;
    uint64_t lockout_until;
    uint64_t hs_tok_ms;
    int32_t hs_tokens_milli;
    uint8_t out[GH_MAX_FRAME_OUT];
    uint8_t tmp[GH_MAX_FRAME_OUT];
    bool init;
} H;

/* ------------------------------------------------------------------ utils */

static uint64_t now(void) { return H.p->now_ms(); }

void gh_instance_id(const uint8_t ed_pk[32], uint8_t out[16])
{
    static const char tag[] = "Pilotflame-Instance-v1";
    uint8_t h[32];
    crypto_hash_sha256_state st;
    crypto_hash_sha256_init(&st);
    crypto_hash_sha256_update(&st, (const uint8_t *)tag, sizeof(tag) - 1);
    crypto_hash_sha256_update(&st, ed_pk, 32);
    crypto_hash_sha256_final(&st, h);
    memcpy(out, h, 16);
}

static void b64u(char *dst, size_t cap, const uint8_t *src, size_t len)
{
    sodium_bin2base64(dst, cap, src, len, sodium_base64_VARIANT_URLSAFE_NO_PADDING);
}

static int unb64u(uint8_t *dst, size_t cap, const char *src, size_t *olen)
{
    if (!src) {
        return -1;
    }
    return sodium_base642bin(dst, cap, src, strlen(src), NULL, olen, NULL,
                             sodium_base64_VARIANT_URLSAFE_NO_PADDING);
}

/* keep printable, non-control UTF-8 only, cap length */
static void sanitize_name(char *dst, const char *src)
{
    size_t j = 0;
    if (src) {
        for (size_t i = 0; src[i] && j < GH_NAME_MAX; i++) {
            unsigned char c = (unsigned char)src[i];
            if (c < 0x20 || c == 0x7F) {
                continue;
            }
            dst[j++] = (char)c;
        }
    }
    /* do not cut in the middle of a UTF-8 sequence */
    while (j > 0 && ((unsigned char)dst[j - 1] & 0xC0) == 0x80) {
        size_t k = j;
        while (k > 0 && ((unsigned char)dst[k - 1] & 0xC0) == 0x80) {
            k--;
        }
        /* k-1 is the lead byte; check sequence complete */
        if (k == 0) {
            j = 0;
            break;
        }
        unsigned char lead = (unsigned char)dst[k - 1];
        size_t need = (lead >= 0xF0) ? 4 : (lead >= 0xE0) ? 3 : (lead >= 0xC0) ? 2 : 1;
        if (j - (k - 1) >= need) {
            break;
        }
        j = k - 1;
    }
    if ((j > 0) && ((unsigned char)dst[j - 1] >= 0xC0)) {
        j--; /* dangling lead byte */
    }
    dst[j] = 0;
    if (j == 0) {
        strcpy(dst, "?");
    }
}

static bool rate_take(int32_t *tok_milli, uint64_t *last, int per_s, int burst)
{
    uint64_t t = now();
    uint64_t dt = t - *last;
    *last = t;
    int64_t v = (int64_t)*tok_milli + (int64_t)dt * per_s;
    if (v > (int64_t)burst * 1000) {
        v = (int64_t)burst * 1000;
    }
    if (v < 1000) {
        *tok_milli = (int32_t)v;
        return false;
    }
    *tok_milli = (int32_t)(v - 1000);
    return true;
}

static void emit(gh_event_t ev, uint32_t arg)
{
    if (H.p->event) {
        H.p->event(ev, arg);
    }
}

static int owner_index(void)
{
    for (int i = 0; i < GH_MAX_MEMBERS; i++) {
        if (H.m[i].used && H.m[i].role == GH_ROLE_OWNER) {
            return i;
        }
    }
    return -1;
}

static int find_member(const uint8_t pk[32])
{
    for (int i = 0; i < GH_MAX_MEMBERS; i++) {
        if (H.m[i].used && sodium_memcmp(H.m[i].pk, pk, 32) == 0) {
            return i;
        }
    }
    return -1;
}

static void new_claim_code(void)
{
    if (owner_index() >= 0) {
        H.claim[0] = 0;
        return;
    }
    uint32_t r;
    H.p->random(&r, sizeof(r));
    snprintf(H.claim, sizeof(H.claim), "%06u", (unsigned)(r % 1000000u));
    H.claim_fails = 0;
    emit(GH_EV_CLAIM_CODE, 0);
}

/* --------------------------------------------------------- persistence */

/* blob: "GHM1" | u8 count | { pk[32] | role u8 | serial u32le | namelen u8 | name } */
static size_t members_blob(uint8_t *b, size_t cap)
{
    (void)cap;
    int cnt = 0;
    for (int i = 0; i < GH_MAX_MEMBERS; i++) {
        cnt += H.m[i].used;
    }
    size_t o = 0;
    memcpy(b, "GHM1", 4);
    o = 4;
    b[o++] = (uint8_t)cnt;
    for (int i = 0; i < GH_MAX_MEMBERS; i++) {
        if (!H.m[i].used) {
            continue;
        }
        memcpy(b + o, H.m[i].pk, 32);
        o += 32;
        b[o++] = H.m[i].role;
        for (int k = 0; k < 4; k++) {
            b[o++] = (uint8_t)(H.m[i].serial >> (8 * k));
        }
        size_t nl = strlen(H.m[i].name);
        b[o++] = (uint8_t)nl;
        memcpy(b + o, H.m[i].name, nl);
        o += nl;
    }
    return o;
}

static void persist(void)
{
    emit(GH_EV_MEMBERS, (uint32_t)gh_hub_member_count());
    if (!H.p->persist_members) {
        return;
    }
    size_t o = members_blob(H.tmp, sizeof(H.tmp));
    H.p->persist_members(H.tmp, o);
    sodium_memzero(H.tmp, o);
}

static void load_members(const uint8_t *b, size_t len)
{
    if (!b || len < 5 || memcmp(b, "GHM1", 4) != 0) {
        return;
    }
    size_t o = 5;
    int cnt = b[4];
    for (int i = 0; i < cnt && i < GH_MAX_MEMBERS; i++) {
        if (o + 38 > len) {
            return;
        }
        member_t *m = &H.m[i];
        memcpy(m->pk, b + o, 32);
        o += 32;
        m->role = b[o++] == GH_ROLE_OWNER ? GH_ROLE_OWNER : GH_ROLE_MEMBER;
        m->serial = (uint32_t)b[o] | ((uint32_t)b[o + 1] << 8) | ((uint32_t)b[o + 2] << 16) | ((uint32_t)b[o + 3] << 24);
        o += 4;
        size_t nl = b[o++];
        if (nl > GH_NAME_MAX || o + nl > len) {
            memset(m, 0, sizeof(*m));
            return;
        }
        char tmp[GH_NAME_MAX + 1];
        memcpy(tmp, b + o, nl);
        tmp[nl] = 0;
        o += nl;
        sanitize_name(m->name, tmp);
        m->used = true;
    }
}

/* ------------------------------------------------------------- sessions */

static sess_t *find_sess(uint8_t tr, uint32_t conn)
{
    for (int i = 0; i < GH_MAX_SESSIONS; i++) {
        if (H.s[i].state != S_FREE && H.s[i].transport == tr && H.s[i].conn == conn) {
            return &H.s[i];
        }
    }
    return NULL;
}

static int count_open(void)
{
    int c = 0;
    for (int i = 0; i < GH_MAX_SESSIONS; i++) {
        c += (H.s[i].state == S_OPEN && H.s[i].member >= 0);
    }
    return c;
}

static void push_roster_all(void);

static void wipe_sess(sess_t *s)
{
    sodium_memzero(s, sizeof(*s));
    s->state = S_FREE;
}

static void close_sess(sess_t *s, bool notify_transport)
{
    bool was_member = (s->state == S_OPEN && s->member >= 0);
    if (notify_transport) {
        H.p->close(s->transport, s->conn);
    }
    wipe_sess(s);
    if (was_member) {
        emit(GH_EV_SESSIONS, (uint32_t)count_open());
        push_roster_all();
    }
}

static void send_err_plain(uint8_t tr, uint32_t conn, uint8_t code)
{
    uint8_t f[2] = {GH_F_ERR, code};
    H.p->send(tr, conn, f, 2);
}

/* encrypt JSON text into a DATA frame and send */
static int send_json_text(sess_t *s, const char *txt)
{
    size_t l = strlen(txt);
    if (s->state != S_OPEN || !s->tx.has_key) {
        return -1; /* never send on a closed or unkeyed session */
    }
    if (l + 1 + GH_NOISE_TAGLEN > GH_MAX_FRAME_OUT) {
        return -1;
    }
    H.out[0] = GH_F_DATA;
    if (gh_cipher_encrypt(&s->tx, NULL, 0, (const uint8_t *)txt, l, H.out + 1) != 0) {
        close_sess(s, true);
        return -1;
    }
    if (H.p->send(s->transport, s->conn, H.out, l + 1 + GH_NOISE_TAGLEN) != 0) {
        close_sess(s, true);
        return -1;
    }
    return 0;
}

static int send_json(sess_t *s, cJSON *j)
{
    char *txt = cJSON_PrintUnformatted(j);
    cJSON_Delete(j);
    if (!txt) {
        return -1;
    }
    int r = send_json_text(s, txt);
    sodium_memzero(txt, strlen(txt));
    cJSON_free(txt);
    return r;
}

static void send_err(sess_t *s, const char *e)
{
    cJSON *j = cJSON_CreateObject();
    cJSON_AddStringToObject(j, "t", "err");
    cJSON_AddStringToObject(j, "e", e);
    send_json(s, j);
}

static cJSON *roster_json(void)
{
    cJSON *j = cJSON_CreateObject();
    cJSON_AddStringToObject(j, "t", "roster");
    cJSON_AddStringToObject(j, "ntfy", H.ntfy_url);
    cJSON_AddBoolToObject(j, "mbox", H.mbox_on);
    cJSON *arr = cJSON_AddArrayToObject(j, "m");
    for (int i = 0; i < GH_MAX_MEMBERS; i++) {
        if (!H.m[i].used) {
            continue;
        }
        bool on = false;
        for (int k = 0; k < GH_MAX_SESSIONS; k++) {
            if (H.s[k].state == S_OPEN && H.s[k].member == i) {
                on = true;
            }
        }
        char id[48];
        b64u(id, sizeof(id), H.m[i].pk, 32);
        cJSON *e = cJSON_CreateObject();
        cJSON_AddStringToObject(e, "id", id);
        cJSON_AddStringToObject(e, "n", H.m[i].name);
        cJSON_AddStringToObject(e, "r", H.m[i].role == GH_ROLE_OWNER ? "o" : "m");
        cJSON_AddBoolToObject(e, "on", on);
        cJSON_AddItemToArray(arr, e);
    }
    return j;
}

static void push_roster_all(void)
{
    for (int i = 0; i < GH_MAX_SESSIONS; i++) {
        sess_t *s = &H.s[i];
        if (s->state == S_OPEN && s->member >= 0) {
            send_json(s, roster_json());
        }
    }
}

void gh_hub_set_ntfy(const char *url)
{
    const char *u = url ? url : "";
    if (strlen(u) >= sizeof(H.ntfy_url)) return;
    if (strcmp(H.ntfy_url, u) == 0) return;
    strcpy(H.ntfy_url, u);
    if (H.init) push_roster_all();
}

/* membership certificate: "GHC1" | inst[16] | pk[32] | role u8 | serial u32le || sig[64] */
static void make_cert(int mi, char *out, size_t cap)
{
    uint8_t c[4 + 16 + 32 + 1 + 4 + 64];
    memcpy(c, "GHC1", 4);
    memcpy(c + 4, H.inst, 16);
    memcpy(c + 20, H.m[mi].pk, 32);
    c[52] = H.m[mi].role;
    for (int k = 0; k < 4; k++) {
        c[53 + k] = (uint8_t)(H.m[mi].serial >> (8 * k));
    }
    crypto_sign_detached(c + 57, NULL, c, 57, H.id.ed_sk);
    b64u(out, cap, c, sizeof(c));
}

static int add_member(const uint8_t pk[32], const char *name, uint8_t role)
{
    int mi = find_member(pk);
    if (mi < 0) {
        for (int i = 0; i < GH_MAX_MEMBERS; i++) {
            if (!H.m[i].used) {
                mi = i;
                break;
            }
        }
    }
    if (mi < 0) {
        return -1;
    }
    member_t *m = &H.m[mi];
    m->used = true;
    memcpy(m->pk, pk, 32);
    m->role = role;
    m->serial++;
    sanitize_name(m->name, name);
    return mi;
}

static void send_joined(sess_t *s, int mi)
{
    char cert[200];
    make_cert(mi, cert, sizeof(cert));
    cJSON *j = cJSON_CreateObject();
    cJSON_AddStringToObject(j, "t", "joined");
    cJSON_AddStringToObject(j, "cert", cert);
    cJSON_AddStringToObject(j, "r", H.m[mi].role == GH_ROLE_OWNER ? "o" : "m");
    send_json(s, j);
}

/* bind a session to a member; at most one session per member (newest wins) */
static void bind_member(sess_t *s, int mi)
{
    for (int i = 0; i < GH_MAX_SESSIONS; i++) {
        sess_t *o = &H.s[i];
        if (o != s && o->state != S_FREE && o->member == mi) {
            close_sess(o, true);
        }
    }
    s->member = mi;
    s->last_lease_ms = now();
    emit(GH_EV_SESSIONS, (uint32_t)count_open());
}

static bool auth_locked(void)
{
    return now() < H.lockout_until;
}

static void auth_fail(void)
{
    H.auth_fails++;
    if (H.auth_fails >= 5) {
        H.lockout_until = now() + 60000;
        H.auth_fails = 0;
        emit(GH_EV_SECURITY, 1);
    }
}

/* ------------------------------------------------------------ handlers */

static void h_join(sess_t *s, cJSON *req)
{
    if (s->member >= 0) {
        send_joined(s, s->member);
        return;
    }
    if (auth_locked()) {
        send_err(s, "locked");
        return;
    }
    const cJSON *tok = cJSON_GetObjectItemCaseSensitive(req, "tok");
    const cJSON *name = cJSON_GetObjectItemCaseSensitive(req, "name");
    uint8_t raw[32];
    size_t rl = 0;
    if (!cJSON_IsString(tok) || unb64u(raw, sizeof(raw), tok->valuestring, &rl) != 0 || rl != 16) {
        auth_fail();
        send_err(s, "denied");
        return;
    }
    uint8_t hsh[32];
    crypto_hash_sha256(hsh, raw, 16);
    sodium_memzero(raw, sizeof(raw));
    int found = -1;
    for (int i = 0; i < GH_MAX_INVITES; i++) {
        /* constant time compare over all slots */
        if (H.inv[i].used && sodium_memcmp(H.inv[i].tok_hash, hsh, 32) == 0 && now() < H.inv[i].exp_ms) {
            found = i;
        }
    }
    if (found < 0) {
        auth_fail();
        send_err(s, "denied");
        return;
    }
    bool appr = H.inv[found].need_approval;
    sodium_memzero(&H.inv[found], sizeof(invite_t)); /* one-time */
    const char *nm = cJSON_IsString(name) ? name->valuestring : "?";
    if (appr) {
        int pi = -1;
        for (int i = 0; i < GH_MAX_PENDING; i++) {
            if (!H.pend[i].used) {
                pi = i;
                break;
            }
        }
        if (pi < 0) {
            send_err(s, "busy");
            return;
        }
        H.pend[pi].used = true;
        memcpy(H.pend[pi].pk, s->peer, 32);
        sanitize_name(H.pend[pi].name, nm);
        H.pend[pi].exp_ms = now() + 600000;
        cJSON *j = cJSON_CreateObject();
        cJSON_AddStringToObject(j, "t", "pending");
        send_json(s, j);
        /* notify owner sessions */
        int oi = owner_index();
        for (int i = 0; i < GH_MAX_SESSIONS; i++) {
            if (H.s[i].state == S_OPEN && H.s[i].member >= 0 && H.s[i].member == oi) {
                char id[48];
                b64u(id, sizeof(id), s->peer, 32);
                cJSON *n = cJSON_CreateObject();
                cJSON_AddStringToObject(n, "t", "approve_req");
                cJSON_AddStringToObject(n, "id", id);
                cJSON_AddStringToObject(n, "n", H.pend[pi].name);
                send_json(&H.s[i], n);
            }
        }
        return;
    }
    int mi = add_member(s->peer, nm, GH_ROLE_MEMBER);
    if (mi < 0) {
        send_err(s, "full");
        return;
    }
    persist();
    bind_member(s, mi);
    send_joined(s, mi);
    push_roster_all();
}

static const char *claim_owner(const uint8_t pk[32], const char *code, const char *name, bool retry)
{
    int oi = owner_index();
    if (oi >= 0) {
        return retry && sodium_memcmp(H.m[oi].pk, pk, 32) == 0 ? NULL : "claimed";
    }
    bool code_ok = code && strlen(code) == 6 && sodium_memcmp(code, H.claim, 6) == 0;
    bool pressed = !code_ok && H.p->presence && H.p->presence();
    if (!code_ok && !pressed) {
        if (++H.claim_fails >= 3) {
            new_claim_code(); /* invalidate code after 3 failures */
        }
        auth_fail();
        return "denied";
    }
    int mi = add_member(pk, name ? name : "Owner", GH_ROLE_OWNER);
    if (mi < 0) return "full";
    H.claim[0] = 0;
    persist();
    emit(GH_EV_CLAIMED, 0);
    return NULL;
}

int gh_hub_setup_claim(const uint8_t owner_pk[32], const char *code, const char *name)
{
    if (!H.init || !owner_pk) return -1;
    const char *err = claim_owner(owner_pk, code, name, true);
    if (err) return -1;
    push_roster_all();
    return 0;
}

static void h_claim(sess_t *s, cJSON *req)
{
    if (s->transport != GH_TR_LOCAL) {
        send_err(s, "local_only");
        return;
    }
    const cJSON *code = cJSON_GetObjectItemCaseSensitive(req, "code");
    const cJSON *name = cJSON_GetObjectItemCaseSensitive(req, "name");
    const char *err = claim_owner(s->peer, cJSON_IsString(code) ? code->valuestring : NULL,
                                 cJSON_IsString(name) ? name->valuestring : NULL, false);
    if (err) {
        send_err(s, err);
        return;
    }
    int mi = owner_index();
    bind_member(s, mi);
    send_joined(s, mi);
    push_roster_all();
}

/* ------------------------------------------------------------ mailbox
 * Offline delivery without trusting the hub with content:
 *  - members upload one-time X25519 prekeys ("prekeys"); a sender takes one
 *    ("prekey"), the hub hands each prekey out once and forgets it;
 *  - the sender encrypts to the recipient's verified identity key AND the
 *    prekey (see app: mailbox.dart) and queues the ciphertext ("mbox");
 *  - the hub keeps it in RAM only and delivers it with the recipient's next
 *    lease. Power off, revocation, or 24 h -> gone. */
typedef struct mbox_item {
    struct mbox_item *next;
    uint8_t to[32], from[32];
    uint64_t exp_ms;
    size_t len;
    char d[];
} mbox_item_t;

static mbox_item_t *s_mbox;
static size_t s_mbox_bytes;
static uint32_t s_mbox_count;
static uint8_t s_prekeys[GH_MAX_MEMBERS][GH_PREKEYS][32];
static uint8_t s_prekey_n[GH_MAX_MEMBERS];

static void mbox_free(mbox_item_t *it)
{
    s_mbox_bytes -= it->len;
    s_mbox_count--;
    sodium_memzero(it->d, it->len);
    free(it);
}

/* drop queued items matching pk (as sender or recipient); NULL drops all */
static void mbox_drop(const uint8_t *pk)
{
    for (mbox_item_t **pp = &s_mbox; *pp;) {
        mbox_item_t *it = *pp;
        if (!pk || sodium_memcmp(it->to, pk, 32) == 0 || sodium_memcmp(it->from, pk, 32) == 0) {
            *pp = it->next;
            mbox_free(it);
        } else {
            pp = &it->next;
        }
    }
}

/* Push: a member may leave an ntfy topic URL (RAM only). When a message for
 * them is queued while they are away, the hub sends a push with a fixed text:
 * no sender, no content, at most one per minute. */
static char s_push[GH_MAX_MEMBERS][GH_PUSH_URL_MAX];
static uint64_t s_push_last[GH_MAX_MEMBERS];

static void push_clear(int mi)
{
    if (mi < 0 || mi >= GH_MAX_MEMBERS) return;
    sodium_memzero(s_push[mi], sizeof(s_push[mi]));
    s_push_last[mi] = 0;
}

static void push_clear_all(void)
{
    sodium_memzero(s_push, sizeof(s_push));
    memset(s_push_last, 0, sizeof(s_push_last));
}

/* https://<host>/gh-<24..64 of [A-Za-z0-9_-]>: an unguessable topic */
static bool push_url_valid(const char *u)
{
    size_t n = strlen(u);
    if (n >= GH_PUSH_URL_MAX || strncmp(u, "https://", 8) != 0) return false;
    const char *path = strchr(u + 8, '/');
    if (!path || path == u + 8) return false;
    for (const char *p = u + 8; p < path; p++) {
        if (!((*p >= 'a' && *p <= 'z') || (*p >= 'A' && *p <= 'Z') || (*p >= '0' && *p <= '9') ||
              *p == '.' || *p == '-' || *p == ':')) return false;
    }
    if (strncmp(path, "/gh-", 4) != 0) return false;
    size_t tl = strlen(path + 4);
    if (tl < 24 || tl > 64) return false;
    for (const char *p = path + 4; *p; p++) {
        if (!((*p >= 'a' && *p <= 'z') || (*p >= 'A' && *p <= 'Z') || (*p >= '0' && *p <= '9') ||
              *p == '_' || *p == '-')) return false;
    }
    return true;
}

static void push_notify(int mi)
{
    if (!H.p->push || mi < 0 || mi >= GH_MAX_MEMBERS || !s_push[mi][0]) return;
    uint64_t t = now();
    if (s_push_last[mi] && t - s_push_last[mi] < GH_PUSH_GAP_MS) return;
    s_push_last[mi] = t;
    H.p->push(s_push[mi]);
}

static void h_push(sess_t *s, cJSON *req)
{
    const cJSON *u = cJSON_GetObjectItemCaseSensitive(req, "url");
    if (s->member < 0 || !cJSON_IsString(u) || (u->valuestring[0] && !push_url_valid(u->valuestring))) {
        send_err(s, "bad_push");
        return;
    }
    snprintf(s_push[s->member], sizeof(s_push[s->member]), "%s", u->valuestring);
    cJSON *j = cJSON_CreateObject();
    cJSON_AddStringToObject(j, "t", "push_ok");
    send_json(s, j);
}

static void prekeys_clear(int mi)
{
    if (mi < 0 || mi >= GH_MAX_MEMBERS) {
        return;
    }
    sodium_memzero(s_prekeys[mi], sizeof(s_prekeys[mi]));
    s_prekey_n[mi] = 0;
}

void gh_hub_set_mailbox(bool on)
{
    if (H.mbox_on == on) return;
    H.mbox_on = on;
    if (!on) {
        mbox_drop(NULL);
        for (int i = 0; i < GH_MAX_MEMBERS; i++) prekeys_clear(i);
    }
    if (H.init) push_roster_all();
}

bool gh_hub_mailbox(void) { return H.mbox_on; }

static bool b64u_valid(const char *q)
{
    for (; *q; q++) {
        char ch = *q;
        if (!((ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') || ch == '-' || ch == '_')) {
            return false;
        }
    }
    return true;
}

static void h_prekeys(sess_t *s, cJSON *req)
{
    if (!H.mbox_on) {
        send_err(s, "mbox_off");
        return;
    }
    const cJSON *k = cJSON_GetObjectItemCaseSensitive(req, "k");
    if (!cJSON_IsArray(k) || cJSON_GetArraySize(k) > GH_PREKEYS) {
        send_err(s, "bad_prekeys");
        return;
    }
    uint8_t tmp[GH_PREKEYS][32];
    int n = 0;
    const cJSON *e;
    cJSON_ArrayForEach(e, k) {
        size_t l = 0;
        if (!cJSON_IsString(e) || unb64u(tmp[n], 32, e->valuestring, &l) != 0 || l != 32) {
            sodium_memzero(tmp, sizeof(tmp));
            send_err(s, "bad_prekeys");
            return;
        }
        n++;
    }
    prekeys_clear(s->member);
    memcpy(s_prekeys[s->member], tmp, sizeof(tmp));
    s_prekey_n[s->member] = (uint8_t)n;
    sodium_memzero(tmp, sizeof(tmp));
    cJSON *j = cJSON_CreateObject();
    cJSON_AddStringToObject(j, "t", "prekeys_ok");
    cJSON_AddNumberToObject(j, "n", n);
    send_json(s, j);
}

static void h_prekey(sess_t *s, cJSON *req)
{
    if (!H.mbox_on) {
        send_err(s, "mbox_off");
        return;
    }
    const cJSON *f = cJSON_GetObjectItemCaseSensitive(req, "for");
    uint8_t pk[32];
    size_t l = 0;
    if (!cJSON_IsString(f) || unb64u(pk, sizeof(pk), f->valuestring, &l) != 0 || l != 32) {
        send_err(s, "bad_id");
        return;
    }
    int mi = find_member(pk);
    cJSON *j = cJSON_CreateObject();
    cJSON_AddStringToObject(j, "t", "prekey");
    cJSON_AddStringToObject(j, "for", f->valuestring);
    if (mi >= 0 && mi != s->member && s_prekey_n[mi] > 0) {
        /* hand out each prekey exactly once */
        uint8_t n = --s_prekey_n[mi];
        char b[48];
        b64u(b, sizeof(b), s_prekeys[mi][n], 32);
        sodium_memzero(s_prekeys[mi][n], 32);
        cJSON_AddStringToObject(j, "k", b);
    }
    send_json(s, j);
}

static sess_t *online_sess(int mi)
{
    for (int i = 0; mi >= 0 && i < GH_MAX_SESSIONS; i++) {
        if (H.s[i].state == S_OPEN && H.s[i].member == mi) {
            return &H.s[i];
        }
    }
    return NULL;
}

/* 0 = handed to the transport; on failure the session is closed by send_json */
static int send_mbox(sess_t *t, const uint8_t from[32], const char *d, uint64_t age_ms)
{
    char fb[48];
    b64u(fb, sizeof(fb), from, 32);
    cJSON *j = cJSON_CreateObject();
    cJSON_AddStringToObject(j, "t", "mbox");
    cJSON_AddStringToObject(j, "from", fb);
    cJSON_AddStringToObject(j, "d", d);
    cJSON_AddNumberToObject(j, "age", (double)(age_ms / 1000));
    return send_json(t, j);
}

static void h_mbox(sess_t *s, cJSON *req)
{
    if (!H.mbox_on) {
        send_err(s, "mbox_off");
        return;
    }
    const cJSON *to = cJSON_GetObjectItemCaseSensitive(req, "to");
    const cJSON *d = cJSON_GetObjectItemCaseSensitive(req, "d");
    uint8_t pk[32];
    size_t l = 0;
    if (!cJSON_IsString(to) || !cJSON_IsString(d) || unb64u(pk, sizeof(pk), to->valuestring, &l) != 0 || l != 32 ||
        strlen(d->valuestring) == 0 || strlen(d->valuestring) > GH_MAX_FWD_B64 || !b64u_valid(d->valuestring)) {
        send_err(s, "bad_mbox");
        return;
    }
    int mi = find_member(pk);
    if (mi < 0 || mi == s->member) {
        send_err(s, "bad_id");
        return;
    }
    sess_t *t = online_sess(mi);
    /* recipient came online meanwhile: hand over now; if that fails (relay
     * queue full -> session closed) keep it for the next lease instead */
    if (t && send_mbox(t, H.m[s->member].pk, d->valuestring, 0) != 0) {
        t = NULL;
    }
    if (!t) {
        size_t len = strlen(d->valuestring) + 1;
        int per = 0;
        for (mbox_item_t *it = s_mbox; it; it = it->next) {
            per += sodium_memcmp(it->to, pk, 32) == 0;
        }
        mbox_item_t *it = NULL;
        if (per < GH_MBOX_PER_MEMBER && s_mbox_bytes + len <= GH_MBOX_BYTES) {
            it = malloc(sizeof(*it) + len);
        }
        if (!it) {
            send_err(s, "mbox_full");
            return;
        }
        memcpy(it->to, pk, 32);
        memcpy(it->from, H.m[s->member].pk, 32);
        it->exp_ms = now() + GH_MBOX_TTL_MS;
        it->len = len;
        memcpy(it->d, d->valuestring, len);
        /* append: keep sending order */
        it->next = NULL;
        mbox_item_t **pp = &s_mbox;
        while (*pp) pp = &(*pp)->next;
        *pp = it;
        s_mbox_bytes += len;
        s_mbox_count++;
        push_notify(mi);
    }
    cJSON *j = cJSON_CreateObject();
    cJSON_AddStringToObject(j, "t", "mbox_ok");
    cJSON_AddBoolToObject(j, "queued", t == NULL);
    send_json(s, j);
}

/* deliver queued messages once the recipient holds a valid lease */
static void mbox_deliver(sess_t *s)
{
    if (s->state != S_OPEN || s->member < 0) { /* e.g. the lease send just failed */
        return;
    }
    uint8_t pk[32];
    memcpy(pk, H.m[s->member].pk, 32);
    uint64_t t = now();
    int sent = 0;
    for (mbox_item_t **pp = &s_mbox; *pp;) {
        mbox_item_t *it = *pp;
        if (sodium_memcmp(it->to, pk, 32) == 0) {
            /* a few per lease: a burst overflows the relay send queue; the
             * rest follows with the next heartbeat (2-4 s) */
            if (sent >= GH_MBOX_PER_LEASE) {
                break;
            }
            /* only forget an item once the transport accepted it; a failed
             * send closed the session and the item waits for the next one */
            if (send_mbox(s, it->from, it->d, GH_MBOX_TTL_MS - (it->exp_ms > t ? it->exp_ms - t : 0)) != 0) {
                break;
            }
            sent++;
            *pp = it->next;
            mbox_free(it);
        } else {
            pp = &it->next;
        }
    }
}

void gh_hub_mbox_stats(uint32_t *count, uint32_t *bytes)
{
    if (count) *count = s_mbox_count;
    if (bytes) *bytes = (uint32_t)s_mbox_bytes;
}


static void h_lease(sess_t *s, cJSON *req)
{
    const cJSON *c = cJSON_GetObjectItemCaseSensitive(req, "c");
    uint8_t ch[32];
    size_t cl = 0;
    if (!cJSON_IsString(c) || unb64u(ch, sizeof(ch), c->valuestring, &cl) != 0 || cl != 16) {
        send_err(s, "bad_challenge");
        return;
    }
    s->last_lease_ms = now();
    s->lease_seq++;
    char boot[32];
    b64u(boot, sizeof(boot), H.boot, 16);
    cJSON *j = cJSON_CreateObject();
    cJSON_AddStringToObject(j, "t", "lease");
    cJSON_AddStringToObject(j, "c", c->valuestring);
    cJSON_AddStringToObject(j, "boot", boot);
    cJSON_AddNumberToObject(j, "seq", s->lease_seq);
    cJSON_AddNumberToObject(j, "ttl", GH_LEASE_TTL_MS);
    send_json(s, j);
    mbox_deliver(s);
}

/* Diagnostics: peer frames relayed between members (opaque ciphertext). */
static uint32_t s_fwd_frames, s_fwd_bytes;

static void h_fwd(sess_t *s, cJSON *req)
{
    const cJSON *to = cJSON_GetObjectItemCaseSensitive(req, "to");
    const cJSON *k = cJSON_GetObjectItemCaseSensitive(req, "k");
    const cJSON *d = cJSON_GetObjectItemCaseSensitive(req, "d");
    uint8_t pk[32];
    size_t pl = 0;
    if (!cJSON_IsString(to) || !cJSON_IsString(d) || !cJSON_IsString(k) ||
        unb64u(pk, sizeof(pk), to->valuestring, &pl) != 0 || pl != 32 ||
        strlen(d->valuestring) > GH_MAX_FWD_B64 || strlen(k->valuestring) > 8) {
        send_err(s, "bad_fwd");
        return;
    }
    /* d must be valid base64url (opaque to the hub) */
    for (const char *q = d->valuestring; *q; q++) {
        char ch = *q;
        if (!((ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') || ch == '-' || ch == '_')) {
            send_err(s, "bad_fwd");
            return;
        }
    }
    int mi = find_member(pk);
    sess_t *t = NULL;
    for (int i = 0; mi >= 0 && i < GH_MAX_SESSIONS; i++) {
        if (H.s[i].state == S_OPEN && H.s[i].member == mi) {
            t = &H.s[i];
        }
    }
    if (!t || t == s) {
        send_err(s, "offline");
        return;
    }
    char from[48];
    b64u(from, sizeof(from), H.m[s->member].pk, 32);
    s_fwd_frames++;
    s_fwd_bytes += (uint32_t)strlen(d->valuestring);
    cJSON *j = cJSON_CreateObject();
    cJSON_AddStringToObject(j, "t", "fwd");
    cJSON_AddStringToObject(j, "from", from);
    cJSON_AddStringToObject(j, "k", k->valuestring);
    cJSON_AddStringToObject(j, "d", d->valuestring);
    send_json(t, j);
}

static void h_invite(sess_t *s, cJSON *req)
{
    const cJSON *ttl = cJSON_GetObjectItemCaseSensitive(req, "ttl");
    const cJSON *appr = cJSON_GetObjectItemCaseSensitive(req, "appr");
    double t = cJSON_IsNumber(ttl) ? ttl->valuedouble : 3600;
    if (t < 60) {
        t = 60;
    }
    if (t > 86400) {
        t = 86400;
    }
    int slot = -1;
    uint64_t oldest = UINT64_MAX;
    for (int i = 0; i < GH_MAX_INVITES; i++) {
        if (!H.inv[i].used || H.inv[i].exp_ms <= now()) {
            slot = i;
            break;
        }
        if (H.inv[i].exp_ms < oldest) {
            oldest = H.inv[i].exp_ms;
            slot = i;
        }
    }
    uint8_t tok[16];
    H.p->random(tok, sizeof(tok));
    invite_t *iv = &H.inv[slot];
    iv->used = true;
    crypto_hash_sha256(iv->tok_hash, tok, 16);
    iv->exp_ms = now() + (uint64_t)t * 1000;
    iv->need_approval = cJSON_IsTrue(appr);
    char tb[32], xpk[48], edpk[48], inst[32];
    b64u(tb, sizeof(tb), tok, 16);
    sodium_memzero(tok, sizeof(tok));
    b64u(xpk, sizeof(xpk), H.id.x_pk, 32);
    b64u(edpk, sizeof(edpk), H.id.ed_pk, 32);
    b64u(inst, sizeof(inst), H.inst, 16);
    cJSON *j = cJSON_CreateObject();
    cJSON_AddStringToObject(j, "t", "invite");
    cJSON_AddStringToObject(j, "tok", tb);
    cJSON_AddNumberToObject(j, "ttl", t);
    cJSON_AddStringToObject(j, "inst", inst);
    cJSON_AddStringToObject(j, "x", xpk);
    cJSON_AddStringToObject(j, "ed", edpk);
    cJSON_AddStringToObject(j, "name", H.id.name);
    send_json(s, j);
    sodium_memzero(tb, sizeof(tb));
}

static void h_revoke(sess_t *s, cJSON *req)
{
    const cJSON *id = cJSON_GetObjectItemCaseSensitive(req, "id");
    uint8_t pk[32];
    size_t pl = 0;
    if (!cJSON_IsString(id) || unb64u(pk, sizeof(pk), id->valuestring, &pl) != 0 || pl != 32) {
        send_err(s, "bad_id");
        return;
    }
    int mi = find_member(pk);
    if (mi < 0 || H.m[mi].role == GH_ROLE_OWNER) {
        send_err(s, "bad_id");
        return;
    }
    for (int i = 0; i < GH_MAX_SESSIONS; i++) {
        if (H.s[i].state != S_FREE && H.s[i].member == mi) {
            cJSON *b = cJSON_CreateObject();
            cJSON_AddStringToObject(b, "t", "bye");
            cJSON_AddStringToObject(b, "why", "revoked");
            send_json(&H.s[i], b);
            if (H.s[i].state != S_FREE) {
                close_sess(&H.s[i], true);
            }
        }
    }
    mbox_drop(H.m[mi].pk);
    prekeys_clear(mi);
    push_clear(mi);
    sodium_memzero(&H.m[mi], sizeof(member_t));
    persist();
    cJSON *j = cJSON_CreateObject();
    cJSON_AddStringToObject(j, "t", "ok");
    send_json(s, j);
    push_roster_all();
    /* remaining members must discard every peer session and re-key */
    for (int i = 0; i < GH_MAX_SESSIONS; i++) {
        if (H.s[i].state == S_OPEN && H.s[i].member >= 0) {
            cJSON *rk = cJSON_CreateObject();
            cJSON_AddStringToObject(rk, "t", "rekey");
            send_json(&H.s[i], rk);
        }
    }
}

static size_t members_blob(uint8_t *b, size_t cap);

static void h_export(sess_t *s)
{
    size_t l = members_blob(H.tmp, sizeof(H.tmp));
    char *b = malloc(l * 4 / 3 + 8);
    if (!b) {
        return;
    }
    sodium_bin2base64(b, l * 4 / 3 + 8, H.tmp, l, sodium_base64_VARIANT_URLSAFE_NO_PADDING);
    cJSON *j = cJSON_CreateObject();
    cJSON_AddStringToObject(j, "t", "members_export");
    cJSON_AddStringToObject(j, "blob", b);
    free(b);
    send_json(s, j);
}

static void h_import(sess_t *s, cJSON *req)
{
    const cJSON *b = cJSON_GetObjectItemCaseSensitive(req, "blob");
    size_t l = 0;
    if (!cJSON_IsString(b) || unb64u(H.tmp, sizeof(H.tmp), b->valuestring, &l) != 0 ||
        gh_hub_import_members(H.tmp, l) != 0) {
        send_err(s, "bad_blob");
        return;
    }
    cJSON *j = cJSON_CreateObject();
    cJSON_AddStringToObject(j, "t", "ok");
    send_json(s, j);
}

/* old server identity signs the new one: members accept the migration only
 * after explicit confirmation in their app (never automatically) */
static void h_migrate_sign(sess_t *s, cJSON *req)
{
    const cJSON *ed = cJSON_GetObjectItemCaseSensitive(req, "ed");
    const cJSON *x = cJSON_GetObjectItemCaseSensitive(req, "x");
    const cJSON *a = cJSON_GetObjectItemCaseSensitive(req, "a");
    uint8_t m[12 + 16 + 32 + 32 + 160];
    size_t el = 0, xl = 0;
    if (!cJSON_IsString(ed) || !cJSON_IsString(x) || !cJSON_IsString(a) || strlen(a->valuestring) > 160 ||
        unb64u(m + 28, 32, ed->valuestring, &el) != 0 || el != 32 ||
        unb64u(m + 60, 32, x->valuestring, &xl) != 0 || xl != 32) {
        send_err(s, "bad_migrate");
        return;
    }
    memcpy(m, "GH-MIGRATE-1", 12);
    memcpy(m + 12, H.inst, 16);
    size_t al = strlen(a->valuestring);
    memcpy(m + 92, a->valuestring, al);
    uint8_t sig[64];
    crypto_sign_detached(sig, NULL, m, 92 + al, H.id.ed_sk);
    char sb[100];
    b64u(sb, sizeof(sb), sig, 64);
    cJSON *j = cJSON_CreateObject();
    cJSON_AddStringToObject(j, "t", "migrate_sig");
    cJSON_AddStringToObject(j, "sig", sb);
    send_json(s, j);
}

static void h_approve(sess_t *s, cJSON *req)
{
    const cJSON *id = cJSON_GetObjectItemCaseSensitive(req, "id");
    const cJSON *ok = cJSON_GetObjectItemCaseSensitive(req, "ok");
    uint8_t pk[32];
    size_t pl = 0;
    if (!cJSON_IsString(id) || unb64u(pk, sizeof(pk), id->valuestring, &pl) != 0 || pl != 32) {
        send_err(s, "bad_id");
        return;
    }
    for (int i = 0; i < GH_MAX_PENDING; i++) {
        pending_t *p = &H.pend[i];
        if (!p->used || sodium_memcmp(p->pk, pk, 32) != 0) {
            continue;
        }
        int mi = -1;
        if (cJSON_IsTrue(ok)) {
            mi = add_member(p->pk, p->name, GH_ROLE_MEMBER);
            if (mi >= 0) {
                persist();
            }
        }
        /* inform the waiting session, if still connected */
        for (int k = 0; k < GH_MAX_SESSIONS; k++) {
            sess_t *w = &H.s[k];
            if (w->state == S_OPEN && w->member < 0 && sodium_memcmp(w->peer, pk, 32) == 0) {
                if (mi >= 0) {
                    bind_member(w, mi);
                    send_joined(w, mi);
                } else {
                    send_err(w, "denied");
                }
            }
        }
        sodium_memzero(p, sizeof(*p));
        cJSON *j = cJSON_CreateObject();
        cJSON_AddStringToObject(j, "t", "ok");
        send_json(s, j);
        push_roster_all();
        return;
    }
    send_err(s, "bad_id");
}

static void h_renew(sess_t *s)
{
    H.m[s->member].serial++;
    persist();
    send_joined(s, s->member);
}

static void h_export(sess_t *s);
static void h_import(sess_t *s, cJSON *req);
static void h_migrate_sign(sess_t *s, cJSON *req);

static void handle_json(sess_t *s, const uint8_t *txt, size_t len)
{
    cJSON *req = cJSON_ParseWithLength((const char *)txt, len);
    if (!req || !cJSON_IsObject(req)) {
        cJSON_Delete(req);
        if (++s->violations > 3) {
            close_sess(s, true);
        }
        return;
    }
    const cJSON *t = cJSON_GetObjectItemCaseSensitive(req, "t");
    const char *ty = cJSON_IsString(t) ? t->valuestring : "";
    bool member = s->member >= 0;
    bool owner = member && H.m[s->member].role == GH_ROLE_OWNER;

    if (strcmp(ty, "ping") == 0) {
        cJSON *j = cJSON_CreateObject();
        cJSON_AddStringToObject(j, "t", "pong");
        send_json(s, j);
    } else if (strcmp(ty, "join") == 0) {
        h_join(s, req);
    } else if (strcmp(ty, "claim") == 0) {
        h_claim(s, req);
    } else if (!member) {
        send_err(s, "unauthorized");
        if (++s->violations > 3) {
            close_sess(s, true);
        }
    } else if (strcmp(ty, "lease") == 0) {
        h_lease(s, req);
    } else if (strcmp(ty, "roster") == 0) {
        send_json(s, roster_json());
    } else if (strcmp(ty, "fwd") == 0) {
        h_fwd(s, req);
    } else if (strcmp(ty, "renew") == 0) {
        h_renew(s);
    } else if (strcmp(ty, "prekeys") == 0) {
        h_prekeys(s, req);
    } else if (strcmp(ty, "prekey") == 0) {
        h_prekey(s, req);
    } else if (strcmp(ty, "mbox") == 0) {
        h_mbox(s, req);
    } else if (strcmp(ty, "push") == 0) {
        h_push(s, req);
    } else if (!owner) {
        send_err(s, "forbidden");
    } else if (strcmp(ty, "invite") == 0) {
        h_invite(s, req);
    } else if (strcmp(ty, "revoke") == 0) {
        h_revoke(s, req);
    } else if (strcmp(ty, "approve") == 0) {
        h_approve(s, req);
    } else if (s->transport != GH_TR_LOCAL) {
        send_err(s, "local_only"); /* admin & migration only on the local network */
    } else if (strcmp(ty, "cfg") == 0 || strcmp(ty, "seal") == 0) {
        char *r = H.p->admin ? H.p->admin((const char *)txt, len, s->peer) : NULL;
        if (r) {
            send_json_text(s, r);
            sodium_memzero(r, strlen(r));
            free(r);
        } else {
            send_err(s, "admin");
        }
    } else if (strcmp(ty, "export_members") == 0) {
        h_export(s);
    } else if (strcmp(ty, "import_members") == 0) {
        h_import(s, req);
    } else if (strcmp(ty, "migrate_sign") == 0) {
        h_migrate_sign(s, req);
    } else {
        send_err(s, "unknown");
    }
    cJSON_Delete(req);
}

static void handle_hs1(uint8_t tr, uint32_t conn, sess_t *s, const uint8_t *d, size_t len)
{
    if (s && s->state != S_HANDSHAKE) {
        /* re-handshake on an open session is not allowed */
        close_sess(s, true);
        return;
    }
    if (!rate_take(&H.hs_tokens_milli, &H.hs_tok_ms, GH_HS_RATE_PER_S, GH_HS_RATE_BURST)) {
        send_err_plain(tr, conn, 0x02);
        if (s) {
            close_sess(s, true);
        } else {
            H.p->close(tr, conn);
        }
        emit(GH_EV_SECURITY, 2);
        return;
    }
    if (!s) {
        for (int i = 0; i < GH_MAX_SESSIONS; i++) {
            if (H.s[i].state == S_FREE) {
                s = &H.s[i];
                break;
            }
        }
        if (!s) {
            /* full: evict the oldest unauthenticated (guest) session */
            sess_t *old = NULL;
            for (int i = 0; i < GH_MAX_SESSIONS; i++) {
                if (H.s[i].member < 0 && (!old || H.s[i].opened_ms < old->opened_ms)) {
                    old = &H.s[i];
                }
            }
            if (old) {
                close_sess(old, true);
                s = old;
            }
        }
        if (!s) {
            send_err_plain(tr, conn, 0x03);
            H.p->close(tr, conn);
            return;
        }
        memset(s, 0, sizeof(*s));
        s->state = S_HANDSHAKE;
        s->transport = tr;
        s->conn = conn;
        s->opened_ms = now();
        s->member = -1;
        s->tok_ms = now();
        s->tokens_milli = GH_RATE_BURST * 1000;
    }
    if (len < 2 || d[1] != GH_PROTOCOL_VERSION) {
        send_err_plain(tr, conn, 0x01);
        close_sess(s, true);
        return;
    }
    gh_hs_init(&s->hs, false, H.prologue, sizeof(H.prologue), H.id.x_sk, NULL);
    size_t pl = 0;
    if (gh_hs_read_msg1(&s->hs, d + 2, len - 2, H.tmp, sizeof(H.tmp), &pl) != 0) {
        close_sess(s, true);
        return;
    }
    /* msg1 payload is replayable (IK); it must not trigger any action. */
    memcpy(s->peer, gh_hs_remote_static(&s->hs), 32);
    int mi = find_member(s->peer);

    char boot[32], inst[32];
    b64u(boot, sizeof(boot), H.boot, 16);
    b64u(inst, sizeof(inst), H.inst, 16);
    cJSON *j = cJSON_CreateObject();
    cJSON_AddNumberToObject(j, "v", GH_PROTOCOL_VERSION);
    cJSON_AddStringToObject(j, "boot", boot);
    cJSON_AddStringToObject(j, "inst", inst);
    cJSON_AddStringToObject(j, "name", H.id.name);
    cJSON_AddStringToObject(j, "st", mi < 0 ? "guest" : (H.m[mi].role == GH_ROLE_OWNER ? "owner" : "member"));
    cJSON_AddBoolToObject(j, "claimable", owner_index() < 0 && tr == GH_TR_LOCAL);
    cJSON_AddNumberToObject(j, "ttl", GH_LEASE_TTL_MS);
    cJSON_AddNumberToObject(j, "hb", GH_HEARTBEAT_MS);
    char *txt = cJSON_PrintUnformatted(j);
    cJSON_Delete(j);
    if (!txt) {
        close_sess(s, true);
        return;
    }
    size_t ol = 0;
    H.out[0] = GH_F_HS2;
    int r = gh_hs_write_msg2(&s->hs, (const uint8_t *)txt, strlen(txt), H.out + 1, sizeof(H.out) - 1, &ol);
    cJSON_free(txt);
    if (r != 0 || gh_hs_split(&s->hs, &s->tx, &s->rx, NULL) != 0) {
        close_sess(s, true);
        return;
    }
    s->state = S_OPEN;
    s->last_lease_ms = now();
    if (H.p->send(tr, conn, H.out, ol + 1) != 0) {
        close_sess(s, true);
        return;
    }
    /* IK msg1 is replayable. Bind only after the initiator proves receipt of
     * msg2 with an authenticated transport message. Parallel reachability
     * probes must not evict the selected connection (nor can an HS1 replay). */
}

/* ------------------------------------------------------------- public */

int gh_hub_init(const gh_platform_t *p, const gh_identity_t *id,
                const uint8_t *members_blob, size_t blob_len)
{
    if (gh_noise_global_init() != 0) {
        return -1;
    }
    memset(&H, 0, sizeof(H));
    push_clear_all(); /* RAM only: a reboot forgets every push target */
    H.p = p;
    H.id = *id;
    gh_instance_id(id->ed_pk, H.inst);
    p->random(H.boot, sizeof(H.boot));
    memcpy(H.prologue, PROLOGUE_TAG, sizeof(PROLOGUE_TAG) - 1);
    memcpy(H.prologue + sizeof(PROLOGUE_TAG) - 1, H.inst, 16);
    H.hs_tok_ms = p->now_ms();
    H.hs_tokens_milli = GH_HS_RATE_BURST * 1000;
    load_members(members_blob, blob_len);
    new_claim_code();
    H.init = true;
    return 0;
}

void gh_hub_on_open(uint8_t transport, uint32_t conn)
{
    (void)transport;
    (void)conn;
    /* sessions are allocated on the first valid HS1 frame */
}

void gh_hub_on_frame(uint8_t tr, uint32_t conn, const uint8_t *d, size_t len)
{
    if (!H.init || tr >= GH_TR_COUNT) {
        return;
    }
    sess_t *s = find_sess(tr, conn);
    if (len == 0 || len > GH_MAX_FRAME_IN) {
        if (s) {
            close_sess(s, true);
        } else {
            H.p->close(tr, conn);
        }
        return;
    }
    if (d[0] == GH_F_HS1) {
        handle_hs1(tr, conn, s, d, len);
        return;
    }
    if (!s || s->state != S_OPEN || d[0] != GH_F_DATA || len < 1 + GH_NOISE_TAGLEN) {
        if (s) {
            close_sess(s, true);
        } else {
            H.p->close(tr, conn);
        }
        return;
    }
    if (!rate_take(&s->tokens_milli, &s->tok_ms, GH_RATE_PER_S, GH_RATE_BURST)) {
        if (++s->violations > 10) {
            emit(GH_EV_SECURITY, 3);
            close_sess(s, true);
        }
        return; /* drop */
    }
    size_t pl = len - 1 - GH_NOISE_TAGLEN;
    if (gh_cipher_decrypt(&s->rx, NULL, 0, d + 1, len - 1, H.tmp) != 0) {
        close_sess(s, true);
        return;
    }
    uint8_t plain[GH_MAX_FRAME_IN];
    memcpy(plain, H.tmp, pl);
    sodium_memzero(H.tmp, pl);
    if (s->member < 0) {
        int mi = find_member(s->peer);
        if (mi >= 0) {
            bind_member(s, mi);
            push_roster_all();
        }
    }
    handle_json(s, plain, pl);
    sodium_memzero(plain, pl);
}

void gh_hub_on_close(uint8_t tr, uint32_t conn)
{
    sess_t *s = find_sess(tr, conn);
    if (s) {
        close_sess(s, false);
    }
}

void gh_hub_drop_transport(uint8_t tr)
{
    for (int i = 0; i < GH_MAX_SESSIONS; i++) {
        if (H.s[i].state != S_FREE && H.s[i].transport == tr) {
            close_sess(&H.s[i], false);
        }
    }
}

void gh_hub_tick(void)
{
    if (!H.init) {
        return;
    }
    uint64_t t = now();
    for (int i = 0; i < GH_MAX_SESSIONS; i++) {
        sess_t *s = &H.s[i];
        if (s->state == S_HANDSHAKE && t - s->opened_ms > GH_HS_TIMEOUT_MS) {
            close_sess(s, true);
        } else if (s->state == S_OPEN &&
                   t - s->last_lease_ms > (s->member >= 0 ? GH_IDLE_TIMEOUT_MS : GH_GUEST_TIMEOUT_MS)) {
            close_sess(s, true);
        }
    }
    for (int i = 0; i < GH_MAX_INVITES; i++) {
        if (H.inv[i].used && t >= H.inv[i].exp_ms) {
            sodium_memzero(&H.inv[i], sizeof(invite_t));
        }
    }
    for (int i = 0; i < GH_MAX_PENDING; i++) {
        if (H.pend[i].used && t >= H.pend[i].exp_ms) {
            sodium_memzero(&H.pend[i], sizeof(pending_t));
        }
    }
    for (mbox_item_t **pp = &s_mbox; *pp;) {
        mbox_item_t *it = *pp;
        if (t >= it->exp_ms) {
            *pp = it->next;
            mbox_free(it);
        } else {
            pp = &it->next;
        }
    }
}

void gh_hub_shutdown(void)
{
    if (!H.init) {
        return;
    }
    for (int i = 0; i < GH_MAX_SESSIONS; i++) {
        if (H.s[i].state != S_FREE) {
            H.p->close(H.s[i].transport, H.s[i].conn);
        }
    }
    mbox_drop(NULL);
    sodium_memzero(s_prekeys, sizeof(s_prekeys));
    memset(s_prekey_n, 0, sizeof(s_prekey_n));
    push_clear_all();
    sodium_memzero(&H, sizeof(H));
}

int gh_hub_import_members(const uint8_t *blob, size_t len)
{
    if (!blob || len < 5 || memcmp(blob, "GHM1", 4) != 0) {
        return -1;
    }
    /* drop every session first: memberships are re-evaluated on reconnect */
    for (int i = 0; i < GH_MAX_SESSIONS; i++) {
        if (H.s[i].state != S_FREE) {
            close_sess(&H.s[i], true);
        }
    }
    mbox_drop(NULL); /* member indices change: queued items and prekeys go */
    sodium_memzero(s_prekeys, sizeof(s_prekeys));
    memset(s_prekey_n, 0, sizeof(s_prekey_n));
    push_clear_all();
    member_t old[GH_MAX_MEMBERS];
    memcpy(old, H.m, sizeof(old));
    memset(H.m, 0, sizeof(H.m));
    load_members(blob, len);
    if (gh_hub_member_count() == 0) {
        memcpy(H.m, old, sizeof(old));
        sodium_memzero(old, sizeof(old));
        return -1;
    }
    sodium_memzero(old, sizeof(old));
    persist();
    new_claim_code();
    return 0;
}

void gh_hub_reset_owner(void)
{
    int oi = owner_index();
    if (oi < 0) {
        return;
    }
    for (int i = 0; i < GH_MAX_SESSIONS; i++) {
        if (H.s[i].state != S_FREE && H.s[i].member == oi) {
            close_sess(&H.s[i], true);
        }
    }
    mbox_drop(H.m[oi].pk);
    prekeys_clear(oi);
    push_clear(oi);
    sodium_memzero(&H.m[oi], sizeof(member_t));
    persist();
    for (int i = 0; i < GH_MAX_SESSIONS; i++) {
        if (H.s[i].state == S_OPEN && H.s[i].member >= 0) {
            cJSON *rk = cJSON_CreateObject();
            cJSON_AddStringToObject(rk, "t", "rekey");
            send_json(&H.s[i], rk);
        }
    }
    push_roster_all();
    new_claim_code();
}

void gh_hub_set_name(const char *name)
{
    sanitize_name(H.id.name, name);
}

int gh_hub_session_count(void) { return count_open(); }

void gh_hub_fwd_stats(uint32_t *frames, uint32_t *bytes)
{
    if (frames) *frames = s_fwd_frames;
    if (bytes) *bytes = s_fwd_bytes;
}

int gh_hub_member_count(void)
{
    int c = 0;
    for (int i = 0; i < GH_MAX_MEMBERS; i++) {
        c += H.m[i].used;
    }
    return c;
}

bool gh_hub_has_owner(void) { return owner_index() >= 0; }

const char *gh_hub_claim_code(void) { return H.claim[0] ? H.claim : NULL; }

const uint8_t *gh_hub_boot_id(void) { return H.boot; }

const uint8_t *gh_hub_instance(void) { return H.inst; }
