/*
 * Pilotflame firmware – orchestration.
 *
 *  boot -> PrivacyGuard -> identity -> hub core -> Wi-Fi (or local setup)
 *       -> local WebSocket server (+mDNS) -> SNTP -> reverse tunnel (optional)
 *
 * Communication state lives exclusively in RAM (ghcore). This file is the only
 * place that decides what may be persisted, always through gh_persist's allowlist.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/time.h>
#include <time.h>

#include "cJSON.h"
#include "esp_app_desc.h"
#include "esp_heap_caps.h"
#include "esp_wifi.h"
#include "esp_bt.h"
#include "esp_attr.h"
#include "esp_log.h"
#include "esp_event.h"
#include "esp_netif.h"
#include "esp_netif_sntp.h"
#include "esp_ota_ops.h"
#include "esp_random.h"
#include "esp_system.h"
#include "esp_task_wdt.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/queue.h"
#include "freertos/semphr.h"
#include "freertos/task.h"
#include "gh_kconfig.h"
#include "sodium.h"

#include "gh_hub.h"
#include "gh_net.h"
#include "gh_ntfy.h"
#include "gh_noise.h"
#include "gh_persist.h"
#include "gh_transport.h"
#include "gh_vault.h"
#include "gh_ui.h"
#include "privacy_guard.h"


#define MIN_FREE_INTERNAL (28 * 1024)
#define HUBQ_LEN 24
#define HUB_EV_SETUP_CFG 0x80

/* ------------------------------------------------------------ state */

typedef struct {
    uint8_t tr;
    uint8_t ev;
    uint32_t conn;
    uint16_t len;
    uint8_t *data;
} hub_ev_t;

typedef enum {
    M_NET_UP = 1, M_NET_DOWN, M_NO_NETWORK, M_PROV_CONNECTED, M_TUNNEL_UP, M_TUNNEL_DOWN,
    M_BTN_SHORT, M_BTN_LONG, M_BTN_VERYLONG, M_CFG_CHANGED, M_HUB_EVENT, M_UNLOCKED, M_SETUP_DONE, M_OWNER_READY,
} main_msg_t;

static QueueHandle_t s_hubq, s_mainq;
typedef struct { uint32_t id; char *json; } setup_reply_t;
static QueueHandle_t s_setup_replies;
static SemaphoreHandle_t s_setup_lock;
static uint32_t s_setup_job;
static char *s_setup_result;
static bool s_setup_running;
static bool s_setup_owner_ready;
static gh_identity_t s_id;
static uint8_t s_mode;
static char s_prov_pw[17];
static char s_short[5];          /* 4 hex chars from instance id (device label) */
static gh_relay_mode_t s_tun_mode;
static char s_tun_ep[256];
static uint8_t s_opts; /* GH_OPT_* group rules, set by the owner */
static bool s_relay_started;
static gh_ntfy_config_t s_ntfy;
static gh_wifi_profile_t s_profiles[GH_WIFI_MAX_PROFILES];
static int s_nprof;
static bool s_setup_auto; /* setup opened only because no network was reachable */
/* Setup opened on a hub that already had an owner (e.g. to change Wi-Fi):
 * it may close setup again without a new ownership step. */
static bool s_owner_before_setup;
static bool s_setup, s_local_started, s_dev;
static pg_report_t s_pg;

/* ---- Owner Unlock / vault (RAM only while running) ---- */
static bool s_sealed;                       /* secrets stored sealed in flash   */
static uint8_t s_dek[32];                   /* data encryption key, RAM only    */
static bool s_have_dek;
static uint8_t s_members_ram[5 + GH_MAX_MEMBERS * 62];
static size_t s_members_len;
static gh_unlock_t *s_unlock;
static uint8_t s_inst[16];
static bool s_recovered; /* unlocked with the offline recovery key */
static bool reseal(void);
static void save_wifi(void);
static volatile bool s_mem_pressure;

static void post_main(main_msg_t m)
{
    xQueueSend(s_mainq, &m, 0);
}

/* ------------------------------------------------- hub platform glue */

static uint64_t plat_now(void) { return (uint64_t)(esp_timer_get_time() / 1000); }
static void plat_rand(void *b, size_t l) { esp_fill_random(b, l); }

static int plat_send(uint8_t tr, uint32_t conn, const uint8_t *d, size_t l)
{
    if (tr == GH_TR_RELAY) {
        return gh_relay_send(conn, d, l);
    }
    if (tr == GH_TR_LOCAL) {
        int64_t t0 = esp_timer_get_time();
        int r = gh_local_send(conn, d, l);
        int64_t dt = (esp_timer_get_time() - t0) / 1000;
        if (dt > 200 || r != 0) printf("GH:SLOW local_send conn=%lu %lld ms r=%d\n", (unsigned long)conn, (long long)dt, r);
        return r;
    }
    return -1;
}

static void plat_close(uint8_t tr, uint32_t conn)
{
    if (tr == GH_TR_LOCAL) {
        gh_local_close(conn);
    } else if (tr == GH_TR_RELAY) {
        gh_relay_close(conn);
    }
}

static int plat_persist_members(const uint8_t *blob, size_t len)
{
    /* minimal membership/revocation list – an explicitly allowlisted key */
    if (len > sizeof(s_members_ram)) {
        return -1;
    }
    memcpy(s_members_ram, blob, len);
    s_members_len = len;
    if (s_sealed) {
        reseal(); /* only ciphertext reaches the flash */
        return 0;
    }
    return gh_persist_set(GH_K_MEMBERS, blob, len) == ESP_OK ? 0 : -1;
}

static char *apply_cfg(const char *json, size_t len, bool from_setup);
static char *admin_seal(cJSON *req, const uint8_t owner_pk[32]);

static char *plat_admin(const char *json, size_t len, const uint8_t owner_pk[32])
{
    cJSON *req = cJSON_ParseWithLength(json, len);
    const cJSON *t = cJSON_GetObjectItemCaseSensitive(req, "t");
    char *r;
    if (cJSON_IsString(t) && strcmp(t->valuestring, "seal") == 0) {
        r = admin_seal(req, owner_pk);
    } else {
        r = apply_cfg(json, len, false);
    }
    cJSON_Delete(req);
    if (r && r[0] == '{' && !strstr(r, "\"t\":")) {
        /* hub replies must carry a type */
        size_t l = strlen(r);
        char *x = malloc(l + 16);
        if (x) {
            snprintf(x, l + 16, "{\"t\":\"cfg\",%s", r + 1);
        }
        free(r);
        r = x;
    }
    return r;
}

static void plat_event(gh_event_t ev, uint32_t arg)
{
    post_main(M_HUB_EVENT);
}

/* Headless boards: a short button press stands in for reading a code off
 * the display (owner claim during setup and recovery) for 2 minutes. */
static volatile int64_t s_presence_until;
static bool plat_presence(void)
{
    return CONFIG_GH_HEADLESS && esp_timer_get_time() / 1000 < s_presence_until;
}

static void plat_push(const char *url) { gh_ntfy_push(url); }

static const gh_platform_t s_plat_stable = {
    plat_now, plat_rand, plat_send, plat_close, plat_persist_members, plat_admin, plat_event,
    CONFIG_GH_HEADLESS ? plat_presence : NULL, plat_push,
};
static const gh_platform_t s_plat_ephemeral = {
    plat_now, plat_rand, plat_send, plat_close, NULL, plat_admin, plat_event,
    CONFIG_GH_HEADLESS ? plat_presence : NULL, plat_push,
};

/* transports -> hub queue (called from httpd / websocket tasks) */
static void transport_cb(uint8_t tr, uint32_t conn, gh_tev_t ev, const uint8_t *d, size_t len)
{
    if (ev == GH_TEV_TUNNEL_UP) {
        post_main(M_TUNNEL_UP);
        return;
    }
    hub_ev_t e = {.tr = tr, .ev = ev, .conn = conn};
    if (ev == GH_TEV_FRAME) {
        if (len > GH_MAX_FRAME_IN) {
            return;
        }
        if (heap_caps_get_free_size(MALLOC_CAP_INTERNAL) < MIN_FREE_INTERNAL) {
            s_mem_pressure = true; /* drop: memory limit reached */
            return;
        }
        e.data = malloc(len);
        if (!e.data) {
            return;
        }
        memcpy(e.data, d, len);
        e.len = (uint16_t)len;
    }
    TickType_t wait = (ev == GH_TEV_FRAME) ? pdMS_TO_TICKS(20) : pdMS_TO_TICKS(500);
    if (xQueueSend(s_hubq, &e, wait) != pdTRUE) {
        free(e.data); /* backpressure: drop */
    }
    if (ev == GH_TEV_DROP_ALL) {
        post_main(M_TUNNEL_DOWN);
    }
}

static void hub_task(void *arg)
{
    esp_task_wdt_add(NULL);
    int64_t last_tick = 0;
    for (;;) {
        hub_ev_t e;
        if (xQueueReceive(s_hubq, &e, pdMS_TO_TICKS(250)) == pdTRUE) {
            int64_t ev_started = esp_timer_get_time();
            switch (e.ev) {
            case GH_TEV_OPEN: gh_hub_on_open(e.tr, e.conn); break;
            case GH_TEV_FRAME: gh_hub_on_frame(e.tr, e.conn, e.data, e.len); break;
            case GH_TEV_CLOSE: gh_hub_on_close(e.tr, e.conn); break;
            case GH_TEV_DROP_ALL: gh_hub_drop_transport(e.tr); break;
            case HUB_EV_SETUP_CFG: {
                int64_t started = plat_now();
                setup_reply_t reply = {.id = e.conn, .json = apply_cfg((const char *)e.data, e.len, true)};
                if (s_dev) printf("GH:SETUP job=%lu completed_ms=%lld\n", (unsigned long)e.conn, (long long)(plat_now() - started));
                if (e.tr == 1) {
                    xSemaphoreTake(s_setup_lock, portMAX_DELAY);
                    s_setup_result = reply.json;
                    s_setup_running = false;
                    xSemaphoreGive(s_setup_lock);
                } else if (xQueueSend(s_setup_replies, &reply, 0) != pdTRUE) {
                    if (reply.json) sodium_memzero(reply.json, strlen(reply.json));
                    free(reply.json);
                }
                break;
            }
            default: break;
            }
            int64_t ev_ms = (esp_timer_get_time() - ev_started) / 1000;
            if (ev_ms > 200) printf("GH:SLOW hub_event ev=%d tr=%d %lld ms\n", e.ev, e.tr, (long long)ev_ms);
            if (e.data) {
                sodium_memzero(e.data, e.len);
                free(e.data);
            }
        }
        int64_t now = esp_timer_get_time() / 1000;
        if (now - last_tick >= 1000) {
            gh_hub_tick();
            int64_t tick_ms = esp_timer_get_time() / 1000 - now;
            if (tick_ms > 200) printf("GH:SLOW hub_tick %lld ms\n", (long long)tick_ms);
            last_tick = now;
            s_mem_pressure = heap_caps_get_free_size(MALLOC_CAP_INTERNAL) < MIN_FREE_INTERNAL;
        }
        esp_task_wdt_reset();
    }
}

/* ------------------------------------------------------- identity */

static void load_identity(void)
{
    size_t l = 1;
    if (gh_persist_get(GH_K_MODE, &s_mode, &l) != ESP_OK) {
        s_mode = 0; /* default: Stable Identity Mode, persistent membership */
    }
    bool ephemeral = s_mode & GH_MODE_EPHEMERAL_IDENTITY;
    size_t le = 64, lx = 32;
    s_sealed = !ephemeral && gh_persist_exists(GH_K_SEALED);
    if (s_sealed) {
        /* Owner Unlock: private identity is sealed, only the public part is readable */
        uint8_t pub[64];
        size_t pl = sizeof(pub);
        if (gh_persist_get(GH_K_ID_PUB, pub, &pl) != ESP_OK || pl != 64) {
            s_sealed = false; /* inconsistent: handled by PrivacyGuard (fail closed below) */
        } else {
            memcpy(s_id.ed_pk, pub, 32);
            memcpy(s_id.x_pk, pub + 32, 32);
        }
    } else if (ephemeral || gh_persist_get(GH_K_ID_ED, s_id.ed_sk, &le) != ESP_OK || le != 64 ||
        gh_persist_get(GH_K_ID_X, s_id.x_sk, &lx) != ESP_OK || lx != 32) {
        crypto_sign_keypair(s_id.ed_pk, s_id.ed_sk);
        gh_x25519_keypair(s_id.x_pk, s_id.x_sk);
        if (!ephemeral) {
            gh_persist_set(GH_K_ID_ED, s_id.ed_sk, 64);
            gh_persist_set(GH_K_ID_X, s_id.x_sk, 32);
        }
    }
    if (!s_sealed) {
        memcpy(s_id.ed_pk, s_id.ed_sk + 32, 32);
        gh_x25519_public(s_id.x_pk, s_id.x_sk);
        if (!ephemeral) {
            uint8_t pub[64];
            memcpy(pub, s_id.ed_pk, 32);
            memcpy(pub + 32, s_id.x_pk, 32);
            gh_persist_set(GH_K_ID_PUB, pub, 64);
        }
    }
    uint8_t *inst = s_inst;
    gh_instance_id(s_id.ed_pk, inst);
    snprintf(s_short, sizeof(s_short), "%02X%02X", inst[0], inst[1]);
    l = sizeof(s_id.name);
    if (gh_persist_get(GH_K_NAME, s_id.name, &l) != ESP_OK) {
        snprintf(s_id.name, sizeof(s_id.name), "Pilotflame-%s", s_short);
    }
    s_id.name[sizeof(s_id.name) - 1] = 0;

    /* per-device setup password (operator authorisation for BLE/AP setup) */
    l = sizeof(s_prov_pw);
    if (gh_persist_get(GH_K_PROV_PW, s_prov_pw, &l) != ESP_OK || strlen(s_prov_pw) < 10) {
        static const char alpha[] = "23456789abcdefghjkmnpqrstuvwxyz";
        for (int i = 0; i < 10; i++) {
            s_prov_pw[i] = alpha[esp_random() % (sizeof(alpha) - 1)];
        }
        s_prov_pw[10] = 0;
        gh_persist_set(GH_K_PROV_PW, s_prov_pw, 11);
    }
#if CONFIG_GH_HEADLESS
    /* No display to show a per-device code: Bluetooth setup uses a fixed code
     * (SRP still keeps passive listeners out) and ownership needs the button. */
    strlcpy(s_prov_pw, "pilotflame", sizeof(s_prov_pw));
#endif
    /* the custom gateway transport was removed: drop its old settings */
    gh_persist_erase(GH_K_LEGACY_GW_URL);
    gh_persist_erase(GH_K_LEGACY_GW_TOKEN);
    char tun[264];
    l = sizeof(tun) - 1;
    s_tun_mode = GH_RELAY_OFF;
    if (gh_persist_get(GH_K_TUNNEL, tun, &l) == ESP_OK && l > 2) {
        tun[l] = 0;
        s_tun_mode = tun[0] == 'm' ? GH_RELAY_MQTT : tun[0] == 'n' ? GH_RELAY_NOSTR : GH_RELAY_OFF;
        strlcpy(s_tun_ep, tun + 2, sizeof(s_tun_ep));
    }
    l = 1;
    if (gh_persist_get(GH_K_OPTS, &s_opts, &l) != ESP_OK || l != 1) s_opts = 0;
}

/* ------------------------------------------------------- vault */

static void encode_ntfy(uint8_t *b)
{
    b[0] = s_ntfy.enabled;
    memcpy(b + 1, s_ntfy.url, GH_NTFY_URL_LEN);
    memcpy(b + 1 + GH_NTFY_URL_LEN, s_ntfy.token, GH_NTFY_TOKEN_LEN);
}

static bool decode_ntfy(const uint8_t *b, size_t len)
{
    if (len != GH_NTFY_CONFIG_LEN || b[0] > 1) return false;
    gh_ntfy_config_t cfg = {.enabled = b[0] == 1};
    memcpy(cfg.url, b + 1, GH_NTFY_URL_LEN);
    memcpy(cfg.token, b + 1 + GH_NTFY_URL_LEN, GH_NTFY_TOKEN_LEN);
    bool ok = gh_ntfy_config_valid(&cfg);
    if (ok) s_ntfy = cfg;
    sodium_memzero(&cfg, sizeof(cfg));
    return ok;
}

/* bundle v2 appends the ntfy configuration; v1 remains readable.
 * The length-prefixed slot after the Wi-Fi profiles held a gateway token in
 * older firmware; it is now always written empty and skipped on read. */
static size_t build_bundle(uint8_t *b, size_t cap)
{
    if (cap < 1 + 96 + 2 + s_members_len + 2 + 1 + s_nprof * 98 + 1 + GH_NTFY_CONFIG_LEN) return 0;
    size_t o = 0;
    b[o++] = 2;
    memcpy(b + o, s_id.ed_sk, 64);
    o += 64;
    memcpy(b + o, s_id.x_sk, 32);
    o += 32;
    b[o++] = (uint8_t)(s_members_len >> 8);
    b[o++] = (uint8_t)s_members_len;
    memcpy(b + o, s_members_ram, s_members_len);
    o += s_members_len;
    size_t wl = 1 + s_nprof * 98;
    b[o++] = (uint8_t)(wl >> 8);
    b[o++] = (uint8_t)wl;
    b[o++] = (uint8_t)s_nprof;
    for (int i = 0; i < s_nprof; i++) {
        memcpy(b + o, s_profiles[i].ssid, 33);
        memcpy(b + o + 33, s_profiles[i].pass, 65);
        o += 98;
    }
    b[o++] = 0; /* legacy gateway-token slot */
    encode_ntfy(b + o);
    o += GH_NTFY_CONFIG_LEN;
    return o;
}

static bool parse_bundle(const uint8_t *b, size_t len)
{
    size_t o = 0;
    if (len < 1 + 96 + 2 || (b[0] != 1 && b[0] != 2)) {
        return false;
    }
    o = 1;
    memcpy(s_id.ed_sk, b + o, 64);
    o += 64;
    memcpy(s_id.x_sk, b + o, 32);
    o += 32;
    size_t ml = ((size_t)b[o] << 8) | b[o + 1];
    o += 2;
    if (o + ml + 2 > len || ml > sizeof(s_members_ram)) {
        return false;
    }
    memcpy(s_members_ram, b + o, ml);
    s_members_len = ml;
    o += ml;
    size_t wl = ((size_t)b[o] << 8) | b[o + 1];
    o += 2;
    if (o + wl + 1 > len || wl < 1) {
        return false;
    }
    int n = b[o];
    s_nprof = 0;
    for (int i = 0; i < n && i < GH_WIFI_MAX_PROFILES && 1 + (size_t)(i + 1) * 98 <= wl; i++) {
        memcpy(s_profiles[i].ssid, b + o + 1 + i * 98, 33);
        memcpy(s_profiles[i].pass, b + o + 1 + i * 98 + 33, 65);
        s_profiles[i].ssid[32] = s_profiles[i].pass[64] = 0;
        s_nprof++;
    }
    o += wl;
    size_t tl = b[o++]; /* legacy gateway token: skipped */
    if (o + tl > len) {
        return false;
    }
    o += tl;
    memset(&s_ntfy, 0, sizeof(s_ntfy));
    if ((b[0] == 1 && o != len) || (b[0] == 2 && !decode_ntfy(b + o, len - o))) return false;
    /* the unsealed private key must match the public identity on record */
    uint8_t pk[32];
    crypto_sign_ed25519_sk_to_pk(pk, s_id.ed_sk);
    return sodium_memcmp(pk, s_id.ed_pk, 32) == 0;
}

static uint8_t s_bundle[1 + 96 + 2 + sizeof(s_members_ram) + 2 + 1 + GH_WIFI_MAX_PROFILES * 98 + 1 + 96 + GH_NTFY_CONFIG_LEN];
static uint8_t s_sealbuf[sizeof(s_bundle) + GH_VAULT_OVERHEAD];

static bool reseal(void)
{
    if (!s_sealed || !s_have_dek) {
        return false;
    }
    size_t bl = build_bundle(s_bundle, sizeof(s_bundle)), sl = 0;
    bool ok = bl && gh_vault_reseal(s_inst, s_dek, s_bundle, bl, s_sealbuf, sizeof(s_sealbuf), &sl) == 0 &&
              gh_persist_set(GH_K_SEALED, s_sealbuf, sl) == ESP_OK;
    sodium_memzero(s_bundle, sizeof(s_bundle));
    return ok;
}

static bool save_ntfy(void)
{
    if (s_sealed) return reseal();
    uint8_t b[GH_NTFY_CONFIG_LEN];
    encode_ntfy(b);
    bool ok = gh_persist_set(GH_K_NTFY, b, sizeof(b)) == ESP_OK;
    sodium_memzero(b, sizeof(b));
    return ok;
}

static bool get_or_create(gh_pkey_t k, uint8_t out[32])
{
    size_t l = 32;
    if (gh_persist_get(k, out, &l) == ESP_OK && l == 32) {
        return true;
    }
    esp_fill_random(out, 32);
    return gh_persist_set(k, out, 32) == ESP_OK;
}

static void b64u(char *dst, size_t cap, const uint8_t *src, size_t len);

/* owner (LOCAL transport only, enforced by the hub core) seals the secrets */
static char *admin_seal(cJSON *req, const uint8_t owner_pk[32])
{
    const cJSON *os = cJSON_GetObjectItemCaseSensitive(req, "os");
    const cJSON *rs = cJSON_GetObjectItemCaseSensitive(req, "rs");
    const cJSON *rpk = cJSON_GetObjectItemCaseSensitive(req, "rpk");
    uint8_t osec[40], rsec[40], rpkb[40], dsec[32], unl_sk[32], unl_pk[32], wrap[GH_VAULT_WRAP_LEN];
    size_t l1 = 0, l2 = 0, l3 = 0;
    char *resp = NULL;
    if ((s_mode & GH_MODE_EPHEMERAL_IDENTITY) || !cJSON_IsString(os) ||
        sodium_base642bin(osec, sizeof(osec), os->valuestring, strlen(os->valuestring), NULL, &l1, NULL,
                          sodium_base64_VARIANT_URLSAFE_NO_PADDING) != 0 || l1 != 32) {
        return strdup("{\"t\":\"err\",\"e\":\"bad_seal\"}");
    }
    bool rec = cJSON_IsString(rs) && cJSON_IsString(rpk) &&
               sodium_base642bin(rsec, sizeof(rsec), rs->valuestring, strlen(rs->valuestring), NULL, &l2, NULL,
                                 sodium_base64_VARIANT_URLSAFE_NO_PADDING) == 0 && l2 == 32 &&
               sodium_base642bin(rpkb, sizeof(rpkb), rpk->valuestring, strlen(rpk->valuestring), NULL, &l3, NULL,
                                 sodium_base64_VARIANT_URLSAFE_NO_PADDING) == 0 && l3 == 32;
    if (!get_or_create(GH_K_DEV_SEC, dsec) || !get_or_create(GH_K_UNLOCK_X, unl_sk)) {
        goto out;
    }
    gh_x25519_public(unl_pk, unl_sk);
    if (!s_have_dek) {
        size_t bl = build_bundle(s_bundle, sizeof(s_bundle)), sl = 0;
        if (gh_vault_seal_new(s_inst, dsec, osec, owner_pk, s_bundle, bl, s_sealbuf, sizeof(s_sealbuf), &sl,
                              wrap, s_dek) != 0) {
            sodium_memzero(s_bundle, sizeof(s_bundle));
            goto out;
        }
        sodium_memzero(s_bundle, sizeof(s_bundle));
        s_have_dek = true;
        gh_persist_set(GH_K_SEALED, s_sealbuf, sl);
    } else {
        /* already sealed: owner rotates its secret / phone */
        gh_vault_wrap(s_inst, dsec, osec, owner_pk, s_dek, wrap);
    }
    gh_persist_set(GH_K_WRAP_OWNER, wrap, sizeof(wrap));
    gh_persist_set(GH_K_OWNER_PK, owner_pk, 32);
    if (rec) {
        gh_vault_wrap(s_inst, dsec, rsec, rpkb, s_dek, wrap);
        gh_persist_set(GH_K_WRAP_REC, wrap, sizeof(wrap));
        gh_persist_set(GH_K_RECOVERY_PK, rpkb, 32);
    }
    /* from now on no plaintext secret may remain in flash */
    gh_persist_erase(GH_K_ID_ED);
    gh_persist_erase(GH_K_ID_X);
    gh_persist_erase(GH_K_MEMBERS);
    gh_persist_erase(GH_K_WIFI);
    gh_persist_erase(GH_K_NTFY);
    s_mode &= ~GH_MODE_AUTOMATIC;
    gh_persist_set(GH_K_MODE, &s_mode, 1);
    s_sealed = true;
    char up[48];
    b64u(up, sizeof(up), unl_pk, 32);
    resp = malloc(128);
    if (resp) {
        snprintf(resp, 128, "{\"t\":\"sealed\",\"unl\":\"%s\",\"recovery\":%s}", up, rec ? "true" : "false");
    }
    printf("GH:STATE SEALED owner_unlock=on\n");
out:
    sodium_memzero(osec, sizeof(osec));
    sodium_memzero(rsec, sizeof(rsec));
    sodium_memzero(dsec, sizeof(dsec));
    sodium_memzero(unl_sk, sizeof(unl_sk));
    sodium_memzero(wrap, sizeof(wrap));
    return resp ? resp : strdup("{\"t\":\"err\",\"e\":\"seal_failed\"}");
}

/* Automatic Mode (explicit owner decision): unseal permanently. */
static void unseal_to_automatic(void)
{
    if (!s_sealed) {
        return;
    }
    gh_persist_set(GH_K_ID_ED, s_id.ed_sk, 64);
    gh_persist_set(GH_K_ID_X, s_id.x_sk, 32);
    gh_persist_set(GH_K_MEMBERS, s_members_ram, s_members_len);
    s_sealed = false;
    save_wifi();
    save_ntfy();
    gh_persist_erase(GH_K_SEALED);
    gh_persist_erase(GH_K_WRAP_OWNER);
    gh_persist_erase(GH_K_WRAP_REC);
    gh_persist_erase(GH_K_DEV_SEC);
    sodium_memzero(s_dek, 32);
    s_have_dek = false;
}

/* BLE task context */
static unsigned char *unlock_handler(const unsigned char *in, size_t len, size_t *olen)
{
    uint8_t *out = malloc(256);
    if (!out || !s_unlock) {
        free(out);
        return NULL;
    }
    gh_unlock_result_t r = gh_unlock_handle(s_unlock, (uint64_t)(esp_timer_get_time() / 1000), in, len, out, 256, olen);
    if (r == GH_UNLOCK_CONTINUE || r == GH_UNLOCK_DONE) {
        if (r == GH_UNLOCK_DONE) {
            post_main(M_UNLOCKED);
        }
        return out;
    }
    free(out);
    return NULL;
}

static void ui_locked(const char *msg);

static void factory_reset_now(void)
{
    printf("GH:STATE FACTORY_RESET\n");
    gh_persist_factory_reset();
    esp_restart();
}

/* Locked boot: nothing is reachable until the owner phone unlocks the vault. */
static void wait_for_owner_unlock(void)
{
    gh_unlock_cfg_t c = {0};
    memcpy(c.inst, s_inst, 16);
    esp_fill_random(c.boot, 16); /* fresh per boot: binds the unlock to this boot */
    size_t l = 32;
    if (gh_persist_get(GH_K_UNLOCK_X, c.unlock_sk, &l) != ESP_OK || (l = 32, gh_persist_get(GH_K_OWNER_PK, c.owner_pk, &l)) != ESP_OK) {
        printf("GH:STATE SECURITY_CHECK_FAILED vault\n");
        ui_locked("Storage error");
        for (;;) {
            vTaskDelay(portMAX_DELAY);
        }
    }
    l = 32;
    c.has_recovery = gh_persist_get(GH_K_RECOVERY_PK, c.recovery_pk, &l) == ESP_OK && l == 32;
    char ble[20];
    snprintf(ble, sizeof(ble), "PF-LOCK-%s", s_short);
    esp_task_wdt_add(NULL); /* a hang while locked/unlocking must not go unnoticed */
    for (;;) {
        s_unlock = gh_unlock_new(&c);
        ui_locked(NULL);
        printf("GH:STATE LOCKED owner_unlock_required\n");
        gh_unlock_ble_start(ble, unlock_handler);
        main_msg_t m = 0;
        do {
            esp_task_wdt_reset();
            if (xQueueReceive(s_mainq, &m, pdMS_TO_TICKS(1000)) != pdTRUE) {
                m = 0;
                continue;
            }
            if (m == M_BTN_VERYLONG) {
                /* the only thing a non-owner may do with a locked device: wipe it */
                ui_locked("Press 3x to reset");
                int presses = 0;
                int64_t until = esp_timer_get_time() / 1000 + 15000;
                while (esp_timer_get_time() / 1000 < until) {
                    if (xQueueReceive(s_mainq, &m, pdMS_TO_TICKS(500)) == pdTRUE && m == M_BTN_SHORT && ++presses >= 3) {
                        gh_unlock_ble_stop();
                        gh_persist_factory_reset();
                        printf("GH:STATE FACTORY_RESET\n");
                        esp_restart();
                    }
                }
                ui_locked(NULL);
            }
        } while (m != M_UNLOCKED);
        printf("GH:UNLOCK stage=accepted\n");
        vTaskDelay(pdMS_TO_TICKS(1500)); /* let BLE deliver the final response */
        esp_task_wdt_reset();
        gh_unlock_ble_stop();
        printf("GH:UNLOCK stage=ble_stopped\n");
        esp_task_wdt_reset();
        int holder = 0;
        const uint8_t *sec = gh_unlock_secret(s_unlock, &holder);
        int64_t phone_time = gh_unlock_holder_time(s_unlock);
        uint8_t dsec[32], wrap[GH_VAULT_WRAP_LEN];
        size_t dl = 32, wl = sizeof(wrap), sl = sizeof(s_sealbuf), bl = 0;
        bool ok = sec && gh_persist_get(GH_K_DEV_SEC, dsec, &dl) == ESP_OK &&
                  gh_persist_get(holder == GH_HOLDER_RECOVERY ? GH_K_WRAP_REC : GH_K_WRAP_OWNER, wrap, &wl) == ESP_OK &&
                  gh_vault_unwrap(s_inst, dsec, sec, gh_unlock_holder_pk(s_unlock), wrap, s_dek) == 0 &&
                  gh_persist_get(GH_K_SEALED, s_sealbuf, &sl) == ESP_OK &&
                  gh_vault_open(s_inst, s_dek, s_sealbuf, sl, s_bundle, sizeof(s_bundle), &bl) == 0 &&
                  parse_bundle(s_bundle, bl);
        sodium_memzero(dsec, sizeof(dsec));
        sodium_memzero(s_bundle, sizeof(s_bundle));
        gh_unlock_free(s_unlock); /* wipes the holder secret */
        s_unlock = NULL;
        printf("GH:UNLOCK stage=vault %s\n", ok ? "opened" : "failed");
        if (ok && phone_time > (int64_t)GH_BUILD_EPOCH && phone_time < (int64_t)GH_BUILD_EPOCH + 20LL * 365 * 86400) {
            /* MQTT/Nostr channel names follow the wall clock (5 min epochs).
             * Without NTP the clock is build time + uptime and the hub would
             * listen on the wrong channels. NTP still corrects it later. */
            struct timeval tv = {.tv_sec = (time_t)phone_time};
            settimeofday(&tv, NULL);
            printf("GH:TIME set from owner phone\n");
        }
        if (ok) {
            s_have_dek = true;
            s_recovered = holder == GH_HOLDER_RECOVERY;
            printf("GH:STATE UNLOCKED holder=%s\n", holder == GH_HOLDER_RECOVERY ? "recovery" : "owner");
            esp_task_wdt_delete(NULL);
            return;
        }
        sodium_memzero(s_dek, 32);
        printf("GH:STATE UNLOCK_FAILED\n");
    }
}

static void load_wifi(void)
{
    uint8_t blob[1 + GH_WIFI_MAX_PROFILES * 98];
    size_t l = sizeof(blob);
    s_nprof = 0;
    if (gh_persist_get(GH_K_WIFI, blob, &l) == ESP_OK && l >= 1) {
        int n = blob[0];
        for (int i = 0; i < n && i < GH_WIFI_MAX_PROFILES && 1 + (i + 1) * 98 <= (int)l; i++) {
            memcpy(s_profiles[i].ssid, blob + 1 + i * 98, 33);
            memcpy(s_profiles[i].pass, blob + 1 + i * 98 + 33, 65);
            s_profiles[i].ssid[32] = s_profiles[i].pass[64] = 0;
            s_nprof++;
        }
    }
    sodium_memzero(blob, sizeof(blob));
}

static void save_wifi(void)
{
    uint8_t blob[1 + GH_WIFI_MAX_PROFILES * 98] = {0};
    blob[0] = (uint8_t)s_nprof;
    for (int i = 0; i < s_nprof; i++) {
        memcpy(blob + 1 + i * 98, s_profiles[i].ssid, 33);
        memcpy(blob + 1 + i * 98 + 33, s_profiles[i].pass, 65);
    }
    if (s_sealed) {
        reseal();
    } else {
        gh_persist_set(GH_K_WIFI, blob, 1 + s_nprof * 98);
    }
    sodium_memzero(blob, sizeof(blob));
    gh_net_set_profiles(s_profiles, s_nprof);
}

static bool forget_network(const char *ssid)
{
    for (int i = 0; i < s_nprof; i++) {
        if (strcmp(s_profiles[i].ssid, ssid) == 0) {
            memmove(&s_profiles[i], &s_profiles[i + 1], sizeof(gh_wifi_profile_t) * (s_nprof - i - 1));
            s_nprof--;
            sodium_memzero(&s_profiles[s_nprof], sizeof(gh_wifi_profile_t));
            save_wifi();
            return true;
        }
    }
    return false;
}

static void remember_network(const gh_wifi_profile_t *p)
{
    for (int i = 0; i < s_nprof; i++) {
        if (strcmp(s_profiles[i].ssid, p->ssid) == 0) {
            s_profiles[i] = *p;
            save_wifi();
            return;
        }
    }
    if (s_nprof == GH_WIFI_MAX_PROFILES) {
        memmove(&s_profiles[0], &s_profiles[1], sizeof(gh_wifi_profile_t) * (GH_WIFI_MAX_PROFILES - 1));
        s_nprof--;
    }
    s_profiles[s_nprof++] = *p;
    save_wifi();
}

/* ------------------------------------------------- configuration */

static void b64u(char *dst, size_t cap, const uint8_t *src, size_t len)
{
    sodium_bin2base64(dst, cap, src, len, sodium_base64_VARIANT_URLSAFE_NO_PADDING);
}

/* This endpoint is reachable only inside the password-authenticated Security-2
 * setup session. Binding the phone key here also works on its own hotspot. */
static bool setup_key(const cJSON *req, const char *field, uint8_t out[32])
{
    const cJSON *v = cJSON_GetObjectItemCaseSensitive(req, field);
    size_t n = 0;
    return cJSON_IsString(v) && sodium_base642bin(out, 32, v->valuestring, strlen(v->valuestring),
        NULL, &n, NULL, sodium_base64_VARIANT_URLSAFE_NO_PADDING) == 0 && n == 32;
}

static char *finish_setup_owner(const cJSON *req)
{
    uint8_t pk[32], secret[32];
    const cJSON *code = cJSON_GetObjectItemCaseSensitive(req, "code");
    const cJSON *name = cJSON_GetObjectItemCaseSensitive(req, "name");
    const cJSON *automatic = cJSON_GetObjectItemCaseSensitive(req, "automatic");
    if (CONFIG_GH_HEADLESS && !plat_presence() && !(gh_hub_has_owner() && s_setup_owner_ready)) {
        /* no display, no code: the person at the device confirms with the button */
        return strdup("{\"ok\":false,\"e\":\"press_button\"}");
    }
    bool valid = cJSON_IsObject(req) && setup_key(req, "pk", pk) && cJSON_IsBool(automatic);
    if (!cJSON_IsTrue(automatic)) {
        valid = valid && !(s_mode & GH_MODE_EPHEMERAL_IDENTITY) && setup_key(req, "os", secret);
        if (cJSON_GetObjectItemCaseSensitive(req, "rs") || cJSON_GetObjectItemCaseSensitive(req, "rpk")) {
            valid = valid && setup_key(req, "rs", secret) && setup_key(req, "rpk", secret);
        }
    }
    sodium_memzero(secret, sizeof(secret));
    if (!valid) return strdup("{\"ok\":false,\"e\":\"bad_owner_setup\"}");
    if (gh_hub_setup_claim(pk, cJSON_IsString(code) ? code->valuestring : NULL,
                           cJSON_IsString(name) ? name->valuestring : "Owner") != 0) {
        return strdup("{\"ok\":false,\"e\":\"claimed_or_denied\"}");
    }
    if (cJSON_IsTrue(automatic)) {
        unseal_to_automatic();
        s_mode |= GH_MODE_AUTOMATIC;
        if (gh_persist_set(GH_K_MODE, &s_mode, 1) != ESP_OK) {
            return strdup("{\"ok\":false,\"e\":\"persist_failed\"}");
        }
        s_setup_owner_ready = true;
        post_main(M_OWNER_READY);
        return strdup("{\"ok\":true,\"t\":\"owner_ready\"}");
    }
    char *sealed = admin_seal((cJSON *)req, pk);
    cJSON *resp = sealed ? cJSON_Parse(sealed) : NULL;
    if (sealed) sodium_memzero(sealed, strlen(sealed));
    free(sealed);
    const cJSON *t = cJSON_GetObjectItemCaseSensitive(resp, "t");
    bool ready = cJSON_IsString(t) && strcmp(t->valuestring, "sealed") == 0;
    cJSON_AddBoolToObject(resp, "ok", ready);
    if (ready) { s_setup_owner_ready = true; post_main(M_OWNER_READY); }
    char *out = resp ? cJSON_PrintUnformatted(resp) : NULL;
    cJSON_Delete(resp);
    return out;
}

/* JSON config from (a) BLE/AP setup endpoint "gh-cfg" (operator, sec2-authenticated)
 * or (b) the owner via the LOCAL transport. Returns malloc'd JSON. */
static char *apply_cfg(const char *json, size_t len, bool from_setup)
{
    cJSON *req = cJSON_ParseWithLength(json, len);
    const cJSON *owner = cJSON_GetObjectItemCaseSensitive(req, "finish_owner");
    if (owner) {
        char *out = from_setup && s_setup ? finish_setup_owner(owner)
            : strdup("{\"ok\":false,\"e\":\"setup_only\"}");
        const char *fields[] = {"os", "rs"};
        for (size_t i = 0; i < sizeof(fields) / sizeof(fields[0]); i++) {
            cJSON *secret = cJSON_GetObjectItemCaseSensitive(owner, fields[i]);
            if (cJSON_IsString(secret)) sodium_memzero(secret->valuestring, strlen(secret->valuestring));
        }
        cJSON_Delete(req);
        return out;
    }
    cJSON *resp = cJSON_CreateObject();
    bool ok = req != NULL, reboot = false, changed = false;
    if (req) {
        const cJSON *name = cJSON_GetObjectItemCaseSensitive(req, "name");
        const cJSON *mode = cJSON_GetObjectItemCaseSensitive(req, "mode");
        const cJSON *rem = cJSON_GetObjectItemCaseSensitive(req, "remember");
        const cJSON *forget = cJSON_GetObjectItemCaseSensitive(req, "forget_wifi");
        const cJSON *ntfy = cJSON_GetObjectItemCaseSensitive(req, "ntfy");
        if (ntfy) {
            /* Owner + local-only enforced by ghcore; no push is sent by saving. */
            gh_ntfy_config_t old = s_ntfy, cfg = s_ntfy;
            const cJSON *enabled = cJSON_GetObjectItemCaseSensitive(ntfy, "enabled");
            const cJSON *url = cJSON_GetObjectItemCaseSensitive(ntfy, "url");
            const cJSON *token = cJSON_GetObjectItemCaseSensitive(ntfy, "token");
            bool valid = cJSON_IsObject(ntfy) && cJSON_IsBool(enabled) && cJSON_IsString(url) &&
                         strlen(url->valuestring) < sizeof(cfg.url) &&
                         (!token || (cJSON_IsString(token) && strlen(token->valuestring) < sizeof(cfg.token)));
            if (valid) {
                cfg.enabled = cJSON_IsTrue(enabled);
                strlcpy(cfg.url, url->valuestring, sizeof(cfg.url));
                if (token) strlcpy(cfg.token, token->valuestring, sizeof(cfg.token));
                /* Changing destination must not silently forward an old token. */
                if (!token && strcmp(old.url, cfg.url) != 0) cfg.token[0] = 0;
                valid = gh_ntfy_config_valid(&cfg);
            }
            if (valid) {
                s_ntfy = cfg;
                valid = save_ntfy();
                if (!valid) s_ntfy = old;
            }
            if (valid) {
                gh_ntfy_configure(&s_ntfy);
                gh_hub_set_ntfy(s_ntfy.enabled ? s_ntfy.url : "");
            } else {
                ok = false;
            }
            sodium_memzero(&old, sizeof(old));
            sodium_memzero(&cfg, sizeof(cfg));
        }
        if (cJSON_IsString(name) && strlen(name->valuestring) > 0 && strlen(name->valuestring) <= GH_NAME_MAX) {
            strlcpy(s_id.name, name->valuestring, sizeof(s_id.name));
            gh_persist_set(GH_K_NAME, s_id.name, strlen(s_id.name) + 1);
            gh_hub_set_name(s_id.name);
        }
        if (cJSON_IsNumber(mode)) {
            uint8_t m = (uint8_t)mode->valueint & (GH_MODE_EPHEMERAL_IDENTITY | GH_MODE_EPHEMERAL_MEMBERSHIP | GH_MODE_AUTOMATIC);
            gh_persist_set(GH_K_MODE, &m, 1);
            if (m & GH_MODE_EPHEMERAL_IDENTITY) {
                gh_persist_erase(GH_K_ID_ED);
                gh_persist_erase(GH_K_ID_X);
            }
            if (m & GH_MODE_EPHEMERAL_MEMBERSHIP) {
                gh_persist_erase(GH_K_MEMBERS);
            }
            if (m & GH_MODE_AUTOMATIC) {
                unseal_to_automatic(); /* explicit owner decision, see SECURITY.md */
            }
            reboot = true;
        }
        if (from_setup && cJSON_IsTrue(rem)) {
            gh_wifi_profile_t p;
            if (gh_net_last_prov(&p)) {
                remember_network(&p);
                sodium_memzero(&p, sizeof(p));
            }
        }
        const cJSON *tun = cJSON_GetObjectItemCaseSensitive(req, "tun");
        const cJSON *tep = cJSON_GetObjectItemCaseSensitive(req, "tun_ep");
        if (cJSON_IsString(tun)) {
            const char *m = tun->valuestring;
            const char *ep = cJSON_IsString(tep) ? tep->valuestring : "";
            bool tls = true; /* every endpoint must be TLS (mqtts:// or wss://) */
            char tmp[256];
            strlcpy(tmp, ep, sizeof(tmp));
            for (char *sv = NULL, *t = strtok_r(tmp, ",", &sv); t; t = strtok_r(NULL, ",", &sv)) {
                tls &= strncmp(t, "mqtts://", 8) == 0 || strncmp(t, "wss://", 6) == 0;
            }
            if (strcmp(m, "off") == 0) {
                s_tun_mode = GH_RELAY_OFF;
                gh_persist_erase(GH_K_TUNNEL);
                changed = true;
            } else if ((strcmp(m, "mqtt") == 0 || strcmp(m, "nostr") == 0) && tls && strlen(ep) > 6 &&
                       strlen(ep) < sizeof(s_tun_ep)) {
                s_tun_mode = m[0] == 'm' ? GH_RELAY_MQTT : GH_RELAY_NOSTR;
                strlcpy(s_tun_ep, ep, sizeof(s_tun_ep));
                char v[264];
                int vl = snprintf(v, sizeof(v), "%c|%s", m[0], s_tun_ep);
                gh_persist_set(GH_K_TUNNEL, v, (size_t)vl);
                changed = true;
                reboot = s_relay_started; /* switching providers takes effect after restart */
            } else {
                ok = false;
            }
        }
        /* Group rule and saved networks: owner over the hub session only
         * (ghcore enforces owner + local network); runs on the hub task. */
        const cJSON *mbox = cJSON_GetObjectItemCaseSensitive(req, "mbox");
        if (!from_setup && cJSON_IsBool(mbox)) {
            uint8_t o = cJSON_IsTrue(mbox) ? (s_opts | GH_OPT_MAILBOX) : (s_opts & ~GH_OPT_MAILBOX);
            if (o != s_opts) {
                if (gh_persist_set(GH_K_OPTS, &o, 1) == ESP_OK) {
                    s_opts = o;
                    gh_hub_set_mailbox(s_opts & GH_OPT_MAILBOX);
                } else {
                    ok = false;
                }
            }
        }
        const cJSON *add = cJSON_GetObjectItemCaseSensitive(req, "add_wifi");
        if (!from_setup && add) {
            const cJSON *ss = cJSON_GetObjectItemCaseSensitive(add, "ssid");
            const cJSON *pw = cJSON_GetObjectItemCaseSensitive(add, "pass");
            size_t sl = cJSON_IsString(ss) ? strlen(ss->valuestring) : 0;
            size_t pl = cJSON_IsString(pw) ? strlen(pw->valuestring) : 0;
            if (sl >= 1 && sl <= 32 && (!pw || (cJSON_IsString(pw) && (pl == 0 || (pl >= 8 && pl <= 64))))) {
                gh_wifi_profile_t p = {0};
                strlcpy(p.ssid, ss->valuestring, sizeof(p.ssid));
                if (pl) strlcpy(p.pass, pw->valuestring, sizeof(p.pass));
                remember_network(&p);
                sodium_memzero(&p, sizeof(p));
            } else {
                ok = false;
                cJSON_AddStringToObject(resp, "e", "bad_wifi");
            }
            if (cJSON_IsString(pw)) sodium_memzero(pw->valuestring, pl);
        }
        const cJSON *fs = cJSON_GetObjectItemCaseSensitive(req, "forget_ssid");
        if (!from_setup && cJSON_IsString(fs)) {
            if (strcmp(fs->valuestring, gh_net_ssid()) == 0 && gh_net_connected()) {
                ok = false; /* would cut the hub off right now */
                cJSON_AddStringToObject(resp, "e", "wifi_in_use");
            } else if (!forget_network(fs->valuestring)) {
                ok = false;
            }
        }
        if (cJSON_IsTrue(forget)) {
            s_nprof = 0;
            gh_persist_erase(GH_K_WIFI);
            if (s_sealed) {
                reseal();
            }
            gh_net_set_profiles(s_profiles, 0);
        }
        const cJSON *sd = cJSON_GetObjectItemCaseSensitive(req, "setup_done");
        if (from_setup && cJSON_IsTrue(sd)) {
            if (gh_hub_has_owner() && (s_setup_owner_ready || s_owner_before_setup)) post_main(M_SETUP_DONE);
            else { ok = false; cJSON_AddStringToObject(resp, "e", "owner_not_ready"); }
        }
    }
    char x[48], ed[48], inst[32];
    uint8_t in[16];
    gh_instance_id(s_id.ed_pk, in);
    b64u(x, sizeof(x), s_id.x_pk, 32);
    b64u(ed, sizeof(ed), s_id.ed_pk, 32);
    b64u(inst, sizeof(inst), in, 16);
    cJSON_AddBoolToObject(resp, "ok", ok);
    cJSON_AddBoolToObject(resp, "wifi_connected", gh_net_connected());
    cJSON_AddBoolToObject(resp, "sealed", s_sealed);
    cJSON_AddBoolToObject(resp, "has_owner", gh_hub_has_owner());
    cJSON_AddBoolToObject(resp, "owner_ready", s_setup_owner_ready);
    cJSON_AddBoolToObject(resp, "relay_ready", gh_relay_up());
    cJSON_AddBoolToObject(resp, "reboot_required", reboot);
    cJSON_AddStringToObject(resp, "name", s_id.name);
    cJSON_AddStringToObject(resp, "inst", inst);
    cJSON_AddStringToObject(resp, "x", x);
    cJSON_AddStringToObject(resp, "ed", ed);
    cJSON_AddStringToObject(resp, "ip", gh_net_ip());
    cJSON_AddNumberToObject(resp, "port", CONFIG_GH_LOCAL_PORT);
    cJSON_AddStringToObject(resp, "tun", s_tun_mode == GH_RELAY_MQTT ? "mqtt" : s_tun_mode == GH_RELAY_NOSTR ? "nostr" : "off");
    cJSON_AddStringToObject(resp, "tun_ep", s_tun_ep);
    cJSON_AddBoolToObject(resp, "mbox", s_opts & GH_OPT_MAILBOX);
    cJSON *wl = cJSON_AddArrayToObject(resp, "wifi"); /* names only, never passwords */
    for (int i = 0; i < s_nprof; i++) cJSON_AddItemToArray(wl, cJSON_CreateString(s_profiles[i].ssid));
    cJSON_AddStringToObject(resp, "wifi_cur", gh_net_connected() ? gh_net_ssid() : "");
    cJSON_AddNumberToObject(resp, "wifi_max", GH_WIFI_MAX_PROFILES);
    cJSON *nc = cJSON_AddObjectToObject(resp, "ntfy");
    cJSON_AddBoolToObject(nc, "enabled", s_ntfy.enabled);
    cJSON_AddStringToObject(nc, "url", s_ntfy.url);
    cJSON_AddBoolToObject(nc, "token_set", s_ntfy.token[0] != 0);
    if (from_setup) {
        uint8_t sk[32], pk[32];
        cJSON_AddBoolToObject(resp, "owner_ble", true);
        if (get_or_create(GH_K_UNLOCK_X, sk)) {
            char encoded[48];
            gh_x25519_public(pk, sk);
            b64u(encoded, sizeof(encoded), pk, 32);
            cJSON_AddStringToObject(resp, "unl", encoded);
        }
        sodium_memzero(sk, sizeof(sk));
    }
    if (from_setup && gh_hub_claim_code()) {
        cJSON_AddStringToObject(resp, "claim", gh_hub_claim_code()); /* operator only */
    }
    cJSON_Delete(req);
    char *out = cJSON_PrintUnformatted(resp);
    cJSON_Delete(resp);
    if (changed) {
        post_main(M_CFG_CHANGED);
    }
    return out;
}

static char *setup_cfg_cb(const char *json, size_t len)
{
    /* Serialize BLE/AP requests with network frames on the single hub task. */
    if (xSemaphoreTake(s_setup_lock, pdMS_TO_TICKS(1000)) != pdTRUE) {
        return strdup("{\"ok\":false,\"e\":\"busy\"}");
    }
    /* Never wait for flash/crypto on the NimBLE host task. New apps submit a
     * short job and poll its cached outcome; a lost poll never repeats sealing. */
    cJSON *request = cJSON_ParseWithLength(json, len);
    const cJSON *poll = cJSON_GetObjectItemCaseSensitive(request, "job_poll");
    bool async = cJSON_IsTrue(cJSON_GetObjectItemCaseSensitive(request, "_async"));
    if (poll || async) {
        cJSON *resp = cJSON_CreateObject();
        char boot_id[32];
        b64u(boot_id, sizeof(boot_id), gh_hub_boot_id(), 16);
        cJSON_AddStringToObject(resp, "boot", boot_id);
        if (poll) {
            const cJSON *expected_boot = cJSON_GetObjectItemCaseSensitive(request, "job_boot");
            bool matches = cJSON_IsNumber(poll) && poll->valuedouble == s_setup_job && s_setup_job != 0 &&
                cJSON_IsString(expected_boot) && strcmp(expected_boot->valuestring, boot_id) == 0;
            cJSON_AddBoolToObject(resp, "ok", matches);
            if (matches) {
                cJSON_AddNumberToObject(resp, "job", s_setup_job);
                cJSON_AddStringToObject(resp, "state", s_setup_running ? "running" : "done");
                if (!s_setup_running) {
                    cJSON *result = s_setup_result ? cJSON_Parse(s_setup_result) : NULL;
                    if (!result) result = cJSON_CreateObject();
                    cJSON_AddItemToObject(resp, "result", result);
                }
            } else cJSON_AddStringToObject(resp, "e", "job_lost");
        } else if (s_setup_running) {
            cJSON_AddBoolToObject(resp, "ok", false);
            cJSON_AddStringToObject(resp, "e", "setup_busy");
        } else {
            hub_ev_t e = {.ev = HUB_EV_SETUP_CFG, .tr = 1, .conn = s_setup_job + 1, .len = len};
            e.data = malloc(len);
            bool queued = false;
            if (e.data) {
                memcpy(e.data, json, len);
                queued = xQueueSend(s_hubq, &e, 0) == pdTRUE;
                if (!queued) { sodium_memzero(e.data, len); free(e.data); }
            }
            cJSON_AddBoolToObject(resp, "ok", queued);
            if (queued) {
                if (s_setup_result) sodium_memzero(s_setup_result, strlen(s_setup_result));
                free(s_setup_result); s_setup_result = NULL;
                s_setup_job = e.conn;
                s_setup_running = true;
                cJSON_AddNumberToObject(resp, "job", s_setup_job);
                cJSON_AddStringToObject(resp, "state", "running");
            } else cJSON_AddStringToObject(resp, "e", "setup_busy");
        }
        char *out = cJSON_PrintUnformatted(resp);
        cJSON_Delete(resp); cJSON_Delete(request);
        xSemaphoreGive(s_setup_lock);
        return out;
    }
    cJSON_Delete(request);
    static uint32_t next_id;
    setup_reply_t reply;
    while (xQueueReceive(s_setup_replies, &reply, 0) == pdTRUE) {
        if (reply.json) sodium_memzero(reply.json, strlen(reply.json));
        free(reply.json);
    }
    hub_ev_t e = {.ev = HUB_EV_SETUP_CFG, .conn = ++next_id, .len = len};
    e.data = malloc(len);
    char *out = NULL;
    if (e.data) {
        memcpy(e.data, json, len);
        if (xQueueSend(s_hubq, &e, pdMS_TO_TICKS(500)) == pdTRUE) {
            TickType_t start = xTaskGetTickCount();
            TickType_t limit = pdMS_TO_TICKS(10000);
            TickType_t elapsed;
            while ((elapsed = xTaskGetTickCount() - start) < limit) {
                if (xQueueReceive(s_setup_replies, &reply, limit - elapsed) != pdTRUE) break;
                if (reply.id == e.conn) { out = reply.json; break; }
                if (reply.json) sodium_memzero(reply.json, strlen(reply.json));
                free(reply.json);
            }
        } else {
            sodium_memzero(e.data, len);
            free(e.data);
        }
    }
    xSemaphoreGive(s_setup_lock);
    return out ? out : strdup("{\"ok\":false,\"e\":\"setup_timeout\"}");
}

/* ------------------------------------------------------------ UI */

static void ui_update(void)
{
    gh_ui_status_t st = {0};
    gh_ui_get(&st);
    gh_ui_state_t keep = st.state;
    memset(&st, 0, sizeof(st));
    st.dev_profile = s_dev;
    if (!s_pg.allow_public) {
        st.state = GH_UI_SECURITY_ERROR;
        strlcpy(st.title, "Stopped", sizeof(st.title));
        strlcpy(st.l1, "Security check failed", sizeof(st.l1));
        snprintf(st.l2, sizeof(st.l2), "%d issues", s_pg.critical_blockers);
    } else if (keep == GH_UI_PROMPT) {
        return; /* a prompt owns the display */
    } else if (s_setup) {
        st.state = GH_UI_SETUP_REQUIRED;
        strlcpy(st.title, "Setup", sizeof(st.title));
        strlcpy(st.l1, "Setup code", sizeof(st.l1));
        strlcpy(st.claim, s_prov_pw, sizeof(st.claim));
        snprintf(st.l4, sizeof(st.l4), "Hub %s", s_short);
    } else if (!gh_net_connected()) {
        st.state = GH_UI_WIFI;
        strlcpy(st.title, "Wi-Fi", sizeof(st.title));
        strlcpy(st.l1, "Connecting...", sizeof(st.l1));
        strlcpy(st.l4, "Hold button for setup", sizeof(st.l4));
    } else {
        bool want_relay = s_tun_mode != GH_RELAY_OFF;
        bool want_tunnel = want_relay;
        bool tun_up = gh_relay_up();
        st.state = (want_tunnel && !tun_up) ? GH_UI_TUNNEL : GH_UI_READY;
        strlcpy(st.title, s_id.name, 18);
        strlcpy(st.l1, (want_tunnel && !tun_up) ? "Connecting..." : "Online", sizeof(st.l1));
        int online = gh_hub_session_count(), members = gh_hub_member_count();
        snprintf(st.l2, sizeof(st.l2), "%d of %d connected", online < members ? online : members, members);
        strlcpy(st.l3, !want_tunnel ? "Same Wi-Fi only" : (tun_up ? "Reachable anywhere" : ""), sizeof(st.l3));
        if (s_mem_pressure) {
            strlcpy(st.l4, "Memory low", sizeof(st.l4));
        }
        const char *c = gh_hub_claim_code();
        if (c) {
            strlcpy(st.claim, c, sizeof(st.claim));
        }
    }
    gh_ui_set(&st);
}

static void ui_locked(const char *msg)
{
    gh_ui_status_t st = {0};
    st.state = GH_UI_LOCKED;
    st.dev_profile = s_dev;
    strlcpy(st.title, "Locked", sizeof(st.title));
    strlcpy(st.l1, "Unlock in the app", sizeof(st.l1));
    if (msg) {
        strlcpy(st.l4, msg, sizeof(st.l4));
    }
    gh_ui_set(&st);
}

static void ui_prompt(const char *title, const char *l1, const char *l2, const char *l3)
{
    gh_ui_status_t st = {0};
    st.state = GH_UI_PROMPT;
    st.dev_profile = s_dev;
    strlcpy(st.title, title, sizeof(st.title));
    strlcpy(st.l1, l1, sizeof(st.l1));
    strlcpy(st.l2, l2, sizeof(st.l2));
    strlcpy(st.l3, l3, sizeof(st.l3));
    gh_ui_set(&st);
}

static void ui_prompt_end(void)
{
    gh_ui_status_t st = {0};
    st.state = GH_UI_BOOT;
    gh_ui_set(&st);
    ui_update();
}

static void btn_cb(gh_btn_event_t ev)
{
    if (CONFIG_GH_HEADLESS && ev == GH_BTN_SHORT) {
        s_presence_until = esp_timer_get_time() / 1000 + 120000;
        printf("GH:BUTTON presence confirmed for 2 min\n");
    }
    post_main(ev == GH_BTN_SHORT ? M_BTN_SHORT : ev == GH_BTN_LONG ? M_BTN_LONG : M_BTN_VERYLONG);
}

/* ------------------------------------------------------------ net */

static void net_cb(gh_net_event_t ev)
{
    post_main(ev == GH_NET_UP ? M_NET_UP : ev == GH_NET_DOWN ? M_NET_DOWN
              : ev == GH_NET_NO_NETWORK ? M_NO_NETWORK : M_PROV_CONNECTED);
}

static void start_services(void);

/* Bluetooth is needed only for unlock and setup. Once the hub runs, its
 * controller memory (tens of KB on the classic ESP32) is returned to the heap
 * for the mailbox and TLS. Setup after that restarts straight into setup. */
#define SETUP_AFTER_RESTART 0x53455455u      /* button: stay in setup */
#define SETUP_AUTO_AFTER_RESTART 0x53455441u /* no network: leave when it returns */
static RTC_NOINIT_ATTR uint32_t s_restart_into_setup;
static bool s_bt_released, s_setup_auto_pending;

static void release_bluetooth(void)
{
    if (s_bt_released || s_setup || gh_prov_active()) {
        return;
    }
#if !CONFIG_IDF_TARGET_ESP32
    /* ESP32-C3: handing the BLE sections back to the heap corrupts it right after
     * the relay starts (tlsf_malloc / lwIP store faults). The C3 has enough RAM
     * without it, and setup then needs no restart. */
    return;
#endif
    size_t before = heap_caps_get_free_size(MALLOC_CAP_INTERNAL);
    if (esp_bt_mem_release(ESP_BT_MODE_BTDM) == ESP_OK) {
        s_bt_released = true;
        printf("GH:MEM bluetooth released +%u B (free %u)\n",
               (unsigned)(heap_caps_get_free_size(MALLOC_CAP_INTERNAL) - before),
               (unsigned)heap_caps_get_free_size(MALLOC_CAP_INTERNAL));
    }
}

static void enter_setup(void)
{
    if (s_setup) {
        return;
    }
    if (s_bt_released) {
        printf("GH:STATE SETUP_REQUIRED restart\n");
        s_restart_into_setup = s_setup_auto_pending ? SETUP_AUTO_AFTER_RESTART : SETUP_AFTER_RESTART;
        vTaskDelay(pdMS_TO_TICKS(200));
        esp_restart();
    }
    s_owner_before_setup = gh_hub_has_owner();
    char ble[20], ap[24];
    /* "PROV_PF-B-": tells the app to skip the code and ask for the button */
    snprintf(ble, sizeof(ble), CONFIG_GH_HEADLESS ? "PROV_PF-B-%s" : "PROV_PF-%s", s_short);
    snprintf(ap, sizeof(ap), "Pilotflame-%s", s_short);
    printf("GH:STATE SETUP_REQUIRED\n");
    /* Bluetooth setup and a TLS tunnel together leave this ESP32 with <10 KB
     * of RAM. Pause the tunnel; leave_setup()/the main loop restart it. */
    if (s_relay_started) {
        gh_relay_stop();
        s_relay_started = false;
        for (int i = 0; i < 40 && gh_relay_running(); i++) {
            vTaskDelay(pdMS_TO_TICKS(100));
        }
        printf("GH:STATE TUNNEL_PAUSED setup\n");
    }
#if CONFIG_GH_PROFILE_DEVELOPMENT
    printf("GH:DEV_SETUP_PW %s\n", s_prov_pw); /* development profile only: test clients */
#endif
    if (gh_prov_start(ble, CONFIG_GH_SETUP_SOFTAP ? ap : NULL, s_prov_pw, setup_cfg_cb) == ESP_OK) {
        s_setup = true;
    }
    ui_update();
}

static void leave_setup(void)
{
    if (!s_setup) {
        return;
    }
    gh_prov_stop();
    s_setup = false;
    s_setup_auto = false;
    if (gh_net_connected()) {
        start_services(); /* relay was deferred during setup */
        release_bluetooth();
    }
    ui_update();
}

static void set_time_lower_bound(void)
{
    struct timeval tv;
    gettimeofday(&tv, NULL);
    if (tv.tv_sec < (time_t)GH_BUILD_EPOCH) {
        tv.tv_sec = (time_t)GH_BUILD_EPOCH;
        tv.tv_usec = 0;
        settimeofday(&tv, NULL);
    }
}

static void start_services(void)
{
    if (!s_local_started) {
        char host[24];
        snprintf(host, sizeof(host), "pilotflame-%s", s_short);
        for (char *p = host; *p; p++) {
            if (*p >= 'A' && *p <= 'Z') {
                *p += 32;
            }
        }
        if (gh_local_start(CONFIG_GH_LOCAL_PORT, transport_cb, host) == ESP_OK) {
            s_local_started = true;
            printf("GH:STATE LOCAL_READY ip=%s port=%d\n", gh_net_ip(), CONFIG_GH_LOCAL_PORT);
        }
        if (strlen(CONFIG_GH_NTP_SERVER) > 0) {
            esp_sntp_config_t sc = ESP_NETIF_SNTP_DEFAULT_CONFIG(CONFIG_GH_NTP_SERVER);
            esp_netif_sntp_init(&sc);
        }
    }
    /* No TLS relay while the Bluetooth setup is open: on this ESP32
     * the TLS handshakes compete with BLE for radio time, CPU and heap and
     * make the setup link drop. leave_setup() starts them afterwards. */
    if (s_setup) {
        return;
    }
    if (s_tun_mode != GH_RELAY_OFF && !s_relay_started) {
        gh_relay_cfg_t rc = {.mode = s_tun_mode};
        strlcpy(rc.endpoints, s_tun_ep, sizeof(rc.endpoints));
        memcpy(rc.inst, s_inst, 16);
        memcpy(rc.x_pk, s_id.x_pk, 32);
        memcpy(rc.ed_pk, s_id.ed_pk, 32);
        if (gh_relay_start(&rc, transport_cb) == ESP_OK) {
            s_relay_started = true;
            printf("GH:STATE RELAY_CONNECTING mode=%s\n", s_tun_mode == GH_RELAY_MQTT ? "mqtt" : "nostr");
        }
    }
}

/* ------------------------------------------------------------ main */

static void dev_print_identity(void)
{
#if CONFIG_GH_PROFILE_DEVELOPMENT
    /* development profile only: public keys (no secrets) to connect test clients */
    char x[48], ed[48], inst[32];
    uint8_t in[16];
    gh_instance_id(s_id.ed_pk, in);
    b64u(x, sizeof(x), s_id.x_pk, 32);
    b64u(ed, sizeof(ed), s_id.ed_pk, 32);
    b64u(inst, sizeof(inst), in, 16);
    printf("GH:DEV_IDENTITY inst=%s x=%s ed=%s name=%s\n", inst, x, ed, s_id.name);
    const char *c = gh_hub_claim_code();
    if (c) {
        printf("GH:DEV_CLAIM %s\n", c);
    }
#endif
}

void app_main(void)
{
    s_dev = !CONFIG_GH_PROFILE_PRODUCTION;
    s_mainq = xQueueCreate(16, sizeof(main_msg_t));
    s_hubq = xQueueCreate(HUBQ_LEN, sizeof(hub_ev_t));
    s_setup_replies = xQueueCreate(2, sizeof(setup_reply_t));
    s_setup_lock = xSemaphoreCreateMutex();
    gh_ui_init(btn_cb);
    gh_ui_set_reset_cb(factory_reset_now);
    esp_netif_init();
    esp_event_loop_create_default(); /* BLE transport posts events even while locked */
    gh_ui_status_t st = {.state = GH_UI_BOOT, .dev_profile = s_dev};
    strlcpy(st.title, "Pilotflame", sizeof(st.title));
    snprintf(st.l1, sizeof(st.l1), "v%.18s", esp_app_get_description()->version);
    strlcpy(st.l2, "Starting...", sizeof(st.l2));
    gh_ui_set(&st);
    printf("GH:STATE BOOT display=%s\n", gh_ui_display_info());

    set_time_lower_bound();
    if (sodium_init() < 0 || gh_persist_init() != ESP_OK) {
        printf("GH:STATE SECURITY_CHECK_FAILED init\n");
        s_pg.allow_public = false;
        ui_update();
        for (;;) {
            vTaskDelay(portMAX_DELAY);
        }
    }

    privacy_guard_run(&s_pg);
    privacy_guard_print(&s_pg);
    if (!s_pg.allow_public) {
        printf("GH:STATE SECURITY_CHECK_FAILED\n");
        ui_update();
        for (;;) {
            vTaskDelay(portMAX_DELAY); /* fail closed: no network service at all */
        }
    }

    load_identity();
    bool ephemeral_members = s_mode & GH_MODE_EPHEMERAL_MEMBERSHIP;
    if (s_sealed) {
        wait_for_owner_unlock(); /* blocks: no Wi-Fi, no server, no tunnel while locked */
    } else {
        load_wifi();
        uint8_t nb[GH_NTFY_CONFIG_LEN];
        size_t nl = sizeof(nb);
        if (gh_persist_get(GH_K_NTFY, nb, &nl) == ESP_OK) decode_ntfy(nb, nl);
        sodium_memzero(nb, sizeof(nb));
        size_t ml = sizeof(s_members_ram);
        if (ephemeral_members || gh_persist_get(GH_K_MEMBERS, s_members_ram, &ml) != ESP_OK) {
            ml = 0;
        }
        s_members_len = ml;
    }
    gh_hub_init(ephemeral_members ? &s_plat_ephemeral : &s_plat_stable, &s_id,
                s_members_len ? s_members_ram : NULL, s_members_len);
    gh_hub_set_ntfy(s_ntfy.enabled ? s_ntfy.url : "");
    gh_hub_set_mailbox(s_opts & GH_OPT_MAILBOX);
    gh_ntfy_start(&s_ntfy);
    if (s_recovered) {
        /* lost owner phone: its wrap is invalidated, a new owner claims locally */
        gh_persist_erase(GH_K_WRAP_OWNER);
        gh_hub_reset_owner();
    }
    xTaskCreate(hub_task, "gh_hub", 12288, NULL, 6, NULL);
    dev_print_identity();

    /* mark this firmware as valid (rollback protection: first successful boot) */
    esp_ota_mark_app_valid_cancel_rollback();

    gh_net_init(net_cb);
    gh_net_set_profiles(s_profiles, s_nprof);
    uint32_t restart_setup = s_restart_into_setup;
    s_restart_into_setup = 0;
    if (s_nprof == 0 || restart_setup == SETUP_AFTER_RESTART || restart_setup == SETUP_AUTO_AFTER_RESTART) {
        enter_setup();
        s_setup_auto = restart_setup == SETUP_AUTO_AFTER_RESTART && s_nprof > 0;
    }
    gh_net_start();
    ui_update();

    bool remember_prompt = false, reset_prompt = false;
    int reset_presses = 0;
    int64_t prompt_until = 0;
    for (;;) {
        main_msg_t m;
        bool got = xQueueReceive(s_mainq, &m, pdMS_TO_TICKS(1000)) == pdTRUE;
        int64_t now = esp_timer_get_time() / 1000;
        if (got) {
            switch (m) {
            case M_NET_UP:
                printf("GH:STATE WIFI_CONNECTED\n");
                if (s_setup && s_setup_auto && !remember_prompt && !gh_prov_client_connected()) {
                    /* a remembered network came back: no setup needed */
                    leave_setup();
                }
                start_services();
                release_bluetooth();
                break;
            case M_NET_DOWN:
                printf("GH:STATE WIFI_LOST\n");
                if (s_setup) ui_prompt("Wi-Fi", "Connection lost", "Pick a network", "in the app");
                gh_ntfy_online(false);
                break;
            case M_NO_NETWORK:
                if (!s_setup) {
                    s_setup_auto_pending = true;
                    enter_setup();
                    s_setup_auto_pending = false;
                    s_setup_auto = true;
                }
                break;
            case M_PROV_CONNECTED:
                printf("GH:STATE WIFI_CONNECTED via setup\n");
                start_services();
                remember_prompt = true;
                prompt_until = now + 300000; /* 5 min: the app may still be configuring over BLE */
                if (s_setup_owner_ready) ui_prompt("Secured", "Finishing in the app", "", "");
                else ui_prompt("Connected", "Finish in the app", "", "");
                break;
            case M_TUNNEL_UP:
                printf("GH:STATE TUNNEL_READY %s\n", gh_relay_endpoint());
                break;
            case M_TUNNEL_DOWN:
                printf("GH:STATE TUNNEL_LOST\n");
                gh_ntfy_online(false);
                break;
            case M_CFG_CHANGED:
                if (gh_net_connected()) {
                    start_services();
                }
                break;
            case M_BTN_LONG:
                if (remember_prompt) {
                    gh_wifi_profile_t p;
                    if (gh_net_last_prov(&p)) {
                        remember_network(&p);
                        sodium_memzero(&p, sizeof(p));
                    }
                    remember_prompt = false;
                    leave_setup();
                    ui_prompt_end();
                } else if (!reset_prompt && !s_setup) {
                    enter_setup();
                }
                break;
            case M_BTN_VERYLONG:
                reset_prompt = true;
                reset_presses = 0;
                prompt_until = now + 15000;
                ui_prompt("Reset?", "Press 3 times", "to erase everything", "");
                break;
            case M_BTN_SHORT:
                if (reset_prompt && ++reset_presses >= 3) {
                    ui_prompt("Resetting", "Erasing all data", "", "");
                    gh_hub_shutdown();
                    gh_persist_factory_reset();
                    printf("GH:STATE FACTORY_RESET\n");
                    vTaskDelay(pdMS_TO_TICKS(500));
                    esp_restart();
                }
                break;
            case M_OWNER_READY:
                ui_prompt("Secured", "Finishing in the app", "", "");
                break;
            case M_SETUP_DONE:
                /* app finished setup: end the prompt, stop BLE/AP after the reply */
                vTaskDelay(pdMS_TO_TICKS(1500));
                remember_prompt = false;
                leave_setup();
                ui_prompt_end();
                break;
            case M_HUB_EVENT:
            case M_UNLOCKED:
                break;
            }
        }
        if ((remember_prompt || reset_prompt) && now > prompt_until) {
            if (reset_prompt) { reset_prompt = false; ui_prompt_end(); }
            /* An idle UI timeout must not remove the BLE endpoint while the
             * phone is recovering a lost completion reply. Only an explicit
             * setup_done / physical confirmation closes setup. */
            if (remember_prompt) prompt_until = now + 300000;
        }
        if (!s_setup && s_local_started && gh_net_connected() &&
            s_tun_mode != GH_RELAY_OFF && !s_relay_started) {
            start_services(); /* resume a tunnel paused for setup (retries while it is still stopping) */
        }
        if (s_dev) {
            /* Each relayed peer frame (handshakes, direct-path setup, chats sent
             * via the hub). Stays flat while members chat on a direct path. */
            static uint32_t seen_fwd;
            uint32_t fwd = 0, fwd_bytes = 0;
            gh_hub_fwd_stats(&fwd, &fwd_bytes);
            if (fwd != seen_fwd) {
                printf("GH:FWD +%lu relayed peer frames (total %lu, %lu B)\n", (unsigned long)(fwd - seen_fwd),
                       (unsigned long)fwd, (unsigned long)fwd_bytes);
                seen_fwd = fwd;
            }
        }
        static int64_t last_net_stat;
        if (s_dev && now - last_net_stat > 30000) {
            last_net_stat = now;
            wifi_ap_record_t ap;
            if (gh_net_connected() && esp_wifi_sta_get_ap_info(&ap) == ESP_OK) {
                uint32_t mb_n = 0, mb_b = 0;
                gh_hub_mbox_stats(&mb_n, &mb_b);
                printf("GH:NET rssi=%d ch=%d free=%u min=%u mailbox=%lu (%lu B)\n", ap.rssi, ap.primary,
                       (unsigned)heap_caps_get_free_size(MALLOC_CAP_INTERNAL),
                       (unsigned)heap_caps_get_minimum_free_size(MALLOC_CAP_INTERNAL),
                       (unsigned long)mb_n, (unsigned long)mb_b);
            } else {
                printf("GH:NET wifi=down\n");
            }
        }
        if (s_setup && s_setup_auto && !remember_prompt && gh_net_connected() && !gh_prov_client_connected()) {
            leave_setup(); /* remembered network back and nobody is setting up */
            start_services();
        }
        if (remember_prompt && !reset_prompt) {
            if (!gh_net_connected()) ui_prompt("Wi-Fi", "Connection lost", "Pick a network", "in the app");
            else if (s_setup_owner_ready) ui_prompt("Secured", "Finishing in the app", "", "");
        }
        if (!remember_prompt && !reset_prompt) {
            ui_update();
        }
        bool remote_ready = s_tun_mode == GH_RELAY_OFF || gh_relay_up();
        gh_ntfy_online(!s_setup && s_local_started && gh_net_connected() && remote_ready);
    }
}
