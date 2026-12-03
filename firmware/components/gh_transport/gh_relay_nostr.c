/*
 * Nostr tunnel provider (NIP-01). Ephemeral events (kind 25050, range
 * 20000-29999: relays forward but do not store them), tag ["t", <rendezvous>],
 * content = base64([fixed-size encrypted envelope]). A fresh secp256k1 key
 * per provider start; the pubkey still links events during that lifetime.
 * Signatures: libsecp256k1 BIP-340. Relays can log ephemeral events too.
 */
#include "gh_transport.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include "cJSON.h"
#include "esp_crt_bundle.h"
#include "esp_random.h"
#include "esp_websocket_client.h"
#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"
#include "gh_hub.h"
#include "gh_rendezvous.h"
#include "secp256k1.h"
#include "secp256k1_extrakeys.h"
#include "secp256k1_schnorrsig.h"
#include "sodium.h"

#define KIND 25050
#define RXMAX 9000

static esp_websocket_client_handle_t s_ws;
static volatile bool s_conn;
static secp256k1_context *s_ctx;
static secp256k1_keypair s_kp;
static char s_pub[65];
static char s_t[3][GH_RV_TOPIC_LEN + 1];
static int s_nt;
static char *s_rx;
static size_t s_rxl;
static bool s_drop;
static uint8_t s_seen[32][8];
static int s_seen_i;
static SemaphoreHandle_t s_txmx;

static void send_req(void)
{
    if (!s_ws || !s_conn || s_nt == 0) {
        return;
    }
    char buf[300];
    int o = snprintf(buf, sizeof(buf), "[\"REQ\",\"gh\",{\"kinds\":[%d],\"#t\":[", KIND);
    for (int i = 0; i < s_nt; i++) {
        o += snprintf(buf + o, sizeof(buf) - o, "%s\"%s\"", i ? "," : "", s_t[i]);
    }
    snprintf(buf + o, sizeof(buf) - o, "],\"since\":%lld}]", (long long)time(NULL) - 30);
    xSemaphoreTake(s_txmx, portMAX_DELAY);
    esp_websocket_client_send_text(s_ws, buf, strlen(buf), pdMS_TO_TICKS(3000));
    xSemaphoreGive(s_txmx);
}

static bool seen(const char *idhex)
{
    uint8_t id[8];
    if (sodium_hex2bin(id, sizeof(id), idhex, 16, NULL, NULL, NULL) != 0) {
        return true;
    }
    for (int i = 0; i < 32; i++) {
        if (memcmp(s_seen[i], id, 8) == 0) {
            return true;
        }
    }
    memcpy(s_seen[s_seen_i], id, 8);
    s_seen_i = (s_seen_i + 1) % 32;
    return false;
}

static void handle(const char *msg, size_t len)
{
    cJSON *j = cJSON_ParseWithLength(msg, len);
    if (!cJSON_IsArray(j)) {
        cJSON_Delete(j);
        return;
    }
    const cJSON *t0 = cJSON_GetArrayItem(j, 0);
    if (cJSON_IsString(t0) && strcmp(t0->valuestring, "EVENT") == 0) {
        const cJSON *ev = cJSON_GetArrayItem(j, 2);
        const cJSON *kind = cJSON_GetObjectItemCaseSensitive(ev, "kind");
        const cJSON *id = cJSON_GetObjectItemCaseSensitive(ev, "id");
        const cJSON *content = cJSON_GetObjectItemCaseSensitive(ev, "content");
        const cJSON *tags = cJSON_GetObjectItemCaseSensitive(ev, "tags");
        const cJSON *tag = cJSON_IsArray(tags) ? cJSON_GetArrayItem(tags, 0) : NULL;
        const cJSON *tv = tag ? cJSON_GetArrayItem(tag, 1) : NULL;
        if (cJSON_IsNumber(kind) && kind->valueint == KIND && cJSON_IsString(id) && strlen(id->valuestring) == 64 &&
            cJSON_IsString(content) && cJSON_IsString(tv) && !seen(id->valuestring)) {
            /* the event signature is not checked: the payload is authenticated end-to-end by Noise */
            size_t cl = strlen(content->valuestring), bl = 0;
            uint8_t *b = malloc(cl);
            if (b && sodium_base642bin(b, cl, content->valuestring, cl, NULL, &bl, NULL,
                                       sodium_base64_VARIANT_ORIGINAL) == 0) {
                gh_relay_inbound(tv->valuestring, b, bl);
            }
            free(b);
        }
    } else if (cJSON_IsString(t0) && strcmp(t0->valuestring, "CLOSED") == 0) {
        send_req();
    }
    cJSON_Delete(j);
}

static void on_ws(void *arg, esp_event_base_t base, int32_t id, void *data)
{
    esp_websocket_event_data_t *d = data;
    switch (id) {
    case WEBSOCKET_EVENT_CONNECTED:
        s_conn = true;
        send_req();
        gh_relay_provider_state(true);
        break;
    case WEBSOCKET_EVENT_DISCONNECTED:
    case WEBSOCKET_EVENT_CLOSED:
    case WEBSOCKET_EVENT_ERROR:
        s_conn = false;
        gh_relay_provider_state(false);
        break;
    case WEBSOCKET_EVENT_DATA:
        if (d->op_code != 0x01 && d->op_code != 0x00) {
            break;
        }
        if (d->payload_offset == 0) {
            s_rxl = 0;
            s_drop = d->payload_len >= RXMAX;
        }
        if (!s_drop && s_rxl + d->data_len < RXMAX) {
            memcpy(s_rx + s_rxl, d->data_ptr, d->data_len);
            s_rxl += d->data_len;
        }
        if (d->payload_offset + d->data_len >= d->payload_len) {
            if (!s_drop) {
                handle(s_rx, s_rxl);
            }
            s_rxl = 0;
        }
        break;
    default:
        break;
    }
}

static esp_err_t start(const char *url)
{
    if (strncmp(url, "wss://", 6) != 0) {
        return ESP_ERR_INVALID_ARG; /* TLS only */
    }
    if (!s_txmx) {
        s_txmx = xSemaphoreCreateMutex();
        s_ctx = secp256k1_context_create(SECP256K1_CONTEXT_NONE);
        s_rx = malloc(RXMAX);
        if (!s_ctx || !s_rx) {
            return ESP_ERR_NO_MEM;
        }
    }
    /* fresh Nostr identity per connection */
    uint8_t sk[32];
    do {
        esp_fill_random(sk, 32);
    } while (!secp256k1_keypair_create(s_ctx, &s_kp, sk));
    sodium_memzero(sk, sizeof(sk));
    secp256k1_xonly_pubkey xpk;
    uint8_t pk[32];
    secp256k1_keypair_xonly_pub(s_ctx, &xpk, NULL, &s_kp);
    secp256k1_xonly_pubkey_serialize(s_ctx, pk, &xpk);
    sodium_bin2hex(s_pub, sizeof(s_pub), pk, 32);
    esp_websocket_client_config_t c = {
        .uri = url,
        .crt_bundle_attach = esp_crt_bundle_attach,
        .disable_auto_reconnect = false,
        .reconnect_timeout_ms = 5000,
        .ping_interval_sec = 20,
        .network_timeout_ms = 10000,
        .buffer_size = 2048,
        .task_stack = 6144,
    };
    s_ws = esp_websocket_client_init(&c);
    if (!s_ws) {
        return ESP_FAIL;
    }
    esp_websocket_register_events(s_ws, WEBSOCKET_EVENT_ANY, on_ws, NULL);
    return esp_websocket_client_start(s_ws);
}

static void stop(void)
{
    if (s_ws) {
        esp_websocket_client_stop(s_ws);
        esp_websocket_client_destroy(s_ws);
        s_ws = NULL;
    }
    s_conn = false;
}

static bool connected(void) { return s_conn; }

static void set_topics(const char *const *t, int n)
{
    s_nt = n > 3 ? 3 : n;
    for (int i = 0; i < s_nt; i++) {
        strlcpy(s_t[i], t[i], sizeof(s_t[i]));
    }
    send_req(); /* same subscription id: replaces the previous filter */
}

static int publish(const char *topic, const uint8_t *d, size_t len)
{
    if (!s_ws || !s_conn) {
        return -1;
    }
    size_t b64l = sodium_base64_encoded_len(len, sodium_base64_VARIANT_ORIGINAL);
    size_t cap = b64l + 512;
    char *ser = malloc(cap), *b64 = malloc(b64l);
    int r = -1;
    if (!ser || !b64) {
        goto out;
    }
    sodium_bin2base64(b64, b64l, d, len, sodium_base64_VARIANT_ORIGINAL);
    long long ts = (long long)time(NULL);
    /* NIP-01 id = sha256 of the canonical serialization (no whitespace; content needs no escaping) */
    int sl = snprintf(ser, cap, "[0,\"%s\",%lld,%d,[[\"t\",\"%s\"]],\"%s\"]", s_pub, ts, KIND, topic, b64);
    uint8_t id[32], sig[64], aux[32];
    crypto_hash_sha256(id, (const uint8_t *)ser, (size_t)sl);
    esp_fill_random(aux, sizeof(aux));
    if (!secp256k1_schnorrsig_sign32(s_ctx, sig, id, &s_kp, aux)) {
        goto out;
    }
    char idh[65], sigh[129];
    sodium_bin2hex(idh, sizeof(idh), id, 32);
    sodium_bin2hex(sigh, sizeof(sigh), sig, 64);
    sl = snprintf(ser, cap,
                  "[\"EVENT\",{\"id\":\"%s\",\"pubkey\":\"%s\",\"created_at\":%lld,\"kind\":%d,"
                  "\"tags\":[[\"t\",\"%s\"]],\"content\":\"%s\",\"sig\":\"%s\"}]",
                  idh, s_pub, ts, KIND, topic, b64, sigh);
    xSemaphoreTake(s_txmx, portMAX_DELAY);
    r = esp_websocket_client_send_text(s_ws, ser, sl, pdMS_TO_TICKS(3000)) == sl ? 0 : -1;
    xSemaphoreGive(s_txmx);
out:
    free(ser);
    free(b64);
    return r;
}

const gh_relay_provider_t gh_relay_nostr = {start, stop, connected, set_topics, publish};
