/*
 * Pub/sub relay tunnel core (Tunnel Providers "MQTT" and "Nostr").
 * The broker/relay only ever sees rotating random channel names and Noise
 * ciphertext (see gh_rendezvous.h). Nothing is stored; sessions are RAM only.
 */
#include "gh_transport.h"

#include <stdlib.h>
#include <string.h>
#include <time.h>
#include "esp_log.h"
#include "esp_timer.h"
#include "esp_heap_caps.h"
#include "freertos/FreeRTOS.h"
#include "freertos/queue.h"
#include "freertos/semphr.h"
#include "freertos/task.h"
#include "gh_hub.h"
#include "gh_rendezvous.h"
#include "sodium.h"

_Static_assert(GH_MAX_FRAME_OUT <= GH_RV_MAX_FRAME, "relay envelope too small");
_Static_assert(GH_MAX_FRAME_IN <= GH_RV_MAX_FRAME_IN, "relay input limit too small");

static const char *TAG = "gh_relay";

typedef struct {
    bool used;
    uint8_t sid[8];
    uint32_t conn;
    int64_t last_ms;
} rsess_t;

static gh_relay_cfg_t s_cfg;
static const gh_relay_provider_t *s_p;
static gh_tr_cb_t s_cb;
static uint8_t s_key[32];
static rsess_t s_s[GH_MAX_SESSIONS];
static uint32_t s_next_conn = 1;
static SemaphoreHandle_t s_mx;
static TaskHandle_t s_task;
static volatile bool s_run, s_up;
static char s_ep[224];      /* may contain user:password@ */
static char s_ep_show[224]; /* same without credentials, for logs/UI */
static char s_topics[3][GH_RV_TOPIC_LEN + 1];
static uint64_t s_epoch;

static int64_t now_ms(void) { return esp_timer_get_time() / 1000; }

/* Outgoing packets: the hub task only seals and enqueues. A TLS write to the
 * broker can take seconds on a phone hotspot; doing it on the hub task stalled
 * every session (late leases -> clients reconnect, chats dropped). */
typedef struct {
    char topic[GH_RV_TOPIC_LEN + 1];
    uint8_t *pkt;
} txitem_t;
/* Each entry holds a 4352-byte packet, allocated only while queued (heap
 * guard below). 3 was too few: a client opening a session gets handshake,
 * joined, roster, lease and mailbox frames in one burst; overflow closed the
 * session and lost the frames. */
#define TXQ_LEN 6
#define TX_MIN_FREE_INTERNAL (16 * 1024)
static volatile uint32_t s_rx_n, s_tx_n, s_tx_drop;
static QueueHandle_t s_txq;

static void tx_task(void *arg)
{
    for (;;) {
        txitem_t it;
        if (xQueueReceive(s_txq, &it, portMAX_DELAY) != pdTRUE) {
            continue;
        }
        if (s_up && s_p) {
            int64_t t0 = now_ms();
            int r = s_p->publish(it.topic, it.pkt, GH_RV_PACKET_LEN);
            if (r == 0) s_tx_n++; else s_tx_drop++;
            int64_t dt = now_ms() - t0;
            if (dt > 1000 || r != 0) printf("GH:SLOW relay_publish %lld ms r=%d q=%u\n", (long long)dt, r,
                                            (unsigned)uxQueueMessagesWaiting(s_txq));
        }
        free(it.pkt);
    }
}

void gh_relay_provider_state(bool connected)
{
    bool was = s_up;
    s_up = connected;
    if (connected && !was) {
        ESP_LOGI(TAG, "relay connected");
        s_cb(GH_TR_RELAY, 0, GH_TEV_TUNNEL_UP, NULL, 0);
        const char *t[3] = {s_topics[0], s_topics[1], s_topics[2]};
        if (s_epoch) {
            s_p->set_topics(t, 3);
        }
    } else if (!connected && was) {
        /* sessions survive short broker outages; the hub drops idle ones */
    }
}

static void update_topics(void)
{
    time_t t = time(NULL);
    uint64_t e = (uint64_t)t / GH_RV_EPOCH_S;
    if (e == s_epoch) {
        return;
    }
    s_epoch = e;
    gh_rv_device_topic(s_key, e - 1, s_topics[0]);
    gh_rv_device_topic(s_key, e, s_topics[1]);
    gh_rv_device_topic(s_key, e + 1, s_topics[2]);
    if (s_up) {
        const char *tp[3] = {s_topics[0], s_topics[1], s_topics[2]};
        s_p->set_topics(tp, 3);
    }
}

static void relay_frame(const uint8_t sid[8], const uint8_t *f, size_t fl)
{
    xSemaphoreTake(s_mx, portMAX_DELAY);
    rsess_t *s = NULL;
    for (int i = 0; i < GH_MAX_SESSIONS; i++) {
        if (s_s[i].used && memcmp(s_s[i].sid, sid, 8) == 0) {
            s = &s_s[i];
        }
    }
    if (!s && fl > 0 && f[0] == GH_F_HS1) {
        /* new session; evict the least recently active one if full */
        rsess_t *old = NULL;
        for (int i = 0; i < GH_MAX_SESSIONS; i++) {
            if (!s_s[i].used) {
                s = &s_s[i];
                break;
            }
            if (!old || s_s[i].last_ms < old->last_ms) {
                old = &s_s[i];
            }
        }
        if (!s && old) {
            uint32_t c = old->conn;
            memset(old, 0, sizeof(*old));
            xSemaphoreGive(s_mx);
            s_cb(GH_TR_RELAY, c, GH_TEV_CLOSE, NULL, 0);
            xSemaphoreTake(s_mx, portMAX_DELAY);
            s = old;
        }
        if (s) {
            s->used = true;
            memcpy(s->sid, sid, 8);
            s->conn = s_next_conn++;
        }
    }
    if (!s) {
        xSemaphoreGive(s_mx);
        return;
    }
    s->last_ms = now_ms();
    uint32_t conn = s->conn;
    if (fl == 0) {
        memset(s, 0, sizeof(*s));
    }
    xSemaphoreGive(s_mx);
    s_cb(GH_TR_RELAY, conn, fl == 0 ? GH_TEV_CLOSE : GH_TEV_FRAME, f, fl);
}

void gh_relay_inbound(const char *topic, const uint8_t *d, size_t len)
{
    bool ours = false;
    for (int i = 0; i < 3; i++) {
        ours |= strcmp(topic, s_topics[i]) == 0;
    }
    if (!ours || len != GH_RV_PACKET_LEN) {
        printf("GH:SLOW relay_rx_ignored ours=%d len=%u\n", ours, (unsigned)len);
        return;
    }
    uint8_t sid[8];
    uint8_t *frame = malloc(GH_MAX_FRAME_IN);
    size_t fl;
    if (!frame) {
        return;
    }
    s_rx_n++;
    if (gh_rv_open(s_key, topic, true, d, len, sid, frame, GH_MAX_FRAME_IN, &fl) == 0) {
        relay_frame(sid, frame, fl);
    }
    sodium_memzero(sid, sizeof(sid));
    sodium_memzero(frame, GH_MAX_FRAME_IN);
    free(frame);
}

int gh_relay_send(uint32_t conn, const uint8_t *d, size_t len)
{
    uint8_t sid[8];
    bool found = false;
    xSemaphoreTake(s_mx, portMAX_DELAY);
    for (int i = 0; i < GH_MAX_SESSIONS; i++) {
        if (s_s[i].used && s_s[i].conn == conn) {
            memcpy(sid, s_s[i].sid, sizeof(sid));
            found = true;
        }
    }
    xSemaphoreGive(s_mx);
    if (!found || !s_up || len > GH_MAX_FRAME_OUT) {
        return -1;
    }
    uint8_t *b = malloc(GH_RV_PACKET_LEN);
    if (!b) {
        return -1;
    }
    char topic[GH_RV_TOPIC_LEN + 1];
    gh_rv_client_topic(s_key, sid, (uint64_t)time(NULL) / GH_RV_EPOCH_S, topic);
    int r = gh_rv_seal(s_key, topic, false, sid, d, len, b);
    sodium_memzero(sid, sizeof(sid));
    if (r == 0 && heap_caps_get_free_size(MALLOC_CAP_INTERNAL) > TX_MIN_FREE_INTERNAL) {
        txitem_t it = {.pkt = b};
        memcpy(it.topic, topic, sizeof(it.topic));
        if (xQueueSend(s_txq, &it, 0) == pdTRUE) {
            return 0; /* tx_task frees b */
        }
        printf("GH:SLOW relay_tx_queue_full\n");
    } else if (r == 0) {
        printf("GH:SLOW relay_tx_low_heap free=%u\n", (unsigned)heap_caps_get_free_size(MALLOC_CAP_INTERNAL));
    }
    s_tx_drop++;
    free(b);
    return -1;
}

void gh_relay_close(uint32_t conn)
{
    xSemaphoreTake(s_mx, portMAX_DELAY);
    for (int i = 0; i < GH_MAX_SESSIONS; i++) {
        if (s_s[i].used && s_s[i].conn == conn) {
            memset(&s_s[i], 0, sizeof(s_s[i]));
        }
    }
    xSemaphoreGive(s_mx);
}

static void relay_task(void *arg)
{
    /* channel names depend on wall-clock time: wait for a plausible clock */
    while (s_run && time(NULL) < 1700000000) {
        vTaskDelay(pdMS_TO_TICKS(1000));
    }
    update_topics();
    char eps[256];
    strlcpy(eps, s_cfg.endpoints, sizeof(eps));
    int idx = 0, backoff = 2;
    while (s_run) {
        /* pick endpoint idx from the comma separated list */
        char *save = NULL, *tok = strtok_r(eps, ",", &save);
        int n = 0;
        char *pick = NULL;
        char tmp[256];
        strlcpy(tmp, s_cfg.endpoints, sizeof(tmp));
        tok = strtok_r(tmp, ",", &save);
        char *first = tok;
        while (tok) {
            if (n == idx) {
                pick = tok;
            }
            n++;
            tok = strtok_r(NULL, ",", &save);
        }
        if (!pick) {
            idx = 0;
            pick = first;
        }
        if (!pick) {
            break;
        }
        while (*pick == ' ') {
            pick++;
        }
        strlcpy(s_ep, pick, sizeof(s_ep));
        /* never print broker credentials: scheme://user:pass@host -> scheme://host */
        const char *at = strchr(s_ep, '@'), *sch = strstr(s_ep, "://");
        if (at && sch && at > sch) {
            snprintf(s_ep_show, sizeof(s_ep_show), "%.*s%s", (int)(sch + 3 - s_ep), s_ep, at + 1);
        } else {
            strlcpy(s_ep_show, s_ep, sizeof(s_ep_show));
        }
        ESP_LOGI(TAG, "connecting to endpoint %d", idx);
        if (s_p->start(s_ep) == ESP_OK) {
            /* stay while connected; check epoch rotation every 5 s */
            int64_t started = now_ms();
            while (s_run) {
                for (int i = 0; i < 10 && s_run; i++) {
                    vTaskDelay(pdMS_TO_TICKS(500)); /* react to stop within 0.5 s */
                }
                if (!s_run) {
                    break;
                }
                update_topics();
                static int64_t last_stat;
                if (now_ms() - last_stat > 30000) {
                    last_stat = now_ms();
                    printf("GH:RELAY up=%d rx=%lu tx=%lu drop=%lu free=%u min=%u t=%lld\n", s_up, (unsigned long)s_rx_n,
                           (unsigned long)s_tx_n, (unsigned long)s_tx_drop,
                           (unsigned)heap_caps_get_free_size(MALLOC_CAP_INTERNAL),
                           (unsigned)heap_caps_get_minimum_free_size(MALLOC_CAP_INTERNAL), (long long)time(NULL));
                }
                if (!s_p->connected() && now_ms() - started > 30000) {
                    break;
                }
                if (s_p->connected()) {
                    started = now_ms();
                    backoff = 2;
                }
            }
            s_p->stop();
            gh_relay_provider_state(false);
        }
        if (!s_run) {
            break;
        }
        idx = (idx + 1) % (n ? n : 1); /* fail over to the next broker/relay */
        vTaskDelay(pdMS_TO_TICKS(backoff * 1000));
        backoff = backoff < 60 ? backoff * 2 : 60;
    }
    s_task = NULL;
    vTaskDelete(NULL);
}

esp_err_t gh_relay_start(const gh_relay_cfg_t *cfg, gh_tr_cb_t cb)
{
    if (cfg->mode == GH_RELAY_OFF) {
        return ESP_OK;
    }
    if (s_task) {
        return s_run ? ESP_OK : ESP_ERR_INVALID_STATE; /* previous instance still stopping */
    }
    if (!s_mx) {
        s_mx = xSemaphoreCreateMutex();
    }
    if (!s_txq) {
        s_txq = xQueueCreate(TXQ_LEN, sizeof(txitem_t));
        if (!s_txq || xTaskCreate(tx_task, "gh_relay_tx", 6144, NULL, 5, NULL) != pdPASS) {
            return ESP_FAIL;
        }
    }
    s_cfg = *cfg;
    s_cb = cb;
    s_p = cfg->mode == GH_RELAY_MQTT ? &gh_relay_mqtt : &gh_relay_nostr;
    gh_rv_key(cfg->inst, cfg->x_pk, cfg->ed_pk, s_key);
    s_epoch = 0;
    s_run = true;
    return xTaskCreate(relay_task, "gh_relay", 4096, NULL, 5, &s_task) == pdPASS ? ESP_OK : ESP_FAIL;
}

void gh_relay_stop(void)
{
    s_run = false;
}

bool gh_relay_running(void) { return s_task != NULL; }

bool gh_relay_up(void) { return s_up; }
const char *gh_relay_endpoint(void) { return s_ep_show; }
