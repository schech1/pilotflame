/*
 * MQTT tunnel provider. Bare rotating rendezvous topics, QoS 0, no retain,
 * clean session, random client id. Brokers can still log traffic and IPs.
 */
#include "gh_transport.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "esp_crt_bundle.h"
#include "esp_random.h"
#include "gh_hub.h"
#include "gh_rendezvous.h"
#include "mqtt_client.h"

#define MAXPAY GH_RV_PACKET_LEN

static esp_mqtt_client_handle_t s_c;
static volatile bool s_conn;
static char s_sub[3][GH_RV_TOPIC_LEN + 1];
static int s_nsub;
static uint8_t s_buf[MAXPAY];
static size_t s_len;
static char s_topic[GH_RV_TOPIC_LEN + 1];
static bool s_drop;

static void subscribe_all(void)
{
    for (int i = 0; i < s_nsub; i++) {
        esp_mqtt_client_subscribe(s_c, s_sub[i], 0);
    }
}

static void on_ev(void *arg, esp_event_base_t base, int32_t id, void *data)
{
    esp_mqtt_event_handle_t e = data;
    switch ((esp_mqtt_event_id_t)id) {
    case MQTT_EVENT_CONNECTED:
        s_conn = true;
        subscribe_all();
        gh_relay_provider_state(true);
        break;
    case MQTT_EVENT_DISCONNECTED:
        s_conn = false;
        gh_relay_provider_state(false);
        break;
    case MQTT_EVENT_DATA:
        if (e->current_data_offset == 0) {
            s_len = 0;
            s_drop = e->total_data_len != (int)sizeof(s_buf) || e->topic_len != GH_RV_TOPIC_LEN;
            if (!s_drop) {
                memcpy(s_topic, e->topic, e->topic_len);
                s_topic[e->topic_len] = 0;
            }
        }
        if (e->data_len < 0 || e->current_data_offset != (int)s_len ||
            s_len + e->data_len > sizeof(s_buf)) {
            s_drop = true;
        }
        if (!s_drop) {
            memcpy(s_buf + s_len, e->data, e->data_len);
            s_len += e->data_len;
        }
        if (e->current_data_offset + e->data_len >= e->total_data_len) {
            if (!s_drop && s_len == sizeof(s_buf)) {
                gh_relay_inbound(s_topic, s_buf, s_len);
            }
            memset(s_buf, 0, s_len);
            s_len = 0;
        }
        break;
    default:
        break;
    }
}

static esp_err_t start(const char *url)
{
    char cid[24];
    uint8_t r[8];
    esp_fill_random(r, sizeof(r));
    snprintf(cid, sizeof(cid), "%02x%02x%02x%02x%02x%02x%02x%02x", r[0], r[1], r[2], r[3], r[4], r[5], r[6], r[7]);
    esp_mqtt_client_config_t c = {
        .broker.address.uri = url,
        .broker.verification.crt_bundle_attach = esp_crt_bundle_attach,
        .credentials.client_id = cid,
        .session.keepalive = 30,
        .session.disable_clean_session = false,
        .network.reconnect_timeout_ms = 5000,
        .network.timeout_ms = 10000,
        .buffer.size = 2048,
        .buffer.out_size = 2048,
        .task.stack_size = 6144,
    };
    if (strncmp(url, "mqtts://", 8) != 0 && strncmp(url, "wss://", 6) != 0) {
        return ESP_ERR_INVALID_ARG; /* TLS only */
    }
    s_c = esp_mqtt_client_init(&c);
    if (!s_c) {
        return ESP_FAIL;
    }
    esp_mqtt_client_register_event(s_c, ESP_EVENT_ANY_ID, on_ev, NULL);
    return esp_mqtt_client_start(s_c);
}

static void stop(void)
{
    if (s_c) {
        esp_mqtt_client_stop(s_c);
        esp_mqtt_client_destroy(s_c);
        s_c = NULL;
    }
    s_conn = false;
}

static bool connected(void) { return s_conn; }

static void set_topics(const char *const *t, int n)
{
    if (s_c && s_conn) {
        for (int i = 0; i < s_nsub; i++) {
            bool keep = false;
            for (int k = 0; k < n; k++) {
                keep |= strcmp(s_sub[i], t[k]) == 0;
            }
            if (!keep) {
                esp_mqtt_client_unsubscribe(s_c, s_sub[i]);
            }
        }
    }
    s_nsub = n > 3 ? 3 : n;
    for (int i = 0; i < s_nsub; i++) {
        snprintf(s_sub[i], sizeof(s_sub[i]), "%s", t[i]);
    }
    if (s_c && s_conn) {
        subscribe_all();
    }
}

static int publish(const char *topic, const uint8_t *d, size_t len)
{
    if (!s_c || !s_conn) {
        return -1;
    }
    return esp_mqtt_client_publish(s_c, topic, (const char *)d, (int)len, 0, 0) >= 0 ? 0 : -1;
}

const gh_relay_provider_t gh_relay_mqtt = {start, stop, connected, set_topics, publish};
