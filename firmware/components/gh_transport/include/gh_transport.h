/*
 * Transports carrying opaque hub link frames (Noise ciphertext):
 *   - local WebSocket server (LAN / own setup AP)       -> GH_TR_LOCAL
 *   - pub/sub relay (MQTT broker / Nostr relays)         -> GH_TR_RELAY
 * No transport logs, inspects or stores payloads.
 */
#pragma once
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "esp_err.h"

typedef enum { GH_TEV_OPEN, GH_TEV_FRAME, GH_TEV_CLOSE, GH_TEV_DROP_ALL, GH_TEV_TUNNEL_UP } gh_tev_t;
typedef void (*gh_tr_cb_t)(uint8_t transport, uint32_t conn, gh_tev_t ev, const uint8_t *data, size_t len);

/* local */
esp_err_t gh_local_start(uint16_t port, gh_tr_cb_t cb, const char *mdns_host);
void gh_local_stop(void);
int gh_local_send(uint32_t conn, const uint8_t *d, size_t len);
void gh_local_close(uint32_t conn);

/* ---- pub/sub relay tunnel (MQTT broker or Nostr relays) ---- */
typedef enum { GH_RELAY_OFF = 0, GH_RELAY_MQTT = 1, GH_RELAY_NOSTR = 2 } gh_relay_mode_t;

typedef struct {
    gh_relay_mode_t mode;
    char endpoints[256];  /* comma separated: mqtts://host:8883,... or wss://relay,... */
    uint8_t inst[16], x_pk[32], ed_pk[32];
} gh_relay_cfg_t;

esp_err_t gh_relay_start(const gh_relay_cfg_t *cfg, gh_tr_cb_t cb);
void gh_relay_stop(void);
/* relay task still alive (also while stopping) */
bool gh_relay_running(void);
bool gh_relay_up(void);
const char *gh_relay_endpoint(void);
int gh_relay_send(uint32_t conn, const uint8_t *d, size_t len);
void gh_relay_close(uint32_t conn);

/* provider interface (gh_relay_mqtt.c / gh_relay_nostr.c) */
typedef struct {
    esp_err_t (*start)(const char *url);
    void (*stop)(void);
    bool (*connected)(void);
    void (*set_topics)(const char *const *topics, int n); /* listen set (device channels) */
    int (*publish)(const char *topic, const uint8_t *d, size_t len);
} gh_relay_provider_t;

extern const gh_relay_provider_t gh_relay_mqtt;
extern const gh_relay_provider_t gh_relay_nostr;
/* providers deliver inbound payloads here (any task) */
void gh_relay_inbound(const char *topic, const uint8_t *d, size_t len);
void gh_relay_provider_state(bool connected);
