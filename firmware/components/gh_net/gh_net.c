#include "gh_net.h"

#include <stdlib.h>
#include <string.h>
#include "esp_event.h"
#include "esp_log.h"
#include "esp_mac.h"
#include "esp_netif.h"
#include "esp_wifi.h"
#include "freertos/FreeRTOS.h"
#include "freertos/event_groups.h"
#include "freertos/task.h"

static const char *TAG = "gh_net";

#define BIT_IP BIT0
#define BIT_FAIL BIT1
#define BIT_KICK BIT2

static EventGroupHandle_t s_eg;
static gh_net_cb_t s_cb;
static gh_wifi_profile_t s_prof[GH_WIFI_MAX_PROFILES];
static int s_nprof;
static gh_wifi_profile_t s_temp;
static bool s_has_temp;
static gh_wifi_profile_t s_last_prov;
static bool s_has_last_prov, s_prov_pending;
static char s_ip[48];
static char s_ssid[33];
static volatile bool s_connected;
static volatile int s_fail_reason; /* 0 none, 1 auth, 2 not found */
static volatile int s_prov_state;  /* 0 idle, 1 connecting, 2 connected, 3 failed */
static esp_netif_t *s_sta, *s_ap;
static bool s_setup, s_softap;

static void on_event(void *arg, esp_event_base_t base, int32_t id, void *data)
{
    if (base == WIFI_EVENT && id == WIFI_EVENT_STA_DISCONNECTED) {
        wifi_event_sta_disconnected_t *d = data;
        ESP_LOGI(TAG, "disconnected reason=%d rssi=%d", d->reason, d->rssi);
        s_fail_reason = (d->reason == WIFI_REASON_NO_AP_FOUND) ? 2
                        : (d->reason == WIFI_REASON_AUTH_FAIL || d->reason == WIFI_REASON_4WAY_HANDSHAKE_TIMEOUT ||
                           d->reason == WIFI_REASON_HANDSHAKE_TIMEOUT) ? 1 : 0;
        bool was = s_connected;
        s_connected = false;
        s_ip[0] = 0;
        xEventGroupClearBits(s_eg, BIT_IP);
        xEventGroupSetBits(s_eg, BIT_FAIL);
        if (was && s_cb) {
            s_cb(GH_NET_DOWN);
        }
    } else if (base == WIFI_EVENT && id == WIFI_EVENT_STA_CONNECTED) {
        wifi_event_sta_connected_t *c = data;
        ESP_LOGI(TAG, "connected ch=%d authmode=%d " MACSTR, c->channel, c->authmode, MAC2STR(c->bssid));
        esp_netif_create_ip6_linklocal(s_sta);
    } else if (base == IP_EVENT && id == IP_EVENT_STA_GOT_IP) {
        ip_event_got_ip_t *e = data;
        snprintf(s_ip, sizeof(s_ip), IPSTR, IP2STR(&e->ip_info.ip));
        s_connected = true;
        xEventGroupSetBits(s_eg, BIT_IP);
    }
}

esp_err_t gh_net_init(gh_net_cb_t cb)
{
    s_cb = cb;
    s_eg = xEventGroupCreate();
    esp_err_t e = esp_netif_init();
    if (e != ESP_OK && e != ESP_ERR_INVALID_STATE) {
        return e;
    }
    e = esp_event_loop_create_default(); /* may already exist (created at boot) */
    if (e != ESP_OK && e != ESP_ERR_INVALID_STATE) {
        return e;
    }
    s_sta = esp_netif_create_default_wifi_sta();
    wifi_init_config_t cfg = WIFI_INIT_CONFIG_DEFAULT();
    cfg.nvs_enable = 0; /* never persist Wi-Fi config via the driver */
    ESP_ERROR_CHECK(esp_wifi_init(&cfg));
    ESP_ERROR_CHECK(esp_wifi_set_storage(WIFI_STORAGE_RAM));
    ESP_ERROR_CHECK(esp_event_handler_register(WIFI_EVENT, ESP_EVENT_ANY_ID, on_event, NULL));
    ESP_ERROR_CHECK(esp_event_handler_register(IP_EVENT, IP_EVENT_STA_GOT_IP, on_event, NULL));
    ESP_ERROR_CHECK(esp_wifi_set_mode(WIFI_MODE_STA));
    ESP_ERROR_CHECK(esp_wifi_start());
#if CONFIG_GH_WIFI_MAX_TX_POWER > 0
    /* must follow esp_wifi_start(); see Kconfig help (C3 SuperMini antenna) */
    esp_err_t pe = esp_wifi_set_max_tx_power(CONFIG_GH_WIFI_MAX_TX_POWER);
    ESP_LOGI(TAG, "wifi max tx power %d/4 dBm (%s)", CONFIG_GH_WIFI_MAX_TX_POWER, esp_err_to_name(pe));
#endif
    gh_net_update_ps();
    return ESP_OK;
}

void gh_net_set_profiles(const gh_wifi_profile_t *p, int n)
{
    s_nprof = n > GH_WIFI_MAX_PROFILES ? GH_WIFI_MAX_PROFILES : n;
    memcpy(s_prof, p, sizeof(gh_wifi_profile_t) * s_nprof);
}

void gh_net_set_temp(const gh_wifi_profile_t *p)
{
    if (p) {
        s_temp = *p;
        s_has_temp = true;
    } else {
        memset(&s_temp, 0, sizeof(s_temp));
        s_has_temp = false;
    }
}

static bool try_connect(const gh_wifi_profile_t *p)
{
    wifi_config_t wc = {0};
    strlcpy((char *)wc.sta.ssid, p->ssid, sizeof(wc.sta.ssid));
    strlcpy((char *)wc.sta.password, p->pass, sizeof(wc.sta.password));
    wc.sta.threshold.authmode = p->pass[0] ? WIFI_AUTH_WPA2_PSK : WIFI_AUTH_OPEN;
    wc.sta.pmf_cfg.capable = true;
    /* Default is FAST_SCAN: join the first AP with this SSID, which with mesh
     * nodes/repeaters can be a distant one. Pick the strongest instead. */
    wc.sta.scan_method = WIFI_ALL_CHANNEL_SCAN;
    wc.sta.sort_method = WIFI_CONNECT_AP_BY_SIGNAL;
    wc.sta.sae_pwe_h2e = WPA3_SAE_PWE_BOTH;
    esp_wifi_disconnect();
    xEventGroupClearBits(s_eg, BIT_IP | BIT_FAIL);
    if (esp_wifi_set_config(WIFI_IF_STA, &wc) != ESP_OK) {
        memset(&wc, 0, sizeof(wc));
        return false;
    }
    memset(&wc, 0, sizeof(wc));
    esp_wifi_connect();
    /* up to 3 association attempts within 20 s */
    int64_t deadline = xTaskGetTickCount() + pdMS_TO_TICKS(20000);
    int attempts = 1;
    for (;;) {
        EventBits_t b = xEventGroupWaitBits(s_eg, BIT_IP | BIT_FAIL, pdTRUE, pdFALSE, pdMS_TO_TICKS(1000));
        if (b & BIT_IP) {
            strlcpy(s_ssid, p->ssid, sizeof(s_ssid));
            xEventGroupSetBits(s_eg, BIT_IP);
            return true;
        }
        if ((int64_t)xTaskGetTickCount() > deadline) {
            return false;
        }
        if (s_prov_pending && p != &s_last_prov) {
            return false; /* new credentials from the app take precedence */
        }
        if (b & BIT_FAIL) {
            /* wrong password, or the network is not here (moved location):
             * retrying the same one only delays the next known network */
            if (++attempts > 3 || s_fail_reason == 1 || s_fail_reason == 2) {
                return false;
            }
            vTaskDelay(pdMS_TO_TICKS(500));
            esp_wifi_connect();
        }
    }
}

/* One scan, then the remembered networks that are actually in range, strongest
 * first. Lets a hub that changed location join the local known network
 * without first timing out on every other one. Returns how many entries of
 * order[] are filled; -1 if the scan failed (caller falls back to all). */
static int known_in_range(int order[GH_WIFI_MAX_PROFILES])
{
    wifi_scan_config_t sc = {.show_hidden = true};
    if (esp_wifi_scan_start(&sc, true) != ESP_OK) {
        return -1;
    }
    uint16_t n = 0;
    esp_wifi_scan_get_ap_num(&n);
    if (n > 40) n = 40;
    wifi_ap_record_t *aps = n ? calloc(n, sizeof(*aps)) : NULL;
    if (n && !aps) {
        esp_wifi_clear_ap_list();
        return -1;
    }
    if (n) esp_wifi_scan_get_ap_records(&n, aps);
    else esp_wifi_clear_ap_list();
    int8_t best[GH_WIFI_MAX_PROFILES];
    for (int i = 0; i < s_nprof; i++) {
        best[i] = INT8_MIN;
        for (int k = 0; k < n; k++) {
            if (strcmp((const char *)aps[k].ssid, s_prof[i].ssid) == 0 && aps[k].rssi > best[i]) {
                best[i] = aps[k].rssi;
            }
        }
    }
    free(aps);
    int m = 0;
    for (int i = 0; i < s_nprof; i++) {
        if (best[i] == INT8_MIN) continue;
        int j = m++;
        while (j > 0 && best[order[j - 1]] < best[i]) {
            order[j] = order[j - 1];
            j--;
        }
        order[j] = i;
    }
    ESP_LOGI(TAG, "scan: %u networks, %d known in range", n, m);
    return m;
}

static void net_task(void *arg)
{
    int backoff_s = 2;
    for (;;) {
        if (s_connected) {
            xEventGroupWaitBits(s_eg, BIT_FAIL | BIT_KICK, pdTRUE, pdFALSE, portMAX_DELAY);
            if (s_connected && !s_prov_pending) {
                continue;
            }
        }
        bool ok = false;
        if (s_prov_pending) {
            s_prov_pending = false;
            s_prov_state = 1;
            if (try_connect(&s_last_prov)) {
                s_prov_state = 2;
                s_temp = s_last_prov;
                s_has_temp = true;
                ok = true;
                if (s_cb) {
                    s_cb(GH_NET_PROV_CONNECTED);
                }
            } else {
                s_prov_state = 3;
            }
        } else {
            /* order: temporary (RAM) network first, then remembered profiles.
             * Keep trying in setup mode too: a phone hotspot that was briefly
             * invisible must not leave the device stuck in setup. */
            if (s_has_temp) {
                ok = try_connect(&s_temp);
            }
            if (!ok && s_nprof > 0) {
                int order[GH_WIFI_MAX_PROFILES];
                int m = known_in_range(order);
                if (m < 0) {
                    for (int i = 0; !ok && i < s_nprof; i++) {
                        ok = try_connect(&s_prof[i]);
                    }
                } else {
                    for (int k = 0; !ok && k < m; k++) {
                        ok = try_connect(&s_prof[order[k]]);
                    }
                }
            }
        }
        if (ok) {
            backoff_s = 2;
            if (s_cb) {
                s_cb(GH_NET_UP);
            }
            continue;
        }
        if (!s_setup && s_cb) {
            s_cb(GH_NET_NO_NETWORK);
        }
        /* exponential backoff, interruptible by new credentials */
        xEventGroupWaitBits(s_eg, BIT_KICK, pdTRUE, pdFALSE, pdMS_TO_TICKS(backoff_s * 1000));
        /* short cap: a hub carried to another place should find its known
         * network within half a minute */
        backoff_s = backoff_s < 30 ? backoff_s * 2 : 30;
    }
}

void gh_net_start(void)
{
    xTaskCreate(net_task, "gh_net", 4096, NULL, 4, NULL);
}

bool gh_net_connected(void) { return s_connected; }
const char *gh_net_ip(void) { return s_ip; }
const char *gh_net_ssid(void) { return s_ssid; }

bool gh_net_last_prov(gh_wifi_profile_t *out)
{
    if (!s_has_last_prov) {
        return false;
    }
    *out = s_last_prov;
    return true;
}

void gh_net_prov_apply(const gh_wifi_profile_t *p)
{
    s_last_prov = *p;
    s_has_last_prov = true;
    s_prov_pending = true;
    s_prov_state = 1;
    xEventGroupSetBits(s_eg, BIT_KICK | BIT_FAIL);
}

int gh_net_prov_state(char *ip, size_t iplen, int *fail_reason)
{
    if (ip) {
        strlcpy(ip, s_ip, iplen);
    }
    if (fail_reason) {
        *fail_reason = s_fail_reason;
    }
    return s_prov_state;
}

void gh_net_set_setup_mode(bool on, bool softap, const char *ap_ssid, const char *pw)
{
    s_setup = on;
    if (on && softap) {
        if (!s_ap) {
            s_ap = esp_netif_create_default_wifi_ap();
        }
        wifi_config_t ac = {0};
        strlcpy((char *)ac.ap.ssid, ap_ssid, sizeof(ac.ap.ssid));
        ac.ap.ssid_len = strlen(ap_ssid);
        strlcpy((char *)ac.ap.password, pw, sizeof(ac.ap.password));
        ac.ap.authmode = WIFI_AUTH_WPA2_PSK;
        ac.ap.max_connection = 2;
        ac.ap.channel = 1;
        ac.ap.pmf_cfg.required = false;
        esp_wifi_set_mode(WIFI_MODE_APSTA);
        esp_wifi_set_config(WIFI_IF_AP, &ac);
        memset(&ac, 0, sizeof(ac));
        s_softap = true;
    } else if (!on && s_softap) {
        esp_wifi_set_mode(WIFI_MODE_STA);
        s_softap = false;
    }
    if (!on) {
        xEventGroupSetBits(s_eg, BIT_KICK);
    }
    ESP_LOGI(TAG, "setup mode %s", on ? "on" : "off");
}
