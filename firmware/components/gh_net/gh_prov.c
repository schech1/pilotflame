/*
 * Local setup via protocomm with Security 2 (SRP6a + AES-GCM), compatible
 * with the Espressif "ESP BLE/SoftAP Provisioning" apps (username "wifiprov").
 *
 * We deliberately do NOT use wifi_prov_mgr: it switches the Wi-Fi driver to
 * WIFI_STORAGE_FLASH (manager.c, IDF v5.5.1) and would persist credentials.
 * Received credentials stay in RAM; persisting is a separate, explicit,
 * physically confirmed step in main.c ("remember network").
 */
#include "gh_net.h"

#include <stdlib.h>
#include <string.h>
#include "esp_log.h"
#include "esp_random.h"
#include "esp_wifi.h"
#include "esp_event.h"
#include "host/ble_gap.h"
#include "protocomm.h"
#include "protocomm_security2.h"
#include "esp_srp.h"
#include "protocomm_ble.h"
#include "protocomm_httpd.h"
#include "wifi_provisioning/wifi_config.h"
#include "wifi_provisioning/wifi_scan.h"

static const char *TAG = "gh_prov";
#define PROV_USER "wifiprov"
#define MAX_SCAN 16

static protocomm_t *s_pc_ble, *s_pc_http, *s_pc_unlock;
static protocomm_security2_params_t s_sec2;
static char *s_salt, *s_verifier;
static gh_cfg_cb_t s_cfg_cb;
static bool s_active;

/* ---------------- BLE link parameters ----------------
 * iOS starts with a 720 ms supervision timeout. During Wi-Fi scan, association,
 * DHCP and TLS the classic ESP32 coexistence scheduler can keep the radio on the
 * Wi-Fi side longer than that and iOS drops the link ("disconnected from us").
 * Ask for Apple-compliant parameters with a 6 s supervision timeout. */
static esp_event_handler_instance_t s_ble_ev;
static volatile bool s_ble_client;

static void on_ble_event(void *arg, esp_event_base_t base, int32_t id, void *data)
{
    const protocomm_ble_event_t *ev = data;
    if (id == PROTOCOMM_TRANSPORT_BLE_CONNECTED && ev) {
        struct ble_gap_upd_params p = {
            .itvl_min = 24,             /* 30 ms (1.25 ms units) */
            .itvl_max = 40,             /* 50 ms */
            .latency = 0,
            .supervision_timeout = 600, /* 6 s (10 ms units) */
            .min_ce_len = 0,
            .max_ce_len = 0,
        };
        int rc = ble_gap_update_params(ev->conn_handle, &p);
        ESP_LOGI(TAG, "ble connected conn=%d param_update=%d", ev->conn_handle, rc);
        s_ble_client = true;
        printf("GH:BLE connected\n");
    } else if (id == PROTOCOMM_TRANSPORT_BLE_DISCONNECTED && ev) {
        s_ble_client = false;
        /* 0x208 supervision timeout, 0x213 closed by phone */
        printf("GH:BLE disconnected reason=0x%x\n", ev->disconnect_reason);
    }
}

/* Wi-Fi modem sleep is mandatory while the BT controller runs (coexistence),
 * but without Bluetooth it only adds up to ~300 ms per incoming packet and
 * makes TLS to the MQTT broker stall for seconds on a phone hotspot. */
void gh_net_update_ps(void)
{
    bool ble = s_active || s_pc_unlock;
    esp_err_t e = esp_wifi_set_ps(ble ? WIFI_PS_MIN_MODEM : WIFI_PS_NONE);
    ESP_LOGI(TAG, "wifi power save %s (%d)", ble ? "modem" : "off", e);
}

static void ble_events(bool on)
{
    if (on && !s_ble_ev) {
        esp_event_handler_instance_register(PROTOCOMM_TRANSPORT_BLE_EVENT, ESP_EVENT_ANY_ID, on_ble_event, NULL, &s_ble_ev);
    } else if (!on && s_ble_ev) {
        esp_event_handler_instance_unregister(PROTOCOMM_TRANSPORT_BLE_EVENT, ESP_EVENT_ANY_ID, s_ble_ev);
        s_ble_ev = NULL;
    }
}

/* ---------------- Wi-Fi config endpoint handlers ---------------- */

static esp_err_t h_get_status(wifi_prov_config_get_data_t *resp, wifi_prov_ctx_t **ctx)
{
    memset(resp, 0, sizeof(*resp));
    char ip[48];
    int reason = 0;
    int st = gh_net_prov_state(ip, sizeof(ip), &reason);
    if (st == 2) {
        resp->wifi_state = WIFI_PROV_STA_CONNECTED;
        strlcpy(resp->conn_info.ip_addr, ip, sizeof(resp->conn_info.ip_addr));
    } else if (st == 3) {
        resp->wifi_state = WIFI_PROV_STA_DISCONNECTED;
        resp->fail_reason = reason == 1 ? WIFI_PROV_STA_AUTH_ERROR : WIFI_PROV_STA_AP_NOT_FOUND;
    } else {
        resp->wifi_state = WIFI_PROV_STA_CONNECTING;
    }
    return ESP_OK;
}

static gh_wifi_profile_t s_pending;

static esp_err_t h_set_config(const wifi_prov_config_set_data_t *req, wifi_prov_ctx_t **ctx)
{
    memset(&s_pending, 0, sizeof(s_pending));
    strlcpy(s_pending.ssid, req->ssid, sizeof(s_pending.ssid));
    strlcpy(s_pending.pass, req->password, sizeof(s_pending.pass));
    return ESP_OK;
}

static esp_err_t h_apply(wifi_prov_ctx_t **ctx)
{
    gh_net_prov_apply(&s_pending);
    memset(&s_pending, 0, sizeof(s_pending));
    return ESP_OK;
}

static wifi_prov_config_handlers_t s_cfg_handlers = {
    .get_status_handler = h_get_status,
    .set_config_handler = h_set_config,
    .apply_config_handler = h_apply,
};

/* ---------------- scan endpoint handlers ---------------- */

static wifi_ap_record_t *s_scan;
static uint16_t s_scan_n;
static bool s_scan_done;

static esp_err_t h_scan_start(bool blocking, bool passive, uint8_t group, uint32_t period_ms, wifi_prov_scan_ctx_t **ctx)
{
    /* With Bluetooth enabled the driver insists on default scan times. */
    wifi_scan_config_t sc = {
        .show_hidden = false,
        .scan_type = passive ? WIFI_SCAN_TYPE_PASSIVE : WIFI_SCAN_TYPE_ACTIVE,
    };
    if (period_ms) {
        if (passive) {
            sc.scan_time.passive = period_ms;
        } else {
            sc.scan_time.active.min = period_ms / 2;
            sc.scan_time.active.max = period_ms;
        }
    }
    s_scan_done = false;
    esp_err_t e = esp_wifi_scan_start(&sc, true /* blocking: simple & bounded */);
    if (e != ESP_OK) {
        return e;
    }
    uint16_t n = MAX_SCAN;
    free(s_scan);
    s_scan = calloc(MAX_SCAN, sizeof(wifi_ap_record_t));
    if (!s_scan) {
        return ESP_ERR_NO_MEM;
    }
    esp_wifi_scan_get_ap_records(&n, s_scan);
    s_scan_n = n;
    s_scan_done = true;
    return ESP_OK;
}

static esp_err_t h_scan_status(bool *finished, uint16_t *count, wifi_prov_scan_ctx_t **ctx)
{
    *finished = s_scan_done;
    *count = s_scan_done ? s_scan_n : 0;
    return ESP_OK;
}

static esp_err_t h_scan_result(uint16_t i, wifi_prov_scan_result_t *r, wifi_prov_scan_ctx_t **ctx)
{
    if (!s_scan || i >= s_scan_n) {
        return ESP_FAIL;
    }
    memset(r, 0, sizeof(*r));
    memcpy(r->ssid, s_scan[i].ssid, sizeof(r->ssid));
    memcpy(r->bssid, s_scan[i].bssid, sizeof(r->bssid));
    r->channel = s_scan[i].primary;
    r->rssi = s_scan[i].rssi;
    r->auth = s_scan[i].authmode;
    return ESP_OK;
}

static wifi_prov_scan_handlers_t s_scan_handlers = {
    .scan_start = h_scan_start,
    .scan_status = h_scan_status,
    .scan_result = h_scan_result,
};

/* ---------------- custom Pilotflame config endpoint ---------------- */

static esp_err_t h_ghcfg(uint32_t sid, const uint8_t *in, ssize_t inlen, uint8_t **out, ssize_t *outlen, void *priv)
{
    if (!s_cfg_cb || inlen <= 0 || inlen > 1024) {
        return ESP_FAIL;
    }
    char *resp = s_cfg_cb((const char *)in, (size_t)inlen);
    if (!resp) {
        return ESP_FAIL;
    }
    *out = (uint8_t *)resp; /* protocomm frees it */
    *outlen = strlen(resp);
    return ESP_OK;
}

/* ---------------- setup lifecycle ---------------- */

static const char *VERSION_JSON =
    "{\"prov\":{\"ver\":\"v1.1\",\"sec_ver\":2,\"sec_patch_ver\":1,\"cap\":[\"wifi_scan\"]},"
    "\"pilotflame\":{\"ver\":\"1\",\"cap\":[\"gh-cfg\"]}}";

static esp_err_t setup_endpoints(protocomm_t *pc)
{
    esp_err_t e;
    if ((e = protocomm_set_security(pc, "prov-session", &protocomm_security2, &s_sec2)) != ESP_OK) return e;
    if ((e = protocomm_set_version(pc, "proto-ver", VERSION_JSON)) != ESP_OK) return e;
    if ((e = protocomm_add_endpoint(pc, "prov-config", wifi_prov_config_data_handler, &s_cfg_handlers)) != ESP_OK) return e;
    if ((e = protocomm_add_endpoint(pc, "prov-scan", wifi_prov_scan_handler, &s_scan_handlers)) != ESP_OK) return e;
    return protocomm_add_endpoint(pc, "gh-cfg", h_ghcfg, NULL);
}

esp_err_t gh_prov_start(const char *ble_name, const char *ap_ssid, const char *password, gh_cfg_cb_t cfg)
{
    if (s_active) {
        return ESP_OK;
    }
    s_cfg_cb = cfg;
    /* SRP6a salt + verifier derived on-device from the per-device password */
    int vlen = 0;
    esp_err_t e = esp_srp_gen_salt_verifier(PROV_USER, strlen(PROV_USER), password, strlen(password),
                                            &s_salt, 16, &s_verifier, &vlen);
    if (e != ESP_OK) {
        return e;
    }
    s_sec2.salt = s_salt;
    s_sec2.salt_len = 16;
    s_sec2.verifier = s_verifier;
    s_sec2.verifier_len = (uint16_t)vlen;

    gh_net_set_setup_mode(true, ap_ssid != NULL, ap_ssid, password);
    esp_wifi_set_ps(WIFI_PS_MIN_MODEM); /* before the BT controller starts */
    ble_events(true);

    /* BLE transport */
    s_pc_ble = protocomm_new();
    static protocomm_ble_name_uuid_t nu[] = {
        {"prov-scan", 0xFF50}, {"prov-session", 0xFF51}, {"prov-config", 0xFF52},
        {"proto-ver", 0xFF53}, {"gh-cfg", 0xFF54},
    };
    protocomm_ble_config_t bc = {
        .service_uuid = {0x07, 0xed, 0x9b, 0x2d, 0x0f, 0x06, 0x7c, 0x87,
                         0x9b, 0x43, 0x43, 0x6b, 0x4d, 0x24, 0x75, 0x17},
        .nu_lookup_count = sizeof(nu) / sizeof(nu[0]),
        .nu_lookup = nu,
    };
    /* A fresh setup address prevents iOS from reusing an old GATT table after
     * a firmware update. protocomm owns and frees this allocation on stop. */
    uint8_t *setup_addr = malloc(6);
    if (!setup_addr) {
        protocomm_delete(s_pc_ble);
        s_pc_ble = NULL;
        memset(s_verifier, 0, s_sec2.verifier_len);
        free(s_verifier);
        free(s_salt);
        s_verifier = s_salt = NULL;
        memset(&s_sec2, 0, sizeof(s_sec2));
        gh_net_set_setup_mode(false, false, NULL, NULL);
        return ESP_ERR_NO_MEM;
    }
    esp_fill_random(setup_addr, 6);
    setup_addr[5] |= 0xC0;
    bc.ble_addr = setup_addr;
    strlcpy(bc.device_name, ble_name, sizeof(bc.device_name));
    if ((e = protocomm_ble_start(s_pc_ble, &bc)) != ESP_OK || (e = setup_endpoints(s_pc_ble)) != ESP_OK) {
        ESP_LOGW(TAG, "BLE setup unavailable (%d)", e);
        protocomm_delete(s_pc_ble);
        s_pc_ble = NULL;
    }
    /* SoftAP transport (WPA2 with the same per-device password) */
    if (ap_ssid) {
        s_pc_http = protocomm_new();
        protocomm_httpd_config_t hc = {.data = {.config = PROTOCOMM_HTTPD_DEFAULT_CONFIG()}};
        if ((e = protocomm_httpd_start(s_pc_http, &hc)) != ESP_OK || (e = setup_endpoints(s_pc_http)) != ESP_OK) {
            ESP_LOGW(TAG, "SoftAP setup unavailable (%d)", e);
            protocomm_delete(s_pc_http);
            s_pc_http = NULL;
        }
    }
    s_active = (s_pc_ble || s_pc_http);
    return s_active ? ESP_OK : ESP_FAIL;
}

void gh_prov_stop(void)
{
    if (!s_active) {
        return;
    }
    if (s_pc_ble) {
        protocomm_ble_stop(s_pc_ble);
        protocomm_delete(s_pc_ble);
        s_pc_ble = NULL;
    }
    if (s_pc_http) {
        protocomm_httpd_stop(s_pc_http);
        protocomm_delete(s_pc_http);
        s_pc_http = NULL;
    }
    if (s_verifier) {
        memset(s_verifier, 0, s_sec2.verifier_len);
    }
    free(s_salt);
    free(s_verifier);
    s_salt = s_verifier = NULL;
    free(s_scan);
    s_scan = NULL;
    memset(&s_sec2, 0, sizeof(s_sec2));
    gh_net_set_setup_mode(false, false, NULL, NULL);
    if (!s_pc_unlock) ble_events(false);
    s_active = false;
    gh_net_update_ps();
}

bool gh_prov_active(void) { return s_active; }

bool gh_prov_client_connected(void) { return s_active && s_ble_client; }

/* ---------------- Owner Unlock BLE service ---------------- */

static gh_unlock_handler_t s_unlock_h;

static esp_err_t h_unlock(uint32_t sid, const uint8_t *in, ssize_t inlen, uint8_t **out, ssize_t *outlen, void *priv)
{
    if (!s_unlock_h || inlen <= 0 || inlen > 1024) {
        return ESP_FAIL;
    }
    size_t ol = 0;
    uint8_t *r = s_unlock_h(in, (size_t)inlen, &ol);
    if (!r) {
        /* reply with a single 0x7F byte so the app can show "rejected" */
        r = malloc(1);
        if (!r) {
            return ESP_FAIL;
        }
        r[0] = 0x7F;
        ol = 1;
    }
    *out = r;
    *outlen = (ssize_t)ol;
    return ESP_OK;
}

esp_err_t gh_unlock_ble_start(const char *ble_name, gh_unlock_handler_t h)
{
    if (s_pc_unlock) {
        return ESP_OK;
    }
    s_unlock_h = h;
    s_pc_unlock = protocomm_new();
    static protocomm_ble_name_uuid_t nu[] = {{"proto-ver", 0xFF53}, {"gh-unlock", 0xFF55}};
    /* separate service UUID: phones must not reuse a cached setup GATT table */
    protocomm_ble_config_t bc = {
        .service_uuid = {0x08, 0xed, 0x9b, 0x2d, 0x0f, 0x06, 0x7c, 0x87,
                         0x9b, 0x43, 0x43, 0x6b, 0x4d, 0x24, 0x75, 0x17},
        .nu_lookup_count = 2,
        .nu_lookup = nu,
    };
    /* fresh random static address per boot: no stale GATT cache, harder tracking */
    /* protocomm takes ownership of ble_addr and free()s it in protocomm_ble_stop():
     * it MUST be heap memory */
    uint8_t *addr = malloc(6);
    if (!addr) {
        protocomm_delete(s_pc_unlock);
        s_pc_unlock = NULL;
        return ESP_ERR_NO_MEM;
    }
    esp_fill_random(addr, 6);
    addr[5] |= 0xC0; /* random static: two MSBs set (little-endian byte order) */
    bc.ble_addr = addr;
    strlcpy(bc.device_name, ble_name, sizeof(bc.device_name));
    esp_wifi_set_ps(WIFI_PS_MIN_MODEM);
    ble_events(true);
    esp_err_t e = protocomm_ble_start(s_pc_unlock, &bc);
    if (e == ESP_OK) {
        e = protocomm_set_version(s_pc_unlock, "proto-ver", "{\"pilotflame\":{\"ver\":\"1\",\"state\":\"locked\"}}");
    }
    if (e == ESP_OK) {
        e = protocomm_add_endpoint(s_pc_unlock, "gh-unlock", h_unlock, NULL);
    }
    if (e != ESP_OK) {
        protocomm_delete(s_pc_unlock);
        s_pc_unlock = NULL;
    }
    return e;
}

void gh_unlock_ble_stop(void)
{
    if (s_pc_unlock) {
        protocomm_ble_stop(s_pc_unlock);
        protocomm_delete(s_pc_unlock);
        s_pc_unlock = NULL;
    }
    if (!s_active) ble_events(false);
    s_unlock_h = NULL;
    gh_net_update_ps();
}
