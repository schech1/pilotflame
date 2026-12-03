/*
 * Wi-Fi manager. Wi-Fi storage is forced to RAM: the driver never writes
 * credentials to NVS. Remembered profiles are handed in by main.c (which
 * loads them through the allowlisted persistence module).
 */
#pragma once
#include <stdbool.h>
#include <stddef.h>
#include "esp_err.h"

#define GH_WIFI_MAX_PROFILES 3

typedef struct {
    char ssid[33];
    char pass[65];
} gh_wifi_profile_t;

typedef enum {
    GH_NET_UP = 1,          /* got IP */
    GH_NET_DOWN,            /* lost connection */
    GH_NET_NO_NETWORK,      /* a full round over all profiles failed */
    GH_NET_PROV_CONNECTED,  /* credentials received via setup and connected */
} gh_net_event_t;

typedef void (*gh_net_cb_t)(gh_net_event_t ev);
/* custom setup endpoint ("gh-cfg"): request JSON -> response JSON (malloc'd) */
typedef char *(*gh_cfg_cb_t)(const char *json, size_t len);

esp_err_t gh_net_init(gh_net_cb_t cb);
void gh_net_set_profiles(const gh_wifi_profile_t *p, int n);
void gh_net_set_temp(const gh_wifi_profile_t *p);      /* RAM only */
void gh_net_start(void);
bool gh_net_connected(void);
const char *gh_net_ip(void);
const char *gh_net_ssid(void);
/* last credentials received via setup (for the "remember" prompt) */
bool gh_net_last_prov(gh_wifi_profile_t *out);

/* local setup: BLE (protocomm, security 2) and optional secured SoftAP */
esp_err_t gh_prov_start(const char *ble_name, const char *ap_ssid, const char *password, gh_cfg_cb_t cfg);
void gh_prov_stop(void);
bool gh_prov_active(void);
/* a phone is connected to the setup service right now */
bool gh_prov_client_connected(void);
/* Wi-Fi power save: modem sleep only while Bluetooth runs */
void gh_net_update_ps(void);

/* Owner Unlock BLE service (locked boot): no protocomm security layer – the
 * payload is the Pilotflame Noise IK unlock protocol (gh_vault.h).
 * handler returns malloc'd response (or NULL to reject). */
typedef unsigned char *(*gh_unlock_handler_t)(const unsigned char *in, size_t len, size_t *olen);
esp_err_t gh_unlock_ble_start(const char *ble_name, gh_unlock_handler_t h);
void gh_unlock_ble_stop(void);

/* internal (gh_prov.c <-> gh_net.c) */
void gh_net_prov_apply(const gh_wifi_profile_t *p);
int gh_net_prov_state(char *ip, size_t iplen, int *fail_reason);
void gh_net_set_setup_mode(bool on, bool softap, const char *ap_ssid, const char *pw);
