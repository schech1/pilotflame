/*
 * Status display (OLED), status LED and setup button.
 * Shows only device-level operating states – never who is online or
 * any message activity.
 */
#pragma once
#include <stdbool.h>
#include <stdint.h>

typedef enum {
    GH_UI_BOOT = 0,
    GH_UI_SETUP_REQUIRED, /* no usable Wi-Fi, local setup (BLE/AP) active */
    GH_UI_WIFI,           /* connecting to Wi-Fi                          */
    GH_UI_TUNNEL,         /* building tunnel                              */
    GH_UI_READY,          /* server ready                                 */
    GH_UI_SECURITY_ERROR, /* PrivacyGuard failure                         */
    GH_UI_PROMPT,         /* waiting for a physical confirmation          */
    GH_UI_LOCKED,         /* Owner Unlock required (nothing reachable)    */
} gh_ui_state_t;

typedef enum {
    GH_BTN_SHORT = 1,     /* < 1 s   */
    GH_BTN_LONG = 2,      /* >= 3 s  */
    GH_BTN_VERYLONG = 3,  /* >= 10 s */
} gh_btn_event_t;

typedef struct {
    gh_ui_state_t state;
    bool dev_profile;
    char title[22];
    char l1[22], l2[22], l3[22], l4[22];
    char claim[12];       /* code shown large (setup code / claim code)  */
} gh_ui_status_t;

typedef void (*gh_btn_cb_t)(gh_btn_event_t ev);

void gh_ui_init(gh_btn_cb_t cb);
/* factory reset: hold 10 s, then press 3x short within 15 s. Handled inside
 * the UI task so it works even if the rest of the firmware is stuck. */
typedef void (*gh_reset_cb_t)(void);
void gh_ui_set_reset_cb(gh_reset_cb_t cb);
void gh_ui_set(const gh_ui_status_t *st);
void gh_ui_get(gh_ui_status_t *st);
const char *gh_ui_display_info(void);
