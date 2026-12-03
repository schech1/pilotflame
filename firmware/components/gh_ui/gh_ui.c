#include "gh_ui.h"

#include <stdio.h>
#include <string.h>
#include "driver/gpio.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"
#include "freertos/task.h"
#include "oled.h"
#include "gh_kconfig.h"

#ifndef OLED_W
#define OLED_W 128
#endif

static SemaphoreHandle_t s_mx;
static gh_ui_status_t s_st;
static gh_btn_cb_t s_cb;
static gh_reset_cb_t s_reset_cb;
static int64_t s_reset_until;
static int s_reset_presses;

void gh_ui_set_reset_cb(gh_reset_cb_t cb) { s_reset_cb = cb; }

static void led_set(bool on)
{
#if CONFIG_GH_LED_GPIO >= 0
    gpio_set_level(CONFIG_GH_LED_GPIO, CONFIG_GH_LED_ACTIVE_LOW ? !on : on);
#else
    (void)on;
#endif
}

/* LED patterns (single colour LED): see docs/HARDWARE.md */
static bool led_pattern(gh_ui_state_t st, int64_t ms)
{
    if (!CONFIG_GH_LED_ENABLED) return false;
    switch (st) {
    case GH_UI_BOOT: return (ms % 1000) < 500;                     /* slow blink        */
    case GH_UI_SETUP_REQUIRED: { int p = ms % 1500;                  /* double blink      */
        return p < 120 || (p > 250 && p < 370); }
    case GH_UI_WIFI: return (ms % 600) < 300;                        /* medium blink      */
    case GH_UI_TUNNEL: return (ms % 200) < 100;                      /* fast blink        */
    case GH_UI_READY: return true;                                   /* solid             */
    case GH_UI_SECURITY_ERROR: { int p = ms % 2000;                  /* triple + pause    */
        return p < 600 && (p % 200) < 100; }
    case GH_UI_PROMPT: return (ms % 2000) < 1800;                    /* long on           */
    case GH_UI_LOCKED: return (ms % 3000) < 80;                      /* short flash / 3 s */
    }
    return false;
}

static void center(int row, const char *s, int scale)
{
    int w = (int)strlen(s) * 6 * scale - scale;
    oled_text(w >= OLED_W ? 0 : (OLED_W - w) / 2, row, s, scale);
}

/* Layout: large title, centered body lines, optional large code, footer.
 *   rows 0-1  title (2x, falls back to 1x when too wide)
 *   row  3    l1          rows 4-5  code (2x) or l2/l3
 *   row  7    l4 footer */
static void render(const gh_ui_status_t *s)
{
    oled_clear();
    if ((int)strlen(s->title) * 12 <= OLED_W) {
        center(0, s->title, 2);
    } else {
        center(1, s->title, 1);
    }
    center(3, s->l1, 1);
    if (s->claim[0]) {
        center(4, s->claim, (int)strlen(s->claim) * 12 <= OLED_W ? 2 : 1);
    } else {
        center(4, s->l2, 1);
        center(5, s->l3, 1);
    }
    center(7, s->l4, 1);
    if (s->dev_profile) {
        oled_fill(OLED_W - 2, 0, 2, 2, true); /* tiny marker: development build */
    }
    oled_flush();
}

static void ui_task(void *arg)
{
    int64_t pressed_at = -1;
    bool long_sent = false, vlong_sent = false;
    gh_ui_status_t last = {0};
    uint32_t tick = 0;
    for (;;) {
        int64_t ms = esp_timer_get_time() / 1000;
        gh_ui_status_t cur;
        xSemaphoreTake(s_mx, portMAX_DELAY);
        cur = s_st;
        xSemaphoreGive(s_mx);
        led_set(led_pattern(cur.state, ms));

        /* button (active low, BOOT button on most boards) */
        bool down = gpio_get_level(CONFIG_GH_BUTTON_GPIO) == 0;
        if (down && pressed_at < 0) {
            pressed_at = ms;
            long_sent = vlong_sent = false;
        } else if (down) {
            if (!long_sent && ms - pressed_at >= 3000) {
                long_sent = true;
                if (s_cb) s_cb(GH_BTN_LONG);
            }
            if (!vlong_sent && ms - pressed_at >= 10000) {
                vlong_sent = true;
                s_reset_until = ms + 15000;
                s_reset_presses = 0;
            }
        } else if (pressed_at >= 0) {
            if (ms - pressed_at < 1000 && ms < s_reset_until) {
                if (++s_reset_presses >= 3 && s_reset_cb) {
                    oled_clear();
                    center(1, "Resetting", 2);
                    center(5, "Erasing all data", 1);
                    oled_flush();
                    s_reset_cb(); /* does not return */
                }
            } else if (ms - pressed_at < 1000) {
                if (s_cb) s_cb(GH_BTN_SHORT);
            }
            pressed_at = -1;
        }
        if (ms < s_reset_until) {
            /* reset confirmation owns the display */
            if ((tick % 5) == 0 && oled_present()) {
                oled_clear();
                center(0, "Reset?", 2);
                oled_fill(0, 9, 128, 1, true);
                center(3, "Press 3 times", 1);
                center(4, "to erase everything", 1);
                char b[22];
                snprintf(b, sizeof(b), "%d/3  %ds", s_reset_presses, (int)((s_reset_until - ms) / 1000));
                center(6, b, 1);
                oled_flush();
                memset(&last, 0xFF, sizeof(last)); /* force redraw afterwards */
            }
            tick++;
            vTaskDelay(pdMS_TO_TICKS(50));
            continue;
        }
        if ((tick++ % 5) == 0 && oled_present() &&
            (memcmp(&cur, &last, sizeof(cur)) != 0)) {
            render(&cur);
            last = cur;
        }
        vTaskDelay(pdMS_TO_TICKS(50));
    }
}

void gh_ui_init(gh_btn_cb_t cb)
{
    s_cb = cb;
    s_mx = xSemaphoreCreateMutex();
#if CONFIG_GH_LED_GPIO >= 0
    gpio_reset_pin(CONFIG_GH_LED_GPIO);
    led_set(false);
    gpio_set_direction(CONFIG_GH_LED_GPIO, GPIO_MODE_OUTPUT);
#endif
    gpio_config_t bc = {
        .pin_bit_mask = 1ULL << CONFIG_GH_BUTTON_GPIO,
        .mode = GPIO_MODE_INPUT,
        .pull_up_en = GPIO_PULLUP_ENABLE,
    };
    gpio_config(&bc);
    if (!CONFIG_GH_HEADLESS) {
        oled_init();
    }
    xTaskCreate(ui_task, "gh_ui", 4096, NULL, 3, NULL);
}

void gh_ui_set(const gh_ui_status_t *st)
{
    xSemaphoreTake(s_mx, portMAX_DELAY);
    s_st = *st;
    xSemaphoreGive(s_mx);
}

void gh_ui_get(gh_ui_status_t *st)
{
    xSemaphoreTake(s_mx, portMAX_DELAY);
    *st = s_st;
    xSemaphoreGive(s_mx);
}

const char *gh_ui_display_info(void) { return oled_info(); }
