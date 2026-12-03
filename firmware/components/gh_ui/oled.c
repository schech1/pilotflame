/*
 * Minimal SSD1306 / SH1106 128x64 I2C driver with pin auto-detection.
 * Common ESP32 OLED boards:
 *   SDA21/SCL22 (ideaspark, generic), SDA5/SCL4 (WEMOS LOLIN32 OLED clones),
 *   SDA4/SCL15 + RST16 (Heltec WiFi Kit 32 V1/V2), SDA17/SCL18 + RST21 (Heltec V3, S3).
 */
#include "oled.h"

#include <stdio.h>
#include <string.h>
#include "driver/gpio.h"
#include "driver/i2c_master.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "gh_kconfig.h"

extern const uint8_t gh_font5x7[95][5];

static i2c_master_bus_handle_t s_bus;
static i2c_master_dev_handle_t s_dev;
static bool s_ok;
static uint8_t s_fb[OLED_W * OLED_H / 8];
static char s_info[40];

typedef struct {
    int sda, scl, rst;
} pins_t;

static const pins_t CANDIDATES[] = {
#if CONFIG_GH_OLED_SDA >= 0
    {CONFIG_GH_OLED_SDA, CONFIG_GH_OLED_SCL, CONFIG_GH_OLED_RST},
#else
    {21, 22, -1},
    {5, 4, -1},
    {4, 15, 16},
#if CONFIG_IDF_TARGET_ESP32S3
    {17, 18, 21},
    {8, 9, -1},
#endif
#endif
};

static esp_err_t cmd(const uint8_t *c, size_t n)
{
    uint8_t buf[32];
    buf[0] = 0x00;
    memcpy(buf + 1, c, n);
    return i2c_master_transmit(s_dev, buf, n + 1, 50);
}

static bool try_pins(const pins_t *p, uint8_t *addr_out)
{
    if (p->rst >= 0) {
        gpio_reset_pin(p->rst);
        gpio_set_direction(p->rst, GPIO_MODE_OUTPUT);
        gpio_set_level(p->rst, 0);
        vTaskDelay(pdMS_TO_TICKS(20));
        gpio_set_level(p->rst, 1);
        vTaskDelay(pdMS_TO_TICKS(20));
    }
    i2c_master_bus_config_t bc = {
        .i2c_port = I2C_NUM_0,
        .sda_io_num = p->sda,
        .scl_io_num = p->scl,
        .clk_source = I2C_CLK_SRC_DEFAULT,
        .glitch_ignore_cnt = 7,
        .flags.enable_internal_pullup = true,
    };
    if (i2c_new_master_bus(&bc, &s_bus) != ESP_OK) {
        return false;
    }
    for (uint8_t a = 0x3C; a <= 0x3D; a++) {
        if (i2c_master_probe(s_bus, a, 50) == ESP_OK) {
            *addr_out = a;
            return true;
        }
    }
    i2c_del_master_bus(s_bus);
    s_bus = NULL;
    if (p->rst >= 0) {
        gpio_reset_pin(p->rst);
    }
    return false;
}

bool oled_init(void)
{
    uint8_t addr = 0;
    const pins_t *found = NULL;
    for (size_t i = 0; i < sizeof(CANDIDATES) / sizeof(CANDIDATES[0]); i++) {
        if (try_pins(&CANDIDATES[i], &addr)) {
            found = &CANDIDATES[i];
            break;
        }
    }
    if (!found) {
        snprintf(s_info, sizeof(s_info), "no display");
        return false;
    }
    i2c_device_config_t dc = {
        .dev_addr_length = I2C_ADDR_BIT_LEN_7,
        .device_address = addr,
        .scl_speed_hz = 400000,
    };
    if (i2c_master_bus_add_device(s_bus, &dc, &s_dev) != ESP_OK) {
        return false;
    }
    static const uint8_t init_seq[] = {
        0xAE,       /* display off */
        0xD5, 0x80, /* clock */
        0xA8, 0x3F, /* multiplex 64 */
        0xD3, 0x00, /* offset */
        0x40,       /* start line */
        0x8D, 0x14, /* charge pump on (SSD1306) */
        0x20, 0x02, /* page addressing (SSD1306 & SH1106 compatible) */
        0xA1, 0xC8, /* segment remap, COM scan dec */
        0xDA, 0x12, /* COM pins */
        0x81, 0x8F, /* contrast */
        0xD9, 0xF1, /* precharge */
        0xDB, 0x40, /* vcomh */
        0xA4, 0xA6, /* resume RAM, normal */
        0xAF,       /* on */
    };
    if (cmd(init_seq, sizeof(init_seq)) != ESP_OK) {
        return false;
    }
    snprintf(s_info, sizeof(s_info), "%s sda%d scl%d 0x%02X",
             CONFIG_GH_OLED_SH1106 ? "SH1106" : "SSD1306", found->sda, found->scl, addr);
    s_ok = true;
    oled_clear();
    oled_flush();
    return true;
}

bool oled_present(void) { return s_ok; }
const char *oled_info(void) { return s_info; }

void oled_clear(void) { memset(s_fb, 0, sizeof(s_fb)); }

void oled_px(int x, int y, bool on)
{
    if (x < 0 || y < 0 || x >= OLED_W || y >= OLED_H) {
        return;
    }
    uint8_t *b = &s_fb[(y / 8) * OLED_W + x];
    if (on) {
        *b |= (1 << (y & 7));
    } else {
        *b &= ~(1 << (y & 7));
    }
}

void oled_fill(int x, int y, int w, int h, bool on)
{
    for (int i = x; i < x + w; i++) {
        for (int j = y; j < y + h; j++) {
            oled_px(i, j, on);
        }
    }
}

int oled_text_c(int x, int row, const char *s, int scale, bool on)
{
    int y = row * 8;
    for (; *s; s++) {
        unsigned char c = (unsigned char)*s;
        if (c < 0x20 || c > 0x7E) {
            c = '?';
        }
        const uint8_t *g = gh_font5x7[c - 0x20];
        for (int col = 0; col < 5; col++) {
            for (int bit = 0; bit < 7; bit++) {
                if (g[col] & (1 << bit)) {
                    oled_fill(x + col * scale, y + bit * scale, scale, scale, on);
                }
            }
        }
        x += 6 * scale;
        if (x > OLED_W) {
            break;
        }
    }
    return x;
}

int oled_text(int x, int row, const char *s, int scale)
{
    return oled_text_c(x, row, s, scale, true);
}

void oled_flush(void)
{
    if (!s_ok) {
        return;
    }
    uint8_t buf[1 + OLED_W];
    int coff = CONFIG_GH_OLED_SH1106 ? 2 : 0;
    for (int page = 0; page < 8; page++) {
        uint8_t c[3] = {(uint8_t)(0xB0 | page), (uint8_t)(0x00 | (coff & 0x0F)), (uint8_t)(0x10 | (coff >> 4))};
        if (cmd(c, 3) != ESP_OK) {
            return;
        }
        buf[0] = 0x40;
        memcpy(buf + 1, &s_fb[page * OLED_W], OLED_W);
        i2c_master_transmit(s_dev, buf, sizeof(buf), 50);
    }
}
