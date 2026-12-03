#pragma once
#include <stdbool.h>
#include <stdint.h>
#define OLED_W 128
#define OLED_H 64
/* probes the configured / common I2C pin pairs; returns true if a display was found */
bool oled_init(void);
bool oled_present(void);
void oled_clear(void);
void oled_px(int x, int y, bool on);
void oled_fill(int x, int y, int w, int h, bool on);
/* text at pixel x, text row (0..7), scale 1 or 2; returns end x */
int oled_text(int x, int row, const char *s, int scale);
int oled_text_c(int x, int row, const char *s, int scale, bool on);
/* render text as QR code at (x,y); returns side length in px or 0 */
void oled_flush(void);
const char *oled_info(void);
