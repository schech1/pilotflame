/* Kconfig bool options default to 0 when disabled (unset). */
#pragma once
#include "sdkconfig.h"
#ifndef CONFIG_GH_HEADLESS
#define CONFIG_GH_HEADLESS 0
#endif
#ifndef CONFIG_GH_LED_ENABLED
#define CONFIG_GH_LED_ENABLED 0
#endif
#ifndef CONFIG_GH_LED_ACTIVE_LOW
#define CONFIG_GH_LED_ACTIVE_LOW 0
#endif
#ifndef CONFIG_GH_OLED_SH1106
#define CONFIG_GH_OLED_SH1106 0
#endif
#ifndef CONFIG_GH_PROFILE_PRODUCTION
#define CONFIG_GH_PROFILE_PRODUCTION 0
#endif
#ifndef CONFIG_GH_PROFILE_DEVELOPMENT
#define CONFIG_GH_PROFILE_DEVELOPMENT 0
#endif
#ifndef CONFIG_GH_SETUP_SOFTAP
#define CONFIG_GH_SETUP_SOFTAP 0
#endif
