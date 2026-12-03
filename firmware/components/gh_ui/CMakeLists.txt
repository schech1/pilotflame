idf_component_register(SRCS "gh_ui.c" "oled.c" "font5x7.c"
                       INCLUDE_DIRS "include"
                       PRIV_REQUIRES gh_persist esp_driver_i2c esp_driver_gpio esp_timer freertos)
