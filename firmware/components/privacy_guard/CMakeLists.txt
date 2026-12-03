idf_component_register(SRCS "privacy_guard.c" INCLUDE_DIRS "include"
                       PRIV_REQUIRES bootloader_support efuse esp_partition spi_flash esp_hw_support heap gh_persist nvs_flash esp_app_format)
