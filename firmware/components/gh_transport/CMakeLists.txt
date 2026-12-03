idf_component_register(SRCS "gh_local.c" "gh_relay.c" "gh_relay_mqtt.c" "gh_relay_nostr.c"
                       INCLUDE_DIRS "include"
                       PRIV_REQUIRES esp_http_server esp-tls mbedtls freertos ghcore mqtt json secp256k1)
