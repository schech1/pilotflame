idf_component_register(SRCS "gh_net.c" "gh_prov.c"
                       INCLUDE_DIRS "include"
                       PRIV_REQUIRES esp_wifi esp_netif esp_event protocomm wifi_provisioning bt json freertos lwip)
