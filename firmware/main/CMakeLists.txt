idf_component_register(SRCS "main.c" "gh_ntfy.c"
                       INCLUDE_DIRS "."
                       PRIV_REQUIRES ghcore gh_persist gh_ui gh_net gh_transport privacy_guard
                                     esp_timer esp_netif nvs_flash json app_update esp_system esp_http_client esp_wifi bt)
# lower bound for the system clock (TLS certificate validity before SNTP sync)
string(TIMESTAMP GH_BUILD_EPOCH "%s" UTC)
target_compile_definitions(${COMPONENT_LIB} PRIVATE GH_BUILD_EPOCH=${GH_BUILD_EPOCH})
