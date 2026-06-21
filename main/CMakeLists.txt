idf_component_register(
    SRCS "mgmt_scanner.c"
    INCLUDE_DIRS "."
    REQUIRES esp_wifi nvs_flash esp_netif esp_event
)
