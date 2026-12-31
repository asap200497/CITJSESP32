idf_component_register(
    SRCS
        "SecurityLab.cpp"
        "ble_service.c"
        "citjs_protocol.c"
        "citjs_crypto.c"
        "citjs_storage.c"

    INCLUDE_DIRS
        "."

    REQUIRES
        bt
        nvs_flash
        mbedtls
        esp_timer
        esp_hw_support
        esp_app_format
)
