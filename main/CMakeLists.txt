idf_component_register(
    SRCS 
      "ble_service.c" 
      "SecurityLab.cpp"
      "citjs_protocol.c"
      "citjs_storage.c"
      "citjs_crypto.c"
    INCLUDE_DIRS "."
    REQUIRES
        esp_hw_support
        bootloader_support
        mbedtls
        esp_timer
        bt
        nvs_flash
        esp_app_format
        esp_hw_support
        esp_timer
        
)