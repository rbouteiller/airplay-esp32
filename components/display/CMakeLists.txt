# Display component: whichever display the board config names.
#   - OLED displays (SSD1306, SH1106, SSD1309, SH1107) via u8g2
#   - ST7789 TFT via esp_lcd + LVGL 9 (esp_lvgl_port), ESP32-S3 only
# CONFIG_DISPLAY_OLED and CONFIG_DISPLAY_TFT decide which drivers are built.

# The requirements scan runs before Kconfig, so requirements cannot follow
# it: everything either driver needs is listed, the TFT's only where LVGL is.
set(srcs display_select.c)
set(priv_requires board_config log esp_timer u8g2 u8g2-hal-esp-idf)
if(IDF_TARGET STREQUAL "esp32s3")
    list(APPEND priv_requires esp_lcd esp_driver_gpio esp_driver_spi
         espressif__esp_lvgl_port spiffs_storage)
endif()
set(ldfragments "")
if(CONFIG_DISPLAY_OLED)
    list(APPEND srcs display.c)
endif()
if(CONFIG_DISPLAY_TFT)
    list(APPEND srcs display_st7789.c)
    list(APPEND ldfragments "lvgl_mem.lf")
endif()

idf_component_register(
    SRCS ${srcs}
    INCLUDE_DIRS "include"
    PRIV_REQUIRES ${priv_requires}
    LDFRAGMENTS ${ldfragments}
)

if(CONFIG_DISPLAY_ENABLED)
    target_include_directories(${COMPONENT_LIB} PRIVATE
        "${PROJECT_DIR}/main/rtsp"
        "${PROJECT_DIR}/main/audio"
        "${PROJECT_DIR}/main"
        "${PROJECT_DIR}/components/boards/include"
        "${PROJECT_DIR}/components/board_utils"
        "${CMAKE_CURRENT_SOURCE_DIR}"
    )
endif()
