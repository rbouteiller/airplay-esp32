# Board support: one core for every board. Which board it is, and its pins,
# come from the board config (components/board_config) at run time.
set(srcs board_core.c board_bus.c board_gpio.c board_monitor.c)
set(priv_requires esp_driver_gpio esp_driver_spi esp_hw_support esp_rom
    dac dac_tas57xx dac_tas58xx dac_es8311 dac_es8388 dac_pcm51xx
    husb238a main)

if(IDF_TARGET STREQUAL "esp32s3")
    # Waveshare ESP32-S3-Touch-LCD-1.54: touch, battery, power latch.
    list(APPEND srcs support_waveshare_s3_lcd154.c)
    list(APPEND priv_requires esp_adc espressif__esp_lvgl_port)
endif()

idf_component_register(
    SRCS ${srcs}
    INCLUDE_DIRS "include"
    REQUIRES esp_driver_i2c board_utils board_config
    PRIV_REQUIRES ${priv_requires}
)

# Every abort(), panics included, mutes the amplifier first (board_gpio.c).
idf_build_set_property(LINK_OPTIONS "-Wl,--wrap=abort" APPEND)
