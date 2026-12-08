/* Host stand-in: no pin is reserved for flash or PSRAM. */
#pragma once
#include <stdbool.h>
#include <stdint.h>
static inline bool esp_gpio_is_reserved(uint64_t mask) {
  (void)mask;
  return false;
}
