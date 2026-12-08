/* Host stand-in: a chip with GPIO 0-39, all usable as outputs. */
#pragma once
#define SOC_GPIO_VALID_GPIO_MASK        ((1ULL << 40) - 1)
#define SOC_GPIO_VALID_OUTPUT_GPIO_MASK ((1ULL << 40) - 1)
