// SPDX-FileCopyrightText: 2026 airplay-esp32 contributors
// SPDX-License-Identifier: GPL-3.0-or-later

/* Which software EQ, if any, runs on this board. Apart from audio_eq.c so
 * that file stays free of the board config, for its host tests. */

#include "audio_eq.h"

#include "board_config.h"
#include "sdkconfig.h"

audio_eq_role_t audio_eq_role(void) {
  const board_config_t *board = board_config_get();
  if (board->output != BOARD_OUTPUT_I2S) {
    return AUDIO_EQ_ROLE_OFF;
  }
#ifdef CONFIG_SOFTWARE_EQ
  if (!board_dac_has_dsp(board->dac.type)) {
    return AUDIO_EQ_ROLE_SOFTWARE;
  }
#endif
#ifdef CONFIG_SOFTWARE_EQ_AB
  if (board->dac.type == BOARD_DAC_TAS58XX) {
    return AUDIO_EQ_ROLE_AB;
  }
#endif
  return AUDIO_EQ_ROLE_OFF;
}
