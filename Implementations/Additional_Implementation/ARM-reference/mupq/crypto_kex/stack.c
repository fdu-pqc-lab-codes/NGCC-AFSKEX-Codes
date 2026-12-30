// SPDX-License-Identifier: Apache-2.0 or CC0-1.0
#include "api.h"
#include "hal.h"
#include "sendfn.h"
#include "drng.h"

#include <string.h>

#define SEED_LEN_BYTES 64
#define send_stack_usage(S, U) send_unsigned((S), (U))

DRNG_ctx drng_algorithm;

#define KEX_BEGIN() hal_spraystack()
#define KEX_END(name) send_stack_usage(name " stack usage:", hal_checkstack())
#include "kex_transcript.h"

int main(void)
{
  unsigned char seed[SEED_LEN_BYTES];
  hal_setup(CLOCK_FAST);
  hal_send_str("==========================");

  /* Use a reproducible DRNG stream, with fresh inputs on each iteration. */
  for (unsigned i = 0; i < SEED_LEN_BYTES / 4; i++)
    memcpy(seed + 4 * i, "seed", 4);
  if (init_random_number(&drng_algorithm, seed, sizeof seed) != 0) {
    hal_send_str("ERROR DRNG");
    hal_send_str("#");
    return -1;
  }

  for (unsigned i = 0; i < MUPQ_ITERATIONS; i++) {
    if (run_exchange() != 0) {
      hal_send_str("ERROR KEYS");
      hal_send_str("#");
      return -1;
    }
    hal_send_str("OK KEYS");
    hal_send_str("+");
  }
  hal_send_str("#");
  return 0;
}
