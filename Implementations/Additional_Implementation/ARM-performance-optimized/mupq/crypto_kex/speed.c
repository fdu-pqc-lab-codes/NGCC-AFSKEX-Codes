// SPDX-License-Identifier: Apache-2.0 or CC0-1.0
#include "api.h"
#include "hal.h"
#include "sendfn.h"
#include "drng.h"

#include <stdint.h>
#include <string.h>

#define SEED_LEN_BYTES 64

#define printcycles(S, U) send_unsignedll((S), (U))

/* The AFS-KEX protocol layer draws its randomness from this DRNG context. */
DRNG_ctx drng_algorithm;

#define KEX_BEGIN() uint64_t start = hal_get_time()
#define KEX_END(name) printcycles(name " cycles:", hal_get_time() - start)
#include "kex_transcript.h"

int main(void)
{
  unsigned char seed[SEED_LEN_BYTES];
  hal_setup(CLOCK_BENCHMARK);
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
