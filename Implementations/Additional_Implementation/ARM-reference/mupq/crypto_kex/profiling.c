// SPDX-License-Identifier: Apache-2.0 or CC0-1.0
#include "api.h"
#include "hal.h"
#include "sendfn.h"
#include "drng.h"

#include <stdint.h>
#include <stdio.h>
#include <string.h>

#define SEED_LEN_BYTES 64
#define printcycles(S, U) send_unsignedll((S), (U))

DRNG_ctx drng_algorithm;

/* Per-function profiling counters, updated by PROFILE_FUNCTIONS probes inside
 * the optimized core (m4fspeed). For schemes without probes they stay 0. */
unsigned long long hash_cycles;
unsigned long long pseudoxof_cycles;
unsigned long long pseudohash_cycles;
unsigned long long ntt_cycles;
unsigned long long invntt_cycles;
unsigned long long basemul_cycles;
unsigned long long reduce_cycles;
unsigned long long bw32enc_cycles;
unsigned long long bw32dec_cycles;
unsigned long long compress_cycles;
unsigned long long decompress_cycles;
unsigned long long tobytes_cycles;
unsigned long long frombytes_cycles;
unsigned long long frommsg_cycles;
unsigned long long tomsg_cycles;
unsigned long long getnoise_eta1_cycles;
unsigned long long getnoise_eta2_cycles;

static void reset_counters(void)
{
  hash_cycles = pseudoxof_cycles = pseudohash_cycles = 0;
  ntt_cycles = invntt_cycles = basemul_cycles = reduce_cycles = 0;
  bw32enc_cycles = bw32dec_cycles = compress_cycles = decompress_cycles = 0;
  tobytes_cycles = frombytes_cycles = frommsg_cycles = tomsg_cycles = 0;
  getnoise_eta1_cycles = getnoise_eta2_cycles = 0;
}

static void print_counters(const char *op)
{
  char buf[64];
  snprintf(buf, sizeof(buf), "%s hash cycles:", op);          printcycles(buf, hash_cycles);
  snprintf(buf, sizeof(buf), "%s pseudohash cycles:", op);    printcycles(buf, pseudohash_cycles);
  snprintf(buf, sizeof(buf), "%s pseudoxof cycles:", op);     printcycles(buf, pseudoxof_cycles);
  snprintf(buf, sizeof(buf), "%s ntt cycles:", op);           printcycles(buf, ntt_cycles);
  snprintf(buf, sizeof(buf), "%s invntt cycles:", op);        printcycles(buf, invntt_cycles);
  snprintf(buf, sizeof(buf), "%s basemul cycles:", op);       printcycles(buf, basemul_cycles);
  snprintf(buf, sizeof(buf), "%s reduce cycles:", op);        printcycles(buf, reduce_cycles);
  snprintf(buf, sizeof(buf), "%s bw32enc cycles:", op);       printcycles(buf, bw32enc_cycles);
  snprintf(buf, sizeof(buf), "%s bw32dec cycles:", op);       printcycles(buf, bw32dec_cycles);
  snprintf(buf, sizeof(buf), "%s compress cycles:", op);      printcycles(buf, compress_cycles);
  snprintf(buf, sizeof(buf), "%s decompress cycles:", op);    printcycles(buf, decompress_cycles);
  snprintf(buf, sizeof(buf), "%s tobytes cycles:", op);       printcycles(buf, tobytes_cycles);
  snprintf(buf, sizeof(buf), "%s frombytes cycles:", op);     printcycles(buf, frombytes_cycles);
  snprintf(buf, sizeof(buf), "%s frommsg cycles:", op);       printcycles(buf, frommsg_cycles);
  snprintf(buf, sizeof(buf), "%s tomsg cycles:", op);         printcycles(buf, tomsg_cycles);
  snprintf(buf, sizeof(buf), "%s getnoise_eta1 cycles:", op); printcycles(buf, getnoise_eta1_cycles);
  snprintf(buf, sizeof(buf), "%s getnoise_eta2 cycles:", op); printcycles(buf, getnoise_eta2_cycles);
}

#define KEX_BEGIN() reset_counters(); uint64_t start = hal_get_time()
#define KEX_END(name) do { \
  printcycles(name " cycles:", hal_get_time() - start); \
  print_counters(name); \
} while (0)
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
