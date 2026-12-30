// SPDX-License-Identifier: Apache-2.0 or CC0-1.0
#include "api.h"
#include "randombytes.h"
#include "hal.h"
#include "drng.h"

#include <stdio.h>
#include <stdint.h>
#include <string.h>

#define NTESTS 2
#define SEED_LEN_BYTES 64

DRNG_ctx drng_algorithm;

/* The KEX path draws ALL its randomness from drng_algorithm (seeded with a fixed
 * seed below), which is the sole source of determinism for these vectors. The
 * imported KEM core still references randombytes() from its non-derand
 * keypair/enc (never called on the KEX path), so we provide a deterministic surf
 * implementation purely to satisfy that link symbol (this elf links without the
 * HAL randombytes). */
typedef uint32_t uint32;
static uint32 seed_rb[32] = { 3,1,4,1,5,9,2,6,5,3,5,8,9,7,9,3,2,3,8,4,6,2,6,4,3,3,8,3,2,7,9,5 };
static uint32 in_rb[12];
static uint32 out_rb[8];
static int outleft_rb = 0;
#define ROTATE(x,b) (((x) << (b)) | ((x) >> (32 - (b))))
#define MUSH(i,b) x = t[i] += (((x ^ seed_rb[i]) + sum) ^ ROTATE(x,b));
static void surf(void)
{
  uint32 t[12]; uint32 x; uint32 sum = 0;
  int r, i, loop;
  for (i = 0; i < 12; ++i) t[i] = in_rb[i] ^ seed_rb[12 + i];
  for (i = 0; i < 8; ++i) out_rb[i] = seed_rb[24 + i];
  x = t[11];
  for (loop = 0; loop < 2; ++loop) {
    for (r = 0; r < 16; ++r) {
      sum += 0x9e3779b9;
      MUSH(0,5) MUSH(1,7) MUSH(2,9) MUSH(3,13)
      MUSH(4,5) MUSH(5,7) MUSH(6,9) MUSH(7,13)
      MUSH(8,5) MUSH(9,7) MUSH(10,9) MUSH(11,13)
    }
    for (i = 0; i < 8; ++i) out_rb[i] ^= t[i + 4];
  }
}
int randombytes(uint8_t *x, size_t xlen)
{
  while (xlen > 0) {
    if (!outleft_rb) {
      if (!++in_rb[0]) if (!++in_rb[1]) if (!++in_rb[2]) ++in_rb[3];
      surf();
      outleft_rb = 8;
    }
    *x = out_rb[--outleft_rb];
    ++x; --xlen;
  }
  return 0;
}

static void printbytes(const unsigned char *x, unsigned long long xlen)
{
  char outs[2 * 64 + 1];
  unsigned long long i, off = 0;
  for (i = 0; i < xlen; i++) {
    sprintf(outs + off, "%02x", x[i]);
    off += 2;
    if (off >= 2 * 64) { outs[off] = 0; hal_send_str(outs); off = 0; }
  }
  if (off) { outs[off] = 0; hal_send_str(outs); }
}

#include "kex_transcript.h"

int main(void)
{
  unsigned char seed[SEED_LEN_BYTES];
  hal_setup(CLOCK_FAST);
  hal_send_str("==========================");

  for (unsigned i = 0; i < SEED_LEN_BYTES / 4; i++)
    memcpy(seed + 4 * i, "seed", 4);
  if (init_random_number(&drng_algorithm, seed, sizeof seed) != 0)
    goto error;

  for (unsigned i = 0; i < NTESTS; i++) {
    if (run_exchange() != 0)
      goto error;
    printbytes(pka, sizeof pka);
    printbytes(ska, sizeof ska);
    printbytes(pkb, sizeof pkb);
    printbytes(skb, sizeof skb);
    printbytes(m1, sizeof m1);
    printbytes(m2, sizeof m2);
    printbytes(m3, sizeof m3);
    printbytes(m4, sizeof m4);
    printbytes(ssa, sizeof ssa);
    printbytes(ssb, sizeof ssb);
  }
  hal_send_str("#");
  return 0;

error:
  hal_send_str("ERROR");
  hal_send_str("#");
  return -1;
}
