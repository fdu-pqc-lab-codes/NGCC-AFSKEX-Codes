// SPDX-License-Identifier: Apache-2.0 or CC0-1.0
#ifndef KEX_TRANSCRIPT_H
#define KEX_TRANSCRIPT_H

#include "api.h"
#include <string.h>

/* Keep each buffer in its own data section for the STM32 CCM linker script. */
static unsigned char pka[CRYPTO_KEX_PUBLICKEYBYTES], pkb[CRYPTO_KEX_PUBLICKEYBYTES];
static unsigned char ska[CRYPTO_KEX_SECRETKEYBYTES], skb[CRYPTO_KEX_SECRETKEYBYTES];
static unsigned char sta[CRYPTO_KEX_STATEBYTES], stb[CRYPTO_KEX_STATEBYTES];
static unsigned char m1[CRYPTO_KEX_M1BYTES], m2[CRYPTO_KEX_M2BYTES];
static unsigned char m3[CRYPTO_KEX_M3BYTES], m4[CRYPTO_KEX_M4BYTES];
static unsigned char ssa[CRYPTO_KEX_SSBYTES], ssb[CRYPTO_KEX_SSBYTES];

/* The benchmark drivers supply hooks around each call. Length and agreement
 * checks run outside the measured regions, also for the vector drivers. */
#ifndef KEX_BEGIN
#define KEX_BEGIN()
#define KEX_END(name)
#endif
#define KEX_CALL(expected, fn, ...) do { \
  KEX_BEGIN();                           \
  int rc = fn(__VA_ARGS__);              \
  KEX_END(#fn);                          \
  if (rc != (expected)) return -1;       \
} while (0)

static int run_exchange(void)
{
  unsigned long long pka_len = 0, ska_len = 0, pkb_len = 0, skb_len = 0;
  unsigned long long sta_len = 0, stb_len = 0, ssa_len = 0, ssb_len = 0;
  unsigned long long m1_len = 0, m2_len = 0, m3_len = 0, m4_len = 0;

  KEX_CALL(0, kex_init_a, pka, &pka_len, ska, &ska_len, sta, &sta_len);
  if (pka_len != sizeof pka || ska_len != sizeof ska || sta_len != 0)
    return -1;
  KEX_CALL(0, kex_init_b, pkb, &pkb_len, skb, &skb_len, stb, &stb_len);
  if (pkb_len != sizeof pkb || skb_len != sizeof skb || stb_len != 0)
    return -1;

  KEX_CALL(0, kex_generate_pass1_msg_a, ska, ska_len, pkb, pkb_len,
           sta, &sta_len, m1, &m1_len);
  if (m1_len != sizeof m1 || sta_len != 1 + CRYPTO_KEX_SSBYTES)
    return -1;
  KEX_CALL(0, kex_generate_pass2_msg_b, skb, skb_len, pka, pka_len,
           m1, m1_len, stb, &stb_len, m2, &m2_len);
  if (m2_len != sizeof m2 || stb_len != sizeof stb)
    return -1;
  KEX_CALL(0, kex_generate_pass3_msg_a, ska, ska_len, pkb, pkb_len,
           m2, m2_len, sta, &sta_len, m3, &m3_len);
  if (m3_len != sizeof m3 || sta_len != sizeof sta)
    return -1;
  KEX_CALL(1, kex_generate_pass4_msg_b, skb, skb_len, pka, pka_len,
           m3, m3_len, stb, &stb_len, m4, &m4_len);
  if (m4_len != sizeof m4 || stb_len != 1 + CRYPTO_KEX_SSBYTES)
    return -1;

  KEX_CALL(0, kex_derive_ss_a, ska, ska_len, pkb, pkb_len, m4, m4_len,
           sta, sta_len, ssa, &ssa_len);
  KEX_CALL(0, kex_derive_ss_b, skb, skb_len, pka, pka_len, m3, m3_len,
           stb, stb_len, ssb, &ssb_len);
  if (ssa_len != sizeof ssa || ssb_len != sizeof ssb)
    return -1;
  return memcmp(ssa, ssb, sizeof ssa);
}

#undef KEX_CALL
#undef KEX_BEGIN
#undef KEX_END
#endif
