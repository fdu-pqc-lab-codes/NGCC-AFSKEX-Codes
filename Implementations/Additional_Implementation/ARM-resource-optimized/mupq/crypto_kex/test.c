// SPDX-License-Identifier: Apache-2.0 or CC0-1.0
#include "api.h"
#include "randombytes.h"
#include "hal.h"
#include "drng.h"

#include <string.h>

#define SEED_LEN_BYTES 64
#define GUARD 8

/* The AFS-KEX protocol layer draws its randomness from this DRNG context
 * (declared extern in KEX_AlgorithmInstance.c). The harness owns and seeds it. */
DRNG_ctx drng_algorithm;

static const unsigned char canary[GUARD] =
  { 0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF };

/* Each buffer carries GUARD canary bytes on both ends; PTR(name) points at the
 * usable region. Kept static (off the stack: C512 keys are several KiB). */
#define DEF(name, sz)  static unsigned char name##_b[(sz) + 2 * GUARD]; \
                       enum { name##_SZ = (sz) };
#define PTR(name)      (name##_b + GUARD)

DEF(pka, CRYPTO_KEX_PUBLICKEYBYTES)  DEF(pkb, CRYPTO_KEX_PUBLICKEYBYTES)
DEF(ska, CRYPTO_KEX_SECRETKEYBYTES)  DEF(skb, CRYPTO_KEX_SECRETKEYBYTES)
DEF(sta, CRYPTO_KEX_STATEBYTES)      DEF(stb, CRYPTO_KEX_STATEBYTES)
DEF(m1, CRYPTO_KEX_M1BYTES)          DEF(m2, CRYPTO_KEX_M2BYTES)
DEF(m3, CRYPTO_KEX_M3BYTES)          DEF(m4, CRYPTO_KEX_M4BYTES)
DEF(ssa, CRYPTO_KEX_SSBYTES)         DEF(ssb, CRYPTO_KEX_SSBYTES)

static unsigned char *const guarded[] = {
  pka_b, pkb_b, ska_b, skb_b, sta_b, stb_b,
  m1_b, m2_b, m3_b, m4_b, ssa_b, ssb_b,
};
static const unsigned guarded_sz[] = {
  pka_SZ, pkb_SZ, ska_SZ, skb_SZ, sta_SZ, stb_SZ,
  m1_SZ, m2_SZ, m3_SZ, m4_SZ, ssa_SZ, ssb_SZ,
};
#define NGUARD (sizeof(guarded) / sizeof(guarded[0]))

static void set_canaries(void)
{
  for (unsigned k = 0; k < NGUARD; k++) {
    memcpy(guarded[k], canary, GUARD);
    memcpy(guarded[k] + GUARD + guarded_sz[k], canary, GUARD);
  }
}

static int canaries_ok(void)
{
  for (unsigned k = 0; k < NGUARD; k++)
    if (memcmp(guarded[k], canary, GUARD) ||
        memcmp(guarded[k] + GUARD + guarded_sz[k], canary, GUARD))
      return 0;
  return 1;
}

static int is_zero(const unsigned char *p, size_t n)
{
  for (size_t i = 0; i < n; i++)
    if (p[i] != 0)
      return 0;
  return 1;
}

static int sizes_ok(void)
{
  return kex_get_passes_num() == CRYPTO_KEX_PASSES &&
         kex_get_pk_len_bytes() == pka_SZ && kex_get_sk_len_bytes() == ska_SZ &&
         kex_get_sta_len_bytes() == sta_SZ && kex_get_stb_len_bytes() == stb_SZ &&
         kex_get_ss_len_bytes() == ssa_SZ &&
         kex_get_total_msg_len_bytes() == m1_SZ + m2_SZ + m3_SZ + m4_SZ;
}

static int init_keys(void)
{
  unsigned char seed[SEED_LEN_BYTES];
  unsigned long long pk_len, sk_len, st_len;

  if (randombytes(seed, sizeof seed) || init_random_number(&drng_algorithm, seed, sizeof seed))
    return 0;
  memset(PTR(sta), 0xa5, sta_SZ);
  memset(PTR(stb), 0xa5, stb_SZ);
  if (kex_init_a(PTR(pka), &pk_len, PTR(ska), &sk_len, PTR(sta), &st_len) ||
      pk_len != pka_SZ || sk_len != ska_SZ || st_len != 0 || !is_zero(PTR(sta), sta_SZ))
    return 0;
  if (kex_init_b(PTR(pkb), &pk_len, PTR(skb), &sk_len, PTR(stb), &st_len) ||
      pk_len != pkb_SZ || sk_len != skb_SZ || st_len != 0 || !is_zero(PTR(stb), stb_SZ))
    return 0;
  return canaries_ok();
}

enum fault {
  VALID,
  TAMPER_M1, TAMPER_M2, TAMPER_M3, TAMPER_M4, CORRUPT_SKB,
  ACTIVE_A, ACTIVE_B, SHORT_M1, SHORT_M2, SHORT_M3, SHORT_M4,
  WRONG_PHASE_A, WRONG_PHASE_B, DERIVE_SHORT_M3, DERIVE_NULL_M3, DERIVE_NULL_M4,
  NULL_PKB, SHORT_SKB
};

#define ABORTED(st, msg) (rc == -1 && st##_len == 0 && msg##_len == 0 && \
                          is_zero(PTR(st), st##_SZ) && is_zero(PTR(msg), msg##_SZ))

/* Start each session with zero active bytes. A rejected pass has to clear the
 * entire state and message buffers, including bytes outside the active state. */
static int session(enum fault fault)
{
  unsigned long long sta_len = 0, stb_len = 0, ssa_len = 1, ssb_len = 1;
  unsigned long long m1_len = 1, m2_len = 1, m3_len = 1, m4_len = 1;
  unsigned char repeated[ssa_SZ];
  int rc;

  memset(PTR(m1), 0xa5, m1_SZ);
  memset(PTR(m2), 0xa5, m2_SZ);
  memset(PTR(m3), 0xa5, m3_SZ);
  memset(PTR(m4), 0xa5, m4_SZ);

  if (fault == ACTIVE_A) sta_len = 1;
  rc = kex_generate_pass1_msg_a(PTR(ska), ska_SZ, fault == NULL_PKB ? NULL : PTR(pkb),
                                pkb_SZ, PTR(sta), &sta_len, PTR(m1), &m1_len);
  if (fault == ACTIVE_A || fault == NULL_PKB)
    return ABORTED(sta, m1);
  if (rc != 0 || m1_len != m1_SZ || sta_len != 1 + CRYPTO_KEX_SSBYTES)
    return 0;

  if (fault == TAMPER_M1) PTR(m1)[m1_SZ - 1] ^= 1;
  if (fault == CORRUPT_SKB) memset(PTR(skb), 0, skb_SZ);
  if (fault == ACTIVE_B) stb_len = 1;
  if (fault == SHORT_M1) m1_len--;
  rc = kex_generate_pass2_msg_b(PTR(skb), skb_SZ - (fault == SHORT_SKB), PTR(pka), pka_SZ,
                                PTR(m1), m1_len, PTR(stb), &stb_len, PTR(m2), &m2_len);
  if (fault == ACTIVE_B || fault == SHORT_M1 || fault == SHORT_SKB)
    return ABORTED(stb, m2);
  if (rc != 0 || m2_len != m2_SZ || stb_len != stb_SZ)
    return 0;

  if (fault == TAMPER_M2) PTR(m2)[m2_SZ - 1] ^= 1;
  if (fault == WRONG_PHASE_A) PTR(sta)[0] ^= 1;
  if (fault == SHORT_M2) m2_len--;
  rc = kex_generate_pass3_msg_a(PTR(ska), ska_SZ, PTR(pkb), pkb_SZ,
                                PTR(m2), m2_len, PTR(sta), &sta_len, PTR(m3), &m3_len);
  if (fault == WRONG_PHASE_A || fault == SHORT_M2)
    return ABORTED(sta, m3);
  if (rc != 0 || m3_len != m3_SZ || sta_len != sta_SZ)
    return 0;

  if (fault == TAMPER_M3) PTR(m3)[m3_SZ - 1] ^= 1;
  if (fault == WRONG_PHASE_B) PTR(stb)[0] ^= 1;
  if (fault == SHORT_M3) m3_len--;
  rc = kex_generate_pass4_msg_b(PTR(skb), skb_SZ, PTR(pka), pka_SZ,
                                PTR(m3), m3_len, PTR(stb), &stb_len, PTR(m4), &m4_len);
  if (fault == TAMPER_M1 || fault == TAMPER_M2 || fault == TAMPER_M3 ||
      fault == CORRUPT_SKB || fault == WRONG_PHASE_B || fault == SHORT_M3)
    return ABORTED(stb, m4);
  if (rc != 1 || m4_len != m4_SZ || stb_len != 1 + CRYPTO_KEX_SSBYTES)
    return 0;

  if (fault == TAMPER_M4) PTR(m4)[m4_SZ - 1] ^= 1;
  if (fault == SHORT_M4) m4_len--;
  rc = kex_derive_ss_a(PTR(ska), ska_SZ, PTR(pkb), pkb_SZ,
                       fault == DERIVE_NULL_M4 ? NULL : PTR(m4), m4_len,
                       PTR(sta), sta_len, PTR(ssa), &ssa_len);
  if (!is_zero(PTR(sta), sta_SZ)) return 0;
  if (fault == TAMPER_M4 || fault == SHORT_M4 || fault == DERIVE_NULL_M4)
    return rc == -1 && ssa_len == 0;
  if (rc != 0 || ssa_len != ssa_SZ)
    return 0;

  if (fault == DERIVE_SHORT_M3) m3_len--;
  rc = kex_derive_ss_b(PTR(skb), skb_SZ, PTR(pka), pka_SZ,
                       fault == DERIVE_NULL_M3 ? NULL : PTR(m3), m3_len,
                       PTR(stb), stb_len, PTR(ssb), &ssb_len);
  if (!is_zero(PTR(stb), stb_SZ)) return 0;
  if (fault == DERIVE_SHORT_M3 || fault == DERIVE_NULL_M3)
    return rc == -1 && ssb_len == 0;
  if (rc != 0 || ssb_len != ssb_SZ || is_zero(PTR(ssa), ssa_SZ) ||
      memcmp(PTR(ssa), PTR(ssb), ssa_SZ))
    return 0;

  /* A stale length must not let either party export a wiped state again. */
  if (kex_derive_ss_a(PTR(ska), ska_SZ, PTR(pkb), pkb_SZ, PTR(m4), m4_len,
                      PTR(sta), sta_len, repeated, &ssa_len) != -1 || ssa_len != 0)
    return 0;
  return kex_derive_ss_b(PTR(skb), skb_SZ, PTR(pka), pka_SZ, PTR(m3), m3_len,
                         PTR(stb), stb_len, repeated, &ssb_len) == -1 && ssb_len == 0;
}

static int reuse_keys(void)
{
  static unsigned char pka0[pka_SZ], pkb0[pkb_SZ], ska0[ska_SZ], skb0[skb_SZ];
  unsigned char first[ssa_SZ];

  memcpy(pka0, PTR(pka), pka_SZ);
  memcpy(pkb0, PTR(pkb), pkb_SZ);
  memcpy(ska0, PTR(ska), ska_SZ);
  memcpy(skb0, PTR(skb), skb_SZ);
  for (int i = 0; i < 2; i++) {
    if (!session(VALID) || !canaries_ok() ||
        memcmp(pka0, PTR(pka), pka_SZ) || memcmp(pkb0, PTR(pkb), pkb_SZ) ||
        memcmp(ska0, PTR(ska), ska_SZ) || memcmp(skb0, PTR(skb), skb_SZ))
      return 0;
    if (i == 0)
      memcpy(first, PTR(ssa), ssa_SZ);
  }
  return memcmp(first, PTR(ssa), ssa_SZ) != 0;
}

int main(void)
{
  hal_setup(CLOCK_FAST);
  hal_send_str("==========================");
  if (!sizes_ok()) {
    hal_send_str("ERROR API sizes");
    hal_send_str("#");
    return -1;
  }

  /* mupq SimpleTest expects 30 results. Each positive tests two sessions
   * using the same long-term keys, followed by 18 rejection cases. */
  for (int i = 0; i < 12; i++) {
    set_canaries();
    hal_send_str(init_keys() && reuse_keys() ? "OK reused keys" : "ERROR reused keys");
    hal_send_str("+");
  }
  for (enum fault f = TAMPER_M1; f <= SHORT_SKB; f++) {
    set_canaries();
    int ok = init_keys() && session(f) && canaries_ok();
    /* A rejection may leave the other party's session pending. */
    memset(PTR(sta), 0, sta_SZ);
    memset(PTR(stb), 0, stb_SZ);
    hal_send_str(ok ? "OK rejection" : "ERROR rejection");
    hal_send_str("+");
  }
  hal_send_str("#");
  return 0;
}
