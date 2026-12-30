/*
The software is provided by the Institute of Commercial Cryptography Standards
(ICCS), and is used for algorithm submissions in the Next-generation Commercial
Cryptographic Algorithms Program (NGCC).

ICCS doesn't represent or warrant that the operation of the software will be
uninterrupted or error-free in all cases. ICCS will take no responsibility for
the use of the software or the results thereof, if the software is used for any
other purposes.
*/

#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include "KEX_AlgorithmInstance.h"
#include "drng.h"
#include "auxfunc.h"
#include "params.h"
#include "kem.h"
#include "indcpa.h"
#include "polyvec.h"

/* DRNG_ctx for generating pseudorandom numbers within the KEX protocol */
extern DRNG_ctx drng_algorithm;

#define KEX_API_SUCCESS 0
#define KEX_VERIFY_FAILURE -1
#define KEX_API_CORE_FAILURE -2
#define KEX_API_DRNG_FAILURE -3

/* Phase byte plus two lambda-byte values plus one combined public key. */
#define KEX_PHASE_PASS1   0xA1
#define KEX_PHASE_PASS2   0xB2
#define KEX_PHASE_READY_A 0xA3
#define KEX_PHASE_READY_B 0xB4
#define KEX_STATE_BYTES (1 + KYBER_PUBLICKEYBYTES + 2 * KYBER_SYMBYTES)
#define KEX_PASS1_LEN (1 + KYBER_SYMBYTES)
#define KEX_READY_B_LEN (1 + KYBER_SYMBYTES)
#define KEX_MSG3_BYTES (KYBER_CIPHERTEXTBYTES + KYBER_SYMBYTES)

static int get_drng_bytes(unsigned char *out, unsigned long long out_len_bytes)
{
	if (get_random_number(&drng_algorithm, out, out_len_bytes * 8ULL) != 0)
		return KEX_API_DRNG_FAILURE;
	return KEX_API_SUCCESS;
}

static void xof_bytes(uint8_t *out, size_t outlen, const uint8_t *in, size_t inlen)
{
	pseudoXOF((unsigned long long)outlen * 8ULL,
	          in,
	          (unsigned long long)inlen * 8ULL,
	          out);
}

static void wipe(unsigned char *buf, size_t len)
{
	volatile unsigned char *p = buf;
	size_t i;

	for (i = 0; i < len; i++)
		p[i] = 0;
}

/* Wipe the whole caller-allocated session buffer. Pass lengths are updated; derive lengths are by value. */
static int abort_session(unsigned char *st, unsigned long long *st_len,
                         unsigned char *msg, size_t msg_cap, unsigned long long *msg_len,
                         int rc)
{
	if (st != NULL)
		wipe(st, KEX_STATE_BYTES);
	if (st_len != NULL)
		*st_len = 0;
	if (msg != NULL && msg_cap != 0)
		wipe(msg, msg_cap);
	if (msg_len != NULL)
		*msg_len = 0;
	return rc;
}

static void xor_bytes(unsigned char *out, const unsigned char *a, const unsigned char *b, size_t n)
{
	size_t i;

	for (i = 0; i < n; i++)
		out[i] = (unsigned char)(a[i] ^ b[i]);
}

static void add_polyvec_bytes(unsigned char *out, const unsigned char *a, const unsigned char *b)
{
	polyvec va;
	polyvec vb;
	polyvec vr;

	polyvec_frombytes(&va, a);
	polyvec_frombytes(&vb, b);
	polyvec_add(&vr, &va, &vb);
	polyvec_reduce(&vr);
	polyvec_tobytes(out, &vr);
}

static void combine_cpk(unsigned char cpk[KYBER_PUBLICKEYBYTES],
                        const unsigned char pk_long[KYBER_PUBLICKEYBYTES],
                        const unsigned char pk_e[KYBER_PUBLICKEYBYTES])
{
	add_polyvec_bytes(cpk, pk_long, pk_e);
	memcpy(cpk + KYBER_POLYVECBYTES, pk_long + KYBER_POLYVECBYTES, KYBER_SYMBYTES);
}

/* Rebuild csk = (s + s^e, z) in the CCA secret-key layout used by kem.c. */
static void build_cca_sk(unsigned char cca_sk[KYBER_SECRETKEYBYTES],
                         unsigned char cpk[KYBER_PUBLICKEYBYTES],
                         const unsigned char sk_long[KYBER_SECRETKEYBYTES],
                         const unsigned char seed[KYBER_SYMBYTES])
{
	unsigned char pk_e[KYBER_PUBLICKEYBYTES];
	unsigned char sk_e[KYBER_INDCPA_SECRETKEYBYTES];
	const unsigned char *pk_long = sk_long + KYBER_INDCPA_SECRETKEYBYTES;
	const unsigned char *z = sk_long + KYBER_SECRETKEYBYTES - KYBER_SYMBYTES;

	indcpa_keypair_ekeygen(pk_long, seed, pk_e, sk_e);
	add_polyvec_bytes(cca_sk, sk_long, sk_e);
	combine_cpk(cpk, pk_long, pk_e);
	memcpy(cca_sk + KYBER_INDCPA_SECRETKEYBYTES, cpk, KYBER_PUBLICKEYBYTES);
	memcpy(cca_sk + KYBER_SECRETKEYBYTES - PREFIXHASHBYTES - KYBER_SYMBYTES,
	       cpk,
	       PREFIXHASHBYTES);
	memcpy(cca_sk + KYBER_SECRETKEYBYTES - KYBER_SYMBYTES, z, KYBER_SYMBYTES);
	wipe(pk_e, sizeof pk_e);
	wipe(sk_e, sizeof sk_e);
}

static void extract_pk(unsigned char pk_out[KYBER_PUBLICKEYBYTES],
                       const unsigned char cpk[KYBER_PUBLICKEYBYTES],
                       const unsigned char pk_e[KYBER_PUBLICKEYBYTES])
{
	polyvec c;
	polyvec e;
	polyvec r;

	polyvec_frombytes(&c, cpk);
	polyvec_frombytes(&e, pk_e);
	polyvec_sub(&r, &c, &e);
	polyvec_reduce(&r);
	polyvec_tobytes(pk_out, &r);
	memcpy(pk_out + KYBER_POLYVECBYTES, cpk + KYBER_POLYVECBYTES, KYBER_SYMBYTES);
}

/* rho is taken from the received combined public key. */
static int longterm_pk_matches(const unsigned char cpk[KYBER_PUBLICKEYBYTES],
                               const unsigned char seed[KYBER_SYMBYTES],
                               const unsigned char pk_trusted[KYBER_PUBLICKEYBYTES])
{
	unsigned char pk_e[KYBER_PUBLICKEYBYTES];
	unsigned char sk_e[KYBER_INDCPA_SECRETKEYBYTES];
	unsigned char pk_out[KYBER_PUBLICKEYBYTES];
	int diff;

	indcpa_keypair_ekeygen(cpk, seed, pk_e, sk_e);
	extract_pk(pk_out, cpk, pk_e);
	diff = memcmp(pk_out, pk_trusted, KYBER_PUBLICKEYBYTES);
	wipe(pk_e, sizeof pk_e);
	wipe(sk_e, sizeof sk_e);
	wipe(pk_out, sizeof pk_out);
	return diff == 0;
}

/* KDF0(KA, KB, pkA, pkB) = SK || KAENC || KBENC, each KYBER_SYMBYTES. */
static void kdf0(unsigned char out[3 * KYBER_SYMBYTES],
                 const unsigned char ka[KYBER_SYMBYTES],
                 const unsigned char kb[KYBER_SYMBYTES],
                 const unsigned char pka[KYBER_PUBLICKEYBYTES],
                 const unsigned char pkb[KYBER_PUBLICKEYBYTES])
{
	unsigned char in[2 * KYBER_SYMBYTES + 2 * KYBER_PUBLICKEYBYTES];

	memcpy(in, ka, KYBER_SYMBYTES);
	memcpy(in + KYBER_SYMBYTES, kb, KYBER_SYMBYTES);
	memcpy(in + 2 * KYBER_SYMBYTES, pka, KYBER_PUBLICKEYBYTES);
	memcpy(in + 2 * KYBER_SYMBYTES + KYBER_PUBLICKEYBYTES, pkb, KYBER_PUBLICKEYBYTES);
	xof_bytes(out, 3 * KYBER_SYMBYTES, in, sizeof in);
	wipe(in, sizeof in);
}

unsigned long long kex_get_passes_num(void)          { return 4; }
unsigned long long kex_get_pk_len_bytes(void)        { return KYBER_PUBLICKEYBYTES; }
unsigned long long kex_get_sk_len_bytes(void)        { return KYBER_SECRETKEYBYTES; }
unsigned long long kex_get_sta_len_bytes(void)       { return KEX_STATE_BYTES; }
unsigned long long kex_get_stb_len_bytes(void)       { return KEX_STATE_BYTES; }
unsigned long long kex_get_ss_len_bytes(void)        { return KYBER_SYMBYTES; }
unsigned long long kex_get_total_msg_len_bytes(void)
{
	return 2 * KYBER_PUBLICKEYBYTES + 2 * KYBER_CIPHERTEXTBYTES + 2 * KYBER_SYMBYTES;
}

static int kex_init_self(
	unsigned char *pk, unsigned long long *pk_len_bytes,
	unsigned char *sk, unsigned long long *sk_len_bytes,
	unsigned char *st, unsigned long long *st_len_bytes)
{
	unsigned char rho[KYBER_SYMBYTES];
	unsigned char sigma[KYBER_SYMBYTES];
	unsigned char z[KYBER_SYMBYTES];
	unsigned char indcpa_sk[KYBER_INDCPA_SECRETKEYBYTES];
	int rc;

	if (st != NULL)
		wipe(st, KEX_STATE_BYTES);
	*st_len_bytes = 0;

	rc = get_drng_bytes(rho, sizeof rho);
	if (rc != KEX_API_SUCCESS)
		return rc;
	rc = get_drng_bytes(sigma, sizeof sigma);
	if (rc != KEX_API_SUCCESS) {
		wipe(rho, sizeof rho);
		return rc;
	}
	rc = get_drng_bytes(z, sizeof z);
	if (rc != KEX_API_SUCCESS) {
		wipe(rho, sizeof rho);
		wipe(sigma, sizeof sigma);
		return rc;
	}

	indcpa_keypair_rho_sigma(pk, indcpa_sk, rho, sigma);
	memcpy(sk, indcpa_sk, KYBER_INDCPA_SECRETKEYBYTES);
	memcpy(sk + KYBER_INDCPA_SECRETKEYBYTES, pk, KYBER_PUBLICKEYBYTES);
	memcpy(sk + KYBER_SECRETKEYBYTES - PREFIXHASHBYTES - KYBER_SYMBYTES, pk, PREFIXHASHBYTES);
	memcpy(sk + KYBER_SECRETKEYBYTES - KYBER_SYMBYTES, z, KYBER_SYMBYTES);

	*pk_len_bytes = KYBER_PUBLICKEYBYTES;
	*sk_len_bytes = KYBER_SECRETKEYBYTES;
	*st_len_bytes = 0;

	wipe(rho, sizeof rho);
	wipe(sigma, sizeof sigma);
	wipe(z, sizeof z);
	wipe(indcpa_sk, sizeof indcpa_sk);
	return KEX_API_SUCCESS;
}

int kex_init_a(
	unsigned char *pka, unsigned long long *pka_len_bytes,
	unsigned char *ska, unsigned long long *ska_len_bytes,
	unsigned char *sta, unsigned long long *sta_len_bytes)
{
	return kex_init_self(pka, pka_len_bytes, ska, ska_len_bytes, sta, sta_len_bytes);
}

int kex_init_b(
	unsigned char *pkb, unsigned long long *pkb_len_bytes,
	unsigned char *skb, unsigned long long *skb_len_bytes,
	unsigned char *stb, unsigned long long *stb_len_bytes)
{
	return kex_init_self(pkb, pkb_len_bytes, skb, skb_len_bytes, stb, stb_len_bytes);
}

int kex_generate_pass1_msg_a(
	unsigned char *ska, unsigned long long ska_len_bytes,
	unsigned char *pkb, unsigned long long pkb_len_bytes,
	unsigned char *sta, unsigned long long *sta_len_bytes,
	unsigned char *m1, unsigned long long *m1_len_bytes)
{
	unsigned char seed[KYBER_SYMBYTES];
	unsigned char pk_e[KYBER_PUBLICKEYBYTES];
	unsigned char sk_e[KYBER_INDCPA_SECRETKEYBYTES];
	const unsigned char *pk_own;
	int rc;

	/* New sessions start with zero active bytes in a full-size state buffer. */
	if (ska == NULL || ska_len_bytes != KYBER_SECRETKEYBYTES ||
	    pkb == NULL || pkb_len_bytes != KYBER_PUBLICKEYBYTES ||
	    sta == NULL || sta_len_bytes == NULL || *sta_len_bytes != 0 ||
	    m1 == NULL || m1_len_bytes == NULL)
		return abort_session(sta, sta_len_bytes, m1, KYBER_PUBLICKEYBYTES, m1_len_bytes, KEX_VERIFY_FAILURE);

	pk_own = ska + KYBER_INDCPA_SECRETKEYBYTES;
	rc = get_drng_bytes(seed, sizeof seed);
	if (rc != KEX_API_SUCCESS) {
		wipe(seed, sizeof seed);
		return abort_session(sta, sta_len_bytes, m1, KYBER_PUBLICKEYBYTES, m1_len_bytes, rc);
	}

	indcpa_keypair_ekeygen(pk_own, seed, pk_e, sk_e);
	combine_cpk(m1, pk_own, pk_e);
	*m1_len_bytes = KYBER_PUBLICKEYBYTES;

	wipe(sta, KEX_STATE_BYTES);
	sta[0] = KEX_PHASE_PASS1;
	memcpy(sta + 1, seed, KYBER_SYMBYTES);
	*sta_len_bytes = KEX_PASS1_LEN;

	wipe(seed, sizeof seed);
	wipe(pk_e, sizeof pk_e);
	wipe(sk_e, sizeof sk_e);
	return KEX_API_SUCCESS;
}

int kex_generate_pass2_msg_b(
	unsigned char *skb, unsigned long long skb_len_bytes,
	unsigned char *pka, unsigned long long pka_len_bytes,
	unsigned char *m1, unsigned long long m1_len_bytes,
	unsigned char *stb, unsigned long long *stb_len_bytes,
	unsigned char *m2, unsigned long long *m2_len_bytes)
{
	unsigned char seed[KYBER_SYMBYTES];
	unsigned char pk_e[KYBER_PUBLICKEYBYTES];
	unsigned char sk_e[KYBER_INDCPA_SECRETKEYBYTES];
	unsigned char cpk[KYBER_PUBLICKEYBYTES];
	unsigned char coins[KYBER_SYMBYTES];
	unsigned char shared[KYBER_SYMBYTES];
	const unsigned char *pk_own;
	int rc;

	if (skb == NULL || skb_len_bytes != KYBER_SECRETKEYBYTES ||
	    pka == NULL || pka_len_bytes != KYBER_PUBLICKEYBYTES ||
	    m1 == NULL || m1_len_bytes != KYBER_PUBLICKEYBYTES ||
	    stb == NULL || stb_len_bytes == NULL || *stb_len_bytes != 0 ||
	    m2 == NULL || m2_len_bytes == NULL)
		return abort_session(stb, stb_len_bytes, m2,
		                     KYBER_PUBLICKEYBYTES + KYBER_CIPHERTEXTBYTES, m2_len_bytes,
		                     KEX_VERIFY_FAILURE);

	pk_own = skb + KYBER_INDCPA_SECRETKEYBYTES;
	rc = get_drng_bytes(seed, sizeof seed);
	if (rc != KEX_API_SUCCESS) {
		wipe(seed, sizeof seed);
		return abort_session(stb, stb_len_bytes, m2,
		                     KYBER_PUBLICKEYBYTES + KYBER_CIPHERTEXTBYTES, m2_len_bytes, rc);
	}

	indcpa_keypair_ekeygen(pk_own, seed, pk_e, sk_e);
	combine_cpk(cpk, pk_own, pk_e);

	rc = get_drng_bytes(coins, sizeof coins);
	if (rc != KEX_API_SUCCESS) {
		wipe(seed, sizeof seed);
		wipe(pk_e, sizeof pk_e);
		wipe(sk_e, sizeof sk_e);
		wipe(cpk, sizeof cpk);
		return abort_session(stb, stb_len_bytes, m2,
		                     KYBER_PUBLICKEYBYTES + KYBER_CIPHERTEXTBYTES, m2_len_bytes, rc);
	}
	if (crypto_kem_enc_derand(m2 + KYBER_PUBLICKEYBYTES, shared, m1, coins) != 0) {
		wipe(seed, sizeof seed);
		wipe(pk_e, sizeof pk_e);
		wipe(sk_e, sizeof sk_e);
		wipe(cpk, sizeof cpk);
		wipe(coins, sizeof coins);
		wipe(shared, sizeof shared);
		return abort_session(stb, stb_len_bytes, m2,
		                     KYBER_PUBLICKEYBYTES + KYBER_CIPHERTEXTBYTES, m2_len_bytes,
		                     KEX_API_CORE_FAILURE);
	}

	memcpy(m2, cpk, KYBER_PUBLICKEYBYTES);
	*m2_len_bytes = KYBER_PUBLICKEYBYTES + KYBER_CIPHERTEXTBYTES;

	wipe(stb, KEX_STATE_BYTES);
	stb[0] = KEX_PHASE_PASS2;
	memcpy(stb + 1, seed, KYBER_SYMBYTES);
	memcpy(stb + 1 + KYBER_SYMBYTES, shared, KYBER_SYMBYTES);
	memcpy(stb + 1 + 2 * KYBER_SYMBYTES, m1, KYBER_PUBLICKEYBYTES);
	*stb_len_bytes = KEX_STATE_BYTES;

	wipe(seed, sizeof seed);
	wipe(pk_e, sizeof pk_e);
	wipe(sk_e, sizeof sk_e);
	wipe(cpk, sizeof cpk);
	wipe(coins, sizeof coins);
	wipe(shared, sizeof shared);
	return KEX_API_SUCCESS;
}

int kex_generate_pass3_msg_a(
	unsigned char *ska, unsigned long long ska_len_bytes,
	unsigned char *pkb, unsigned long long pkb_len_bytes,
	unsigned char *m2, unsigned long long m2_len_bytes,
	unsigned char *sta, unsigned long long *sta_len_bytes,
	unsigned char *m3, unsigned long long *m3_len_bytes)
{
	unsigned char seed[KYBER_SYMBYTES];
	unsigned char cpk[KYBER_PUBLICKEYBYTES];
	unsigned char cca_sk[KYBER_SECRETKEYBYTES];
	unsigned char coins[KYBER_SYMBYTES];
	unsigned char kprime[KYBER_SYMBYTES];
	unsigned char kb[KYBER_SYMBYTES];
	unsigned char derived[3 * KYBER_SYMBYTES];
	const unsigned char *pk_own;
	const unsigned char *cpk_peer;
	int rc;

	if (ska == NULL || ska_len_bytes != KYBER_SECRETKEYBYTES ||
	    pkb == NULL || pkb_len_bytes != KYBER_PUBLICKEYBYTES ||
	    m2 == NULL || m2_len_bytes != KYBER_PUBLICKEYBYTES + KYBER_CIPHERTEXTBYTES ||
	    sta == NULL || sta_len_bytes == NULL || *sta_len_bytes != KEX_PASS1_LEN ||
	    sta[0] != KEX_PHASE_PASS1 || m3 == NULL || m3_len_bytes == NULL)
		return abort_session(sta, sta_len_bytes, m3, KEX_MSG3_BYTES, m3_len_bytes, KEX_VERIFY_FAILURE);

	memcpy(seed, sta + 1, KYBER_SYMBYTES);
	pk_own = ska + KYBER_INDCPA_SECRETKEYBYTES;
	cpk_peer = m2;

	build_cca_sk(cca_sk, cpk, ska, seed);
	if (crypto_kem_dec(kprime, m2 + KYBER_PUBLICKEYBYTES, cca_sk) != 0) {
		wipe(seed, sizeof seed);
		wipe(cpk, sizeof cpk);
		wipe(cca_sk, sizeof cca_sk);
		return abort_session(sta, sta_len_bytes, m3, KEX_MSG3_BYTES, m3_len_bytes, KEX_API_CORE_FAILURE);
	}

	rc = get_drng_bytes(coins, sizeof coins);
	if (rc != KEX_API_SUCCESS) {
		wipe(seed, sizeof seed);
		wipe(cpk, sizeof cpk);
		wipe(cca_sk, sizeof cca_sk);
		wipe(kprime, sizeof kprime);
		return abort_session(sta, sta_len_bytes, m3, KEX_MSG3_BYTES, m3_len_bytes, rc);
	}
	if (crypto_kem_enc_derand(m3, kb, cpk_peer, coins) != 0) {
		wipe(seed, sizeof seed);
		wipe(cpk, sizeof cpk);
		wipe(cca_sk, sizeof cca_sk);
		wipe(coins, sizeof coins);
		wipe(kprime, sizeof kprime);
		return abort_session(sta, sta_len_bytes, m3, KEX_MSG3_BYTES, m3_len_bytes, KEX_API_CORE_FAILURE);
	}

	kdf0(derived, kprime, kb, pk_own, pkb);
	xor_bytes(m3 + KYBER_CIPHERTEXTBYTES, derived + KYBER_SYMBYTES, seed, KYBER_SYMBYTES);
	*m3_len_bytes = KEX_MSG3_BYTES;

	wipe(sta, KEX_STATE_BYTES);
	sta[0] = KEX_PHASE_READY_A;
	memcpy(sta + 1, derived, KYBER_SYMBYTES);
	memcpy(sta + 1 + KYBER_SYMBYTES, derived + 2 * KYBER_SYMBYTES, KYBER_SYMBYTES);
	memcpy(sta + 1 + 2 * KYBER_SYMBYTES, cpk_peer, KYBER_PUBLICKEYBYTES);
	*sta_len_bytes = KEX_STATE_BYTES;

	wipe(seed, sizeof seed);
	wipe(cpk, sizeof cpk);
	wipe(cca_sk, sizeof cca_sk);
	wipe(coins, sizeof coins);
	wipe(kprime, sizeof kprime);
	wipe(kb, sizeof kb);
	wipe(derived, sizeof derived);
	return KEX_API_SUCCESS;
}

int kex_generate_pass4_msg_b(
	unsigned char *skb, unsigned long long skb_len_bytes,
	unsigned char *pka, unsigned long long pka_len_bytes,
	unsigned char *m3, unsigned long long m3_len_bytes,
	unsigned char *stb, unsigned long long *stb_len_bytes,
	unsigned char *m4, unsigned long long *m4_len_bytes)
{
	unsigned char seed_b[KYBER_SYMBYTES];
	unsigned char shared_a[KYBER_SYMBYTES];
	unsigned char cpk_a[KYBER_PUBLICKEYBYTES];
	unsigned char cpk_b[KYBER_PUBLICKEYBYTES];
	unsigned char cca_sk[KYBER_SECRETKEYBYTES];
	unsigned char kprime[KYBER_SYMBYTES];
	unsigned char derived[3 * KYBER_SYMBYTES];
	unsigned char seed_a[KYBER_SYMBYTES];
	unsigned char masked[KYBER_SYMBYTES];
	const unsigned char *pk_own;
	int matches;

	if (skb == NULL || skb_len_bytes != KYBER_SECRETKEYBYTES ||
	    pka == NULL || pka_len_bytes != KYBER_PUBLICKEYBYTES ||
	    m3 == NULL || m3_len_bytes != KEX_MSG3_BYTES ||
	    stb == NULL || stb_len_bytes == NULL || *stb_len_bytes != KEX_STATE_BYTES ||
	    stb[0] != KEX_PHASE_PASS2 || m4 == NULL || m4_len_bytes == NULL)
		return abort_session(stb, stb_len_bytes, m4, KYBER_SYMBYTES, m4_len_bytes, KEX_VERIFY_FAILURE);

	memcpy(seed_b, stb + 1, KYBER_SYMBYTES);
	memcpy(shared_a, stb + 1 + KYBER_SYMBYTES, KYBER_SYMBYTES);
	memcpy(cpk_a, stb + 1 + 2 * KYBER_SYMBYTES, KYBER_PUBLICKEYBYTES);
	pk_own = skb + KYBER_INDCPA_SECRETKEYBYTES;

	build_cca_sk(cca_sk, cpk_b, skb, seed_b);
	if (crypto_kem_dec(kprime, m3, cca_sk) != 0) {
		wipe(seed_b, sizeof seed_b);
		wipe(shared_a, sizeof shared_a);
		wipe(cpk_a, sizeof cpk_a);
		wipe(cpk_b, sizeof cpk_b);
		wipe(cca_sk, sizeof cca_sk);
		return abort_session(stb, stb_len_bytes, m4, KYBER_SYMBYTES, m4_len_bytes, KEX_API_CORE_FAILURE);
	}

	kdf0(derived, shared_a, kprime, pka, pk_own);
	xor_bytes(seed_a, m3 + KYBER_CIPHERTEXTBYTES, derived + KYBER_SYMBYTES, KYBER_SYMBYTES);
	matches = longterm_pk_matches(cpk_a, seed_a, pka);
	if (!matches) {
		wipe(seed_b, sizeof seed_b);
		wipe(shared_a, sizeof shared_a);
		wipe(cpk_a, sizeof cpk_a);
		wipe(cpk_b, sizeof cpk_b);
		wipe(cca_sk, sizeof cca_sk);
		wipe(kprime, sizeof kprime);
		wipe(derived, sizeof derived);
		wipe(seed_a, sizeof seed_a);
		return abort_session(stb, stb_len_bytes, m4, KYBER_SYMBYTES, m4_len_bytes, KEX_VERIFY_FAILURE);
	}

	xor_bytes(masked, derived + 2 * KYBER_SYMBYTES, seed_b, KYBER_SYMBYTES);
	memcpy(m4, masked, KYBER_SYMBYTES);
	*m4_len_bytes = KYBER_SYMBYTES;

	wipe(stb, KEX_STATE_BYTES);
	stb[0] = KEX_PHASE_READY_B;
	memcpy(stb + 1, derived, KYBER_SYMBYTES);
	*stb_len_bytes = KEX_READY_B_LEN;

	wipe(seed_b, sizeof seed_b);
	wipe(shared_a, sizeof shared_a);
	wipe(cpk_a, sizeof cpk_a);
	wipe(cpk_b, sizeof cpk_b);
	wipe(cca_sk, sizeof cca_sk);
	wipe(kprime, sizeof kprime);
	wipe(derived, sizeof derived);
	wipe(seed_a, sizeof seed_a);
	wipe(masked, sizeof masked);
	return 1;
}

int kex_derive_ss_a(
	unsigned char *ska, unsigned long long ska_len_bytes,
	unsigned char *pkb, unsigned long long pkb_len_bytes,
	unsigned char *mb, unsigned long long mb_len_bytes,
	unsigned char *sta, unsigned long long sta_len_bytes,
	unsigned char *ssa, unsigned long long *ssa_len_bytes)
{
	unsigned char seed[KYBER_SYMBYTES];
	unsigned char cpk[KYBER_PUBLICKEYBYTES];
	unsigned char session[KYBER_SYMBYTES];
	int matches;

	if (ssa_len_bytes != NULL)
		*ssa_len_bytes = 0;
	if (ssa == NULL || ssa_len_bytes == NULL ||
	    ska == NULL || ska_len_bytes != KYBER_SECRETKEYBYTES ||
	    pkb == NULL || pkb_len_bytes != KYBER_PUBLICKEYBYTES ||
	    mb == NULL || mb_len_bytes != KYBER_SYMBYTES ||
	    sta == NULL || sta_len_bytes != KEX_STATE_BYTES ||
	    sta[0] != KEX_PHASE_READY_A) {
		if (sta != NULL)
			wipe(sta, KEX_STATE_BYTES);
		return KEX_VERIFY_FAILURE;
	}

	memcpy(session, sta + 1, KYBER_SYMBYTES);
	memcpy(cpk, sta + 1 + 2 * KYBER_SYMBYTES, KYBER_PUBLICKEYBYTES);
	xor_bytes(seed, mb, sta + 1 + KYBER_SYMBYTES, KYBER_SYMBYTES);
	matches = longterm_pk_matches(cpk, seed, pkb);
	wipe(sta, KEX_STATE_BYTES);
	wipe(seed, sizeof seed);
	wipe(cpk, sizeof cpk);
	if (!matches) {
		wipe(session, sizeof session);
		return KEX_VERIFY_FAILURE;
	}

	memcpy(ssa, session, KYBER_SYMBYTES);
	*ssa_len_bytes = KYBER_SYMBYTES;
	wipe(session, sizeof session);
	return KEX_API_SUCCESS;
}

int kex_derive_ss_b(
	unsigned char *skb, unsigned long long skb_len_bytes,
	unsigned char *pka, unsigned long long pka_len_bytes,
	unsigned char *ma, unsigned long long ma_len_bytes,
	unsigned char *stb, unsigned long long stb_len_bytes,
	unsigned char *ssb, unsigned long long *ssb_len_bytes)
{
	if (ssb_len_bytes != NULL)
		*ssb_len_bytes = 0;
	/* Pass 4 already processed ma. The API still requires a complete message 3. */
	if (ssb == NULL || ssb_len_bytes == NULL ||
	    skb == NULL || skb_len_bytes != KYBER_SECRETKEYBYTES ||
	    pka == NULL || pka_len_bytes != KYBER_PUBLICKEYBYTES ||
	    ma == NULL || ma_len_bytes != KEX_MSG3_BYTES ||
	    stb == NULL || stb_len_bytes != KEX_READY_B_LEN ||
	    stb[0] != KEX_PHASE_READY_B) {
		if (stb != NULL)
			wipe(stb, KEX_STATE_BYTES);
		return KEX_VERIFY_FAILURE;
	}

	memcpy(ssb, stb + 1, KYBER_SYMBYTES);
	*ssb_len_bytes = KYBER_SYMBYTES;
	wipe(stb, KEX_STATE_BYTES);
	return KEX_API_SUCCESS;
}
