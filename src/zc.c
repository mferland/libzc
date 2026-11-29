/*
 *  yazc - ZIP password recovery application
 *  Copyright (C) 2012-2020 Marc Ferland
 *
 *  This program is free software: you can redistribute it and/or modify
 *  it under the terms of the GNU General Public License as published by
 *  the Free Software Foundation, either version 3 of the License, or
 *  (at your option) any later version.
 *
 *  This program is distributed in the hope that it will be useful,
 *  but WITHOUT ANY WARRANTY; without even the implied warranty of
 *  MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 *  GNU General Public License for more details.
 *
 *  You should have received a copy of the GNU General Public License
 *  along with this program.  If not, see <http://www.gnu.org/licenses/>.
 */

#include <stddef.h>
#include "decrypt_byte.h"
#include "zc.h"

#if (defined(__GNUC__) || defined(__clang__)) && \
	(defined(__i386__) || defined(__x86_64__))
#include <immintrin.h>
#define ZC_HAVE_RUNTIME_AVX2 1
#define ZC_TARGET_AVX2 __attribute__((target("avx2")))
#endif

uint64_t saturating_add(uint64_t first, uint64_t second)
{
	if (UINT64_MAX - first < second)
		return UINT64_MAX;
	return first + second;
}

uint64_t saturating_multiply(uint64_t first, uint64_t second)
{
	if (first && second > UINT64_MAX / first)
		return UINT64_MAX;
	return first * second;
}

void decrypt(const unsigned char *in, unsigned char *out, size_t len,
	     const struct zc_key *key)
{
	struct zc_key k = *key;

	for (size_t i = 0; i < len - 1; ++i) {
		out[i] = in[i] ^ decrypt_byte_lookup(k.key2);
		update_keys(out[i], &k, &k);
	}

	out[len - 1] = in[len - 1] ^ decrypt_byte_lookup(k.key2);
}

uint8_t decrypt_header(const uint8_t *buf, struct zc_key *k, uint8_t magic)
{
	for (size_t i = 0; i < ENC_HEADER_LEN - 1; ++i) {
		uint8_t c = buf[i] ^ decrypt_byte_lookup(k->key2);
		update_keys(c, k, k);
	}

	/* Returns the last byte of the decrypted header */
	return buf[ENC_HEADER_LEN - 1] ^ decrypt_byte_lookup(k->key2) ^ magic;
}

/* Interleave independent key chains; the compiler can vectorize across lanes. */
uint32_t decrypt_header_batch_portable(const struct zc_key *keys,
			      const struct zc_header *header, size_t count)
{
	uint32_t k0[ZC_HEADER_BATCH_SIZE] = { 0 };
	uint32_t k1[ZC_HEADER_BATCH_SIZE] = { 0 };
	uint32_t k2[ZC_HEADER_BATCH_SIZE] = { 0 };
	uint32_t survivors = 0;

	for (size_t lane = 0; lane < count; ++lane) {
		k0[lane] = keys[lane].key0;
		k1[lane] = keys[lane].key1;
		k2[lane] = keys[lane].key2;
	}
	for (size_t i = 0; i < ENC_HEADER_LEN - 1; ++i) {
		for (size_t lane = 0; lane < ZC_HEADER_BATCH_SIZE; ++lane) {
			uint8_t c = header->buf[i] ^ decrypt_byte(k2[lane]);

			k0[lane] = crc32(k0[lane], c);
			k1[lane] = (k1[lane] + (k0[lane] & 0xff)) * MULT + 1;
			k2[lane] = crc32(k2[lane], k1[lane] >> 24);
		}
	}
	for (size_t lane = 0; lane < count; ++lane) {
		if ((header->buf[ENC_HEADER_LEN - 1] ^ decrypt_byte(k2[lane])) ==
		    header->magic)
			survivors |= 1u << lane;
	}
	return survivors;
}

#ifdef ZC_HAVE_RUNTIME_AVX2
_Static_assert(ZC_HEADER_BATCH_SIZE == 16, "AVX2 filter requires 16 candidates");

static ZC_TARGET_AVX2 __m256i decrypt_byte_avx2(__m256i key)
{
	/*
	 * Apply decrypt_byte() to eight key2 values independently:
	 *     t = key2 | 2; keystream_byte = ((t * (t ^ 1)) >> 8) & 255.
	 * mullo keeps the low 32 product bits, matching unsigned scalar arithmetic.
	 */
	__m256i t = _mm256_or_si256(key, _mm256_set1_epi32(2));
	__m256i product = _mm256_mullo_epi32(t,
		_mm256_xor_si256(t, _mm256_set1_epi32(1)));

	return _mm256_and_si256(_mm256_srli_epi32(product, 8),
			       _mm256_set1_epi32(0xff));
}

static ZC_TARGET_AVX2 __m256i crc32_avx2(__m256i key, __m256i byte)
{
	/*
	 * Each 32-bit lane holds one raw IEEE CRC state and one input byte.
	 * Match crc32(): next = (key >> 8) ^ T[(key ^ byte) & 255], without
	 * adding checksum initialization or final inversion to the ZIP key state.
	 */
	__m256i index = _mm256_and_si256(_mm256_xor_si256(key, byte),
					_mm256_set1_epi32(0xff));
	/*
	 * T is linear over XOR. Split its 8-bit index into 3 + 3 + 2 bits:
	 *     T[i] = T[i & 7] ^ T[((i >> 3) & 7) << 3] ^ T[(i >> 6) << 6].
	 * These contributions fit in three eight-entry YMM tables. VPERMD can
	 * look them up in registers, avoiding a gather from the 256-entry table.
	 * The constants below come from T so the polynomial stays the same.
	 */
	const __m256i low = _mm256_setr_epi32(
		crc_32_tab[0], crc_32_tab[1], crc_32_tab[2], crc_32_tab[3],
		crc_32_tab[4], crc_32_tab[5], crc_32_tab[6], crc_32_tab[7]);
	const __m256i middle = _mm256_setr_epi32(
		crc_32_tab[0], crc_32_tab[8], crc_32_tab[16], crc_32_tab[24],
		crc_32_tab[32], crc_32_tab[40], crc_32_tab[48], crc_32_tab[56]);
	/* The high two bits need only four entries; repeat them to fill a YMM. */
	const __m256i high = _mm256_setr_epi32(
		crc_32_tab[0], crc_32_tab[64], crc_32_tab[128], crc_32_tab[192],
		crc_32_tab[0], crc_32_tab[64], crc_32_tab[128], crc_32_tab[192]);
	/* VPERMD uses only the low three index bits, so no extra & 7 is needed. */
	__m256i a = _mm256_permutevar8x32_epi32(low, index);
	__m256i b = _mm256_permutevar8x32_epi32(middle,
		_mm256_srli_epi32(index, 3));
	__m256i c = _mm256_permutevar8x32_epi32(high,
		_mm256_srli_epi32(index, 6));
	__m256i table = _mm256_xor_si256(_mm256_xor_si256(a, b), c);

	return _mm256_xor_si256(table, _mm256_srli_epi32(key, 8));
}

/*
 * Filter the first ZIP header for a full batch of sixteen candidates.
 * a0/a1/a2 hold keys 0/1/2 for candidates 0..7; b0/b1/b2 hold candidates
 * 8..15. Corresponding lanes stay together throughout all key updates.
 * Interleaving the two groups exposes independent work between key chains.
 */
static ZC_TARGET_AVX2 uint32_t
decrypt_header_batch_avx2(const struct zc_key *keys,
			   const struct zc_header *header)
{
	uint32_t k0[ZC_HEADER_BATCH_SIZE];
	uint32_t k1[ZC_HEADER_BATCH_SIZE];
	uint32_t k2[ZC_HEADER_BATCH_SIZE];
	const __m256i mask = _mm256_set1_epi32(0xff);
	const __m256i mult = _mm256_set1_epi32(MULT);
	const __m256i one = _mm256_set1_epi32(1);

	/* Convert candidate key structs into separate arrays for vector loads. */
	for (size_t lane = 0; lane < ZC_HEADER_BATCH_SIZE; ++lane) {
		k0[lane] = keys[lane].key0;
		k1[lane] = keys[lane].key1;
		k2[lane] = keys[lane].key2;
	}
	__m256i a0 = _mm256_loadu_si256((const __m256i *)k0);
	__m256i a1 = _mm256_loadu_si256((const __m256i *)k1);
	__m256i a2 = _mm256_loadu_si256((const __m256i *)k2);
	__m256i b0 = _mm256_loadu_si256((const __m256i *)(k0 + 8));
	__m256i b1 = _mm256_loadu_si256((const __m256i *)(k1 + 8));
	__m256i b2 = _mm256_loadu_si256((const __m256i *)(k2 + 8));

	/* Advance the keys through header bytes 0..10; byte 11 is the check byte. */
	for (size_t i = 0; i < ENC_HEADER_LEN - 1; ++i) {
		__m256i byte = _mm256_set1_epi32(header->buf[i]);
		__m256i ca = _mm256_xor_si256(byte, decrypt_byte_avx2(a2));
		__m256i cb = _mm256_xor_si256(byte, decrypt_byte_avx2(b2));

		/* Decrypt this header byte, then apply update_keys() in dependency order:
		 * key0 = CRC(key0, plaintext byte)
		 * key1 = (key1 + low_byte(new key0)) * MULT + 1
		 * key2 = CRC(key2, high_byte(new key1)).
		 */
		a0 = crc32_avx2(a0, ca);
		b0 = crc32_avx2(b0, cb);
		a1 = _mm256_add_epi32(_mm256_mullo_epi32(
			_mm256_add_epi32(a1, _mm256_and_si256(a0, mask)), mult), one);
		b1 = _mm256_add_epi32(_mm256_mullo_epi32(
			_mm256_add_epi32(b1, _mm256_and_si256(b0, mask)), mult), one);
		a2 = crc32_avx2(a2, _mm256_srli_epi32(a1, 24));
		b2 = crc32_avx2(b2, _mm256_srli_epi32(b1, 24));
	}
	/* cipher ^ keystream == magic iff keystream == cipher ^ magic.
	 * No further key update is needed after this final comparison.
	 */
	__m256i expected = _mm256_set1_epi32(
		header->buf[ENC_HEADER_LEN - 1] ^ header->magic);
	__m256i match_a = _mm256_cmpeq_epi32(decrypt_byte_avx2(a2), expected);
	__m256i match_b = _mm256_cmpeq_epi32(decrypt_byte_avx2(b2), expected);

	/* Equality produces all-one or all-zero lanes. Extract each lane's sign
	 * bit without a floating-point conversion, then join candidates 0..15.
	 * These bits identify header survivors; callers still validate payloads.
	 */
	return (uint32_t)_mm256_movemask_ps(_mm256_castsi256_ps(match_a)) |
	       (uint32_t)_mm256_movemask_ps(_mm256_castsi256_ps(match_b)) << 8;
}
#endif

uint32_t decrypt_header_batch(const struct zc_key *keys,
			      const struct zc_header *header, size_t count)
{
#ifdef ZC_HAVE_RUNTIME_AVX2
	/* The vector routine reads all sixteen keys. Keep short batches on the
	 * portable path and check CPU support before entering AVX2-targeted code.
	 */
	if (count == ZC_HEADER_BATCH_SIZE && __builtin_cpu_supports("avx2"))
		return decrypt_header_batch_avx2(keys, header);
#endif
	return decrypt_header_batch_portable(keys, header, count);
}

static inline void reset_encryption_keys(const struct zc_key *base,
					 struct zc_key *k)
{
	*k = *base;
}

bool decrypt_headers(const struct zc_key *k, const struct zc_header *h,
		     size_t len)
{
	struct zc_key tmp;

	for (size_t i = 0; i < len; ++i) {
		reset_encryption_keys(k, &tmp);
		if (decrypt_header(h[i].buf, &tmp, h[i].magic))
			return false;
	}

	return true;
}

#ifdef WIN32

size_t threads_to_create(long forced)
{
	if (forced > 0)
		return forced;
	return 1; /* best effort on windows */
}

#else

#include <unistd.h>

size_t threads_to_create(long forced)
{
	if (forced > 0)
		return forced;
	long n = sysconf(_SC_NPROCESSORS_ONLN);
	if (n < 1)
		return 1;
	return n;
}

#endif
