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
uint32_t decrypt_header_batch(const struct zc_key *keys,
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
