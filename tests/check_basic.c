/*
 *  yazc - ZIP password recovery application
 *  Copyright (C) 2012-2021 Marc Ferland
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

#include <check.h>
#include <stdlib.h>
#include "bruteforce.h"
#include "dictionary.h"
#include "plaintext.h"
#include "zc.h"
#include "zip.h"

static uint32_t header_test_random(uint32_t *state)
{
	*state = *state * 1664525u + 1013904223u;
	return *state;
}

START_TEST(test_crc_table_decomposition)
{
	/* Verify the linear decomposition independently for every byte index. */
	for (size_t i = 0; i < 256; ++i)
		ck_assert_uint_eq(crc_32_tab[i],
			crc_32_tab[i & 7] ^ crc_32_tab[((i >> 3) & 7) << 3] ^
			crc_32_tab[(i >> 6) << 6]);
}
END_TEST

START_TEST(test_header_batch_matches_scalar)
{
	uint32_t state = 1;

	for (size_t trial = 0; trial < 512; ++trial) {
		struct zc_key keys[ZC_HEADER_BATCH_SIZE];
		struct zc_header header;
		size_t count = trial < 256 ? ZC_HEADER_BATCH_SIZE :
			trial % (ZC_HEADER_BATCH_SIZE + 1);
		uint32_t expected = 0;

		for (size_t i = 0; i < ENC_HEADER_LEN; ++i)
			header.buf[i] = header_test_random(&state) >> 24;
		for (size_t lane = 0; lane < ZC_HEADER_BATCH_SIZE; ++lane) {
			keys[lane].key0 = header_test_random(&state);
			keys[lane].key1 = header_test_random(&state);
			keys[lane].key2 = header_test_random(&state);
		}
		header.magic = header_test_random(&state) >> 24;
		/* Include guaranteed matches in every lane, including partial batches. */
		if (count && trial % 2) {
			struct zc_key key = keys[(trial / 2) % count];
			header.magic = decrypt_header(header.buf, &key, 0);
		}
		for (size_t lane = 0; lane < count; ++lane) {
			struct zc_key key = keys[lane];
			if (!decrypt_header(header.buf, &key, header.magic))
				expected |= 1u << lane;
		}
		ck_assert_uint_eq(decrypt_header_batch(keys, &header, count), expected);
		ck_assert_uint_eq(decrypt_header_batch_portable(keys, &header, count),
				  expected);
	}
}
END_TEST

START_TEST(test_header_batch_all_lanes_match)
{
	struct zc_key keys[ZC_HEADER_BATCH_SIZE];
	struct zc_header header = { 0 };
	struct zc_key key;

	for (size_t lane = 0; lane < ZC_HEADER_BATCH_SIZE; ++lane)
		set_default_encryption_keys(&keys[lane]);
	key = keys[0];
	header.magic = decrypt_header(header.buf, &key, 0);
	ck_assert_uint_eq(decrypt_header_batch(keys, &header, ZC_HEADER_BATCH_SIZE),
			  UINT32_MAX >> (32 - ZC_HEADER_BATCH_SIZE));
	header.magic ^= 1;
	ck_assert_uint_eq(decrypt_header_batch(keys, &header, ZC_HEADER_BATCH_SIZE), 0);
}
END_TEST

START_TEST(test_saturating_add)
{
	ck_assert(saturating_add(2, 3) == 5);
	ck_assert(saturating_add(UINT64_MAX - 1, 1) == UINT64_MAX);
	ck_assert(saturating_add(UINT64_MAX - 1, 2) == UINT64_MAX);
}
END_TEST

START_TEST(test_saturating_multiply)
{
	ck_assert(saturating_multiply(0, UINT64_MAX) == 0);
	ck_assert(saturating_multiply(6, 7) == 42);
	ck_assert(saturating_multiply(UINT64_MAX, 1) == UINT64_MAX);
	ck_assert(saturating_multiply(UINT64_MAX, 2) == UINT64_MAX);
}
END_TEST

START_TEST(test_zc_zip_lifecycle)
{
	struct zc_zip *zip;

	ck_assert_int_eq(zc_zip_new_from_filename(DATADIR "test.zip", &zip), 0);
	ck_assert_ptr_nonnull(zip);
	ck_assert_int_eq(zc_zip_open(zip), 0);
	zc_zip_destroy(zip);
	zc_zip_destroy(NULL);
}
END_TEST

START_TEST(test_zc_dictionary_lifecycle)
{
	struct zc_dictionary *ctx;

	ck_assert_int_eq(zc_dictionary_new(&ctx), 0);
	ck_assert_ptr_nonnull(ctx);
	ck_assert_int_eq(zc_dictionary_init(ctx, DATADIR "noradi.zip"), 0);
	zc_dictionary_destroy(ctx);
	zc_dictionary_destroy(NULL);
}
END_TEST

START_TEST(test_zc_bruteforce_lifecycle)
{
	struct zc_bruteforce *ctx;

	ck_assert_int_eq(zc_bruteforce_new(&ctx), 0);
	ck_assert_ptr_nonnull(ctx);
	zc_bruteforce_destroy(ctx);
	zc_bruteforce_destroy(NULL);
}
END_TEST

START_TEST(test_zc_plaintext_lifecycle)
{
	struct zc_plaintext *ctx;

	ck_assert_int_eq(zc_plaintext_new(&ctx, -1), 0);
	ck_assert_ptr_nonnull(ctx);
	zc_plaintext_destroy(ctx);
	zc_plaintext_destroy(NULL);
}
END_TEST

Suite *basic_suite(void)
{
	Suite *s;
	TCase *tc_core;

	s = suite_create("Basic");

	tc_core = tcase_create("Core");

	tcase_add_test(tc_core, test_saturating_add);
	tcase_add_test(tc_core, test_header_batch_matches_scalar);
	tcase_add_test(tc_core, test_crc_table_decomposition);
	tcase_add_test(tc_core, test_header_batch_all_lanes_match);
	tcase_add_test(tc_core, test_saturating_multiply);
	tcase_add_test(tc_core, test_zc_zip_lifecycle);
	tcase_add_test(tc_core, test_zc_dictionary_lifecycle);
	tcase_add_test(tc_core, test_zc_bruteforce_lifecycle);
	tcase_add_test(tc_core, test_zc_plaintext_lifecycle);
	suite_add_tcase(s, tc_core);

	return s;
}

int main(void)
{
	int number_failed;
	Suite *s;
	SRunner *sr;

	s = basic_suite();
	sr = srunner_create(s);

	srunner_run_all(sr, CK_NORMAL);
	number_failed = srunner_ntests_failed(sr);
	srunner_free(sr);

	return (number_failed == 0) ? EXIT_SUCCESS : EXIT_FAILURE;
}
