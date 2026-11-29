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
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include "dictionary.h"

#define LEN 20
struct zc_dictionary *ctx;
char pw[LEN];

static struct zc_dictionary_markov_config markov_config(long threads)
{
	return (struct zc_dictionary_markov_config){
		.min_length = 6,
		.max_length = 6,
		.threshold = 5,
		.threads = threads,
	};
}

static int train_text(const struct zc_dictionary_markov_config *config,
		      const char *text)
{
	char path[] = "/tmp/yazc-dictionary-training.XXXXXX";
	int fd = mkstemp(path);
	int result;

	ck_assert_int_ge(fd, 0);
	ck_assert_int_eq(write(fd, text, strlen(text)), (ssize_t)strlen(text));
	ck_assert_int_eq(close(fd), 0);
	result = zc_dictionary_markov_train(ctx, path, config);
	ck_assert_int_eq(unlink(path), 0);
	return result;
}

static void setup()
{
	ck_assert_int_eq(zc_dictionary_new(&ctx), 0);
	ck_assert_ptr_nonnull(ctx);
}

static void teardown()
{
	zc_dictionary_destroy(ctx);
}

START_TEST(test_init_file_not_found)
{
	ck_assert_int_eq(zc_dictionary_init(ctx, "doesnotexits.zip"), -1);
}
END_TEST

START_TEST(test_init_file_found)
{
	ck_assert_int_eq(zc_dictionary_init(ctx, DATADIR "noradi.zip"), 0);
}
END_TEST

START_TEST(test_start_requires_initialization)
{
	ck_assert_int_eq(zc_dictionary_start(ctx, DATADIR "dict.txt", pw, LEN),
			 -1);
}
END_TEST

START_TEST(test_start_rejects_small_buffer)
{
	ck_assert_int_eq(zc_dictionary_init(ctx, DATADIR "noradi.zip"), 0);
	ck_assert_int_eq(zc_dictionary_start(ctx, DATADIR "dict.txt", pw, 0),
			 -1);
	ck_assert_int_eq(zc_dictionary_start(ctx, DATADIR "dict.txt", pw, 1),
			 -1);
	ck_assert_int_eq(zc_dictionary_start(ctx, DATADIR "dict.txt", pw, 2),
			 -1);
}
END_TEST

START_TEST(test_dictionary_not_found)
{
	ck_assert_int_eq(zc_dictionary_init(ctx, DATADIR "noradi.zip"), 0);
	ck_assert_int_eq(zc_dictionary_start(ctx, "doesnotexits", pw, LEN), -1);
}
END_TEST

START_TEST(test_dictionary_success)
{
	ck_assert_int_eq(zc_dictionary_init(ctx, DATADIR "noradi.zip"), 0);
	ck_assert_int_eq(zc_dictionary_start(ctx, DATADIR "dict.txt", pw, LEN),
			 0);
	ck_assert_str_eq(pw, "noradi");
}
END_TEST

START_TEST(test_dictionary_password_not_found)
{
	ck_assert_int_eq(zc_dictionary_init(ctx, DATADIR "noradi.zip"), 0);
	ck_assert_int_eq(zc_dictionary_start(ctx, DATADIR "pw.txt", pw, LEN),
			 1);
}
END_TEST

START_TEST(test_markov_requires_training)
{
	ck_assert_int_eq(zc_dictionary_init(ctx, DATADIR "noradi.zip"), 0);
	ck_assert_int_eq(zc_dictionary_markov_start(ctx, pw, LEN), -1);
}
END_TEST

START_TEST(test_markov_training_statistics)
{
	struct zc_dictionary_markov_config config = markov_config(1);
	size_t lengths[1];

	ck_assert_int_eq(zc_dictionary_init(ctx, DATADIR "noradi.zip"), 0);
	ck_assert_int_eq(zc_dictionary_markov_train(ctx, DATADIR "markov.txt",
						    &config),
			 0);
	ck_assert_uint_eq(zc_dictionary_training_words(ctx), 5);
	ck_assert_uint_eq(zc_dictionary_training_bytes(ctx), 23);
	ck_assert_uint_eq(zc_dictionary_markov_alphabet_size(ctx), 10);
	ck_assert_uint_eq(zc_dictionary_markov_threshold(ctx), 5);
	ck_assert_uint_eq(zc_dictionary_markov_length_order(ctx, lengths, 1),
			  1);
	ck_assert_uint_eq(lengths[0], 6);
}
END_TEST

START_TEST(test_markov_success_single_thread)
{
	struct zc_dictionary_markov_config config = markov_config(1);

	ck_assert_int_eq(zc_dictionary_init(ctx, DATADIR "noradi.zip"), 0);
	ck_assert_int_eq(zc_dictionary_markov_train(ctx, DATADIR "markov.txt",
						    &config),
			 0);
	ck_assert_int_eq(zc_dictionary_markov_start(ctx, pw, LEN), 0);
	ck_assert_str_eq(pw, "noradi");
	ck_assert_uint_eq(zc_dictionary_markov_threads(ctx), 1);
	ck_assert_uint_eq(zc_dictionary_passwords_tested(ctx), 9377);
}
END_TEST

START_TEST(test_markov_accepts_exact_output_buffer)
{
	struct zc_dictionary_markov_config config = markov_config(1);
	char password[7];

	ck_assert_int_eq(zc_dictionary_init(ctx, DATADIR "noradi.zip"), 0);
	ck_assert_int_eq(zc_dictionary_markov_train(ctx, DATADIR "markov.txt",
						    &config),
			 0);
	ck_assert_int_eq(zc_dictionary_markov_start(ctx, password, 6), -1);
	ck_assert_int_eq(
		zc_dictionary_markov_start(ctx, password, sizeof(password)), 0);
	ck_assert_str_eq(password, "noradi");
}
END_TEST

START_TEST(test_markov_success_multiple_threads)
{
	struct zc_dictionary_markov_config config = markov_config(4);

	ck_assert_int_eq(zc_dictionary_init(ctx, DATADIR "noradi.zip"), 0);
	ck_assert_int_eq(zc_dictionary_markov_train(ctx, DATADIR "markov.txt",
						    &config),
			 0);
	ck_assert_int_eq(zc_dictionary_markov_start(ctx, pw, LEN), 0);
	ck_assert_str_eq(pw, "noradi");
	ck_assert_uint_eq(zc_dictionary_markov_threads(ctx), 4);
}
END_TEST

START_TEST(test_markov_repeated_cancellation_and_exhaustion)
{
	struct zc_dictionary_markov_config config = markov_config(4);

	ck_assert_int_eq(zc_dictionary_init(ctx, DATADIR "noradi.zip"), 0);
	for (size_t i = 0; i < 12; ++i) {
		/* Alternate successful cancellation with exhausting a fixed budget. */
		config.max_candidates_set = i % 2;
		config.max_candidates = 9000;
		ck_assert_int_eq(zc_dictionary_markov_train(ctx,
			DATADIR "markov.txt", &config), 0);
		pw[0] = '\0';
		ck_assert_int_eq(zc_dictionary_markov_start(ctx, pw, LEN),
				 config.max_candidates_set ? 1 : 0);
		if (config.max_candidates_set)
			ck_assert_uint_eq(zc_dictionary_passwords_tested(ctx), 9000);
		else
			ck_assert_str_eq(pw, "noradi");
	}
}
END_TEST

START_TEST(test_markov_candidate_limit)
{
	struct zc_dictionary_markov_config config = markov_config(4);

	config.max_candidates_set = true;
	config.max_candidates = 9000;
	ck_assert_int_eq(zc_dictionary_init(ctx, DATADIR "noradi.zip"), 0);
	ck_assert_int_eq(zc_dictionary_markov_train(ctx, DATADIR "markov.txt",
						    &config),
			 0);
	ck_assert_int_eq(zc_dictionary_markov_start(ctx, pw, LEN), 1);
	ck_assert_uint_eq(zc_dictionary_passwords_tested(ctx), 9000);
}
END_TEST

START_TEST(test_markov_partial_batch_limits)
{
	struct zc_dictionary_markov_config config = markov_config(1);
	const uint64_t limits[] = { 1, 7, 8, 9, 15, 16, 17, 31, 32, 33, 9376, 9377, 9378 };

	config.max_candidates_set = true;
	ck_assert_int_eq(zc_dictionary_init(ctx, DATADIR "noradi.zip"), 0);
	for (size_t i = 0; i < sizeof(limits) / sizeof(limits[0]); ++i) {
		bool found = limits[i] >= 9377;
		config.max_candidates = limits[i];
		ck_assert_int_eq(zc_dictionary_markov_train(ctx,
			DATADIR "markov.txt", &config), 0);
		ck_assert_int_eq(zc_dictionary_markov_start(ctx, pw, LEN), found ? 0 : 1);
		ck_assert_uint_eq(zc_dictionary_passwords_tested(ctx),
				  found ? 9377 : limits[i]);
		if (found)
			ck_assert_str_eq(pw, "noradi");
	}
}
END_TEST

START_TEST(test_markov_does_not_create_idle_workers)
{
	struct zc_dictionary_markov_config config = markov_config(4);

	config.threshold = 1;
	ck_assert_int_eq(zc_dictionary_init(ctx, DATADIR "noradi.zip"), 0);
	ck_assert_int_eq(zc_dictionary_markov_train(ctx, DATADIR "markov.txt",
						    &config),
			 0);
	ck_assert_int_eq(zc_dictionary_markov_start(ctx, pw, LEN), 1);
	ck_assert_uint_eq(zc_dictionary_markov_threads(ctx), 1);
	ck_assert_uint_eq(zc_dictionary_passwords_tested(ctx), 1);
}
END_TEST

START_TEST(test_markov_exhausts_multiple_lengths)
{
	struct zc_dictionary_markov_config config = markov_config(4);

	config.threshold = 1;
	config.min_length = 5;
	config.max_length = 7;
	ck_assert_int_eq(zc_dictionary_init(ctx, DATADIR "noradi.zip"), 0);
	ck_assert_int_eq(zc_dictionary_markov_train(ctx, DATADIR "markov.txt",
						    &config), 0);
	ck_assert_int_eq(zc_dictionary_markov_start(ctx, pw, LEN), 1);
	ck_assert_uint_eq(zc_dictionary_passwords_tested(ctx), 3);
}
END_TEST

START_TEST(test_markov_one_character_password)
{
	struct zc_dictionary_markov_config config = markov_config(1);

	config.min_length = 1;
	config.max_length = 1;
	config.threshold = _i == 1 ? 1 : 33;
	ck_assert_int_eq(zc_dictionary_init(ctx,
		DATADIR "bruteforce_one_char.zip"), 0);
	/* Exercise both a complete task and the final loop with an empty prefix. */
	ck_assert_int_eq(train_text(&config, _i == 1 ? "a\n" :
		"abcdefghijklmnopqrstuvwxyzABCDEFGHIJ\n"), 0);
	ck_assert_int_eq(zc_dictionary_markov_start(ctx, pw, LEN), 0);
	ck_assert_str_eq(pw, "a");
	ck_assert_uint_eq(zc_dictionary_passwords_tested(ctx), 1);
}
END_TEST

START_TEST(test_markov_batch_spans_prefixes)
{
	struct zc_dictionary_markov_config config = markov_config(1);

	config.threshold = 2;
	ck_assert_int_eq(zc_dictionary_init(ctx, DATADIR "noradi.zip"), 0);
	/* The winning candidate belongs to the second prefix in a partial batch. */
	ck_assert_int_eq(train_text(&config, "noraxi\nnoraxi\nnoradi\n"), 0);
	ck_assert_int_eq(zc_dictionary_markov_start(ctx, pw, LEN), 0);
	ck_assert_str_eq(pw, "noradi");
	ck_assert_uint_eq(zc_dictionary_passwords_tested(ctx), 3);
}
END_TEST

START_TEST(test_markov_maximum_length_password)
{
	struct zc_dictionary_markov_config config = markov_config(1);

	config.min_length = 16;
	config.max_length = 16;
	/* Threshold one creates a complete task; two exercises the final loop. */
	config.threshold = _i;
	ck_assert_int_eq(zc_dictionary_init(ctx,
		DATADIR "bruteforce_max_length.zip"), 0);
	ck_assert_int_eq(train_text(&config, "abcdefghijklmnop\n"), 0);
	ck_assert_int_eq(zc_dictionary_markov_start(ctx, pw, LEN), 0);
	ck_assert_str_eq(pw, "abcdefghijklmnop");
	ck_assert_uint_eq(zc_dictionary_passwords_tested(ctx), 1);
}
END_TEST

Suite *dictionary_suite(void)
{
	Suite *s;
	TCase *tc_core;

	s = suite_create("dictionary");

	tc_core = tcase_create("Core");

	tcase_add_checked_fixture(tc_core, setup, teardown);
	tcase_add_test(tc_core, test_init_file_not_found);
	tcase_add_test(tc_core, test_init_file_found);
	tcase_add_test(tc_core, test_start_requires_initialization);
	tcase_add_test(tc_core, test_start_rejects_small_buffer);
	tcase_add_test(tc_core, test_dictionary_not_found);
	tcase_add_test(tc_core, test_dictionary_success);
	tcase_add_test(tc_core, test_dictionary_password_not_found);
	tcase_add_test(tc_core, test_markov_requires_training);
	tcase_add_test(tc_core, test_markov_training_statistics);
	tcase_add_test(tc_core, test_markov_success_single_thread);
	tcase_add_test(tc_core, test_markov_accepts_exact_output_buffer);
	tcase_add_test(tc_core, test_markov_success_multiple_threads);
	tcase_add_test(tc_core, test_markov_candidate_limit);
	tcase_add_test(tc_core, test_markov_partial_batch_limits);
	tcase_add_test(tc_core, test_markov_repeated_cancellation_and_exhaustion);
	tcase_add_test(tc_core, test_markov_does_not_create_idle_workers);
	tcase_add_test(tc_core, test_markov_exhausts_multiple_lengths);
	tcase_add_loop_test(tc_core, test_markov_one_character_password, 1, 3);
	tcase_add_test(tc_core, test_markov_batch_spans_prefixes);
	tcase_add_loop_test(tc_core, test_markov_maximum_length_password, 1, 3);
	suite_add_tcase(s, tc_core);

	return s;
}

int main(void)
{
	int number_failed;
	Suite *s;
	SRunner *sr;

	s = dictionary_suite();
	sr = srunner_create(s);

	srunner_run_all(sr, CK_NORMAL);
	number_failed = srunner_ntests_failed(sr);
	srunner_free(sr);

	return (number_failed == 0) ? EXIT_SUCCESS : EXIT_FAILURE;
}
