/*
 * Copyright (C) 2026 Marc Ferland
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

#include <check.h>
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "markov.h"

static int train_bytes(struct zc_markov_model *model, const void *data,
		       size_t length, size_t threshold)
{
	char path[] = "/tmp/yazc-markov-test.XXXXXX";
	int fd = mkstemp(path);
	int result;

	ck_assert_int_ge(fd, 0);
	ck_assert_int_eq(write(fd, data, length), (ssize_t)length);
	ck_assert_int_eq(close(fd), 0);
	result = zc_markov_train(model, path, threshold);
	ck_assert_int_eq(unlink(path), 0);
	return result;
}

START_TEST(test_rankings_and_sparse_backoff)
{
	static const char corpus[] = "ab\nac\ndb\ndc\nab\n";
	struct zc_markov_model model;

	ck_assert_int_eq(train_bytes(&model, corpus, sizeof(corpus) - 1, 4), 0);
	ck_assert_uint_eq(model.training_words, 5);
	ck_assert_uint_eq(model.training_bytes, 10);
	ck_assert_uint_eq(model.alphabet_size, 4);
	ck_assert_uint_eq(model.start_count, 4);
	ck_assert_mem_eq(model.starts, "adbc", 4);
	ck_assert_uint_eq(model.next_count['a'], 4);
	ck_assert_mem_eq(model.next['a'], "bcad", 4);
	ck_assert_uint_eq(model.next_count['b'], 4);
	ck_assert_mem_eq(model.next['b'], "abcd", 4);
}
END_TEST

START_TEST(test_threshold_is_capped_by_alphabet)
{
	static const char corpus[] = "ab\nab\n";
	struct zc_markov_model model;

	ck_assert_int_eq(train_bytes(&model, corpus, sizeof(corpus) - 1, 255),
			 0);
	ck_assert_uint_eq(model.alphabet_size, 2);
	ck_assert_uint_eq(model.threshold, 2);
	ck_assert_uint_eq(model.start_count, 2);
}
END_TEST

START_TEST(test_length_order_uses_frequency_then_length)
{
	static const char corpus[] = "a\nbb\nccc\nccc\nbb\n";
	struct zc_markov_model model;
	uint8_t lengths[3];

	ck_assert_int_eq(train_bytes(&model, corpus, sizeof(corpus) - 1, 3), 0);
	ck_assert_uint_eq(zc_markov_length_order(&model, 1, 3, lengths, 3), 3);
	ck_assert_uint_eq(lengths[0], 2);
	ck_assert_uint_eq(lengths[1], 3);
	ck_assert_uint_eq(lengths[2], 1);
}
END_TEST

START_TEST(test_crlf_and_empty_lines)
{
	static const char corpus[] = "\r\nab\r\n\ncd\n";
	struct zc_markov_model model;

	ck_assert_int_eq(train_bytes(&model, corpus, sizeof(corpus) - 1, 4), 0);
	ck_assert_uint_eq(model.training_words, 2);
	ck_assert_uint_eq(model.training_bytes, 4);
	ck_assert_uint_eq(model.length_frequency[2], 2);
}
END_TEST

START_TEST(test_empty_corpus_is_rejected)
{
	struct zc_markov_model model;

	ck_assert_int_eq(train_bytes(&model, "", 0, 4), -1);
}
END_TEST

START_TEST(test_nul_byte_is_rejected)
{
	static const unsigned char corpus[] = { 'a', 0, 'b', '\n' };
	struct zc_markov_model model;

	ck_assert_int_eq(train_bytes(&model, corpus, sizeof(corpus), 4), -1);
}
END_TEST

static Suite *markov_suite(void)
{
	Suite *suite = suite_create("markov");
	TCase *core = tcase_create("Core");

	tcase_add_test(core, test_rankings_and_sparse_backoff);
	tcase_add_test(core, test_threshold_is_capped_by_alphabet);
	tcase_add_test(core, test_length_order_uses_frequency_then_length);
	tcase_add_test(core, test_crlf_and_empty_lines);
	tcase_add_test(core, test_empty_corpus_is_rejected);
	tcase_add_test(core, test_nul_byte_is_rejected);
	suite_add_tcase(suite, core);
	return suite;
}

int main(void)
{
	Suite *suite = markov_suite();
	SRunner *runner = srunner_create(suite);
	int failed;

	srunner_run_all(runner, CK_NORMAL);
	failed = srunner_ntests_failed(runner);
	srunner_free(runner);
	return failed ? EXIT_FAILURE : EXIT_SUCCESS;
}
