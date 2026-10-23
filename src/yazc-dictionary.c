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

#include <errno.h>
#include <getopt.h>
#include <inttypes.h>
#include <libgen.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/time.h>

#include "bruteforce.h"
#include "dictionary.h"
#include "log.h"
#include "markov.h"
#include "yazc.h"
#include "zc.h"

#define LINE_BUF_LEN 256

enum {
	OPT_MARKOV = 256,
	OPT_MARKOV_THRESHOLD,
	OPT_MIN_LENGTH,
	OPT_MAX_CANDIDATES,
};

struct dictionary_opts {
	const char *dictionary_filename;
	const char *zip_filename;
	struct zc_dictionary_markov_config markov;
	bool use_markov;
	bool markov_option_seen;
	bool stats;
};

static const char short_opts[] = "d:l:t:hS";
static const struct option long_opts[] = {
	{ "dictionary", required_argument, 0, 'd' },
	{ "markov", no_argument, 0, OPT_MARKOV },
	{ "markov-threshold", required_argument, 0, OPT_MARKOV_THRESHOLD },
	{ "min-length", required_argument, 0, OPT_MIN_LENGTH },
	{ "length", required_argument, 0, 'l' },
	{ "max-candidates", required_argument, 0, OPT_MAX_CANDIDATES },
	{ "threads", required_argument, 0, 't' },
	{ "stats", no_argument, 0, 'S' },
	{ "help", no_argument, 0, 'h' },
	{ NULL, 0, 0, 0 }
};

static void print_help(const char *cmdname)
{
	fprintf(stderr,
		"Usage:\n"
		"\t%s [options] filename\n"
		"Options:\n"
		"\t-d, --dictionary=FILE      read passwords or training data from FILE\n"
		"\t    --markov               generate passwords from a trained Markov model\n"
		"\t    --markov-threshold=N   keep the top N transitions (default: %d)\n"
		"\t    --min-length=N         minimum generated length (default: %d)\n"
		"\t-l, --length=N             maximum generated length (default: %d)\n"
		"\t    --max-candidates=N     stop after testing N generated passwords\n"
		"\t-t, --threads=N|auto       number of Markov workers (default: auto)\n"
		"\t-S, --stats                print statistics\n"
		"\t-h, --help                 show this help\n",
		cmdname, ZC_DICTIONARY_MARKOV_THRESHOLD_DEFAULT, ZC_PW_MINLEN,
		ZC_PW_DEFAULT_MAXLEN);
}

static int parse_size(const char *value, const char *name, size_t minimum,
		      size_t maximum, size_t *result)
{
	char *end;
	uintmax_t number;

	errno = 0;
	number = strtoumax(value, &end, 10);
	if (errno || !*value || *end || number < minimum || number > maximum) {
		cli_err("%s must be between %zu and %zu.\n", name, minimum,
			maximum);
		return -1;
	}
	*result = (size_t)number;
	return 0;
}

static int parse_candidate_limit(const char *value, uint64_t *result)
{
	char *end;
	uintmax_t number;

	if (strchr(value, '-'))
		goto invalid;

	errno = 0;
	number = strtoumax(value, &end, 10);
	if (errno || !*value || *end || !number || number > UINT64_MAX)
		goto invalid;
	*result = (uint64_t)number;
	return 0;

invalid:
	cli_err("maximum candidate count must be a positive integer.\n");
	return -1;
}

static int parse_threads(const char *value, long *result)
{
	char *end;
	long number;

	if (!strcmp(value, "auto")) {
		*result = -1;
		return 0;
	}

	errno = 0;
	number = strtol(value, &end, 10);
	if (errno || !*value || *end || number < 1) {
		cli_err("number of threads must be a positive integer or 'auto'.\n");
		return -1;
	}
	*result = number;
	return 0;
}

static double elapsed_seconds(const struct timeval *begin,
			      const struct timeval *end)
{
	return (double)(end->tv_usec - begin->tv_usec) / 1000000.0 +
	       (double)(end->tv_sec - begin->tv_sec);
}

static int launch_dictionary(const struct dictionary_opts *opts)
{
	struct zc_dictionary *ctx;
	char pw[LINE_BUF_LEN];
	struct timeval begin, end;
	int result = -1;

	if (zc_dictionary_new(&ctx)) {
		cli_err("zc_dictionary_new() failed!\n");
		return -1;
	}
	if (zc_dictionary_init(ctx, opts->zip_filename)) {
		cli_err("zc_dictionary_init() failed!\n");
		goto out;
	}

	gettimeofday(&begin, NULL);
	result = zc_dictionary_start(ctx, opts->dictionary_filename, pw,
				     sizeof(pw));
	gettimeofday(&end, NULL);
	if (opts->stats)
		print_runtime_stats(&begin, &end);

	if (result > 0)
		printf("Password not found\n");
	else if (!result)
		printf("Password is: %s\n", pw);
	else
		cli_err("zc_dictionary_start failed!\n");

out:
	zc_dictionary_destroy(ctx);
	return result;
}

static void print_length_order(const struct zc_dictionary *ctx)
{
	size_t lengths[ZC_PW_MAXLEN];
	size_t count = zc_dictionary_markov_length_order(
		ctx, lengths, ARRAY_SIZE(lengths));

	printf("Length search order:");
	for (size_t i = 0; i < count; ++i)
		printf(" %zu", lengths[i]);
	putchar('\n');
}

static int launch_markov(const struct dictionary_opts *opts)
{
	struct zc_dictionary *ctx;
	char pw[ZC_PW_MAXLEN + 1];
	struct timeval training_begin, training_end;
	struct timeval attack_begin, attack_end;
	int result = -1;

	if (zc_dictionary_new(&ctx)) {
		cli_err("zc_dictionary_new() failed!\n");
		return -1;
	}
	if (zc_dictionary_init(ctx, opts->zip_filename)) {
		cli_err("zc_dictionary_init() failed!\n");
		goto out;
	}

	gettimeofday(&training_begin, NULL);
	if (zc_dictionary_markov_train(ctx, opts->dictionary_filename,
				       &opts->markov)) {
		gettimeofday(&training_end, NULL);
		cli_err("Markov model training failed!\n");
		goto out;
	}
	gettimeofday(&training_end, NULL);

	if (opts->stats) {
		printf("Training source: %s\n",
		       opts->dictionary_filename ? opts->dictionary_filename :
						   "stdin");
		printf("Filename: %s\n", opts->zip_filename);
		printf("Training words: %" PRIu64 "\n",
		       zc_dictionary_training_words(ctx));
		printf("Training bytes: %" PRIu64 "\n",
		       zc_dictionary_training_bytes(ctx));
		printf("Alphabet size: %zu\n",
		       zc_dictionary_markov_alphabet_size(ctx));
		printf("Markov threshold: %zu\n",
		       zc_dictionary_markov_threshold(ctx));
		print_length_order(ctx);
		if (opts->markov.max_candidates_set)
			printf("Candidate limit: %" PRIu64 "\n",
			       opts->markov.max_candidates);
		else
			puts("Candidate limit: unlimited");
		printf("Training runtime: %f secs.\n",
		       elapsed_seconds(&training_begin, &training_end));
	}

	gettimeofday(&attack_begin, NULL);
	result = zc_dictionary_markov_start(ctx, pw, sizeof(pw));
	gettimeofday(&attack_end, NULL);

	if (opts->stats) {
		printf("Worker threads: %zu\n",
		       zc_dictionary_markov_threads(ctx));
		printf("Attack runtime: %f secs.\n",
		       elapsed_seconds(&attack_begin, &attack_end));
		print_password_rate(&attack_begin, &attack_end,
				    zc_dictionary_passwords_tested(ctx));
	}

	if (result > 0)
		printf("Password not found\n");
	else if (!result)
		printf("Password is: %s\n", pw);
	else
		cli_err("zc_dictionary_markov_start failed!\n");

out:
	zc_dictionary_destroy(ctx);
	return result;
}

static int do_dictionary(int argc, char *argv[])
{
	struct dictionary_opts opts = {
		.markov = {
			.min_length = ZC_PW_MINLEN,
			.max_length = ZC_PW_DEFAULT_MAXLEN,
			.threshold = ZC_DICTIONARY_MARKOV_THRESHOLD_DEFAULT,
			.threads = -1,
		},
	};

	for (;;) {
		int c;
		int idx;

		c = getopt_long(argc, argv, short_opts, long_opts, &idx);
		if (c == -1)
			break;
		switch (c) {
		case 'd':
			opts.dictionary_filename = optarg;
			break;
		case OPT_MARKOV:
			opts.use_markov = true;
			break;
		case OPT_MARKOV_THRESHOLD:
			opts.markov_option_seen = true;
			if (parse_size(optarg, "Markov threshold", 1,
				       ZC_MARKOV_MAX_ALPHABET,
				       &opts.markov.threshold))
				return EXIT_FAILURE;
			break;
		case OPT_MIN_LENGTH:
			opts.markov_option_seen = true;
			if (parse_size(optarg, "minimum password length",
				       ZC_PW_MINLEN, ZC_PW_MAXLEN,
				       &opts.markov.min_length))
				return EXIT_FAILURE;
			break;
		case 'l':
			opts.markov_option_seen = true;
			if (parse_size(optarg, "maximum password length",
				       ZC_PW_MINLEN, ZC_PW_MAXLEN,
				       &opts.markov.max_length))
				return EXIT_FAILURE;
			break;
		case OPT_MAX_CANDIDATES:
			opts.markov_option_seen = true;
			if (parse_candidate_limit(optarg,
						  &opts.markov.max_candidates))
				return EXIT_FAILURE;
			opts.markov.max_candidates_set = true;
			break;
		case 't':
			opts.markov_option_seen = true;
			if (parse_threads(optarg, &opts.markov.threads))
				return EXIT_FAILURE;
			break;
		case 'S':
			opts.stats = true;
			break;
		case 'h':
			print_help(basename(argv[0]));
			return EXIT_SUCCESS;
		default:
			cli_err("unexpected getopt_long() value '%c'.\n", c);
			return EXIT_FAILURE;
		}
	}

	if (optind >= argc) {
		cli_err("missing filename.\n");
		return EXIT_FAILURE;
	}
	opts.zip_filename = argv[optind];

	if (opts.markov_option_seen && !opts.use_markov) {
		cli_err("Markov generation options require --markov.\n");
		return EXIT_FAILURE;
	}
	if (opts.markov.min_length > opts.markov.max_length) {
		cli_err("minimum length must not exceed maximum length.\n");
		return EXIT_FAILURE;
	}

	if (opts.stats && !opts.use_markov) {
		printf("Dictionary: %s\n", opts.dictionary_filename ?
						   opts.dictionary_filename :
						   "stdin");
		printf("Filename: %s\n", opts.zip_filename);
	}

	return opts.use_markov ? launch_markov(&opts) :
				 launch_dictionary(&opts);
}

const struct yazc_cmd yazc_cmd_dictionary = {
	.name = "dictionary",
	.cmd = do_dictionary,
	.help = "dictionary password cracker",
};
