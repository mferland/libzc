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

#ifndef DICTIONARY_H
#define DICTIONARY_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define ZC_DICTIONARY_MARKOV_THRESHOLD_DEFAULT 16

struct zc_dictionary_markov_config {
	size_t min_length;
	size_t max_length;
	size_t threshold;
	uint64_t max_candidates;
	long threads;
	bool max_candidates_set;
};

struct zc_dictionary;

void zc_dictionary_destroy(struct zc_dictionary *ctx);
int zc_dictionary_new(struct zc_dictionary **ctx);
int zc_dictionary_init(struct zc_dictionary *ctx, const char *filename);
int zc_dictionary_start(struct zc_dictionary *ctx,
			const char *dictionary_filename, char *pw, size_t len);

int zc_dictionary_markov_train(struct zc_dictionary *ctx,
			       const char *dictionary_filename,
			       const struct zc_dictionary_markov_config *config);
int zc_dictionary_markov_start(struct zc_dictionary *ctx, char *pw, size_t len);

uint64_t zc_dictionary_passwords_tested(const struct zc_dictionary *ctx);
uint64_t zc_dictionary_training_words(const struct zc_dictionary *ctx);
uint64_t zc_dictionary_training_bytes(const struct zc_dictionary *ctx);
size_t zc_dictionary_markov_alphabet_size(const struct zc_dictionary *ctx);
size_t zc_dictionary_markov_threshold(const struct zc_dictionary *ctx);
size_t zc_dictionary_markov_threads(const struct zc_dictionary *ctx);
size_t zc_dictionary_markov_length_order(const struct zc_dictionary *ctx,
					 size_t *lengths, size_t capacity);

#endif /* DICTIONARY_H */
