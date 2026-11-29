/*
 *  yazc - ZIP password recovery application
 *  Copyright (C) 2012-2026 Marc Ferland
 *
 *  This program is free software: you can redistribute it and/or modify
 *  it under the terms of the GNU General Public License as published by
 *  the Free Software Foundation, either version 3 of the License, or
 *  (at your option) any later version.
 */

#ifndef MARKOV_H
#define MARKOV_H

#include <stddef.h>
#include <stdint.h>

#define ZC_MARKOV_BYTE_COUNT   256
#define ZC_MARKOV_MAX_ALPHABET 255

struct zc_markov_model {
	uint8_t starts[ZC_MARKOV_MAX_ALPHABET];
	uint8_t next[ZC_MARKOV_BYTE_COUNT][ZC_MARKOV_MAX_ALPHABET];
	uint16_t start_count;
	uint16_t next_count[ZC_MARKOV_BYTE_COUNT];
	uint64_t length_frequency[17];
	uint64_t training_words;
	uint64_t training_bytes;
	size_t alphabet_size;
	size_t threshold;
};

int zc_markov_train(struct zc_markov_model *model, const char *filename,
		    size_t threshold);

size_t zc_markov_length_order(const struct zc_markov_model *model,
			      size_t min_length, size_t max_length,
			      uint8_t *lengths, size_t capacity);

#endif /* MARKOV_H */
