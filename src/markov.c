/*
 *  yazc - ZIP password recovery application
 *  Copyright (C) 2012-2026 Marc Ferland
 *
 *  This program is free software: you can redistribute it and/or modify
 *  it under the terms of the GNU General Public License as published by
 *  the Free Software Foundation, either version 3 of the License, or
 *  (at your option) any later version.
 */

#include <errno.h>
#include <inttypes.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "log.h"
#include "markov.h"
#include "zc.h"

struct training_counts {
	uint64_t starts[ZC_MARKOV_BYTE_COUNT];
	uint64_t global[ZC_MARKOV_BYTE_COUNT];
	uint64_t transitions[ZC_MARKOV_BYTE_COUNT][ZC_MARKOV_BYTE_COUNT];
};

static void finish_word(struct zc_markov_model *model, size_t length)
{
	if (!length)
		return;

	model->training_words = saturating_add(model->training_words, 1);
	if (length < sizeof(model->length_frequency) /
			     sizeof(model->length_frequency[0])) {
		model->length_frequency[length] =
			saturating_add(model->length_frequency[length], 1);
	}
}

static int read_training_data(struct zc_markov_model *model,
			      struct training_counts *counts,
			      const char *filename)
{
	FILE *stream = stdin;
	bool close_stream = false;
	size_t length = 0;
	int previous = -1;
	int value;

	if (filename) {
		stream = fopen(filename, "rb");
		if (!stream) {
			err("failed to open Markov training data: %s\n",
			    strerror(errno));
			return -1;
		}
		close_stream = true;
	}

	while ((value = fgetc(stream)) != EOF) {
		if (value == '\n' || value == '\r') {
			finish_word(model, length);
			length = 0;
			previous = -1;
			continue;
		}

		if (value == 0) {
			err("Markov training data contains a NUL byte\n");
			if (close_stream)
				fclose(stream);
			return -1;
		}

		counts->global[value] =
			saturating_add(counts->global[value], 1);
		model->training_bytes =
			saturating_add(model->training_bytes, 1);

		if (previous < 0)
			counts->starts[value] =
				saturating_add(counts->starts[value], 1);
		else
			counts->transitions[previous][value] = saturating_add(
				counts->transitions[previous][value], 1);

		previous = value;
		++length;
	}

	finish_word(model, length);
	if (ferror(stream)) {
		err("failed to read Markov training data: %s\n",
		    strerror(errno));
		if (close_stream)
			fclose(stream);
		return -1;
	}

	if (close_stream)
		fclose(stream);
	return 0;
}

static bool ranks_before(uint8_t first, uint8_t second, const uint64_t *primary,
			 const uint64_t *global)
{
	if (primary[first] != primary[second])
		return primary[first] > primary[second];
	if (global[first] != global[second])
		return global[first] > global[second];
	return first < second;
}

static size_t rank_bytes(uint8_t *out, size_t capacity, const uint64_t *primary,
			 const uint64_t *global)
{
	uint8_t ranked[ZC_MARKOV_MAX_ALPHABET];
	size_t count = 0;

	for (size_t byte = 1; byte < ZC_MARKOV_BYTE_COUNT; ++byte) {
		if (!global[byte])
			continue;

		size_t position = count;
		while (position > 0 &&
		       ranks_before((uint8_t)byte, ranked[position - 1],
				    primary, global)) {
			ranked[position] = ranked[position - 1];
			--position;
		}
		ranked[position] = (uint8_t)byte;
		++count;
	}

	if (count > capacity)
		count = capacity;
	memcpy(out, ranked, count);
	return count;
}

int zc_markov_train(struct zc_markov_model *model, const char *filename,
		    size_t threshold)
{
	struct training_counts *counts;

	if (!model || threshold < 1 || threshold > ZC_MARKOV_MAX_ALPHABET)
		return -1;

	memset(model, 0, sizeof(*model));
	counts = calloc(1, sizeof(*counts));
	if (!counts)
		return -1;

	if (read_training_data(model, counts, filename)) {
		free(counts);
		memset(model, 0, sizeof(*model));
		return -1;
	}

	for (size_t byte = 1; byte < ZC_MARKOV_BYTE_COUNT; ++byte) {
		if (counts->global[byte])
			++model->alphabet_size;
	}
	if (!model->alphabet_size) {
		err("Markov training data contains no passwords\n");
		free(counts);
		return -1;
	}

	model->threshold = threshold < model->alphabet_size ?
				   threshold :
				   model->alphabet_size;
	model->start_count = rank_bytes(model->starts, model->threshold,
					counts->starts, counts->global);

	for (size_t byte = 1; byte < ZC_MARKOV_BYTE_COUNT; ++byte) {
		model->next_count[byte] =
			rank_bytes(model->next[byte], model->threshold,
				   counts->transitions[byte], counts->global);
	}

	dbg("trained Markov model: words=%" PRIu64 " bytes=%" PRIu64
	    " alphabet=%zu threshold=%zu\n",
	    model->training_words, model->training_bytes, model->alphabet_size,
	    model->threshold);
	free(counts);
	return 0;
}

size_t zc_markov_length_order(const struct zc_markov_model *model,
			      size_t min_length, size_t max_length,
			      uint8_t *lengths, size_t capacity)
{
	size_t count;

	if (!model || !lengths || min_length < 1 || max_length < min_length ||
	    max_length >= sizeof(model->length_frequency) /
				  sizeof(model->length_frequency[0]))
		return 0;

	count = max_length - min_length + 1;
	if (count > capacity)
		return 0;

	for (size_t i = 0; i < count; ++i)
		lengths[i] = (uint8_t)(min_length + i);

	for (size_t i = 1; i < count; ++i) {
		uint8_t length = lengths[i];
		size_t position = i;

		while (position > 0) {
			uint8_t previous = lengths[position - 1];
			uint64_t frequency = model->length_frequency[length];
			uint64_t previous_frequency =
				model->length_frequency[previous];

			if (frequency < previous_frequency ||
			    (frequency == previous_frequency &&
			     length > previous))
				break;
			lengths[position] = previous;
			--position;
		}
		lengths[position] = length;
	}

	return count;
}
