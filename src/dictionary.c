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
#include <inttypes.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "bruteforce.h"
#include "compat.h"
#include "dictionary.h"
#include "inflate.h"
#include "list.h"
#include "log.h"
#include "markov.h"
#include "pool.h"
#include "zc.h"
#include "zip.h"

/* Keep each worker on separate cache lines, including its hot counter. */
#define MARKOV_WORKER_ALIGNMENT 64

struct markov_worker {
	_Alignas(MARKOV_WORKER_ALIGNMENT) struct zc_dictionary *ctx;
	unsigned char *plaintext;
	unsigned char *inflate;
	struct zlib_state *zlib;
	uint64_t passwords_tested;
	bool found;
	char password[ZC_PW_MAXLEN + 1];
	size_t batch_count;
	struct zc_key batch_keys[ZC_HEADER_BATCH_SIZE];
	uint8_t batch_suffixes[ZC_HEADER_BATCH_SIZE];
	uint8_t batch_prefixes[ZC_HEADER_BATCH_SIZE][ZC_PW_MAXLEN];
	uint8_t batch_prefix_indices[ZC_HEADER_BATCH_SIZE];
	size_t batch_prefix_count;
	size_t batch_prefix_length;
};

struct markov_task {
	struct list_head list;
	struct list_head owned;
	struct zc_key key;
	uint8_t password[ZC_PW_MAXLEN + 1];
	size_t prefix_length;
	size_t target_length;
	uint64_t limit;
	bool limited;
};

struct zc_dictionary {
	char *filename;
	struct zc_header header[HEADER_MAX];
	size_t header_size;
	unsigned char *cipher;
	unsigned char *plaintext;
	unsigned char *inflate;
	struct zlib_state *zlib;
	size_t cipher_size;
	bool cipher_is_deflated;
	uint32_t original_crc;
	FILE *fd;

	struct zc_markov_model markov;
	struct zc_dictionary_markov_config markov_config;
	struct markov_worker *markov_workers;
	uint8_t markov_length_order[ZC_PW_MAXLEN];
	size_t markov_length_count;
	size_t markov_threads;
	uint64_t passwords_tested;
	bool markov_found;
	char found_password[ZC_PW_MAXLEN + 1];
	bool markov_trained;
};

static inline void remove_trailing_newline(char *line)
{
	while (*line) {
		if (*line == '\n' || *line == '\r') {
			*line = '\0';
			return;
		}
		++line;
	}
}

void zc_dictionary_destroy(struct zc_dictionary *ctx)
{
	if (!ctx)
		return;
	free(ctx->filename);
	free(ctx->cipher);
	free(ctx->plaintext);
	free(ctx->inflate);
	if (ctx->zlib)
		inflate_destroy(ctx->zlib);
	free(ctx);
}

int zc_dictionary_new(struct zc_dictionary **ctx)
{
	*ctx = calloc(1, sizeof(struct zc_dictionary));
	if (!*ctx)
		return -1;

	return 0;
}

int zc_dictionary_init(struct zc_dictionary *ctx, const char *filename)
{
	int err;

	ctx->inflate = malloc(INFLATE_CHUNK);
	if (!ctx->inflate) {
		err("malloc() failed: %s\n", strerror(errno));
		goto err1;
	}

	err = zc_zip_fill_header(filename, ctx->header, HEADER_MAX);
	if (err < 1) {
		err("failed to read validation data\n");
		goto err2;
	}

	ctx->header_size = err;

	err = zc_zip_fill_test_cipher(filename, &ctx->cipher, &ctx->cipher_size,
				      &ctx->original_crc,
				      &ctx->cipher_is_deflated);
	if (err) {
		err("failed to read cipher data\n");
		goto err2;
	}

	ctx->plaintext = malloc(ctx->cipher_size);
	if (!ctx->plaintext)
		goto err3;

	ctx->filename = strdup(filename);

	if (inflate_new(&ctx->zlib) < 0)
		goto err4;

	return 0;
err4:
	free(ctx->filename);
	ctx->filename = NULL;
err3:
	free(ctx->cipher);
	ctx->cipher = NULL;
err2:
	free(ctx->inflate);
	ctx->inflate = NULL;
err1:
	return -1;
}

static bool test_key(struct zc_dictionary *ctx, const struct zc_key *base,
		     unsigned char *plaintext, unsigned char *inflate,
		     struct zlib_state *zlib)
{
	int err;
	int previous_state;

	decrypt(ctx->cipher, plaintext, ctx->cipher_size, base);
	/* zlib can allocate lazily and must remain consistent for destruction. */
	pthread_setcancelstate(PTHREAD_CANCEL_DISABLE, &previous_state);
	if (ctx->cipher_is_deflated)
		err = inflate_buffer(zlib, &plaintext[12],
				     ctx->cipher_size - 12, inflate,
				     INFLATE_CHUNK, ctx->original_crc);
	else
		err = test_buffer_crc(&plaintext[12], ctx->cipher_size - 12,
				      ctx->original_crc);

	pthread_setcancelstate(previous_state, NULL);
	return err ? false : true;
}

static bool test_password(struct zc_dictionary *ctx, const char *pw)
{
	struct zc_key base;

	update_default_keys_from_array(&base, (const uint8_t *)pw, strlen(pw));
	if (!decrypt_headers(&base, ctx->header, ctx->header_size))
		return false;

	return test_key(ctx, &base, ctx->plaintext, ctx->inflate, ctx->zlib);
}

int zc_dictionary_start(struct zc_dictionary *ctx,
			const char *dictionary_filename, char *pw, size_t len)
{
	FILE *f;
	int err = 1;

	/* The fgets function reads at most one less than the number
	 * of characters specified by n from the stream pointed to by
	 * stream into the array pointed to by s. No additional
	 * characters are read after a new-line character (which is
	 * retained) or after end-of-file. A null character is written
	 * immediately after the last character read into the
	 * array. */
	if (len < 3 || !ctx->header_size)
		return -1;

	if (dictionary_filename) {
		f = fopen(dictionary_filename, "r");
		if (!f) {
			err("fopen() failed: %s\n", strerror(errno));
			return -1;
		}
	} else
		f = stdin;

	while (1) {
		char *s = fgets(pw, len, f);
		if (!s) {
			int tmp = errno;
			if (feof(f))
				err = 1;
			else if (ferror(f)) {
				err("fgets() failed: %s\n", strerror(tmp));
				err = -1;
			} else {
				err("unknown failure, errno: %d\n", tmp);
				err = -1;
			}
			break;
		}

		remove_trailing_newline(s);

		if (test_password(ctx, s)) {
			err = 0;
			break;
		}
	}

	if (dictionary_filename)
		fclose(f);
	return err;
}

static uint64_t markov_subtree_size(const struct zc_dictionary *ctx,
				    size_t remaining)
{
	uint64_t size = 1;

	for (size_t i = 0; i < remaining; ++i)
		size = saturating_multiply(size, ctx->markov.threshold);
	return size;
}

/* Filter the first header in batches, then validate survivors in order. */
static bool markov_flush_batch(struct markov_worker *worker)
{
	struct zc_dictionary *ctx = worker->ctx;
	size_t count = worker->batch_count;
	uint32_t survivors = decrypt_header_batch(worker->batch_keys,
						 &ctx->header[0], count);

	worker->batch_count = 0;
	worker->batch_prefix_count = 0;
	for (size_t lane = 0; lane < count; ++lane) {
		const struct zc_key *key = &worker->batch_keys[lane];

		worker->passwords_tested = saturating_add(worker->passwords_tested, 1);
		if (!(survivors & (1u << lane)))
			continue;
		/* Retain the scalar validator as the authority for filter survivors. */
		if (!decrypt_headers(key, ctx->header, ctx->header_size) ||
		    !test_key(ctx, key, worker->plaintext, worker->inflate,
			      worker->zlib))
			continue;

		pthread_setcanceltype(PTHREAD_CANCEL_DEFERRED, NULL);
		memcpy(worker->password,
		       worker->batch_prefixes[worker->batch_prefix_indices[lane]],
		       worker->batch_prefix_length);
		worker->password[worker->batch_prefix_length] =
			worker->batch_suffixes[lane];
		worker->password[worker->batch_prefix_length + 1] = '\0';
		worker->found = true;
		return true;
	}
	return false;
}

static bool markov_queue_candidate(struct markov_worker *worker,
				  const uint8_t *prefix, uint8_t suffix,
				  const struct zc_key *key, bool new_prefix)
{
	size_t lane = worker->batch_count;

	/* Retain each distinct prefix once, even when a batch spans prefixes. */
	if (new_prefix || !lane) {
		memcpy(worker->batch_prefixes[worker->batch_prefix_count], prefix,
		       worker->batch_prefix_length);
		++worker->batch_prefix_count;
	}
	worker->batch_prefix_indices[lane] = worker->batch_prefix_count - 1;
	worker->batch_keys[lane] = *key;
	worker->batch_suffixes[lane] = suffix;
	++worker->batch_count;
	return worker->batch_count == ZC_HEADER_BATCH_SIZE &&
	       markov_flush_batch(worker);
}

static bool markov_walk(struct markov_worker *worker, uint8_t *password,
			const struct zc_key *key, size_t position,
			size_t target_length, bool limited, uint64_t *remaining)
{
	const struct zc_markov_model *model = &worker->ctx->markov;
	const uint8_t *candidates;
	size_t candidate_count;

	if (limited && !*remaining)
		return true;

	if (position == target_length) {
		/* A short task can already contain the entire password. */
		worker->batch_prefix_length = target_length - 1;
		if (markov_queue_candidate(worker, password,
					   password[target_length - 1], key, true))
			return true;
		if (limited)
			--*remaining;
		return limited && !*remaining;
	}

	if (!position) {
		candidates = model->starts;
		candidate_count = model->start_count;
	} else {
		candidates = model->next[password[position - 1]];
		candidate_count = model->next_count[password[position - 1]];
	}

	if (position + 1 == target_length) {
		/* Queue suffixes without writing and then copying a whole password. */
		worker->batch_prefix_length = position;
		for (size_t i = 0; i < candidate_count; ++i) {
			struct zc_key next_key;

			update_keys(candidates[i], key, &next_key);
			if (markov_queue_candidate(worker, password, candidates[i],
						   &next_key, i == 0))
				return true;
			if (limited && !--*remaining)
				break;
		}
		return limited && !*remaining;
	}

	for (size_t i = 0; i < candidate_count; ++i) {
		struct zc_key next_key;

		password[position] = candidates[i];
		update_keys(candidates[i], key, &next_key);
		if (markov_walk(worker, password, &next_key, position + 1,
				target_length, limited, remaining))
			return true;
	}
	return false;
}

static int markov_do_work(void *data, struct list_head *list, int id)
{
	struct zc_dictionary *ctx = data;
	struct markov_worker *worker = &ctx->markov_workers[id];
	struct markov_task *task = list_entry(list, struct markov_task, list);
	uint64_t remaining = task->limit;

	(void)markov_walk(worker, task->password, &task->key,
			  task->prefix_length, task->target_length,
			  task->limited, &remaining);
	/* Task limits and sparse transitions can leave an incomplete batch. */
	if (!worker->found && worker->batch_count)
		(void)markov_flush_batch(worker);
	return worker->found ? TPECANCELSIBLINGS : TPEMORE;
}

static size_t choose_split_depth(const struct zc_dictionary *ctx,
				 size_t target_length)
{
	uint64_t desired = saturating_multiply(ctx->markov_threads, 8);
	uint64_t task_count = 1;
	size_t depth = 0;

	while (depth < target_length && task_count < desired) {
		uint64_t next =
			saturating_multiply(task_count, ctx->markov.threshold);

		if (task_count >= ctx->markov_threads &&
		    next > saturating_multiply(desired, 4))
			break;
		task_count = next;
		++depth;
	}

	return depth;
}

static int append_markov_task(struct zc_dictionary *ctx,
			      struct list_head *tasks, const uint8_t *password,
			      const struct zc_key *key, size_t prefix_length,
			      size_t target_length, bool limited,
			      uint64_t *budget, uint64_t *scheduled)
{
	struct markov_task *task;
	uint64_t subtree =
		markov_subtree_size(ctx, target_length - prefix_length);
	uint64_t count = limited && *budget < subtree ? *budget : subtree;

	if (!count)
		return 0;

	task = calloc(1, sizeof(*task));
	if (!task)
		return -1;
	task->key = *key;
	memcpy(task->password, password, prefix_length);
	task->prefix_length = prefix_length;
	task->target_length = target_length;
	task->limited = limited;
	task->limit = count;
	list_add_tail(&task->list, tasks);

	*scheduled = saturating_add(*scheduled, count);
	if (limited)
		*budget -= count;
	return 0;
}

static int build_markov_tasks(struct zc_dictionary *ctx,
			      struct list_head *tasks, uint8_t *password,
			      const struct zc_key *key, size_t position,
			      size_t split_depth, size_t target_length,
			      bool limited, uint64_t *budget,
			      uint64_t *scheduled)
{
	const uint8_t *candidates;
	size_t candidate_count;

	if (limited && !*budget)
		return 0;
	if (position == split_depth)
		return append_markov_task(ctx, tasks, password, key, position,
					  target_length, limited, budget,
					  scheduled);

	if (!position) {
		candidates = ctx->markov.starts;
		candidate_count = ctx->markov.start_count;
	} else {
		candidates = ctx->markov.next[password[position - 1]];
		candidate_count =
			ctx->markov.next_count[password[position - 1]];
	}

	for (size_t i = 0; i < candidate_count; ++i) {
		struct zc_key next_key;

		password[position] = candidates[i];
		update_keys(candidates[i], key, &next_key);
		if (build_markov_tasks(ctx, tasks, password, &next_key,
				       position + 1, split_depth, target_length,
				       limited, budget, scheduled))
			return -1;
		if (limited && !*budget)
			break;
	}
	return 0;
}

static void free_markov_tasks(struct list_head *tasks)
{
	struct list_head *position;
	struct list_head *next;

	list_for_each_safe(position, next, tasks) {
		struct markov_task *task =
			list_entry(position, struct markov_task, list);

		list_del(position);
		free(task);
	}
}

static void free_markov_workers(struct zc_dictionary *ctx)
{
	for (size_t i = 0; i < ctx->markov_threads; ++i) {
		struct markov_worker *worker = &ctx->markov_workers[i];

		free(worker->plaintext);
		free(worker->inflate);
		if (worker->zlib)
			inflate_destroy(worker->zlib);
	}
	zc_aligned_free(ctx->markov_workers);
	ctx->markov_workers = NULL;
}

static int allocate_markov_workers(struct zc_dictionary *ctx, size_t count)
{
	ctx->markov_threads = count;
	if (count > SIZE_MAX / sizeof(*ctx->markov_workers))
		return -1;
	ctx->markov_workers = zc_aligned_alloc(MARKOV_WORKER_ALIGNMENT,
		count * sizeof(*ctx->markov_workers));
	if (!ctx->markov_workers)
		return -1;
	memset(ctx->markov_workers, 0, count * sizeof(*ctx->markov_workers));

	for (size_t i = 0; i < count; ++i) {
		struct markov_worker *worker = &ctx->markov_workers[i];

		worker->ctx = ctx;
		worker->plaintext = malloc(ctx->cipher_size);
		worker->inflate = malloc(INFLATE_CHUNK);
		if (!worker->plaintext || !worker->inflate ||
		    inflate_new(&worker->zlib) < 0) {
			free_markov_workers(ctx);
			return -1;
		}
	}
	return 0;
}

static int run_markov_length(struct zc_dictionary *ctx, struct threadpool *pool,
			     size_t target_length, bool limited,
			     uint64_t *budget)
{
	struct threadpool_ops ops = {
		.in = ctx,
		.do_work = markov_do_work,
	};
	struct zc_key key;
	uint8_t password[ZC_PW_MAXLEN + 1] = { 0 };
	uint64_t scheduled = 0;
	size_t split_depth = choose_split_depth(ctx, target_length);
	LIST_HEAD(tasks);
	LIST_HEAD(owned);

	set_default_encryption_keys(&key);
	if (build_markov_tasks(ctx, &tasks, password, &key, 0, split_depth,
			       target_length, limited, budget, &scheduled)) {
		free_markov_tasks(&tasks);
		return -1;
	}
	if (!scheduled)
		return 0;

	dbg("Markov length %zu: split depth=%zu candidates=%" PRIu64 "\n",
	    target_length, split_depth, scheduled);
	if (threadpool_set_ops(pool, &ops)) {
		free_markov_tasks(&tasks);
		return -1;
	}
	threadpool_submit_start(pool, true);
	while (!list_empty(&tasks)) {
		struct list_head *task = tasks.next;
		struct markov_task *entry =
			list_entry(task, struct markov_task, list);

		/* Retain ownership even if a queued or active task is cancelled. */
		list_add_tail(&entry->owned, &owned);
		list_del(task);
		threadpool_submit_work(pool, task);
	}
	threadpool_submit_wait(pool);
	while (!list_empty(&owned)) {
		struct markov_task *task =
			list_entry(owned.next, struct markov_task, owned);

		list_del(&task->owned);
		free(task);
	}
	/* All workers have joined: their results can be read without atomics. */
	for (size_t i = 0; i < ctx->markov_threads; ++i) {
		if (ctx->markov_workers[i].found) {
			memcpy(ctx->found_password, ctx->markov_workers[i].password,
			       sizeof(ctx->found_password));
			ctx->markov_found = true;
			break;
		}
	}
	return 0;
}

static size_t markov_worker_count(const struct zc_dictionary *ctx)
{
	uint64_t budget = ctx->markov_config.max_candidates;
	uint64_t largest_search = 0;
	size_t workers = threads_to_create(ctx->markov_config.threads);

	for (size_t i = 0; i < ctx->markov_length_count; ++i) {
		uint64_t candidates =
			markov_subtree_size(ctx, ctx->markov_length_order[i]);

		if (ctx->markov_config.max_candidates_set) {
			if (candidates > budget)
				candidates = budget;
			budget -= candidates;
		}
		if (candidates > largest_search)
			largest_search = candidates;
		if (ctx->markov_config.max_candidates_set && !budget)
			break;
	}

	if (largest_search < workers)
		workers = (size_t)largest_search;
	return workers ? workers : 1;
}

int zc_dictionary_markov_train(struct zc_dictionary *ctx,
			       const char *dictionary_filename,
			       const struct zc_dictionary_markov_config *config)
{
	if (!ctx || !config)
		return -1;
	ctx->markov_trained = false;

	if (!ctx->header_size || config->min_length < ZC_PW_MINLEN ||
	    config->max_length > ZC_PW_MAXLEN ||
	    config->min_length > config->max_length || config->threshold < 1 ||
	    config->threshold > ZC_MARKOV_MAX_ALPHABET ||
	    config->threads < -1 || !config->threads ||
	    (config->max_candidates_set && !config->max_candidates))
		return -1;

	if (zc_markov_train(&ctx->markov, dictionary_filename,
			    config->threshold))
		return -1;

	ctx->markov_length_count = zc_markov_length_order(
		&ctx->markov, config->min_length, config->max_length,
		ctx->markov_length_order, sizeof(ctx->markov_length_order));
	if (!ctx->markov_length_count)
		return -1;

	ctx->markov_config = *config;
	ctx->markov_trained = true;
	return 0;
}

int zc_dictionary_markov_start(struct zc_dictionary *ctx, char *pw, size_t len)
{
	struct threadpool *pool = NULL;
	uint64_t budget;
	size_t worker_count;
	bool limited;
	int result = -1;

	if (!ctx || !pw || !ctx->markov_trained ||
	    len <= ctx->markov_config.max_length)
		return -1;

	limited = ctx->markov_config.max_candidates_set;
	budget = limited ? ctx->markov_config.max_candidates : UINT64_MAX;
	ctx->passwords_tested = 0;
	ctx->markov_threads = 0;
	memset(ctx->found_password, 0, sizeof(ctx->found_password));
	ctx->markov_found = false;

	worker_count = markov_worker_count(ctx);
	if (threadpool_new(&pool, (long)worker_count))
		goto out;
	if (allocate_markov_workers(ctx, threadpool_get_nbthreads(pool)))
		goto out;

	for (size_t i = 0; i < ctx->markov_length_count; ++i) {
		if (limited && !budget)
			break;
		if (run_markov_length(ctx, pool, ctx->markov_length_order[i],
				      limited, &budget))
			goto out;
		if (ctx->markov_found)
			break;
	}

	result = ctx->markov_found ? 0 : 1;
	if (!result)
		memcpy(pw, ctx->found_password,
		       strlen(ctx->found_password) + 1);

out:
	if (ctx->markov_workers) {
		for (size_t i = 0; i < ctx->markov_threads; ++i)
			ctx->passwords_tested = saturating_add(
				ctx->passwords_tested,
				ctx->markov_workers[i].passwords_tested);
		free_markov_workers(ctx);
	}
	if (pool)
		threadpool_destroy(pool);
	return result;
}

uint64_t zc_dictionary_passwords_tested(const struct zc_dictionary *ctx)
{
	return ctx ? ctx->passwords_tested : 0;
}

uint64_t zc_dictionary_training_words(const struct zc_dictionary *ctx)
{
	return ctx ? ctx->markov.training_words : 0;
}

uint64_t zc_dictionary_training_bytes(const struct zc_dictionary *ctx)
{
	return ctx ? ctx->markov.training_bytes : 0;
}

size_t zc_dictionary_markov_alphabet_size(const struct zc_dictionary *ctx)
{
	return ctx ? ctx->markov.alphabet_size : 0;
}

size_t zc_dictionary_markov_threshold(const struct zc_dictionary *ctx)
{
	return ctx ? ctx->markov.threshold : 0;
}

size_t zc_dictionary_markov_threads(const struct zc_dictionary *ctx)
{
	return ctx ? ctx->markov_threads : 0;
}

size_t zc_dictionary_markov_length_order(const struct zc_dictionary *ctx,
					 size_t *lengths, size_t capacity)
{
	if (!ctx || !lengths || capacity < ctx->markov_length_count)
		return 0;
	for (size_t i = 0; i < ctx->markov_length_count; ++i)
		lengths[i] = ctx->markov_length_order[i];
	return ctx->markov_length_count;
}
