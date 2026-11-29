/*
 *  yazc - Yet Another Zip Cracker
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

#include <getopt.h>
#include <libgen.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <inttypes.h>

#include "log.h"
#include "yazc.h"
#include "zip.h"
#include "zc.h"

#define MAX(a, b) ((a) > (b) ? (a) : (b))

static const char short_opts[] = "h";
static const struct option long_opts[] = {
	{ "help", no_argument, 0, 'h' },
	{ NULL, 0, 0, 0 }
};

static void print_help(const char *cmdname)
{
	fprintf(stderr,
		"Usage:\n"
		"\t%s [options] filename\n"
		"Options:\n"
		"\t-h, --help              show this help\n",
		cmdname);
}

struct info_column_widths {
	int name;
	int header_offset;
	int data_begin;
	int data_end;
	int size;
	int compressed_size;
};

static struct info_column_widths measure_info_columns(const struct zc_zip *zip)
{
	struct info_column_widths widths = {
		.name = 8,
		.size = sizeof("SIZE") - 1,
		.compressed_size = sizeof("CSIZE") - 1,
	};

	for (const struct zc_zip_info *info = zc_zip_info_next(zip, NULL);
	     info; info = zc_zip_info_next(zip, info)) {
		int name = strlen(zc_zip_info_name(info));
		int header_offset = snprintf(NULL, 0, "%jd",
					     (intmax_t)zc_zip_info_crypt_header_offset(info));
		int data_begin = snprintf(NULL, 0, "%jd",
					  (intmax_t)zc_zip_info_offset_begin(info));
		int data_end = snprintf(NULL, 0, "%jd",
					(intmax_t)zc_zip_info_offset_end(info));
		int size = snprintf(NULL, 0, "%"PRIu64, zc_zip_info_size(info));
		int compressed_size = snprintf(NULL, 0, "%"PRIu64,
					       zc_zip_info_compressed_size(info));

		widths.name = MAX(widths.name, name);
		widths.header_offset = MAX(widths.header_offset, header_offset);
		widths.data_begin = MAX(widths.data_begin, data_begin);
		widths.data_end = MAX(widths.data_end, data_end);
		widths.size = MAX(widths.size, size);
		widths.compressed_size = MAX(widths.compressed_size, compressed_size);
	}

	return widths;
}

static void print_info_table(const struct zc_zip *zip,
			     const struct info_column_widths *widths)
{
	int offsets_width = widths->header_offset + widths->data_begin +
			    widths->data_end + 2;

	printf("%-5s %-*s %-*s %-*s %-*s %-24s\n",
	       "INDEX", widths->name, "NAME", offsets_width, "OFFSETS",
	       widths->size, "SIZE", widths->compressed_size, "CSIZE",
	       "ENCRYPTED HEADER");

	for (const struct zc_zip_info *info = zc_zip_info_next(zip, NULL);
	     info; info = zc_zip_info_next(zip, info)) {
		const uint8_t *header = zc_zip_info_enc_header(info);

		printf("%5d %-*s %-*jd %-*jd %-*jd %-*"PRIu64" %-*"PRIu64" ",
		       zc_zip_info_idx(info),
		       widths->name, zc_zip_info_name(info),
		       widths->header_offset, (intmax_t)zc_zip_info_crypt_header_offset(info),
		       widths->data_begin, (intmax_t)zc_zip_info_offset_begin(info),
		       widths->data_end, (intmax_t)zc_zip_info_offset_end(info),
		       widths->size, zc_zip_info_size(info),
		       widths->compressed_size, zc_zip_info_compressed_size(info));
		for (size_t i = 0; i < ENC_HEADER_LEN; ++i)
			printf("%02x", (unsigned int)header[i]);
		putchar('\n');
	}
}

static int do_info(int argc, char *argv[])
{
	const char *filename;
	struct zc_zip *zip;
	int err = EXIT_SUCCESS, c, idx;

	c = getopt_long(argc, argv, short_opts, long_opts, &idx);
	if (c != -1) {
		switch (c) {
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

	filename = argv[optind];

	if (zc_zip_new_from_filename(filename, &zip)) {
		cli_err("zc_zip_new_from_filename() failed!\n");
		return EXIT_FAILURE;
	}

	if (zc_zip_open(zip)) {
		cli_err("zc_zip_open() failed!\n");
		err = EXIT_FAILURE;
		goto err2;
	}

	struct info_column_widths widths = measure_info_columns(zip);
	print_info_table(zip, &widths);

	zc_zip_close(zip);
err2:
	zc_zip_destroy(zip);
	return err;
}

const struct yazc_cmd yazc_cmd_info = {
	.name = "info",
	.cmd = do_info,
	.help = "print zip file content info",
};
