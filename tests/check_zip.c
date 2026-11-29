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
#include <unistd.h>

/* ZIP engine */
#include "zip.h"

struct zc_zip *zip;

void setup(void)
{
	zip = NULL;
}

void teardown(void)
{
	zc_zip_destroy(zip);
}

START_TEST(test_zc_zip_new)
{
	zc_zip_new_from_filename(DATADIR "test.zip", &zip);
	ck_assert_msg(strcmp(zc_zip_get_filename(zip), DATADIR "test.zip") == 0,
		      "Filename does not match.");
	ck_assert(zc_zip_isopened(zip) == false);
}
END_TEST

START_TEST(test_zc_zip_open_existant)
{
	zc_zip_new_from_filename(DATADIR "test.zip", &zip);
	ck_assert(zc_zip_isopened(zip) == false);
	ck_assert_msg(zc_zip_open(zip) == 0,
		      "ZIP could not be opened.");
	ck_assert(zc_zip_isopened(zip) == true);
	ck_assert_int_eq(zc_zip_open(zip), -1);
	ck_assert(zc_zip_isopened(zip) == true);
	ck_assert_int_eq(zc_zip_close(zip), 0);
	ck_assert(zc_zip_isopened(zip) == false);
	ck_assert_int_eq(zc_zip_close(zip), -1);
}
END_TEST

START_TEST(test_zc_zip_open_nonexistant)
{
	zc_zip_new_from_filename("doesnotexists.zip", &zip);
	ck_assert(zc_zip_isopened(zip) == false);
	ck_assert_msg(zc_zip_open(zip) != 0,
		      "Non-existent ZIP reported having been opened.");
	ck_assert(zc_zip_isopened(zip) == false);
}
END_TEST

START_TEST(test_zc_zip_open_non_zip)
{
	ck_assert_int_eq(zc_zip_new_from_filename(DATADIR "dict.txt",
						  &zip), 0);
	ck_assert_int_eq(zc_zip_open(zip), -1);
	ck_assert(zc_zip_isopened(zip) == false);
}
END_TEST

START_TEST(test_zc_zip_close_opened)
{
	zc_zip_new_from_filename(DATADIR "test.zip", &zip);
	zc_zip_open(zip);
	ck_assert_msg(zc_zip_close(zip) == 0,
		      "Closing existing ZIP failed.");
}
END_TEST

static int open_zip_with_extra(const uint8_t *extra, size_t extra_len)
{
	/* One empty stored file whose two sizes use ZIP64 sentinels. */
	enum {
		LOCAL_NAME = 30,
		CD_COMPRESSED_SIZE = 20,
		CD_UNCOMPRESSED_SIZE = 24,
		CD_NAME_LENGTH = 28,
		CD_EXTRA_LENGTH = 30,
		CD_NAME = 46,
		EOCD_ENTRY_COUNT = 8,
		EOCD_TOTAL_ENTRY_COUNT = 10,
		EOCD_CD_SIZE = 12,
		EOCD_CD_OFFSET = 16,
	};
	const uint8_t local[] = {
		'P', 'K', 3, 4, 45,
		[26] = 1, [LOCAL_NAME] = 'a',
	};
	const uint8_t central[] = {
		'P', 'K', 1, 2, 45, 0, 45,
		[CD_COMPRESSED_SIZE] = 255, 255, 255, 255,
		[CD_UNCOMPRESSED_SIZE] = 255, 255, 255, 255,
		[CD_NAME_LENGTH] = 1, [CD_EXTRA_LENGTH] = extra_len, [CD_NAME] = 'a',
	};
	const uint8_t eocd[22] = {
		'P', 'K', 5, 6,
		[EOCD_ENTRY_COUNT] = 1, [EOCD_TOTAL_ENTRY_COUNT] = 1,
		[EOCD_CD_SIZE] = sizeof(central) + extra_len,
		[EOCD_CD_OFFSET] = sizeof(local),
	};
	char path[] = "/tmp/yazc-zip64-test.XXXXXX";
	int fd = mkstemp(path);

	ck_assert_int_ge(fd, 0);
	ck_assert_int_eq(write(fd, local, sizeof(local)), sizeof(local));
	ck_assert_int_eq(write(fd, central, sizeof(central)), sizeof(central));
	ck_assert_int_eq(write(fd, extra, extra_len), (ssize_t)extra_len);
	ck_assert_int_eq(write(fd, eocd, sizeof(eocd)), sizeof(eocd));
	ck_assert_int_eq(close(fd), 0);

	ck_assert_int_eq(zc_zip_new_from_filename(path, &zip), 0);
	int status = zc_zip_open(zip);
	ck_assert_int_eq(unlink(path), 0);
	return status;
}

START_TEST(test_zip64_reads_sizes_after_unrelated_extra_field)
{
	ck_assert_int_eq(zc_zip_new_from_filename(DATADIR "zip64-extra.zip", &zip), 0);
	ck_assert_int_eq(zc_zip_open(zip), 0);
	const struct zc_zip_info *entry = zc_zip_info_next(zip, NULL);
	ck_assert_ptr_nonnull(entry);
	ck_assert_str_eq(zc_zip_info_name(entry), "hello.txt");
	ck_assert_uint_eq(zc_zip_info_size(entry), 6);
	ck_assert_uint_eq(zc_zip_info_compressed_size(entry), 6);
}
END_TEST

START_TEST(test_zip64_rejects_missing_tag)
{
	const uint8_t extra[20] = { 2, 0, 16, 0 };

	ck_assert_int_eq(open_zip_with_extra(extra, sizeof(extra)), -1);
}
END_TEST

START_TEST(test_zip64_rejects_truncated_payload)
{
	const uint8_t extra[12] = { 1, 0, 16, 0 };

	ck_assert_int_eq(open_zip_with_extra(extra, sizeof(extra)), -1);
}
END_TEST

START_TEST(test_zip64_rejects_missing_required_size)
{
	const uint8_t extra[12] = { 1, 0, 8, 0 };

	ck_assert_int_eq(open_zip_with_extra(extra, sizeof(extra)), -1);
}
END_TEST

/*
 * data/test.zip:
 * INDEX NAME              OFFSETS        SIZE CSIZE ENCRYPTED HEADER
 *     0 lib/test_crk.c    72   84   1297 4658 1225  f00e35670cf88aa5e98ae477
 *     1 lib/test_file.c   1386 1398 2596 4464 1210  b73dc9d1b67312692d069a33
 *     2 lib/test_pwgen.c  2686 2698 4072 6879 1386  dbe99c24b7b0836471782106
 *     3 lib/test_pwdict.c 4163 4175 5192 3165 1029  616f68a1e82c05651dc989e8
 */
START_TEST(test_zc_zip_info_encrypted)
{
	const uint8_t header[4][12] = {
		{0xf0, 0x0e, 0x35, 0x67, 0x0c, 0xf8, 0x8a, 0xa5, 0xe9, 0x8a, 0xe4, 0x77},
		{0xb7, 0x3d, 0xc9, 0xd1, 0xb6, 0x73, 0x12, 0x69, 0x2d, 0x06, 0x9a, 0x33},
		{0xdb, 0xe9, 0x9c, 0x24, 0xb7, 0xb0, 0x83, 0x64, 0x71, 0x78, 0x21, 0x06},
		{0x61, 0x6f, 0x68, 0xa1, 0xe8, 0x2c, 0x05, 0x65, 0x1d, 0xc9, 0x89, 0xe8}
	};
	const uint32_t info_size[4] = {4658, 4464, 6879, 3165};
	const uint32_t info_csize[4] = {1225, 1210, 1386, 1029};
	const long info_offset[4] = {84, 1398, 2698, 4175};
	const long info_end[4] = {1297, 2596, 4072, 5192};
	const long info_crypt[4] = {72, 1386, 2686, 4163};
	const char *info_filename[4] = {"lib/test_crk.c",
					"lib/test_file.c",
					"lib/test_pwgen.c",
					"lib/test_pwdict.c"
				       };
	const struct zc_zip_info *info;
	const uint8_t *buf;

	zc_zip_new_from_filename(DATADIR "test.zip", &zip);
	zc_zip_open(zip);

	int i = 0;
	info = zc_zip_info_next(zip, NULL);
	do {
		ck_assert_str_eq(zc_zip_info_name(info), info_filename[i]);
		ck_assert(zc_zip_info_size(info) == info_size[i]);
		ck_assert(zc_zip_info_compressed_size(info) == info_csize[i]);
		ck_assert(zc_zip_info_offset_begin(info) == info_offset[i]);
		ck_assert(zc_zip_info_offset_end(info) == info_end[i]);
		ck_assert(zc_zip_info_crypt_header_offset(info) == info_crypt[i]);
		ck_assert(zc_zip_info_idx(info) == i);
		buf = zc_zip_info_enc_header(info);
		for (int j = 0; j < 12; ++j)
			ck_assert(buf[j] == header[i][j]);
		info = zc_zip_info_next(zip, info);
		++i;
	} while (info);

	ck_assert_int_eq(i, 4);

	zc_zip_close(zip);
}
END_TEST

/*
 * data/test_zyx.zip:
INDEX NAME          OFFSETS              SIZE   CSIZE  ENCRYPTED HEADER
    0 config.guess  70     82     13527  45297  13457  99b22b7def611384fb0f777d
    1 config.h      13609  13621  14388  2331   779    9cb0097b818d14925d82be44
    2 config.h.in   14473  14485  15163  2092   690    c58b0ab4922bb4e72e9c83b8
    3 config.log    15247  15259  23584  33463  8337   0577d617d5a2564eccdea54a
    4 config.status 23671  23683  42786  61989  19115  a42b61ddedb141ea112be7f9
    5 config.sub    42870  42882  52989  35564  10119  1c97f36a3e8d4b2607ee7eda
    6 configure     53072  53084  154479 453798 101407 b253554f291f7bf4fb40ea58
    7 configure.ac  154565 154577 155414 2034   849    28869d160f08532eed9648f7
 */
START_TEST(test_zc_zip_info_encrypted_2)
{
	const uint8_t header[8][12] = {
		{0x99, 0xb2, 0x2b, 0x7d, 0xef, 0x61, 0x13, 0x84, 0xfb, 0x0f, 0x77, 0x7d},
		{0x9c, 0xb0, 0x09, 0x7b, 0x81, 0x8d, 0x14, 0x92, 0x5d, 0x82, 0xbe, 0x44},
		{0xc5, 0x8b, 0x0a, 0xb4, 0x92, 0x2b, 0xb4, 0xe7, 0x2e, 0x9c, 0x83, 0xb8},
		{0x05, 0x77, 0xd6, 0x17, 0xd5, 0xa2, 0x56, 0x4e, 0xcc, 0xde, 0xa5, 0x4a},
		{0xa4, 0x2b, 0x61, 0xdd, 0xed, 0xb1, 0x41, 0xea, 0x11, 0x2b, 0xe7, 0xf9},
		{0x1c, 0x97, 0xf3, 0x6a, 0x3e, 0x8d, 0x4b, 0x26, 0x07, 0xee, 0x7e, 0xda},
		{0xb2, 0x53, 0x55, 0x4f, 0x29, 0x1f, 0x7b, 0xf4, 0xfb, 0x40, 0xea, 0x58},
		{0x28, 0x86, 0x9d, 0x16, 0x0f, 0x08, 0x53, 0x2e, 0xed, 0x96, 0x48, 0xf7},
	};
	const uint32_t info_size[8] = {45297, 2331, 2092, 33463, 61989, 35564, 453798, 2034};
	const uint32_t info_csize[8] = {13457, 779, 690, 8337, 19115, 10119, 101407, 849};
	const long info_offset[8] = {82, 13621, 14485, 15259, 23683, 42882, 53084, 154577};
	const long info_end[8] = {13527, 14388, 15163, 23584,
				  42786, 52989, 154479, 155414
				 };
	const long info_crypt[8] = {70, 13609, 14473, 15247, 23671, 42870, 53072, 154565};
	const char *info_filename[8] = {"config.guess",
					"config.h",
					"config.h.in",
					"config.log",
					"config.status",
					"config.sub",
					"configure",
					"configure.ac"
				       };
	const struct zc_zip_info *info;
	const uint8_t *buf;

	zc_zip_new_from_filename(DATADIR "test_zyx.zip", &zip);
	ck_assert_msg(zc_zip_open(zip) == 0,
		      "zc_zip_open() failed");

	int i = 0;
	info = zc_zip_info_next(zip, NULL);
	do {
		ck_assert_str_eq(zc_zip_info_name(info), info_filename[i]);
		ck_assert(zc_zip_info_size(info) == info_size[i]);
		ck_assert(zc_zip_info_compressed_size(info) == info_csize[i]);
		ck_assert(zc_zip_info_offset_begin(info) == info_offset[i]);
		ck_assert(zc_zip_info_offset_end(info) == info_end[i]);
		ck_assert(zc_zip_info_crypt_header_offset(info) == info_crypt[i]);
		ck_assert(zc_zip_info_idx(info) == i);
		buf = zc_zip_info_enc_header(info);
		for (int j = 0; j < 12; ++j)
			ck_assert(buf[j] == header[i][j]);
		info = zc_zip_info_next(zip, info);
		++i;
	} while (info);

	ck_assert_int_eq(i, 8);

	zc_zip_close(zip);
}
END_TEST

/*
 * data/test_non_encrypted.zip:
 * INDEX NAME        OFFSETS       SIZE  CSIZE ENCRYPTED HEADER
 *     0 config.h    -1 66   1006  2898  940   000000000000000000000000
 *     1 config.h.in -1 1075 1929  2647  854   000000000000000000000000
 *     2 config.log  -1 1997 10537 31002 8540  000000000000000000000000
 */
START_TEST(test_zc_zip_info_non_encrypted)
{
	const uint32_t info_size[3] = {2898, 2647, 31002};
	const uint32_t info_csize[3] = {940, 854, 8540};
	const long info_offset[3] = {66, 1075, 1997};
	const long info_end[3] = {1006, 1929, 10537};
	const char *info_filename[3] = {"config.h",
					"config.h.in",
					"config.log"
				       };
	const struct zc_zip_info *info;
	const uint8_t *buf;

	zc_zip_new_from_filename(DATADIR "test_non_encrypted.zip", &zip);
	zc_zip_open(zip);

	int i = 0;
	info = zc_zip_info_next(zip, NULL);
	do {
		ck_assert_str_eq(zc_zip_info_name(info), info_filename[i]);
		ck_assert(zc_zip_info_size(info) == info_size[i]);
		ck_assert(zc_zip_info_compressed_size(info) == info_csize[i]);
		ck_assert(zc_zip_info_offset_begin(info) == info_offset[i]);
		ck_assert(zc_zip_info_offset_end(info) == info_end[i]);
		ck_assert(zc_zip_info_crypt_header_offset(info) == -1);
		ck_assert(zc_zip_info_idx(info) == i);
		buf = zc_zip_info_enc_header(info);
		for (int j = 0; j < 12; ++j)
			ck_assert(buf[j] == 0);
		info = zc_zip_info_next(zip, info);
		++i;
	} while (info);

	ck_assert_int_eq(i, 3);

	zc_zip_close(zip);
}
END_TEST

Suite *zip_suite(void)
{
	Suite *s;
	TCase *tc_core;

	s = suite_create("ZIP");

	tc_core = tcase_create("Core");

	tcase_add_checked_fixture(tc_core, setup, teardown);
	tcase_add_test(tc_core, test_zc_zip_new);
	tcase_add_test(tc_core, test_zc_zip_open_existant);
	tcase_add_test(tc_core, test_zc_zip_open_nonexistant);
	tcase_add_test(tc_core, test_zc_zip_open_non_zip);
	tcase_add_test(tc_core, test_zc_zip_close_opened);
	tcase_add_test(tc_core, test_zc_zip_info_encrypted);
	tcase_add_test(tc_core, test_zc_zip_info_encrypted_2);
	tcase_add_test(tc_core, test_zc_zip_info_non_encrypted);
	tcase_add_test(tc_core, test_zip64_reads_sizes_after_unrelated_extra_field);
	tcase_add_test(tc_core, test_zip64_rejects_missing_tag);
	tcase_add_test(tc_core, test_zip64_rejects_truncated_payload);
	tcase_add_test(tc_core, test_zip64_rejects_missing_required_size);
	suite_add_tcase(s, tc_core);

	return s;
}

int main(void)
{
	int number_failed;
	Suite *s;
	SRunner *sr;

	s = zip_suite();
	sr = srunner_create(s);

	srunner_run_all(sr, CK_NORMAL);
	number_failed = srunner_ntests_failed(sr);
	srunner_free(sr);

	return (number_failed == 0) ? EXIT_SUCCESS : EXIT_FAILURE;
}
