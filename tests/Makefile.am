# Copyright (C) 2012-2021 Marc Ferland
#
# This program is free software: you can redistribute it and/or modify
# it under the terms of the GNU General Public License as published by
# the Free Software Foundation, either version 3 of the License, or
# (at your option) any later version.
#
# This program is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU General Public License for more details.
#
# You should have received a copy of the GNU General Public License
# along with this program.  If not, see <http://www.gnu.org/licenses/>.

TESTS = basic compat zip pwstream pool bruteforce dictionary markov reduce plaintext_password plaintext vulkan_search cli vulkan-cli
TESTS_ENVIRONMENT = YAZC='$(abs_top_builddir)/src/yazc'; export YAZC;

check_PROGRAMS = basic \
	compat \
	zip \
	pwstream \
	pool \
	bruteforce \
	dictionary \
	markov \
	reduce \
	plaintext_password \
	plaintext \
	vulkan_search

AM_CPPFLAGS = -Wall -Wextra -DDATADIR='"$(srcdir)/"' @CPPFLAGS@

EXTRA_DIST = noradi.zip \
	bruteforce_max_length.zip \
	bruteforce_mixed_methods.zip \
	bruteforce_one_char.zip \
	bruteforce_special_chars.zip \
	bruteforce_unsupported_method.zip \
	mask_options.zip \
	pay.zip \
	pw.txt \
	stored.zip \
	test_non_encrypted.zip \
	test.zip \
	test_zyx.zip \
	zip64-extra.zip \
	dict.txt \
	markov.txt \
	cli \
	vulkan-cli

TEST_CORE = $(top_builddir)/src/libyazc-core.a -lm $(ZLIB_LIBS)

# basic functions test
basic_SOURCES = check_basic.c
basic_CFLAGS = @CHECK_CFLAGS@ -I$(top_srcdir)/src
basic_LDADD = $(TEST_CORE) @CHECK_LIBS@

# compatibility functions
compat_SOURCES = check_compat.c
compat_CFLAGS = @CHECK_CFLAGS@ -I$(top_srcdir)/src
compat_LDADD = $(TEST_CORE) @CHECK_LIBS@

# zc_zip related functions
zip_SOURCES = check_zip.c
zip_CFLAGS = @CHECK_CFLAGS@ -I$(top_srcdir)/src
zip_LDADD = $(TEST_CORE) @CHECK_LIBS@

# zc_bruteforce related functions
bruteforce_SOURCES = check_bruteforce.c
bruteforce_CFLAGS = @CHECK_CFLAGS@ -I$(top_srcdir)/src
bruteforce_LDADD = $(TEST_CORE) @CHECK_LIBS@

# zc_dictionary related functions
dictionary_SOURCES = check_dictionary.c
dictionary_CFLAGS = @CHECK_CFLAGS@ -I$(top_srcdir)/src
dictionary_LDADD = $(TEST_CORE) @CHECK_LIBS@

# Markov model functions
markov_SOURCES = check_markov.c
markov_CFLAGS = @CHECK_CFLAGS@ -I$(top_srcdir)/src
markov_LDADD = $(TEST_CORE) @CHECK_LIBS@

# pwstream related functions
pwstream_SOURCES = check_pwstream.c
pwstream_CFLAGS = @CHECK_CFLAGS@ -I$(top_srcdir)/src
pwstream_LDADD = $(TEST_CORE) @CHECK_LIBS@

# pool related functions
pool_SOURCES = check_pool.c
pool_CFLAGS = @CHECK_CFLAGS@ -I$(top_srcdir)/src
pool_LDADD = $(TEST_CORE) @CHECK_LIBS@

# reduce related functions
reduce_SOURCES = check_reduce.c test_plaintext.h
reduce_CFLAGS = @CHECK_CFLAGS@ -I$(top_srcdir)/src
reduce_LDADD = $(TEST_CORE) @CHECK_LIBS@

# plaintext password functions
plaintext_password_SOURCES = check_plaintext_password.c
plaintext_password_CFLAGS = @CHECK_CFLAGS@ -I$(top_srcdir)/src
plaintext_password_LDADD = $(TEST_CORE) @CHECK_LIBS@

# plaintext related functions
plaintext_SOURCES = check_plaintext.c
plaintext_CFLAGS = @CHECK_CFLAGS@ -I$(top_srcdir)/src
plaintext_LDADD = $(TEST_CORE) @CHECK_LIBS@

# Vulkan search-space helpers (does not require a Vulkan device)
vulkan_search_SOURCES = check_vulkan_search.c
vulkan_search_CFLAGS = @CHECK_CFLAGS@ -I$(top_srcdir)/src
vulkan_search_LDADD = $(TEST_CORE) @CHECK_LIBS@
