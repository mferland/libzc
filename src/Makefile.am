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

EXTRA_DIST = \
	mask_scanner.h \
	vulkan-bruteforce.comp \
	vulkan_shader.inc \
	update-vulkan-shader.sh
CLEANFILES =
ACLOCAL_AMFLAGS = -I m4 ${ACLOCAL_FLAGS}
AM_MAKEFLAGS = --no-print-directory

AM_CPPFLAGS = \
	-include $(top_builddir)/config.h \
	-DSYSCONFDIR=\""$(sysconfdir)"\" \
	-DLIBEXECDIR=\""$(libexecdir)"\" \
	$(VULKAN_CFLAGS)

AM_CFLAGS = \
	-Wall -Wextra \
	-ffunction-sections \
	-fdata-sections

noinst_LIBRARIES = libyazc-core.a
libyazc_core_a_SOURCES = \
	compat.c \
	compat.h \
	crc32.h \
	decrypt_byte.h \
	find_password.c \
	inflate.c \
	inflate.h \
	log.c \
	log.h \
	markov.c \
	markov.h \
	list.h \
	mask_scanner.l \
	mask_parser.y \
	plaintext_attack.c \
	plaintext.h \
	plaintext_reduce.c \
	pwstream.c \
	pwstream.h \
	pool.c \
	pool.h \
	bruteforce.c \
	bruteforce.h \
	dictionary.c \
	dictionary.h \
	plaintext.c \
	zip.c \
	zip.h \
	qsort.h \
	qsort_inline.h \
	qsort.c \
	uniq.c \
	vulkan.c \
	vulkan.h \
	vulkan_search.c \
	vulkan_search.h \
	zc.c \
	zc.h

bin_PROGRAMS = yazc
yazc_SOURCES = \
	yazc.c \
	yazc-bruteforce.c \
	yazc-dictionary.c \
	yazc-plaintext.c \
	yazc-vulkan.c \
	yazc-info.c \
	yazc.h
yazc_CFLAGS = $(AM_CFLAGS)
yazc_LDADD = libyazc-core.a -lm $(ZLIB_LIBS) $(VULKAN_LIBS)

dist_man_MANS = yazc.1
docdir = $(datadir)/doc/yazc
dist_doc_DATA = $(top_srcdir)/README.md

update-vulkan-shader:
	$(SHELL) $(srcdir)/update-vulkan-shader.sh $(srcdir)
.PHONY: update-vulkan-shader

BUILT_SOURCES = mask_parser.c mask_parser.h mask_scanner.c

YACC = bison -o y.tab.c
AM_YFLAGS = -d
LEX = flex
