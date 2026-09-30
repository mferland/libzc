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

if USE_CHECK
MAYBE_TESTS = tests
endif
SUBDIRS = src $(MAYBE_TESTS)
ACLOCAL_AMFLAGS = -I m4

EXTRA_DIST = \
	scripts/benchmark-attacks.sh \
	scripts/benchmark-markov.sh \
	scripts/benchmark-vulkan.sh \
	data/bruteforce-6char.zip \
	data/bruteforce-7char.zip \
	data/bruteforce-8char.zip \
	data/markov-benchmark.txt \
	data/perfdata_ctext.zip \
	data/perfdata_ptext.zip
