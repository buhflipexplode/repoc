# SPDX-License-Identifier: 0BSD
# Copyright 2025 buhflipexplode
#
# POSIX make.
#
#   make [all]            build repoc, repoc-build, repoc-lint, repoc-compare
#                         and librepoc.a
#   make check            build and run the unit tests (sh test/run.sh)
#   make install          install under $(DESTDIR)$(PREFIX)
#   make clean
#
# Sanitizer build of everything:
#   make clean && make check CFLAGS='-g -O1 -fsanitize=address,undefined'

CC = cc
STD = -std=c99
WARN = -Wall -Wextra -Werror -pedantic
CFLAGS = -O2
CPPFLAGS =
LDFLAGS =
LIBS = -larchive -lcrypto -lzstd -lz -lcurl

PREFIX = /usr/local
BINDIR = $(PREFIX)/bin
MANDIR = $(PREFIX)/share/man
DESTDIR =

HDRS = src/posix.h src/util.h src/version.h src/vercmp.h \
	src/kv.h src/mtree.h src/spdx.h src/policy.h src/conf.h src/meta.h \
	src/elf.h src/sig.h src/pkg.h src/recipe.h src/closure.h src/compare.h \
	src/cli.h src/lint.h src/dbread.h src/db.h src/cmdcommon.h \
	src/finalize.h src/sandbox_podman.h src/build.h src/lop.h \
	src/localdb.h src/fetch.h src/sync.h src/resolve.h src/scriptlet.h \
	src/trans.h src/query.h \
	src/sh_harness.inc src/sh_phase.inc

LIBOBJ = src/util.o src/vercmp.o src/kv.o src/mtree.o src/spdx.o \
	src/policy.o src/conf.o src/meta.o src/elf.o src/sig.o src/pkg.o \
	src/recipe.o src/closure.o src/compare.o src/cli.o src/finalize.o \
	src/lint.o src/dbread.o src/db.o src/cmdcommon.o \
	src/sandbox_podman.o src/build.o src/lop.o \
	src/localdb.o src/fetch.o src/sync.o src/resolve.o src/scriptlet.o \
	src/trans.o src/query.o

TESTS = t_util t_vercmp t_kv t_mtree t_spdx t_policy t_conf t_pkg \
	t_recipe t_closure t_cli t_compare t_sandbox t_build t_elf t_sig \
	t_db t_fuzz t_localdb t_resolve t_trans t_lop

.SUFFIXES: .c .o

all: repoc repoc-build repoc-lint repoc-compare repoc-add repoc-remove repoc-key repolop

.c.o:
	$(CC) $(STD) $(WARN) $(CFLAGS) $(CPPFLAGS) -Isrc -c -o $@ $<

$(LIBOBJ) src/cmd/repoc_main.o src/cmd/build_main.o src/cmd/lint_main.o \
	src/cmd/compare_main.o src/cmd/add_main.o src/cmd/remove_main.o \
	src/cmd/key_main.o src/cmd/lop_main.o: $(HDRS)

src/sh_harness.inc: src/sh/harness.sh src/sh/tocstr.sed
	sed -f src/sh/tocstr.sed src/sh/harness.sh > $@

src/sh_phase.inc: src/sh/phase.sh src/sh/tocstr.sed
	sed -f src/sh/tocstr.sed src/sh/phase.sh > $@

librepoc.a: $(LIBOBJ)
	rm -f $@
	ar rc $@ $(LIBOBJ)

repoc: src/cmd/repoc_main.o librepoc.a
	$(CC) $(LDFLAGS) $(CFLAGS) -o $@ src/cmd/repoc_main.o librepoc.a $(LIBS)

repoc-build: src/cmd/build_main.o librepoc.a
	$(CC) $(LDFLAGS) $(CFLAGS) -o $@ src/cmd/build_main.o librepoc.a $(LIBS)

repoc-lint: src/cmd/lint_main.o librepoc.a
	$(CC) $(LDFLAGS) $(CFLAGS) -o $@ src/cmd/lint_main.o librepoc.a $(LIBS)

repoc-compare: src/cmd/compare_main.o librepoc.a
	$(CC) $(LDFLAGS) $(CFLAGS) -o $@ src/cmd/compare_main.o librepoc.a $(LIBS)

repoc-add: src/cmd/add_main.o librepoc.a
	$(CC) $(LDFLAGS) $(CFLAGS) -o $@ src/cmd/add_main.o librepoc.a $(LIBS)

repoc-remove: src/cmd/remove_main.o librepoc.a
	$(CC) $(LDFLAGS) $(CFLAGS) -o $@ src/cmd/remove_main.o librepoc.a $(LIBS)

repoc-key: src/cmd/key_main.o librepoc.a
	$(CC) $(LDFLAGS) $(CFLAGS) -o $@ src/cmd/key_main.o librepoc.a $(LIBS)

repolop: src/cmd/lop_main.o librepoc.a
	$(CC) $(LDFLAGS) $(CFLAGS) -o $@ src/cmd/lop_main.o librepoc.a $(LIBS)

tests: librepoc.a
	for t in $(TESTS); do \
		$(CC) $(STD) $(WARN) $(CFLAGS) $(CPPFLAGS) -Isrc -Itest \
			$(LDFLAGS) -o test/$$t test/$$t.c librepoc.a $(LIBS) \
			|| exit 1; \
	done

check: all tests
	REPOC_BUILD=`pwd` sh test/run.sh

install: all
	mkdir -p $(DESTDIR)$(BINDIR) $(DESTDIR)$(MANDIR)/man1
	cp repoc repoc-build repoc-lint repoc-compare repoc-add repoc-remove repoc-key repolop $(DESTDIR)$(BINDIR)/
	chmod 755 $(DESTDIR)$(BINDIR)/repoc $(DESTDIR)$(BINDIR)/repoc-build \
		$(DESTDIR)$(BINDIR)/repoc-lint $(DESTDIR)$(BINDIR)/repoc-compare \
		$(DESTDIR)$(BINDIR)/repoc-add $(DESTDIR)$(BINDIR)/repoc-remove \
		$(DESTDIR)$(BINDIR)/repoc-key $(DESTDIR)$(BINDIR)/repolop
	cp man/repolop.1 $(DESTDIR)$(MANDIR)/man1/repolop.1
	chmod 644 $(DESTDIR)$(MANDIR)/man1/repolop.1

clean:
	rm -f repoc repoc-build repoc-lint repoc-compare repoc-add repoc-remove repoc-key repolop librepoc.a src/*.o src/cmd/*.o src/sh_harness.inc src/sh_phase.inc
	for t in $(TESTS); do rm -f test/$$t; done
