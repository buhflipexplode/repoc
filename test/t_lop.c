/* SPDX-License-Identifier: 0BSD */
/* Copyright 2026 buhflipexplode */
#include "posix.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "lop.h"
#include "util.h"

static int fails;

#define CHECK(cond, msg) do { \
	if (!(cond)) { \
		fprintf(stderr, "FAIL: %s (line %d)\n", (msg), __LINE__); \
		fails++; \
	} \
} while (0)

int
main(void)
{
	char tmpl[] = "/tmp/repoc-tlop-XXXXXX";
	char *logpath, *curdir;
	struct rp_lop_rec r1, r2;
	struct rp_lop_list list;
	struct rp_lop_cur_list cur;
	char dbuf[64];

	CHECK(mkdtemp(tmpl) != NULL, "mkdtemp");
	logpath = rp_xprintf("%s/build.log", tmpl);
	curdir = rp_xprintf("%s/current", tmpl);
	setenv("REPOC_BUILD_LOG", logpath, 1);
	setenv("REPOC_BUILD_CURRENT_DIR", curdir, 1);

	rp_lop_fmt_dur(0.0, dbuf, sizeof dbuf);
	CHECK(strcmp(dbuf, "0s") == 0, "fmt 0s");
	rp_lop_fmt_dur(0.4, dbuf, sizeof dbuf);
	CHECK(strcmp(dbuf, "<1s") == 0, "fmt <1s");
	rp_lop_fmt_dur(84.0, dbuf, sizeof dbuf);
	CHECK(strcmp(dbuf, "1m 24s") == 0, "fmt 1m 24s");
	rp_lop_fmt_dur(3665.0, dbuf, sizeof dbuf);
	CHECK(strcmp(dbuf, "1h 1m 5s") == 0, "fmt 1h 1m 5s");

	memset(&r1, 0, sizeof r1);
	r1.start_epoch = 1765800000;
	r1.end_epoch = 1765800084;
	r1.pkgbase = (char *)"firefox-bin";
	r1.version = (char *)"140.0-1";
	r1.arch = (char *)"x86_64";
	r1.status = (char *)"ok";
	r1.total_sec = 84.0;
	r1.prepare_sec = 2.0;
	r1.build_sec = 70.0;
	r1.check_sec = 0.0;
	r1.package_sec = 12.0;

	CHECK(rp_lop_append(&r1) == 0, "append r1");
	CHECK(rp_lop_append(&r1) == 0, "append duplicate r1");

	memset(&r2, 0, sizeof r2);
	r2.start_epoch = 1765799000;
	r2.end_epoch = 1765799015;
	r2.pkgbase = (char *)"alsa-lib";
	r2.version = (char *)"1.2.15-1";
	r2.arch = (char *)"x86_64";
	r2.status = (char *)"ok";
	r2.total_sec = 15.0;
	r2.prepare_sec = 1.0;
	r2.build_sec = 11.0;
	r2.check_sec = 1.0;
	r2.package_sec = 2.0;
	CHECK(rp_lop_append(&r2) == 0, "append r2");

	rp_lop_list_init(&list);
	CHECK(rp_lop_load_default(&list) == 0, "load default");
	CHECK(list.n == 2, "deduplicated count == 2");
	if (list.n == 2) {
		CHECK(strcmp(list.v[0].pkgbase, "alsa-lib") == 0, "sorted first == alsa-lib");
		CHECK(strcmp(list.v[1].pkgbase, "firefox-bin") == 0, "sorted second == firefox-bin");
		CHECK(list.v[1].build_sec > 69.5 && list.v[1].build_sec < 70.5, "phase build_sec parsed");
	}
	rp_lop_list_free(&list);

	CHECK(rp_lop_state_write(getpid(), "mesa", "25.0-1", "x86_64",
	    1765800100, "build", 1765800105) == 0, "write live state");
	rp_lop_cur_list_init(&cur);
	CHECK(rp_lop_scan_current(&cur) == 0, "scan current");
	CHECK(cur.n == 1, "one active build found");
	if (cur.n == 1) {
		CHECK(cur.v[0].pid == getpid(), "active pid matches");
		CHECK(strcmp(cur.v[0].pkgbase, "mesa") == 0, "active pkgbase matches");
		CHECK(strcmp(cur.v[0].phase, "build") == 0, "active phase matches");
	}
	rp_lop_cur_list_free(&cur);
	rp_lop_state_remove(getpid());

	rp_lop_cur_list_init(&cur);
	CHECK(rp_lop_scan_current(&cur) == 0 && cur.n == 0, "removed state gone");
	rp_lop_cur_list_free(&cur);

	unlink(logpath);
	rmdir(curdir);
	rmdir(tmpl);
	free(logpath);
	free(curdir);

	if (fails != 0)
		return 1;
	printf("t_lop: ok\n");
	return 0;
}
