/* SPDX-License-Identifier: 0BSD */
/* Copyright 2026 buhflipexplode */
/*
 * repolop: Gentoo genlop-style compile-time tracker for repoc-build recipes.
 */
#include "posix.h"

#include <ctype.h>
#include <dirent.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "cli.h"
#include "lop.h"
#include "util.h"
#include "version.h"

enum {
	L_LIST = 1, L_TIME, L_CURRENT, L_INFO, L_SEARCH, L_FILE,
	L_DBPATH, L_VERBOSE, L_VERSION, L_HELP
};

struct opts {
	int list;
	int show_time;
	int current;
	int info;
	int verbose;
	int version;
	int help;
	const char *search;
	const char *dbpath;
	struct rp_sl files;
};

static const struct rp_opt defs[] = {
	{ "list", 'l', 0, L_LIST },
	{ "time", 't', 0, L_TIME },
	{ "current", 'c', 0, L_CURRENT },
	{ "info", 'i', 0, L_INFO },
	{ "search", 's', 1, L_SEARCH },
	{ "file", 'f', 1, L_FILE },
	{ "dbpath", 'b', 1, L_DBPATH },
	{ "verbose", 'v', 0, L_VERBOSE },
	{ "version", 'V', 0, L_VERSION },
	{ "help", 'h', 0, L_HELP },
	{ NULL, 0, 0, 0 }
};

static int
on_opt(int id, const char *arg, void *ctx, struct rp_err *e)
{
	struct opts *o = ctx;

	(void)e;
	switch (id) {
	case L_LIST: o->list = 1; break;
	case L_TIME: o->show_time = 1; break;
	case L_CURRENT: o->current = 1; break;
	case L_INFO: o->info = 1; break;
	case L_SEARCH: o->search = arg; break;
	case L_FILE: rp_sl_add(&o->files, arg); break;
	case L_DBPATH: o->dbpath = arg; break;
	case L_VERBOSE: o->verbose = 1; break;
	case L_VERSION: o->version = 1; break;
	case L_HELP: o->help = 1; break;
	default: break;
	}
	return 0;
}

static void
usage(FILE *f)
{
	fprintf(f,
	    "usage: repolop [-ltciv] [-s pattern] [-f logfile] [-b dbpath] [pkg...]\n"
	    "\n"
	    "Compile-time tracker for repoc-build recipes.\n"
	    "\n"
	    "Options:\n"
	    "  -l, --list            Chronological build history\n"
	    "  -t, --time            Compile time history and average for pkg(s)\n"
	    "  -c, --current         Show currently compiling repoc-build recipe(s) and ETA\n"
	    "  -i, --info            Show build count, min/avg/max/last time, and installed version\n"
	    "  -s, --search PATTERN  Filter packages by case-insensitive substring\n"
	    "  -f, --file LOGFILE    Read build log from LOGFILE (repeatable)\n"
	    "  -b, --dbpath DIR      Local repoc DB path (default: /var/lib/repoc)\n"
	    "  -v, --verbose         Show per-phase prepare/build/check/package breakdown\n"
	    "  -V, --version         Print version and exit\n"
	    "  -h, --help            Print this usage summary and exit\n");
}

static int
str_icontains(const char *hay, const char *needle)
{
	size_t nlen;

	if (needle == NULL || needle[0] == '\0')
		return 1;
	nlen = strlen(needle);
	for (; *hay != '\0'; hay++) {
		size_t i = 0;

		while (i < nlen && hay[i] != '\0' &&
		    tolower((unsigned char)hay[i]) ==
		    tolower((unsigned char)needle[i]))
			i++;
		if (i == nlen)
			return 1;
	}
	return 0;
}

static int
pkg_matches(const char *pkgbase, const struct opts *o, const struct rp_sl *pkgs)
{
	size_t i;

	if (o->search != NULL && !str_icontains(pkgbase, o->search))
		return 0;
	if (pkgs->n == 0)
		return 1;
	for (i = 0; i < pkgs->n; i++) {
		if (strcmp(pkgbase, pkgs->v[i]) == 0)
			return 1;
	}
	return 0;
}

static void
collect_unique_pkgs(const struct rp_lop_list *l, const struct opts *o,
    const struct rp_sl *filter, struct rp_sl *out)
{
	size_t i;

	if (filter->n > 0 && o->search == NULL) {
		for (i = 0; i < filter->n; i++) {
			if (!rp_sl_has(out, filter->v[i]))
				rp_sl_add(out, filter->v[i]);
		}
		return;
	}
	for (i = 0; i < l->n; i++) {
		if (!pkg_matches(l->v[i].pkgbase, o, filter))
			continue;
		if (!rp_sl_has(out, l->v[i].pkgbase))
			rp_sl_add(out, l->v[i].pkgbase);
	}
}

static char *
lookup_installed_ver(const char *dbpath, const char *pkgbase)
{
	char *ldir;
	DIR *d;
	struct dirent *de;
	char *found = NULL;
	size_t plen = strlen(pkgbase);

	if (dbpath == NULL)
		dbpath = "/var/lib/repoc";
	ldir = rp_xprintf("%s/local", dbpath);
	d = opendir(ldir);
	free(ldir);
	if (d == NULL)
		return NULL;
	while ((de = readdir(d)) != NULL) {
		const char *name = de->d_name;
		const char *dash1, *dash2;

		if (name[0] == '.')
			continue;
		/* Format: <pkgname>-<pkgver>-<pkgrel> */
		dash2 = strrchr(name, '-');
		if (dash2 == NULL || dash2 == name)
			continue;
		dash1 = dash2 - 1;
		while (dash1 > name && *dash1 != '-')
			dash1--;
		if (*dash1 != '-')
			continue;
		if ((size_t)(dash1 - name) == plen &&
		    memcmp(name, pkgbase, plen) == 0) {
			found = rp_xstrdup(dash1 + 1);
			break;
		}
	}
	closedir(d);
	return found;
}

static void
print_phase_breakdown(const struct rp_lop_rec *r)
{
	char dp[32], db[32], dc[32], dk[32];

	rp_lop_fmt_dur(r->prepare_sec, dp, sizeof dp);
	rp_lop_fmt_dur(r->build_sec, db, sizeof db);
	rp_lop_fmt_dur(r->check_sec, dc, sizeof dc);
	rp_lop_fmt_dur(r->package_sec, dk, sizeof dk);
	printf("      phases: prepare=%s  build=%s  check=%s  package=%s\n",
	    dp, db, dc, dk);
}

static int
cmd_list(const struct rp_lop_list *l, const struct opts *o,
    const struct rp_sl *pkgs)
{
	size_t i, shown = 0;

	for (i = 0; i < l->n; i++) {
		const struct rp_lop_rec *r = &l->v[i];
		char tbuf[32], dbuf[32];

		if (!pkg_matches(r->pkgbase, o, pkgs))
			continue;
		rp_lop_fmt_time(r->end_epoch ? r->end_epoch : r->start_epoch,
		    tbuf, sizeof tbuf);
		rp_lop_fmt_dur(r->total_sec, dbuf, sizeof dbuf);
		printf("  %s >>> %s-%s (%s) [%s] %s\n",
		    tbuf, r->pkgbase, r->version, r->arch, r->status, dbuf);
		if (o->verbose)
			print_phase_breakdown(r);
		shown++;
	}
	if (shown == 0)
		printf("No matching build records found.\n");
	return 0;
}

static int
cmd_time(const struct rp_lop_list *l, const struct opts *o,
    const struct rp_sl *pkgs)
{
	struct rp_sl names;
	size_t p, i;

	rp_sl_init(&names);
	collect_unique_pkgs(l, o, pkgs, &names);
	if (names.n == 0) {
		printf("No matching build records found.\n");
		rp_sl_free(&names);
		return 0;
	}
	for (p = 0; p < names.n; p++) {
		const char *pkg = names.v[p];
		size_t count = 0, ok_count = 0;
		double ok_sum = 0.0;

		if (p > 0)
			printf("\n");
		printf(" * %s\n", pkg);
		for (i = 0; i < l->n; i++) {
			const struct rp_lop_rec *r = &l->v[i];
			char tbuf[32], dbuf[32];

			if (strcmp(r->pkgbase, pkg) != 0)
				continue;
			rp_lop_fmt_time(r->end_epoch ? r->end_epoch : r->start_epoch,
			    tbuf, sizeof tbuf);
			rp_lop_fmt_dur(r->total_sec, dbuf, sizeof dbuf);
			printf("     %s: %s-%s [%s]  %s\n",
			    tbuf, r->pkgbase, r->version, r->status, dbuf);
			if (o->verbose)
				print_phase_breakdown(r);
			count++;
			if (strcmp(r->status, "ok") == 0) {
				ok_sum += r->total_sec;
				ok_count++;
			}
		}
		if (count == 0) {
			printf("     (no recorded builds)\n");
		} else if (ok_count > 0) {
			char abuf[32];

			rp_lop_fmt_dur(ok_sum / (double)ok_count, abuf,
			    sizeof abuf);
			printf("     average build time: %s (%lu successful build%s)\n",
			    abuf, (unsigned long)ok_count,
			    ok_count == 1 ? "" : "s");
		} else {
			printf("     average build time: N/A (0 successful builds)\n");
		}
	}
	rp_sl_free(&names);
	return 0;
}

static int
cmd_info(const struct rp_lop_list *l, const struct opts *o,
    const struct rp_sl *pkgs)
{
	struct rp_sl names;
	size_t p, i;

	rp_sl_init(&names);
	collect_unique_pkgs(l, o, pkgs, &names);
	if (names.n == 0) {
		printf("No matching build records found.\n");
		rp_sl_free(&names);
		return 0;
	}
	for (p = 0; p < names.n; p++) {
		const char *pkg = names.v[p];
		size_t total = 0, ok_n = 0, fail_n = 0;
		double min_s = -1.0, max_s = 0.0, sum_s = 0.0, last_s = 0.0;
		double sum_prep = 0.0, sum_bld = 0.0, sum_chk = 0.0, sum_pkg = 0.0;
		int64_t last_ep = 0;
		const char *last_ver = NULL;
		char *inst_ver;

		for (i = 0; i < l->n; i++) {
			const struct rp_lop_rec *r = &l->v[i];

			if (strcmp(r->pkgbase, pkg) != 0)
				continue;
			total++;
			last_ep = r->end_epoch ? r->end_epoch : r->start_epoch;
			last_s = r->total_sec;
			last_ver = r->version;
			if (strcmp(r->status, "ok") == 0) {
				ok_n++;
				sum_s += r->total_sec;
				sum_prep += r->prepare_sec;
				sum_bld += r->build_sec;
				sum_chk += r->check_sec;
				sum_pkg += r->package_sec;
				if (min_s < 0.0 || r->total_sec < min_s)
					min_s = r->total_sec;
				if (r->total_sec > max_s)
					max_s = r->total_sec;
			} else {
				fail_n++;
			}
		}

		if (p > 0)
			printf("\n");
		printf("Package          : %s\n", pkg);
		inst_ver = lookup_installed_ver(o->dbpath, pkg);
		printf("Installed        : %s\n", inst_ver != NULL ? inst_ver : "not installed");
		free(inst_ver);
		printf("Builds           : %lu total (%lu ok, %lu failed)\n",
		    (unsigned long)total, (unsigned long)ok_n,
		    (unsigned long)fail_n);
		if (total > 0) {
			char tbuf[32], lbuf[32];

			rp_lop_fmt_time(last_ep, tbuf, sizeof tbuf);
			rp_lop_fmt_dur(last_s, lbuf, sizeof lbuf);
			printf("Last Build       : %s (%s, %s)\n",
			    tbuf, last_ver != NULL ? last_ver : "", lbuf);
		}
		if (ok_n > 0) {
			char bmin[32], bavg[32], bmax[32];

			rp_lop_fmt_dur(min_s, bmin, sizeof bmin);
			rp_lop_fmt_dur(sum_s / (double)ok_n, bavg, sizeof bavg);
			rp_lop_fmt_dur(max_s, bmax, sizeof bmax);
			printf("Compile Time     : min %s / avg %s / max %s\n",
			    bmin, bavg, bmax);
			if (o->verbose) {
				char bp[32], bb[32], bc[32], bk[32];

				rp_lop_fmt_dur(sum_prep / (double)ok_n, bp, sizeof bp);
				rp_lop_fmt_dur(sum_bld / (double)ok_n, bb, sizeof bb);
				rp_lop_fmt_dur(sum_chk / (double)ok_n, bc, sizeof bc);
				rp_lop_fmt_dur(sum_pkg / (double)ok_n, bk, sizeof bk);
				printf("Avg Phases       : prepare=%s  build=%s  check=%s  package=%s\n",
				    bp, bb, bc, bk);
			}
		}
	}
	rp_sl_free(&names);
	return 0;
}

static int
cmd_current(const struct rp_lop_list *l)
{
	struct rp_lop_cur_list cur;
	size_t i, j;
	int64_t now = (int64_t)time(NULL);

	rp_lop_cur_list_init(&cur);
	rp_lop_scan_current(&cur);
	if (cur.n == 0) {
		printf("No active repoc-build processes.\n");
		rp_lop_cur_list_free(&cur);
		return 0;
	}
	for (i = 0; i < cur.n; i++) {
		const struct rp_lop_cur *c = &cur.v[i];
		double elapsed = (double)(now - c->start_epoch);
		double ok_sum = 0.0;
		size_t ok_n = 0;
		char ebuf[32], etabuf[64];

		if (elapsed < 0.0)
			elapsed = 0.0;
		rp_lop_fmt_dur(elapsed, ebuf, sizeof ebuf);

		for (j = 0; j < l->n; j++) {
			if (strcmp(l->v[j].pkgbase, c->pkgbase) == 0 &&
			    strcmp(l->v[j].status, "ok") == 0) {
				ok_sum += l->v[j].total_sec;
				ok_n++;
			}
		}
		if (ok_n > 0) {
			double avg = ok_sum / (double)ok_n;
			double rem = avg - elapsed;

			if (rem <= 0.0) {
				char abuf[32];

				rp_lop_fmt_dur(avg, abuf, sizeof abuf);
				snprintf(etabuf, sizeof etabuf,
				    "over average (%s)", abuf);
			} else {
				char rbuf[32];

				rp_lop_fmt_dur(rem, rbuf, sizeof rbuf);
				snprintf(etabuf, sizeof etabuf, "~%s remaining",
				    rbuf);
			}
		} else {
			snprintf(etabuf, sizeof etabuf,
			    "unknown (no prior builds)");
		}

		printf(" * %s-%s (pid %ld, phase: %s)\n",
		    c->pkgbase, c->version, (long)c->pid, c->phase);
		printf("     elapsed: %s\n", ebuf);
		printf("     ETA    : %s\n", etabuf);
	}
	rp_lop_cur_list_free(&cur);
	return 0;
}

int
main(int argc, char **argv)
{
	struct opts o;
	struct rp_sl ops;
	struct rp_err e;
	struct rp_lop_list log;
	int rc, status = 0;
	size_t i;

	rp_prog = "repolop";
	memset(&o, 0, sizeof o);
	rp_sl_init(&o.files);
	rp_sl_init(&ops);
	rc = rp_cli_parse(argc, argv, defs, on_opt, &o, &ops, &e);
	if (rc != 0) {
		rp_cli_error(&e);
		usage(stderr);
		rp_sl_free(&o.files);
		rp_sl_free(&ops);
		return rp_cli_status(rc);
	}
	if (o.version) {
		printf("repolop %s\n", REPOC_VERSION);
		rp_sl_free(&o.files);
		rp_sl_free(&ops);
		return 0;
	}
	if (o.help) {
		usage(stdout);
		rp_sl_free(&o.files);
		rp_sl_free(&ops);
		return 0;
	}

	if (!o.list && !o.show_time && !o.current && !o.info) {
		if (o.search != NULL)
			o.list = 1;
		else if (ops.n > 0)
			o.show_time = 1;
		else {
			usage(stderr);
			rp_sl_free(&o.files);
			rp_sl_free(&ops);
			return 2;
		}
	}

	rp_lop_list_init(&log);
	if (o.files.n > 0) {
		for (i = 0; i < o.files.n; i++) {
			if (rp_lop_load_file(o.files.v[i], &log) != 0) {
				rp_cli_errorf("cannot open build log \"%s\"",
				    o.files.v[i]);
				status = 1;
			}
		}
		rp_lop_dedup_and_sort(&log);
	} else {
		rp_lop_load_default(&log);
	}

	if (status == 0) {
		if (o.current)
			status = cmd_current(&log);
		if (status == 0 && o.list)
			status = cmd_list(&log, &o, &ops);
		if (status == 0 && o.show_time)
			status = cmd_time(&log, &o, &ops);
		if (status == 0 && o.info)
			status = cmd_info(&log, &o, &ops);
	}

	rp_lop_list_free(&log);
	rp_sl_free(&o.files);
	rp_sl_free(&ops);
	return status;
}
