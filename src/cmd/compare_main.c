/* SPDX-License-Identifier: 0BSD */
/* Copyright 2025 buhflipexplode */
/*
 * repoc-compare: compares two packages (entries, metadata, contents) and
 * tells whether the two builds are the same.
 */
#include "posix.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "cli.h"
#include "compare.h"
#include "version.h"

enum { C_VERSION = 1, C_HELP, C_VARY, C_QUIET, C_DEBUG };

struct opts {
	int version, help;
	struct rp_sl varying;
};

static const struct rp_opt defs[] = {
	{ "version", 'V', 0, C_VERSION },
	{ "help", 'h', 0, C_HELP },
	{ "vary", 0, 1, C_VARY },
	{ "quiet", 'q', 0, C_QUIET },
	{ "debug", 0, 0, C_DEBUG },
	{ NULL, 0, 0, 0 }
};

static int
on_opt(int id, const char *arg, void *ctx, struct rp_err *e)
{
	struct opts *o = ctx;

	(void)e;
	switch (id) {
	case C_VERSION:
		o->version = 1;
		break;
	case C_HELP:
		o->help = 1;
		break;
	case C_VARY:
		rp_sl_add(&o->varying, arg);
		break;
	case C_QUIET:
		rp_quiet = 1;
		break;
	case C_DEBUG:
		rp_debug = 1;
		break;
	default:
		break;
	}
	return 0;
}

static void
usage(FILE *f)
{
	fprintf(f,
	    "usage: repoc-compare [--vary PATH]... <package-a> <package-b>\n"
	    "       repoc-compare -V | -h\n"
	    "Status 0: equal; 1: different; 11: only the compressed bytes "
	    "differ.\n");
}

static int
cmd_compare(const struct opts *o, const struct rp_sl *t)
{
	struct rp_buf rep;
	struct rp_err e;
	int rc;

	if (t->n != 2) {
		rp_cli_errorf("two package files are needed");
		return 2;
	}
	rp_buf_init(&rep);
	rc = rp_compare(t->v[0], t->v[1], o->varying.n > 0 ? &o->varying : NULL,
	    &rep, &e);
	if (rc < 0) {
		rp_cli_error(&e);
		return rp_cli_status(rc);
	}
	if (rep.p != NULL)
		fputs(rep.p, stdout);
	rp_buf_free(&rep);
	if (rc == RP_CMP_EQUAL) {
		if (!rp_quiet)
			printf("equal\n");
		return 0;
	}
	/* 1: a difference; 11: only the compressed bytes differ */
	return rc == RP_CMP_BYTES_ONLY ? 11 : 1;
}

int
main(int argc, char **argv)
{
	struct opts o;
	struct rp_sl ops;
	struct rp_err e;
	int rc;

	rp_prog = "repoc-compare";
	memset(&o, 0, sizeof o);
	rp_sl_init(&o.varying);
	rp_sl_init(&ops);
	rc = rp_cli_parse(argc, argv, defs, on_opt, &o, &ops, &e);
	if (rc != 0) {
		rp_cli_error(&e);
		usage(stderr);
		rp_sl_free(&o.varying);
		rp_sl_free(&ops);
		return rp_cli_status(rc);
	}
	if (o.version) {
		printf("repoc-compare %s\n", REPOC_VERSION);
		rp_sl_free(&o.varying);
		rp_sl_free(&ops);
		return 0;
	}
	if (o.help) {
		usage(stdout);
		rp_sl_free(&o.varying);
		rp_sl_free(&ops);
		return 0;
	}
	rc = cmd_compare(&o, &ops);
	rp_sl_free(&o.varying);
	rp_sl_free(&ops);
	return rc;
}
