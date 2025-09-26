/* SPDX-License-Identifier: 0BSD */
/* Copyright 2025 buhflipexplode */
/*
 * repoc: the operations that work item W5 provides: -Qk on package files,
 * -V and -h.  The other operations (-S, -U, -R, -Q queries, -F, -D, -T) belong
 * to W7 and W8.  The license check and the comparison of two packages are the
 * separate programs repoc-lint and repoc-compare.
 */
#include "posix.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "cli.h"
#include "cmdcommon.h"
#include "lint.h"
#include "pkg.h"
#include "version.h"

enum {
	O_SYNC = 1, O_UPGRADE, O_REMOVE, O_QUERY, O_FILES, O_DATABASE, O_DEPTEST,
	O_VERSION, O_HELP, O_CHECK, O_CONFIG, O_REPO, O_POLICY, O_QUIET,
	O_DEBUG, O_VERBOSE, O_IGNORED
};

struct opts {
	int op;
	int check;
	const char *config;
	const char *policy;
	const char *repo;
};

static const struct rp_opt defs[] = {
	{ "sync", 'S', 0, O_SYNC },
	{ "upgrade", 'U', 0, O_UPGRADE },
	{ "remove", 'R', 0, O_REMOVE },
	{ "query", 'Q', 0, O_QUERY },
	{ "files", 'F', 0, O_FILES },
	{ "database", 'D', 0, O_DATABASE },
	{ "deptest", 'T', 0, O_DEPTEST },
	{ "version", 'V', 0, O_VERSION },
	{ "help", 'h', 0, O_HELP },
	{ "check", 'k', 0, O_CHECK },
	{ "config", 0, 1, O_CONFIG },
	{ "repo", 0, 1, O_REPO },
	{ "policy", 0, 1, O_POLICY },
	{ "quiet", 'q', 0, O_QUIET },
	{ "debug", 0, 0, O_DEBUG },
	{ "verbose", 'v', 0, O_VERBOSE },
	{ "noconfirm", 0, 0, O_IGNORED },
	{ "noprogressbar", 0, 0, O_IGNORED },
	{ "color", 0, 1, O_IGNORED },
	{ NULL, 0, 0, 0 }
};

static int
on_opt(int id, const char *arg, void *ctx, struct rp_err *e)
{
	struct opts *o = ctx;

	(void)e;
	switch (id) {
	case O_SYNC:
	case O_UPGRADE:
	case O_REMOVE:
	case O_QUERY:
	case O_FILES:
	case O_DATABASE:
	case O_DEPTEST:
	case O_VERSION:
	case O_HELP:
		if (o->op != 0 && o->op != id)
			return rp_err_set(e, RP_E_USAGE, NULL,
			    "only one operation may be given");
		o->op = id;
		break;
	case O_CHECK:
		o->check++;
		break;
	case O_CONFIG:
		o->config = arg;
		break;
	case O_REPO:
		o->repo = arg;
		break;
	case O_POLICY:
		o->policy = arg;
		break;
	case O_QUIET:
		rp_quiet = 1;
		break;
	case O_DEBUG:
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
	    "usage: repoc -Qk [--repo NAME] [--policy FILE] <package-file>...\n"
	    "       repoc -V | -h\n"
	    "The operations -S -U -R -F -D -T and the queries of -Q belong to "
	    "later work items.\n"
	    "The license check is the program repoc-lint and the comparison of "
	    "two packages is\nthe program repoc-compare.\n");
}

static void
print_warnings(const char *file, const struct rp_pkgfile *p)
{
	size_t i;

	for (i = 0; i < p->warnings.n; i++)
		rp_cli_warn("%s: %s", file, p->warnings.v[i]);
}

static int
cmd_check(const struct opts *o, const struct rp_sl *files)
{
	size_t i;
	int status = 0;
	struct rp_conf conf;
	struct rp_policy pol;
	struct rp_err e;
	int loaded = 0;

	if (files->n == 0) {
		rp_cli_errorf("no package file was given");
		return 2;
	}
	if (rp_cmd_load_conf(o->config, &conf, &e) != 0) {
		rp_cli_error(&e);
		return rp_cli_status(e.code);
	}
	if (o->repo != NULL &&
	    rp_cmd_load_policy(&conf, o->policy, &pol, &loaded, &e) != 0) {
		rp_cli_error(&e);
		rp_conf_free(&conf);
		return rp_cli_status(e.code);
	}
	for (i = 0; i < files->n; i++) {
		struct rp_pkgfile p;
		int rc = rp_pkg_read(files->v[i], 0, loaded ? rp_cmd_keep_cb : NULL,
		    loaded ? &pol : NULL, &p, &e);

		if (rc != 0) {
			rp_cli_error(&e);
			if (status == 0)
				status = rp_cli_status(rc);
			continue;
		}
		print_warnings(files->v[i], &p);
		if (loaded) {
			struct rp_sl errs, warns;
			struct rp_verdict v;
			size_t k;
			int is_core = strcmp(o->repo, "core") == 0;

			rp_sl_init(&errs);
			rp_sl_init(&warns);
			rp_lint_package(&pol, &p.meta, &p.ents, rp_cmd_head_pkg, &p,
			    conf.allow.n > 0 ? &conf.allow : NULL, is_core,
			    &errs, &warns, &v);
			for (k = 0; k < warns.n; k++)
				rp_cli_warn("%s: %s", files->v[i], warns.v[k]);
			for (k = 0; k < errs.n; k++)
				rp_cli_errorf("%s: %s", files->v[i], errs.v[k]);
			if (errs.n > 0 && status == 0)
				status = rp_cli_status(RP_E_POLICY);
			rp_sl_free(&errs);
			rp_sl_free(&warns);
			rp_verdict_free(&v);
		}
		if (!rp_quiet)
			printf("%s: ok (%s %s, %lu entries)\n", files->v[i],
			    p.meta.name, p.meta.version,
			    (unsigned long)p.ents.n);
		rp_pkgfile_free(&p);
	}
	if (loaded)
		rp_policy_free(&pol);
	rp_conf_free(&conf);
	return status;
}

int
main(int argc, char **argv)
{
	struct opts o;
	struct rp_sl ops;
	struct rp_err e;
	int rc, status;

	memset(&o, 0, sizeof o);
	rp_sl_init(&ops);
	rc = rp_cli_parse(argc, argv, defs, on_opt, &o, &ops, &e);
	if (rc != 0) {
		rp_cli_error(&e);
		usage(stderr);
		return rp_cli_status(rc);
	}
	if (o.op == O_VERSION) {
		printf("repoc %s\n", REPOC_VERSION);
		status = 0;
	} else if (o.op == O_HELP || o.op == 0) {
		usage(o.op == 0 ? stderr : stdout);
		status = o.op == 0 ? 2 : 0;
	} else if (o.op == O_QUERY && o.check > 0) {
		status = cmd_check(&o, &ops);
	} else {
		rp_cli_errorf("this operation is not available in this version "
		    "(work items W7 and W8)");
		status = 1;
	}
	return status;
}
