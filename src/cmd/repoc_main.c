/* SPDX-License-Identifier: 0BSD */
/* Copyright 2025 buhflipexplode */
/*
 * repoc: the operations that work item W5 provides: -Qk on package files,
 * the license check, the comparison of two packages, -V and -h.  The other
 * operations (-S, -U, -R, -Q queries, -F, -D, -T) belong to W7 and W8.
 */
#include "posix.h"

#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

#include "cli.h"
#include "closure.h"
#include "cmdcommon.h"
#include "compare.h"
#include "dbread.h"
#include "lint.h"
#include "pending.h"
#include "pkg.h"
#include "version.h"

enum {
	O_SYNC = 1, O_UPGRADE, O_REMOVE, O_QUERY, O_FILES, O_DATABASE, O_DEPTEST,
	O_VERSION, O_HELP, O_CHECK, O_CONFIG, O_REPO, O_CLOSURE, O_TABLE,
	O_MACHINE, O_POLICY, O_QUIET, O_DEBUG, O_VERBOSE, O_IGNORED, O_VARYING
};

struct opts {
	int op;
	int check;
	const char *config;
	const char *policy;
	const char *repo;
	struct rp_sl closure;
	struct rp_sl varying;
	int table, machine;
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
	{ "closure", 0, 1, O_CLOSURE },
	{ "table", 0, 0, O_TABLE },
	{ "machine", 0, 0, O_MACHINE },
	{ "policy", 0, 1, O_POLICY },
	{ "vary", 0, 1, O_VARYING },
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
	case O_CLOSURE:
		rp_sl_add(&o->closure, arg);
		break;
	case O_VARYING:
		rp_sl_add(&o->varying, arg);
		break;
	case O_TABLE:
		o->table = 1;
		break;
	case O_MACHINE:
		o->machine = 1;
		o->table = 1;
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
	    "       repoc %s [--repo NAME] [--closure DB]... [--table] "
	    "[--machine]\n"
	    "              [--config FILE] [--policy FILE] <recipe-dir | "
	    "package-file>...\n"
	    "       repoc %s [--vary PATH]... <package-a> <package-b>\n"
	    "       repoc -V | -h\n"
	    "The operations -S -U -R -F -D -T and the queries of -Q belong to "
	    "later work items.\n", PN_OP_LICENSE_CHECK, PN_OP_COMPARE);
}

static void
print_warnings(const char *file, const struct rp_pkgfile *p)
{
	size_t i;

	for (i = 0; i < p->warnings.n; i++)
		rp_cli_warn("%s: %s", file, p->warnings.v[i]);
}

/* head reader for notice checks on a package read from a file */
static int
head_pkg(void *ctx, const struct rp_ent *x, char **data, size_t *len)
{
	size_t l;
	const char *h = rp_pkgfile_head(ctx, x->path, &l);

	if (h == NULL)
		return -1;
	*data = rp_xstrndup(h, l);
	*len = l;
	return 0;
}

static int
keep_cb(void *ctx, const char *path)
{
	return ctx != NULL && rp_lint_wants_head_any(ctx, path);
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
		int rc = rp_pkg_read(files->v[i], 0, loaded ? keep_cb : NULL,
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
			rp_lint_package(&pol, &p.meta, &p.ents, head_pkg, &p,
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

static const char *
repo_from_db(const char *path, char *buf, size_t n)
{
	const char *b = rp_basename(path), *dot = strstr(b, ".db");
	size_t l = dot != NULL ? (size_t)(dot - b) : strlen(b);

	if (l >= n)
		l = n - 1;
	memcpy(buf, b, l);
	buf[l] = '\0';
	return buf;
}

static int
cmd_license(const struct opts *o, const struct rp_sl *targets)
{
	struct rp_conf conf;
	struct rp_policy pol;
	struct rp_err e;
	struct rp_buf table;
	struct rp_dbset set;
	struct rp_sl start, report;
	size_t i, k;
	int loaded = 0, status = 0;
	const char *core = "core";

	if (targets->n == 0 && o->closure.n == 0) {
		rp_cli_errorf("no target was given");
		return 2;
	}
	if (rp_cmd_load_conf(o->config, &conf, &e) != 0) {
		rp_cli_error(&e);
		return rp_cli_status(e.code);
	}
	if (rp_cmd_load_policy(&conf, o->policy, &pol, &loaded, &e) != 0) {
		rp_cli_error(&e);
		return rp_cli_status(e.code);
	}
	if (!loaded) {
		rp_cli_errorf("no policy file was found; give --policy FILE");
		return rp_cli_status(RP_E_CONFIG);
	}
	rp_buf_init(&table);
	rp_dbset_init(&set);
	rp_sl_init(&start);
	rp_sl_init(&report);
	if (o->table)
		rp_lint_table_header(&table, o->machine);
	for (i = 0; i < o->closure.n; i++) {
		char nm[128];

		if (rp_dbset_read(&set, o->closure.v[i],
		    repo_from_db(o->closure.v[i], nm, sizeof nm), &e) != 0) {
			rp_cli_error(&e);
			status = status != 0 ? status : rp_cli_status(e.code);
		}
	}
	for (i = 0; i < targets->n; i++) {
		struct stat st;
		const char *t = targets->v[i];

		if (stat(t, &st) != 0) {
			rp_cli_errorf("%s: cannot stat the target", t);
			status = status != 0 ? status : rp_cli_status(RP_E_SYSTEM);
			continue;
		}
		if (S_ISDIR(st.st_mode)) {
			struct rp_recipe r;
			char *repo = o->repo != NULL ? rp_xstrdup(o->repo) :
			    rp_cmd_repo_of_dir(t);
			int rc = rp_cmd_eval_recipe(&conf, t, &r, &e);

			if (rc != 0) {
				rp_cli_error(&e);
				rp_recipe_free(&r);
				free(repo);
				status = status != 0 ? status : rp_cli_status(rc);
				continue;
			}
			for (k = 0; k < r.npkgs; k++) {
				struct rp_verdict v;
				struct rp_err pe;
				int is_core = repo != NULL && strcmp(repo, core) == 0;
				int ok = rp_policy_check_licenses(&pol, r.pkgs[k].name,
				    &r.pkgs[k].meta.license,
				    conf.allow.n > 0 ? &conf.allow : NULL, is_core, 0,
				    &v, NULL, &pe) == 0;

				if (!ok) {
					rp_cli_errorf("%s", pe.msg);
					status = status != 0 ? status :
					    rp_cli_status(RP_E_POLICY);
				}
				if (o->table)
					rp_lint_table_row(&table, o->machine,
					    &r.pkgs[k].meta, repo, &v, ok);
				rp_verdict_free(&v);
				free(r.pkgs[k].meta.repo);
				r.pkgs[k].meta.repo = repo != NULL ?
				    rp_xstrdup(repo) : NULL;
				rp_dbset_add(&set, &r.pkgs[k].meta);
				rp_sl_add(&start, r.pkgs[k].name);
			}
			rp_recipe_free(&r);
			free(repo);
		} else {
			struct rp_pkgfile p;
			int rc = rp_pkg_read(t, 0, keep_cb, &pol, &p, &e);

			if (rc != 0) {
				rp_cli_error(&e);
				status = status != 0 ? status : rp_cli_status(rc);
				continue;
			}
			{
				struct rp_sl errs, warns;
				struct rp_verdict v;
				int is_core = o->repo != NULL &&
				    strcmp(o->repo, core) == 0;
				size_t q;

				rp_sl_init(&errs);
				rp_sl_init(&warns);
				rp_lint_package(&pol, &p.meta, &p.ents, head_pkg, &p,
				    conf.allow.n > 0 ? &conf.allow : NULL, is_core,
				    &errs, &warns, &v);
				for (q = 0; q < errs.n; q++)
					rp_cli_errorf("%s", errs.v[q]);
				for (q = 0; q < warns.n; q++)
					rp_cli_warn("%s", warns.v[q]);
				if (errs.n > 0 && status == 0)
					status = rp_cli_status(RP_E_POLICY);
				if (o->table)
					rp_lint_table_row(&table, o->machine, &p.meta,
					    o->repo, &v, errs.n == 0);
				rp_sl_free(&errs);
				rp_sl_free(&warns);
				rp_verdict_free(&v);
			}
			free(p.meta.repo);
			p.meta.repo = o->repo != NULL ? rp_xstrdup(o->repo) : NULL;
			rp_dbset_add(&set, &p.meta);
			rp_sl_add(&start, p.meta.name);
			rp_pkgfile_free(&p);
		}
	}
	if (o->closure.n > 0) {
		int rc = rp_closure_check(set.pk, set.n, &pol, core,
		    start.n > 0 ? &start : NULL, &report, &e);

		for (k = 0; k < report.n; k++)
			rp_cli_errorf("closure: %s", report.v[k]);
		if (rc != 0 && status == 0)
			status = rp_cli_status(rc);
	}
	if (table.p != NULL)
		fputs(table.p, stdout);
	rp_buf_free(&table);
	rp_dbset_free(&set);
	rp_sl_free(&start);
	rp_sl_free(&report);
	rp_policy_free(&pol);
	rp_conf_free(&conf);
	return status;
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
	int rc, status;
	const char *named = NULL;
	char **av = argv;
	int ac = argc;

	memset(&o, 0, sizeof o);
	rp_sl_init(&o.closure);
	rp_sl_init(&o.varying);
	rp_sl_init(&ops);
	if (argc > 1 && argv[1][0] != '-') {
		named = argv[1];
		av = argv + 1;
		ac = argc - 1;
		av[0] = argv[0];
	}
	rc = rp_cli_parse(ac, av, defs, on_opt, &o, &ops, &e);
	if (rc != 0) {
		rp_cli_error(&e);
		usage(stderr);
		return rp_cli_status(rc);
	}
	if (named != NULL) {
		if (strcmp(named, PN_OP_LICENSE_CHECK) == 0)
			status = cmd_license(&o, &ops);
		else if (strcmp(named, PN_OP_COMPARE) == 0)
			status = cmd_compare(&o, &ops);
		else {
			rp_cli_errorf("unknown operation \"%s\"", named);
			usage(stderr);
			status = 2;
		}
	} else if (o.op == O_VERSION) {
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
