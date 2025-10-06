/* SPDX-License-Identifier: 0BSD */
/* Copyright 2025 buhflipexplode */
/*
 * repoc-lint: the license check of recipes and package files against the
 * policy file, with the closure walk over databases and the license table.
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
#include "dbread.h"
#include "lint.h"
#include "pkg.h"
#include "version.h"

enum {
	L_VERSION = 1, L_HELP, L_CONFIG, L_REPO, L_CLOSURE, L_TABLE, L_MACHINE,
	L_POLICY, L_QUIET, L_DEBUG
};

struct opts {
	int version, help;
	const char *config;
	const char *policy;
	const char *repo;
	struct rp_sl closure;
	int table, machine;
};

static const struct rp_opt defs[] = {
	{ "version", 'V', 0, L_VERSION },
	{ "help", 'h', 0, L_HELP },
	{ "config", 0, 1, L_CONFIG },
	{ "repo", 0, 1, L_REPO },
	{ "closure", 0, 1, L_CLOSURE },
	{ "table", 0, 0, L_TABLE },
	{ "machine", 0, 0, L_MACHINE },
	{ "policy", 0, 1, L_POLICY },
	{ "quiet", 'q', 0, L_QUIET },
	{ "debug", 0, 0, L_DEBUG },
	{ NULL, 0, 0, 0 }
};

static int
on_opt(int id, const char *arg, void *ctx, struct rp_err *e)
{
	struct opts *o = ctx;

	(void)e;
	switch (id) {
	case L_VERSION:
		o->version = 1;
		break;
	case L_HELP:
		o->help = 1;
		break;
	case L_CONFIG:
		o->config = arg;
		break;
	case L_REPO:
		o->repo = arg;
		break;
	case L_CLOSURE:
		rp_sl_add(&o->closure, arg);
		break;
	case L_TABLE:
		o->table = 1;
		break;
	case L_MACHINE:
		o->machine = 1;
		o->table = 1;
		break;
	case L_POLICY:
		o->policy = arg;
		break;
	case L_QUIET:
		rp_quiet = 1;
		break;
	case L_DEBUG:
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
	    "usage: repoc-lint [--repo NAME] [--closure DB]... [--table] "
	    "[--machine]\n"
	    "                  [--config FILE] [--policy FILE] <recipe-dir | "
	    "package-file>...\n"
	    "       repoc-lint -V | -h\n");
}

static int
cmd_lint(const struct opts *o, const struct rp_sl *targets)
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
		    rp_cmd_repo_from_db(o->closure.v[i], nm, sizeof nm), &e) != 0) {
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
			int rc = rp_pkg_read(t, RP_PKG_SCAN_ELF, rp_cmd_keep_cb,
			    &pol, &p, &e);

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
				rp_lint_package(&pol, &p.meta, &p.ents, rp_cmd_head_pkg, &p,
				    conf.allow.n > 0 ? &conf.allow : NULL, is_core,
				    &errs, &warns, &v);
				rp_lint_sonames(&p.meta, &p.elfs, is_core,
				    &errs, &warns);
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

int
main(int argc, char **argv)
{
	struct opts o;
	struct rp_sl ops;
	struct rp_err e;
	int rc;

	rp_prog = "repoc-lint";
	memset(&o, 0, sizeof o);
	rp_sl_init(&o.closure);
	rp_sl_init(&ops);
	rc = rp_cli_parse(argc, argv, defs, on_opt, &o, &ops, &e);
	if (rc != 0) {
		rp_cli_error(&e);
		usage(stderr);
		rp_sl_free(&o.closure);
		rp_sl_free(&ops);
		return rp_cli_status(rc);
	}
	if (o.version) {
		printf("repoc-lint %s\n", REPOC_VERSION);
		rp_sl_free(&o.closure);
		rp_sl_free(&ops);
		return 0;
	}
	if (o.help) {
		usage(stdout);
		rp_sl_free(&o.closure);
		rp_sl_free(&ops);
		return 0;
	}
	rc = cmd_lint(&o, &ops);
	rp_sl_free(&o.closure);
	rp_sl_free(&ops);
	return rc;
}
