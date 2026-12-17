/* SPDX-License-Identifier: 0BSD */
/* Copyright 2025 buhflipexplode */
/*
 * repoc: package manager client (-S, -U, -R, -Q, -F, -D, -T, -V, -h).
 * Includes W7 verification (-Qk on package files, -Dk on database files) and
 * W8 client operations (sync from local/file:// repos, resolver, transactions,
 * local database, backup files, scriptlets, and queries).
 * docs/repoc-design.rst, "Command line", "Client operations".
 */
#include "posix.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "cli.h"
#include "cmdcommon.h"
#include "db.h"
#include "lint.h"
#include "localdb.h"
#include "pkg.h"
#include "query.h"
#include "resolve.h"
#include "sig.h"
#include "sync.h"
#include "trans.h"
#include "version.h"

enum {
	O_SYNC = 1, O_UPGRADE, O_REMOVE, O_QUERY, O_FILES, O_DATABASE,
	O_DEPTEST, O_VERSION, O_HELP,
	/* Shared/overloaded short options */
	O_CHECK, O_REFRESH, O_SYSUP_U, O_SEARCH_S, O_INFO, O_LIST,
	O_CLEAN_C, O_DOWNONLY, O_PRINT_P, O_NOSAVE_N, O_NODEPS_D,
	O_EXPLICIT, O_UNREQ, O_FOREIGN, O_OWNS, O_GROUPS, O_REGEX,
	/* Dedicated long options */
	O_L_SYSUP, O_L_UNNEEDED, O_L_UPGRADES,
	O_L_SEARCH, O_L_RECURSIVE,
	O_L_CLEAN, O_L_CASCADE,
	O_L_PRINT, O_L_FILE,
	O_L_NOSAVE, O_L_NATIVE,
	O_L_NODEPS, O_L_DEPS,
	O_CONFIG, O_REPO, O_POLICY, O_ROOT, O_SYSROOT, O_DBPATH, O_CACHEDIR,
	O_LOGFILE, O_ARCH, O_QUIET, O_DEBUG, O_VERBOSE,
	O_CONFIRM, O_NOCONFIRM, O_NOSCRIPTLET, O_NEEDED,
	O_ASDEPS, O_ASEXPLICIT, O_IGNORE, O_IGNOREGROUP, O_OVERWRITE,
	O_DBONLY, O_PRINTFMT, O_MACHINE, O_STALE_LOCK, O_COLOR, O_IGNORED
};

struct opts {
	int op;
	int check;
	int refresh;
	int u_count;
	int s_count;
	int info;
	int list;
	int c_count;
	int downonly;
	int p_count;
	int n_count;
	int d_count;
	int explicit_flag;
	int unreq;
	int foreign;
	int owns;
	int groups;
	int regex;
	/* Disambiguated long-option flags */
	int l_sysup, l_unneeded, l_upgrades;
	int l_search, l_recursive;
	int l_clean, l_cascade;
	int l_print, l_file;
	int l_nosave, l_native;
	int l_nodeps, l_deps;

	const char *config;
	const char *policy;
	const char *repo;
	const char *root;
	const char *sysroot;
	const char *dbpath;
	const char *cachedir;
	const char *logfile;
	const char *arch;
	const char *print_format;
	const char *color;
	int verbose;
	int noconfirm;
	int noscriptlet;
	int needed;
	int asdeps;
	int asexplicit;
	int dbonly;
	int machine;
	int remove_stale_lock;
	struct rp_sl ignorepkg;
	struct rp_sl ignoregroup;
	struct rp_sl overwrite;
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

	/* Short + primary long names */
	{ "check", 'k', 0, O_CHECK },
	{ "refresh", 'y', 0, O_REFRESH },
	{ "info", 'i', 0, O_INFO },
	{ "list", 'l', 0, O_LIST },
	{ "downloadonly", 'w', 0, O_DOWNONLY },
	{ "explicit", 'e', 0, O_EXPLICIT },
	{ "unrequired", 't', 0, O_UNREQ },
	{ "foreign", 'm', 0, O_FOREIGN },
	{ "owns", 'o', 0, O_OWNS },
	{ "groups", 'g', 0, O_GROUPS },
	{ "regex", 'x', 0, O_REGEX },

	/* Overloaded short letters (handled per operation) */
	{ NULL, 'u', 0, O_SYSUP_U },
	{ NULL, 's', 0, O_SEARCH_S },
	{ NULL, 'c', 0, O_CLEAN_C },
	{ NULL, 'p', 0, O_PRINT_P },
	{ NULL, 'n', 0, O_NOSAVE_N },
	{ NULL, 'd', 0, O_NODEPS_D },

	/* Explicit long names for overloaded letters */
	{ "sysupgrade", 0, 0, O_L_SYSUP },
	{ "unneeded", 0, 0, O_L_UNNEEDED },
	{ "upgrades", 0, 0, O_L_UPGRADES },
	{ "search", 0, 0, O_L_SEARCH },
	{ "recursive", 0, 0, O_L_RECURSIVE },
	{ "clean", 0, 0, O_L_CLEAN },
	{ "cascade", 0, 0, O_L_CASCADE },
	{ "print", 0, 0, O_L_PRINT },
	{ "file", 0, 0, O_L_FILE },
	{ "nosave", 0, 0, O_L_NOSAVE },
	{ "native", 0, 0, O_L_NATIVE },
	{ "nodeps", 0, 0, O_L_NODEPS },
	{ "deps", 0, 0, O_L_DEPS },

	/* Common options */
	{ "config", 0, 1, O_CONFIG },
	{ "repo", 0, 1, O_REPO },
	{ "policy", 0, 1, O_POLICY },
	{ "root", 'r', 1, O_ROOT },
	{ "sysroot", 0, 1, O_SYSROOT },
	{ "dbpath", 'b', 1, O_DBPATH },
	{ "cachedir", 0, 1, O_CACHEDIR },
	{ "logfile", 0, 1, O_LOGFILE },
	{ "arch", 0, 1, O_ARCH },
	{ "quiet", 'q', 0, O_QUIET },
	{ "debug", 0, 0, O_DEBUG },
	{ "verbose", 'v', 0, O_VERBOSE },
	{ "confirm", 0, 0, O_CONFIRM },
	{ "noconfirm", 0, 0, O_NOCONFIRM },
	{ "noscriptlet", 0, 0, O_NOSCRIPTLET },
	{ "needed", 0, 0, O_NEEDED },
	{ "asdeps", 0, 0, O_ASDEPS },
	{ "asexplicit", 0, 0, O_ASEXPLICIT },
	{ "ignore", 0, 1, O_IGNORE },
	{ "ignoregroup", 0, 1, O_IGNOREGROUP },
	{ "overwrite", 0, 1, O_OVERWRITE },
	{ "dbonly", 0, 0, O_DBONLY },
	{ "print-format", 0, 1, O_PRINTFMT },
	{ "machinereadable", 0, 0, O_MACHINE },
	{ STALE_LOCK_OPT, 0, 0, O_STALE_LOCK },
	{ "noprogressbar", 0, 0, O_IGNORED },
	{ "color", 0, 1, O_COLOR },
	{ NULL, 0, 0, 0 }
};

static void
add_csv(struct rp_sl *l, const char *s)
{
	const char *p = s;

	while (*p != '\0') {
		const char *c = strchr(p, ',');
		size_t n = c != NULL ? (size_t)(c - p) : strlen(p);

		if (n > 0)
			rp_sl_addn(l, p, n);
		p = c != NULL ? c + 1 : p + n;
	}
}

static int
on_opt(int id, const char *arg, void *ctx, struct rp_err *e)
{
	struct opts *o = ctx;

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
	case O_CHECK: o->check++; break;
	case O_REFRESH: o->refresh++; break;
	case O_SYSUP_U: o->u_count++; break;
	case O_SEARCH_S: o->s_count++; break;
	case O_INFO: o->info++; break;
	case O_LIST: o->list++; break;
	case O_CLEAN_C: o->c_count++; break;
	case O_DOWNONLY: o->downonly++; break;
	case O_PRINT_P: o->p_count++; break;
	case O_NOSAVE_N: o->n_count++; break;
	case O_NODEPS_D: o->d_count++; break;
	case O_EXPLICIT: o->explicit_flag++; break;
	case O_UNREQ: o->unreq++; break;
	case O_FOREIGN: o->foreign++; break;
	case O_OWNS: o->owns++; break;
	case O_GROUPS: o->groups++; break;
	case O_REGEX: o->regex++; break;
	case O_L_SYSUP: o->l_sysup++; break;
	case O_L_UNNEEDED: o->l_unneeded++; break;
	case O_L_UPGRADES: o->l_upgrades++; break;
	case O_L_SEARCH: o->l_search++; break;
	case O_L_RECURSIVE: o->l_recursive++; break;
	case O_L_CLEAN: o->l_clean++; break;
	case O_L_CASCADE: o->l_cascade++; break;
	case O_L_PRINT: o->l_print++; break;
	case O_L_FILE: o->l_file++; break;
	case O_L_NOSAVE: o->l_nosave++; break;
	case O_L_NATIVE: o->l_native++; break;
	case O_L_NODEPS: o->l_nodeps++; break;
	case O_L_DEPS: o->l_deps++; break;
	case O_CONFIG: o->config = arg; break;
	case O_REPO: o->repo = arg; break;
	case O_POLICY: o->policy = arg; break;
	case O_ROOT: o->root = arg; break;
	case O_SYSROOT: o->sysroot = arg; break;
	case O_DBPATH: o->dbpath = arg; break;
	case O_CACHEDIR: o->cachedir = arg; break;
	case O_LOGFILE: o->logfile = arg; break;
	case O_ARCH: o->arch = arg; break;
	case O_QUIET: rp_quiet = 1; break;
	case O_DEBUG: rp_debug = 1; break;
	case O_VERBOSE: o->verbose++; break;
	case O_CONFIRM: o->noconfirm = 0; break;
	case O_NOCONFIRM: o->noconfirm = 1; break;
	case O_NOSCRIPTLET: o->noscriptlet = 1; break;
	case O_NEEDED: o->needed = 1; break;
	case O_ASDEPS: o->asdeps = 1; break;
	case O_ASEXPLICIT: o->asexplicit = 1; break;
	case O_IGNORE: add_csv(&o->ignorepkg, arg); break;
	case O_IGNOREGROUP: add_csv(&o->ignoregroup, arg); break;
	case O_OVERWRITE: add_csv(&o->overwrite, arg); break;
	case O_DBONLY: o->dbonly = 1; break;
	case O_PRINTFMT: o->print_format = arg; break;
	case O_MACHINE: o->machine = 1; break;
	case O_STALE_LOCK: o->remove_stale_lock = 1; break;
	case O_COLOR: o->color = arg; break;
	default: break;
	}
	return 0;
}

static void
usage(FILE *f)
{
	fprintf(f,
	    "usage: repoc <operation> [options] [targets]\n"
	    "Operations:\n"
	    "  -S, --sync      sync/install/upgrade/search/info/list/clean\n"
	    "  -U, --upgrade   install local package files\n"
	    "  -R, --remove    remove installed packages (-c -n -s -u -d)\n"
	    "  -Q, --query     query local database (-i -l -o -k -e -d -t -m "
	    "-n -s -u -g -p -q)\n"
	    "  -F, --files     query/refresh file databases (-y -l -x)\n"
	    "  -D, --database  local database (--asdeps --asexplicit -k) or "
	    "verify DB files (-Dk <db>...)\n"
	    "  -T, --deptest   check dependency satisfaction\n"
	    "  -V, --version   print version\n"
	    "  -h, --help      print this help\n");
}

/* ---- common setup & helpers ---- */

struct client_ctx {
	struct rp_conf conf;
	struct rp_policy pol;
	struct rp_truststore ts;
	int pol_loaded;
	char *root;
	char *dbpath;
	char *cachedir;
	char *logfile;
	char *arch;
};

static int
ctx_open(const struct opts *o, int need_policy, struct client_ctx *cx,
    struct rp_err *e)
{
	const char *cli_root = o->sysroot != NULL ? o->sysroot : o->root;
	const char *cfg_path = o->config;
	char *sys_cfg = NULL, *tdir = NULL;
	int rc;

	memset(cx, 0, sizeof *cx);
	rp_policy_init(&cx->pol);
	rp_trust_init(&cx->ts);

	if (cfg_path == NULL && o->sysroot != NULL) {
		sys_cfg = rp_xprintf("%s/etc/repoc.conf", o->sysroot);
		if (access(sys_cfg, R_OK) == 0)
			cfg_path = sys_cfg;
	}
	rc = rp_cmd_load_conf(cfg_path, &cx->conf, e);
	free(sys_cfg);
	if (rc != 0)
		return rc;

	rp_conf_resolve_paths(&cx->conf, cli_root, o->dbpath, o->cachedir,
	    o->logfile, &cx->root, &cx->dbpath, &cx->cachedir, &cx->logfile);
	cx->arch = rp_arch_resolve(o->arch != NULL ? o->arch :
	    cx->conf.architecture);

	if (need_policy) {
		rc = rp_cmd_load_policy(&cx->conf, o->policy, &cx->pol,
		    &cx->pol_loaded, e);
		if (rc != 0)
			return rc;
	}

	tdir = rp_trust_default_dir(cx->root);
	rc = rp_trust_load_dir(tdir, &cx->ts, e);
	free(tdir);
	return rc;
}

static void
ctx_close(struct client_ctx *cx)
{
	rp_trust_free(&cx->ts);
	if (cx->pol_loaded)
		rp_policy_free(&cx->pol);
	rp_conf_free(&cx->conf);
	free(cx->root);
	free(cx->dbpath);
	free(cx->cachedir);
	free(cx->logfile);
	free(cx->arch);
}

static void
print_sl_warns(const struct rp_sl *l)
{
	size_t i;

	for (i = 0; i < l->n; i++)
		rp_cli_warn("%s", l->v[i]);
}

static void
print_sl_notes(const struct rp_sl *l)
{
	size_t i;

	if (rp_quiet)
		return;
	for (i = 0; i < l->n; i++)
		printf(":: %s\n", l->v[i]);
}

static int
confirm_prompt(const struct rp_plan *plan, void *ctx)
{
	const struct opts *o = ctx;
	size_t i;
	int has_hold = 0;
	char line[64];

	for (i = 0; i < plan->nremove; i++)
		if (plan->remove[i].is_holdpkg)
			has_hold = 1;

	rp_query_print_plan(stdout, plan, o->verbose);
	if (has_hold)
		printf("Warning: one or more HoldPkg packages will be "
		    "removed.\n:: Proceed? [y/N] ");
	else
		printf(":: Proceed with transaction? [Y/n] ");
	fflush(stdout);
	if (fgets(line, sizeof line, stdin) == NULL)
		return 0;
	{
		char *p = line;

		while (*p == ' ' || *p == '\t')
			p++;
		if (has_hold)
			return (*p == 'y' || *p == 'Y');
		if (*p == '\0' || *p == '\n' || *p == '\r')
			return 1;
		return (*p == 'y' || *p == 'Y');
	}
}

struct trans_ui_ctx {
	int color;
};

static void
on_trans_progress(size_t idx, size_t total, int action, const char *name,
    const char *old_ver, const char *ver, void *ctx)
{
	const struct trans_ui_ctx *uic = ctx;

	if (rp_quiet)
		return;
	rp_query_print_trans_step(stdout, uic != NULL ? uic->color : 0,
	    idx, total, action, name, old_ver, ver);
}

static void
fill_trans_opts(const struct opts *o, const struct client_ctx *cx,
    struct rp_trans_opts *to, struct rp_trans_summary *sum,
    struct trans_ui_ctx *uic)
{
	size_t i;

	rp_trans_opts_init(to);
	uic->color = rp_cli_use_color(stdout, o->color);
	to->root = cx->root;
	to->dbpath = cx->dbpath;
	to->cachedir = cx->cachedir;
	to->logfile = cx->logfile;
	to->arch = cx->arch;
	to->dbonly = o->dbonly;
	to->noscriptlet = o->noscriptlet;
	to->nosave = (o->n_count > 0 || o->l_nosave > 0);
	to->downloadonly = o->downonly > 0;
	to->noconfirm = o->noconfirm;
	to->remove_stale_lock = o->remove_stale_lock;
	to->quiet = rp_quiet;
	to->verbose = o->verbose;
	for (i = 0; i < o->overwrite.n; i++)
		rp_sl_add(&to->overwrite, o->overwrite.v[i]);
	to->confirm = confirm_prompt;
	to->confirm_ctx = (void *)o;
	to->progress = on_trans_progress;
	to->progress_ctx = uic;
	to->summary = sum;
}

/* ---- W7 package / DB file verification (-Qk on files, -Dk on DB files) ---- */

static void
print_pkg_warnings(const char *file, const struct rp_pkgfile *p)
{
	size_t i;

	for (i = 0; i < p->warnings.n; i++)
		rp_cli_warn("%s: %s", file, p->warnings.v[i]);
}

static int
cmd_check_pkg_files(const struct opts *o, const struct rp_sl *files)
{
	size_t i;
	int status = 0;
	struct client_ctx cx;
	struct rp_err e;

	if (files->n == 0) {
		rp_cli_errorf("no package file was given");
		return 2;
	}
	if (ctx_open(o, o->repo != NULL, &cx, &e) != 0) {
		rp_cli_error(&e);
		ctx_close(&cx);
		return rp_cli_status(e.code);
	}

	for (i = 0; i < files->n; i++) {
		struct rp_pkgfile p;
		int siglvl = rp_sync_effective_siglevel(&cx.conf, o->repo,
		    RP_SIG_PACKAGE, o->repo == NULL);
		int sigst = RP_SIG_SKIPPED;
		int rc;

		if (siglvl == RP_SIG_REQUIRED ||
		    (siglvl == RP_SIG_OPTIONAL && cx.ts.nkeys > 0)) {
			rc = rp_sig_check_file(&cx.ts, siglvl, files->v[i],
			    NULL, o->repo, 0, &sigst, &e);
			if (rc != 0) {
				rp_cli_error(&e);
				if (status == 0)
					status = rp_cli_status(rc);
				continue;
			}
		}
		rc = rp_pkg_read(files->v[i],
		    cx.pol_loaded ? RP_PKG_SCAN_ELF : 0,
		    cx.pol_loaded ? rp_cmd_keep_cb : NULL,
		    cx.pol_loaded ? &cx.pol : NULL, &p, &e);
		if (rc != 0) {
			rp_cli_error(&e);
			if (status == 0)
				status = rp_cli_status(rc);
			continue;
		}
		print_pkg_warnings(files->v[i], &p);
		if (cx.pol_loaded) {
			struct rp_sl errs, warns;
			struct rp_verdict v;
			size_t k;
			int is_core = strcmp(o->repo, "core") == 0;

			rp_sl_init(&errs);
			rp_sl_init(&warns);
			rp_verdict_init(&v);
			rp_lint_package(&cx.pol, &p.meta, &p.ents,
			    rp_cmd_head_pkg, &p,
			    cx.conf.allow.n > 0 ? &cx.conf.allow : NULL,
			    is_core, &errs, &warns, &v);
			rp_lint_sonames(&p.meta, &p.elfs, is_core, &errs,
			    &warns);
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
			printf("%s: ok (%s %s, %lu entries%s)\n", files->v[i],
			    p.meta.name, p.meta.version,
			    (unsigned long)p.ents.n,
			    sigst == RP_SIG_VERIFIED ? ", ed25519" : "");
		rp_pkgfile_free(&p);
	}
	ctx_close(&cx);
	return status;
}

static int
cmd_check_db_files(const struct opts *o, const struct rp_sl *files)
{
	size_t i;
	int status = 0;
	struct client_ctx cx;
	struct rp_err e;

	if (ctx_open(o, 1, &cx, &e) != 0) {
		rp_cli_error(&e);
		ctx_close(&cx);
		return rp_cli_status(e.code);
	}

	for (i = 0; i < files->n; i++) {
		struct rp_db db;
		char repobuf[128];
		const char *repo = o->repo != NULL ? o->repo :
		    rp_cmd_repo_from_db(files->v[i], repobuf, sizeof repobuf);
		int siglvl = rp_sync_effective_siglevel(&cx.conf, repo,
		    RP_SIG_DATABASE, 0);
		int sigst = RP_SIG_SKIPPED;
		int rc;

		if (siglvl != RP_SIG_NEVER) {
			rc = rp_sig_check_file(&cx.ts, siglvl, files->v[i],
			    NULL, repo, 0, &sigst, &e);
			if (rc != 0) {
				rp_cli_error(&e);
				if (status == 0)
					status = rp_cli_status(rc);
				continue;
			}
		}
		rc = rp_db_read(files->v[i], repo, 0, &db, &e);
		if (rc != 0) {
			rp_cli_error(&e);
			if (status == 0)
				status = rp_cli_status(rc);
			continue;
		}
		if (cx.pol_loaded && strcmp(repo, "core") == 0) {
			struct rp_sl report;
			size_t k;

			rp_sl_init(&report);
			rc = rp_db_verify_core(&db, &cx.pol, NULL, 0, &report,
			    &e);
			for (k = 0; k < report.n; k++)
				rp_cli_errorf("%s: %s", files->v[i],
				    report.v[k]);
			rp_sl_free(&report);
			if (rc != 0) {
				rp_cli_error(&e);
				if (status == 0)
					status = rp_cli_status(rc);
				rp_db_free(&db);
				continue;
			}
		}
		if (!rp_quiet)
			printf("%s: ok (%s, %lu packages%s)\n", files->v[i],
			    repo, (unsigned long)db.n,
			    sigst == RP_SIG_VERIFIED ? ", ed25519" : "");
		rp_db_free(&db);
	}
	ctx_close(&cx);
	return status;
}

static int
looks_like_pkg_file(const char *s)
{
	if (strchr(s, '/') != NULL)
		return 1;
	if (strstr(s, ".pkg.tar") != NULL || strstr(s, ".src.tar") != NULL)
		return 1;
	return access(s, F_OK) == 0;
}

/* ---- -S (sync / install / upgrade / search / info / list / clean) ---- */

static int
cmd_sync(const struct opts *o, const struct rp_sl *targets)
{
	struct client_ctx cx;
	struct rp_localdb ldb;
	struct rp_db *sync_dbs = NULL;
	size_t nsync = 0, i;
	struct rp_sl warns, notes;
	struct rp_err e;
	int do_sysup = (o->u_count > 0 || o->l_sysup > 0);
	int do_search = (o->s_count > 0 || o->l_search > 0);
	int do_clean = (o->c_count + o->l_clean);
	int do_print = (o->p_count > 0 || o->l_print > 0);
	int nodeps = o->d_count + o->l_nodeps;
	int rc, status = 0;

	rp_sl_init(&warns);
	rp_sl_init(&notes);
	if (ctx_open(o, 1, &cx, &e) != 0) {
		rp_cli_error(&e);
		ctx_close(&cx);
		return rp_cli_status(e.code);
	}

	/* -Sy: refresh databases under lock. */
	if (o->refresh > 0) {
		char *lck;

		rc = rp_mkdir_p(cx.dbpath, 0755, &e);
		if (rc != 0) {
			rp_cli_error(&e);
			ctx_close(&cx);
			return rp_cli_status(rc);
		}
		lck = rp_xprintf("%s/db.lck", cx.dbpath);
		rc = rp_lock_take_client(lck, o->remove_stale_lock, &e);
		if (rc != 0) {
			rp_cli_error(&e);
			free(lck);
			ctx_close(&cx);
			return rp_cli_status(rc);
		}
		rc = rp_sync_refresh(&cx.conf, &cx.pol, cx.pol_loaded, &cx.ts,
		    cx.dbpath, cx.arch, 0, o->refresh >= 2, &notes, &e);
		rp_lock_release(lck);
		free(lck);
		print_sl_notes(&notes);
		rp_sl_free(&notes);
		if (rc != 0) {
			rp_cli_error(&e);
			ctx_close(&cx);
			return rp_cli_status(rc);
		}
		if (!do_sysup && !do_search && !o->info && !o->list &&
		    !o->groups && !do_clean && targets->n == 0) {
			ctx_close(&cx);
			return 0;
		}
	}

	rc = rp_localdb_load(cx.dbpath, &ldb, &e);
	if (rc != 0) {
		rp_cli_error(&e);
		ctx_close(&cx);
		return rp_cli_status(rc);
	}
	rc = rp_sync_load_dbs(&cx.conf, cx.dbpath, 0, &sync_dbs, &nsync,
	    &warns, &e);
	print_sl_warns(&warns);
	rp_sl_free(&warns);
	if (rc != 0) {
		rp_cli_error(&e);
		rp_localdb_free(&ldb);
		ctx_close(&cx);
		return rp_cli_status(rc);
	}

	/* Read-only -S query modes */
	if (do_search) {
		rc = rp_query_sync_search(stdout, &ldb, sync_dbs, nsync,
		    targets, rp_quiet);
		status = rp_cli_status(rc);
		goto done;
	}
	if (o->info) {
		rc = rp_query_sync_info(stdout, sync_dbs, nsync, targets, &e);
		if (rc != 0)
			rp_cli_error(&e);
		status = rp_cli_status(rc);
		goto done;
	}
	if (o->list) {
		rc = rp_query_sync_list(stdout, &ldb, sync_dbs, nsync, targets,
		    rp_quiet, &e);
		if (rc != 0)
			rp_cli_error(&e);
		status = rp_cli_status(rc);
		goto done;
	}
	if (o->groups) {
		rc = rp_query_sync_groups(stdout, sync_dbs, nsync, targets,
		    rp_quiet);
		status = rp_cli_status(rc);
		goto done;
	}
	if (do_clean > 0) {
		rc = rp_query_cache_clean(stdout, &cx.conf, &ldb, sync_dbs,
		    nsync, cx.cachedir, do_clean, rp_quiet, &e);
		if (rc != 0)
			rp_cli_error(&e);
		status = rp_cli_status(rc);
		goto done;
	}

	if (!do_sysup && targets->n == 0) {
		rp_cli_errorf("no targets specified");
		status = 2;
		goto done;
	}

	/* Resolve and execute transaction. */
	{
		struct rp_resolve_opts ro;
		struct rp_plan plan;

		rp_resolve_opts_init(&ro);
		ro.sysupgrade = do_sysup;
		ro.needed = o->needed;
		ro.nodeps = nodeps;
		ro.asdeps = o->asdeps;
		ro.asexplicit = o->asexplicit;
		ro.noscriptlet = o->noscriptlet;
		ro.print_only = do_print;
		for (i = 0; i < o->ignorepkg.n; i++)
			rp_sl_add(&ro.ignorepkg, o->ignorepkg.v[i]);
		for (i = 0; i < o->ignoregroup.n; i++)
			rp_sl_add(&ro.ignoregroup, o->ignoregroup.v[i]);

		rc = rp_resolve_sync(&cx.conf, &cx.pol, cx.pol_loaded, &ldb,
		    sync_dbs, nsync, targets, &ro, &plan, &e);
		print_sl_warns(&plan.warnings);
		print_sl_notes(&plan.notes);
		for (i = 0; i < plan.license_errors.n; i++)
			rp_cli_errorf("license: %s", plan.license_errors.v[i]);

		if (do_print && rc == 0) {
			if (o->print_format != NULL) {
				rp_query_print_format(stdout, &plan,
				    o->print_format);
			} else {
				rp_query_print_plan(stdout, &plan, o->verbose);
				if (cx.pol_loaded)
					rp_query_print_license_table(stdout,
					    &plan, o->machine);
			}
			status = plan.license_failed ?
			    rp_cli_status(RP_E_POLICY) : 0;
		} else if (rc != 0) {
			rp_cli_error(&e);
			status = rp_cli_status(rc);
		} else if (plan.ninstall == 0 && plan.nremove == 0) {
			if (!rp_quiet)
				printf("there is nothing to do\n");
			status = 0;
		} else {
			struct rp_trans_opts to;
			struct rp_trans_summary sum;
			struct trans_ui_ctx uic;

			rp_trans_summary_init(&sum);
			fill_trans_opts(o, &cx, &to, &sum, &uic);
			rc = rp_trans_run(&cx.conf, &cx.pol, cx.pol_loaded,
			    &cx.ts, &ldb, &plan, &to, &warns, &e);
			print_sl_warns(&warns);
			rp_sl_free(&warns);
			if (rc != 0) {
				rp_cli_error(&e);
				status = rp_cli_status(rc);
			} else if (!rp_quiet && !to.downloadonly) {
				rp_query_print_trans_summary(stdout,
				    uic.color, &sum);
			}
			rp_trans_summary_free(&sum);
			rp_trans_opts_free(&to);
		}
		rp_plan_free(&plan);
		rp_resolve_opts_free(&ro);
	}

done:
	rp_sync_free_dbs(sync_dbs, nsync);
	rp_localdb_free(&ldb);
	ctx_close(&cx);
	return status;
}

/* ---- -U (install local package files) ---- */

static int
cmd_upgrade(const struct opts *o, const struct rp_sl *files)
{
	struct client_ctx cx;
	struct rp_localdb ldb;
	struct rp_db *sync_dbs = NULL;
	size_t nsync = 0, i, npfs = 0;
	struct rp_pkgfile *pfs = NULL;
	const char **paths = NULL;
	struct rp_sl warns;
	struct rp_err e;
	int do_print = (o->p_count > 0 || o->l_print > 0);
	int nodeps = o->d_count + o->l_nodeps;
	int rc, status = 0;

	if (files->n == 0) {
		rp_cli_errorf("no package files specified");
		return 2;
	}
	rp_sl_init(&warns);
	if (ctx_open(o, 1, &cx, &e) != 0) {
		rp_cli_error(&e);
		ctx_close(&cx);
		return rp_cli_status(e.code);
	}
	rc = rp_localdb_load(cx.dbpath, &ldb, &e);
	if (rc != 0) {
		rp_cli_error(&e);
		ctx_close(&cx);
		return rp_cli_status(rc);
	}
	/* Load sync DBs silently if present to satisfy dependencies. */
	(void)rp_sync_load_dbs(&cx.conf, cx.dbpath, 0, &sync_dbs, &nsync, NULL,
	    &e);

	pfs = rp_xcalloc(files->n, sizeof *pfs);
	paths = rp_xcalloc(files->n, sizeof *paths);
	for (i = 0; i < files->n; i++) {
		int siglvl = rp_sync_effective_siglevel(&cx.conf, NULL,
		    RP_SIG_PACKAGE, 1);
		int sigst = RP_SIG_SKIPPED;

		if (siglvl == RP_SIG_REQUIRED ||
		    (siglvl == RP_SIG_OPTIONAL && cx.ts.nkeys > 0)) {
			rc = rp_sig_check_file(&cx.ts, siglvl, files->v[i],
			    NULL, NULL, 0, &sigst, &e);
			if (rc != 0) {
				rp_cli_error(&e);
				status = rp_cli_status(rc);
				goto done;
			}
		}
		rc = rp_pkg_read(files->v[i], 0, NULL, NULL, &pfs[i], &e);
		if (rc != 0) {
			rp_cli_error(&e);
			status = rp_cli_status(rc);
			goto done;
		}
		paths[i] = files->v[i];
		npfs = i + 1;
	}

	{
		struct rp_resolve_opts ro;
		struct rp_plan plan;

		rp_resolve_opts_init(&ro);
		ro.needed = o->needed;
		ro.nodeps = nodeps;
		ro.asdeps = o->asdeps;
		ro.asexplicit = o->asexplicit;
		ro.noscriptlet = o->noscriptlet;
		ro.print_only = do_print;
		for (i = 0; i < o->ignorepkg.n; i++)
			rp_sl_add(&ro.ignorepkg, o->ignorepkg.v[i]);
		for (i = 0; i < o->ignoregroup.n; i++)
			rp_sl_add(&ro.ignoregroup, o->ignoregroup.v[i]);

		rc = rp_resolve_upgrade(&cx.conf, &cx.pol, cx.pol_loaded, &ldb,
		    sync_dbs, nsync, pfs, paths, npfs, &ro, &plan, &e);
		print_sl_warns(&plan.warnings);
		print_sl_notes(&plan.notes);
		for (i = 0; i < plan.license_errors.n; i++)
			rp_cli_errorf("license: %s", plan.license_errors.v[i]);

		if (do_print && rc == 0) {
			if (o->print_format != NULL) {
				rp_query_print_format(stdout, &plan,
				    o->print_format);
			} else {
				rp_query_print_plan(stdout, &plan, o->verbose);
				if (cx.pol_loaded)
					rp_query_print_license_table(stdout,
					    &plan, o->machine);
			}
			status = plan.license_failed ?
			    rp_cli_status(RP_E_POLICY) : 0;
		} else if (rc != 0) {
			rp_cli_error(&e);
			status = rp_cli_status(rc);
		} else if (plan.ninstall == 0) {
			if (!rp_quiet)
				printf("there is nothing to do\n");
			status = 0;
		} else {
			struct rp_trans_opts to;
			struct rp_trans_summary sum;
			struct trans_ui_ctx uic;

			rp_trans_summary_init(&sum);
			fill_trans_opts(o, &cx, &to, &sum, &uic);
			rc = rp_trans_run(&cx.conf, &cx.pol, cx.pol_loaded,
			    &cx.ts, &ldb, &plan, &to, &warns, &e);
			print_sl_warns(&warns);
			rp_sl_free(&warns);
			if (rc != 0) {
				rp_cli_error(&e);
				status = rp_cli_status(rc);
			} else if (!rp_quiet && !to.downloadonly) {
				rp_query_print_trans_summary(stdout,
				    uic.color, &sum);
			}
			rp_trans_summary_free(&sum);
			rp_trans_opts_free(&to);
		}
		rp_plan_free(&plan);
		rp_resolve_opts_free(&ro);
	}

done:
	for (i = 0; i < npfs; i++)
		rp_pkgfile_free(&pfs[i]);
	free(pfs);
	free(paths);
	rp_sync_free_dbs(sync_dbs, nsync);
	rp_localdb_free(&ldb);
	ctx_close(&cx);
	return status;
}

/* ---- -R (remove packages) ---- */

static int
cmd_remove(const struct opts *o, const struct rp_sl *targets)
{
	struct client_ctx cx;
	struct rp_localdb ldb;
	struct rp_resolve_opts ro;
	struct rp_plan plan;
	struct rp_sl warns;
	struct rp_err e;
	int do_print = (o->p_count > 0 || o->l_print > 0);
	int rc, status = 0;

	if (targets->n == 0) {
		rp_cli_errorf("no targets specified for removal");
		return 2;
	}
	rp_sl_init(&warns);
	if (ctx_open(o, 0, &cx, &e) != 0) {
		rp_cli_error(&e);
		ctx_close(&cx);
		return rp_cli_status(e.code);
	}
	rc = rp_localdb_load(cx.dbpath, &ldb, &e);
	if (rc != 0) {
		rp_cli_error(&e);
		ctx_close(&cx);
		return rp_cli_status(rc);
	}

	rp_resolve_opts_init(&ro);
	ro.cascade = (o->c_count > 0 || o->l_cascade > 0);
	ro.recursive = (o->s_count > 0 || o->l_recursive > 0);
	ro.unneeded = (o->u_count > 0 || o->l_unneeded > 0);
	ro.nodeps = o->d_count + o->l_nodeps;

	rc = rp_resolve_remove(&cx.conf, &ldb, targets, &ro, &plan, &e);
	print_sl_warns(&plan.warnings);
	print_sl_notes(&plan.notes);

	if (rc != 0) {
		rp_cli_error(&e);
		status = rp_cli_status(rc);
	} else if (do_print) {
		if (o->print_format != NULL)
			rp_query_print_format(stdout, &plan, o->print_format);
		else
			rp_query_print_plan(stdout, &plan, o->verbose);
		status = 0;
	} else if (plan.nremove == 0) {
		if (!rp_quiet)
			printf("there is nothing to do\n");
		status = 0;
	} else {
		struct rp_trans_opts to;
		struct rp_trans_summary sum;
		struct trans_ui_ctx uic;

		rp_trans_summary_init(&sum);
		fill_trans_opts(o, &cx, &to, &sum, &uic);
		rc = rp_trans_run(&cx.conf, &cx.pol, 0, &cx.ts, &ldb, &plan,
		    &to, &warns, &e);
		print_sl_warns(&warns);
		rp_sl_free(&warns);
		if (rc != 0) {
			rp_cli_error(&e);
			status = rp_cli_status(rc);
		} else if (!rp_quiet) {
			rp_query_print_trans_summary(stdout, uic.color, &sum);
		}
		rp_trans_summary_free(&sum);
		rp_trans_opts_free(&to);
	}

	rp_plan_free(&plan);
	rp_resolve_opts_free(&ro);
	rp_localdb_free(&ldb);
	ctx_close(&cx);
	return status;
}

/* ---- -Q (local database queries & package file queries) ---- */

static int
cmd_query(const struct opts *o, const struct rp_sl *targets)
{
	int is_file_mode = (o->p_count > 0 || o->l_file > 0);
	int is_search = (o->s_count > 0 || o->l_search > 0);
	int is_upgrades = (o->u_count > 0 || o->l_upgrades > 0);
	int is_native = (o->n_count > 0 || o->l_native > 0);
	int is_deps = (o->d_count > 0 || o->l_deps > 0);
	struct client_ctx cx;
	struct rp_localdb ldb;
	struct rp_db *sync_dbs = NULL;
	size_t nsync = 0, i;
	struct rp_err e;
	int rc, status = 0;

	/*
	 * -Qk disambiguation: preserve W7 file verification when targets are
	 * package files (or -p / --repo / --policy is set), or when no targets
	 * are given and no local database exists.
	 */
	if (o->check > 0) {
		if (is_file_mode || o->repo != NULL || o->policy != NULL)
			return cmd_check_pkg_files(o, targets);
		if (targets->n > 0 && looks_like_pkg_file(targets->v[0]))
			return cmd_check_pkg_files(o, targets);
	}

	/* -Qp: query package file(s) directly. */
	if (is_file_mode) {
		if (targets->n == 0) {
			rp_cli_errorf("no package file specified");
			return 2;
		}
		for (i = 0; i < targets->n; i++) {
			struct rp_pkgfile pf;

			rc = rp_pkg_read(targets->v[i], 0, NULL, NULL, &pf, &e);
			if (rc != 0) {
				rp_cli_error(&e);
				if (status == 0)
					status = rp_cli_status(rc);
				continue;
			}
			if (o->info)
				rp_query_pkgfile_info(stdout, &pf);
			else if (o->list)
				rp_query_pkgfile_list(stdout, &pf, rp_quiet);
			else if (rp_quiet)
				printf("%s\n", pf.meta.name);
			else
				printf("%s %s\n", pf.meta.name,
				    pf.meta.version);
			rp_pkgfile_free(&pf);
		}
		return status;
	}

	if (ctx_open(o, 0, &cx, &e) != 0) {
		rp_cli_error(&e);
		ctx_close(&cx);
		return rp_cli_status(e.code);
	}

	/* -Qk with no args and no local DB directory -> W7 status 2 compatibility. */
	if (o->check > 0 && targets->n == 0) {
		char *ldir = rp_xprintf("%s/local", cx.dbpath);
		int has_local = (access(ldir, F_OK) == 0);

		free(ldir);
		if (!has_local) {
			rp_cli_errorf("no package file was given");
			ctx_close(&cx);
			return 2;
		}
	}

	rc = rp_localdb_load(cx.dbpath, &ldb, &e);
	if (rc != 0) {
		rp_cli_error(&e);
		ctx_close(&cx);
		return rp_cli_status(rc);
	}

	if (o->check > 0) {
		rc = rp_query_local_check(stdout, &ldb, cx.root, cx.dbpath,
		    targets, o->check, rp_quiet, &e);
		if (rc != 0 && e.msg[0] != '\0')
			rp_cli_error(&e);
		status = rp_cli_status(rc);
		goto done;
	}
	if (o->owns) {
		rc = rp_query_local_owns(stdout, &ldb, cx.root, targets,
		    rp_quiet, &e);
		if (rc != 0)
			rp_cli_error(&e);
		status = rp_cli_status(rc);
		goto done;
	}
	if (is_search) {
		rc = rp_query_local_search(stdout, &ldb, targets, rp_quiet);
		status = rp_cli_status(rc);
		goto done;
	}
	if (o->groups) {
		rc = rp_query_local_groups(stdout, &ldb, targets, rp_quiet);
		status = rp_cli_status(rc);
		goto done;
	}

	if (o->foreign || is_native || is_upgrades)
		(void)rp_sync_load_dbs(&cx.conf, cx.dbpath, 0, &sync_dbs,
		    &nsync, NULL, &e);

	{
		struct rp_qfilter qf;

		memset(&qf, 0, sizeof qf);
		qf.explicit_only = o->explicit_flag > 0;
		qf.deps_only = is_deps;
		qf.unrequired = o->unreq;
		qf.foreign_only = o->foreign > 0;
		qf.native_only = is_native;
		qf.upgrades_only = is_upgrades;
		qf.info = o->info > 0;
		qf.list = o->list > 0;
		qf.quiet = rp_quiet;

		rc = rp_query_local_filtered(stdout, &ldb, sync_dbs, nsync,
		    targets, &qf, &e);
		if (rc != 0 && e.msg[0] != '\0')
			rp_cli_error(&e);
		status = rp_cli_status(rc);
	}

done:
	rp_sync_free_dbs(sync_dbs, nsync);
	rp_localdb_free(&ldb);
	ctx_close(&cx);
	return status;
}

/* ---- -F (file databases) ---- */

static int
cmd_files(const struct opts *o, const struct rp_sl *targets)
{
	struct client_ctx cx;
	struct rp_db *file_dbs = NULL;
	size_t nfiles = 0;
	struct rp_sl notes, warns;
	struct rp_err e;
	int rc, status = 0;

	rp_sl_init(&notes);
	rp_sl_init(&warns);
	if (ctx_open(o, 1, &cx, &e) != 0) {
		rp_cli_error(&e);
		ctx_close(&cx);
		return rp_cli_status(e.code);
	}

	if (o->refresh > 0) {
		char *lck;

		rc = rp_mkdir_p(cx.dbpath, 0755, &e);
		if (rc != 0) {
			rp_cli_error(&e);
			ctx_close(&cx);
			return rp_cli_status(rc);
		}
		lck = rp_xprintf("%s/db.lck", cx.dbpath);
		rc = rp_lock_take_client(lck, o->remove_stale_lock, &e);
		if (rc != 0) {
			rp_cli_error(&e);
			free(lck);
			ctx_close(&cx);
			return rp_cli_status(rc);
		}
		rc = rp_sync_refresh(&cx.conf, &cx.pol, cx.pol_loaded, &cx.ts,
		    cx.dbpath, cx.arch, 1, o->refresh >= 2, &notes, &e);
		rp_lock_release(lck);
		free(lck);
		print_sl_notes(&notes);
		rp_sl_free(&notes);
		if (rc != 0) {
			rp_cli_error(&e);
			ctx_close(&cx);
			return rp_cli_status(rc);
		}
		if (targets->n == 0 && !o->list) {
			ctx_close(&cx);
			return 0;
		}
	}

	rc = rp_sync_load_dbs(&cx.conf, cx.dbpath, 1, &file_dbs, &nfiles,
	    &warns, &e);
	print_sl_warns(&warns);
	rp_sl_free(&warns);
	if (rc != 0) {
		rp_cli_error(&e);
		ctx_close(&cx);
		return rp_cli_status(rc);
	}
	rc = rp_query_files(stdout, file_dbs, nfiles, targets, o->regex > 0,
	    o->list > 0, rp_quiet, o->machine, &e);
	if (rc != 0 && e.msg[0] != '\0')
		rp_cli_error(&e);
	status = rp_cli_status(rc);
	rp_sync_free_dbs(file_dbs, nfiles);
	ctx_close(&cx);
	return status;
}

/* ---- -D (database operations & -Dk verification) ---- */

static int
cmd_database(const struct opts *o, const struct rp_sl *targets)
{
	struct client_ctx cx;
	struct rp_localdb ldb;
	struct rp_err e;
	int rc, status = 0;

	/* W7 compatibility: -Dk <db-file>... verifies repository DB files. */
	if (o->check > 0 && targets->n > 0)
		return cmd_check_db_files(o, targets);

	if (ctx_open(o, 0, &cx, &e) != 0) {
		rp_cli_error(&e);
		ctx_close(&cx);
		return rp_cli_status(e.code);
	}

	if (o->check > 0) {
		char *ldir = rp_xprintf("%s/local", cx.dbpath);
		int has_local = (access(ldir, F_OK) == 0);
		struct rp_sl errs;
		size_t i;

		free(ldir);
		if (!has_local) {
			rp_cli_errorf("no database file was given");
			ctx_close(&cx);
			return 2;
		}
		rc = rp_localdb_load(cx.dbpath, &ldb, &e);
		if (rc != 0) {
			rp_cli_error(&e);
			ctx_close(&cx);
			return rp_cli_status(rc);
		}
		rp_sl_init(&errs);
		rc = rp_localdb_check_consistency(&ldb, &errs);
		for (i = 0; i < errs.n; i++)
			rp_cli_errorf("%s", errs.v[i]);
		rp_sl_free(&errs);
		if (rc == 0 && !rp_quiet)
			printf("local database: ok (%lu packages)\n",
			    (unsigned long)ldb.n);
		rp_localdb_free(&ldb);
		ctx_close(&cx);
		return rp_cli_status(rc);
	}

	if (o->asdeps && o->asexplicit) {
		rp_cli_errorf("--asdeps and --asexplicit cannot be combined");
		ctx_close(&cx);
		return 2;
	}
	if (!o->asdeps && !o->asexplicit) {
		rp_cli_errorf("-D requires -k, --asdeps, or --asexplicit");
		ctx_close(&cx);
		return 2;
	}
	if (targets->n == 0) {
		rp_cli_errorf("no package targets specified");
		ctx_close(&cx);
		return 2;
	}
	{
		char *lck = rp_xprintf("%s/db.lck", cx.dbpath);
		size_t i;

		rc = rp_mkdir_p(cx.dbpath, 0755, &e);
		if (rc == 0)
			rc = rp_lock_take_client(lck, o->remove_stale_lock, &e);
		if (rc != 0) {
			rp_cli_error(&e);
			free(lck);
			ctx_close(&cx);
			return rp_cli_status(rc);
		}
		rc = rp_localdb_load(cx.dbpath, &ldb, &e);
		if (rc != 0) {
			rp_cli_error(&e);
			status = rp_cli_status(rc);
		} else {
			for (i = 0; i < targets->n; i++) {
				rc = rp_localdb_set_reason(&ldb, cx.dbpath,
				    targets->v[i], o->asdeps ? 1 : 0, &e);
				if (rc != 0) {
					rp_cli_error(&e);
					if (status == 0)
						status = rp_cli_status(rc);
				}
			}
			rp_localdb_free(&ldb);
		}
		rp_lock_release(lck);
		free(lck);
	}
	ctx_close(&cx);
	return status;
}

/* ---- -T (deptest) ---- */

static int
cmd_deptest(const struct opts *o, const struct rp_sl *rels)
{
	struct client_ctx cx;
	struct rp_localdb ldb;
	struct rp_err e;
	int rc, status;

	if (ctx_open(o, 0, &cx, &e) != 0) {
		rp_cli_error(&e);
		ctx_close(&cx);
		return rp_cli_status(e.code);
	}
	rc = rp_localdb_load(cx.dbpath, &ldb, &e);
	if (rc != 0) {
		rp_cli_error(&e);
		ctx_close(&cx);
		return rp_cli_status(rc);
	}
	status = rp_query_deptest(stdout, &ldb, rels);
	rp_localdb_free(&ldb);
	ctx_close(&cx);
	return status;
}

/* ---- main ---- */

int
main(int argc, char **argv)
{
	struct opts o;
	struct rp_sl ops;
	struct rp_err e;
	int rc, status;

	memset(&o, 0, sizeof o);
	rp_sl_init(&o.ignorepkg);
	rp_sl_init(&o.ignoregroup);
	rp_sl_init(&o.overwrite);
	rp_sl_init(&ops);

	rc = rp_cli_parse(argc, argv, defs, on_opt, &o, &ops, &e);
	if (rc != 0) {
		rp_cli_error(&e);
		usage(stderr);
		status = rp_cli_status(rc);
		goto done;
	}

	switch (o.op) {
	case O_VERSION:
		printf("repoc %s\n", REPOC_VERSION);
		status = 0;
		break;
	case O_HELP:
		usage(stdout);
		status = 0;
		break;
	case 0:
		usage(stderr);
		status = 2;
		break;
	case O_SYNC:
		status = cmd_sync(&o, &ops);
		break;
	case O_UPGRADE:
		status = cmd_upgrade(&o, &ops);
		break;
	case O_REMOVE:
		status = cmd_remove(&o, &ops);
		break;
	case O_QUERY:
		status = cmd_query(&o, &ops);
		break;
	case O_FILES:
		status = cmd_files(&o, &ops);
		break;
	case O_DATABASE:
		status = cmd_database(&o, &ops);
		break;
	case O_DEPTEST:
		status = cmd_deptest(&o, &ops);
		break;
	default:
		usage(stderr);
		status = 2;
		break;
	}

done:
	rp_sl_free(&ops);
	rp_sl_free(&o.ignorepkg);
	rp_sl_free(&o.ignoregroup);
	rp_sl_free(&o.overwrite);
	return status;
}
