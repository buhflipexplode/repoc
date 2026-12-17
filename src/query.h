/* SPDX-License-Identifier: 0BSD */
/* Copyright 2025 buhflipexplode */
/*
 * Client queries and reporting: -Q (-i, -l, -o, -k/-kk, -e, -d, -t, -m, -n,
 * -s, -u, -g, -p, -q), -S (-s, -i, -l, -g, -c, -p/--print-format), -F (-l,
 * -x, --machinereadable), -T (deptest), and transaction plan/license-table
 * output.
 * docs/repoc-design.rst, "Command line", "Allow-list and acceptance".
 */
#ifndef RP_QUERY_H
#define RP_QUERY_H

#include <stdio.h>

#include "conf.h"
#include "db.h"
#include "localdb.h"
#include "pkg.h"
#include "resolve.h"
#include "trans.h"
#include "util.h"

struct rp_qfilter {
	int explicit_only;    /* -Qe */
	int deps_only;        /* -Qd */
	int unrequired;       /* -Qt (1: depends; >=2: also optdepends) */
	int foreign_only;     /* -Qm */
	int native_only;      /* -Qn */
	int upgrades_only;    /* -Qu */
	int info;             /* -Qi */
	int list;             /* -Ql */
	int quiet;            /* -q */
};

/* Plan & license table formatting (-S, -U, -R, -p, --print-format). */
void rp_query_print_plan(FILE *out, const struct rp_plan *plan, int verbose);
void rp_query_print_license_table(FILE *out, const struct rp_plan *plan,
    int machine);
void rp_query_print_format(FILE *out, const struct rp_plan *plan,
    const char *fmt);

/* Transaction per-package progress & completion summary indicators. */
void rp_query_print_trans_step(FILE *out, int color, size_t idx, size_t total,
    int action, const char *name, const char *old_ver, const char *ver);
void rp_query_print_trans_summary(FILE *out, int color,
    const struct rp_trans_summary *sum);

/* -Q operations */
void rp_query_local_info(FILE *out, const struct rp_localdb *ldb,
    const struct rp_local_pkg *pkg);
void rp_query_pkgfile_info(FILE *out, const struct rp_pkgfile *pf);
void rp_query_local_list(FILE *out, const struct rp_local_pkg *pkg, int quiet);
void rp_query_pkgfile_list(FILE *out, const struct rp_pkgfile *pf, int quiet);

int rp_query_local_filtered(FILE *out, const struct rp_localdb *ldb,
    const struct rp_db *sync_dbs, size_t nsync, const struct rp_sl *targets,
    const struct rp_qfilter *qf, struct rp_err *e);
int rp_query_local_owns(FILE *out, const struct rp_localdb *ldb,
    const char *root, const struct rp_sl *paths, int quiet, struct rp_err *e);
int rp_query_local_search(FILE *out, const struct rp_localdb *ldb,
    const struct rp_sl *terms, int quiet);
int rp_query_local_groups(FILE *out, const struct rp_localdb *ldb,
    const struct rp_sl *targets, int quiet);
int rp_query_local_check(FILE *out, const struct rp_localdb *ldb,
    const char *root, const char *dbpath, const struct rp_sl *targets,
    int level, int quiet, struct rp_err *e);

/* -S read-only queries & -Sc */
int rp_query_sync_search(FILE *out, const struct rp_localdb *ldb,
    const struct rp_db *sync_dbs, size_t nsync, const struct rp_sl *terms,
    int quiet);
int rp_query_sync_info(FILE *out, const struct rp_db *sync_dbs, size_t nsync,
    const struct rp_sl *targets, struct rp_err *e);
int rp_query_sync_list(FILE *out, const struct rp_localdb *ldb,
    const struct rp_db *sync_dbs, size_t nsync, const struct rp_sl *repos,
    int quiet, struct rp_err *e);
int rp_query_sync_groups(FILE *out, const struct rp_db *sync_dbs, size_t nsync,
    const struct rp_sl *targets, int quiet);
int rp_query_cache_clean(FILE *out, const struct rp_conf *conf,
    const struct rp_localdb *ldb, const struct rp_db *sync_dbs, size_t nsync,
    const char *cachedir, int clean_level, int quiet, struct rp_err *e);

/* -F file database queries */
int rp_query_files(FILE *out, const struct rp_db *file_dbs, size_t nfiles,
    const struct rp_sl *targets, int is_regex, int list_mode, int quiet,
    int machine, struct rp_err *e);

/* -T deptest: returns 0 if all satisfied, 127 if any unsatisfied. */
int rp_query_deptest(FILE *out, const struct rp_localdb *ldb,
    const struct rp_sl *rels);

#endif
