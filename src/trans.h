/* SPDX-License-Identifier: 0BSD */
/* Copyright 2025 buhflipexplode */
/*
 * Client transaction engine: locking, fetch, integrity pass, file conflict
 * checks, safe extraction with path-traversal guard, backup file handling
 * (.repocnew / .repocsave), removal, scriptlets, atomic localdb updates,
 * logging, and signal interruption handling.
 * docs/repoc-design.rst, "Transaction", "Extraction", "Removal",
 * "Backup files".
 */
#ifndef RP_TRANS_H
#define RP_TRANS_H

#include "conf.h"
#include "localdb.h"
#include "pkg.h"
#include "policy.h"
#include "resolve.h"
#include "sig.h"
#include "util.h"

#define RP_BACKUP_NEW_SUFFIX ".repocnew"
#define RP_BACKUP_SAVE_SUFFIX ".repocsave"

enum rp_bk_action {
	RP_BK_NONE = 0,
	RP_BK_WRITE,          /* write new file over target */
	RP_BK_KEEP,           /* keep modified file on disk; write nothing */
	RP_BK_REPOCNEW,       /* keep disk (or keep absent); write <path>.repocnew */
	RP_BK_DELETE,         /* unlink unmodified (or -Rn) backup file */
	RP_BK_REPOCSAVE       /* rename modified backup file to <path>.repocsave */
};

/* Pure backup-file decision matrix (docs/repoc-design.rst, "Backup files"). */
int rp_backup_decide_install(int has_old, int disk_exists, int disk_eq_old,
    int new_eq_old, int is_noupgrade);
int rp_backup_decide_remove(int nosave, int disk_exists, int disk_eq_old,
    int is_noupgrade);

/* Matches NoExtract list with '!' re-inclusion patterns. */
int rp_noextract_match(const struct rp_sl *patterns, const char *relpath);
/* Matches glob list (NoUpgrade, --overwrite). */
int rp_patterns_match(const struct rp_sl *patterns, const char *relpath);

/* Scans logfile for unfinished "begin pkg ..." entries without "end pkg ...". */
void rp_trans_check_unfinished(const char *logfile, struct rp_sl *unfinished);

enum rp_trans_action {
	RP_ACT_INSTALL = 1,
	RP_ACT_UPGRADE,
	RP_ACT_REINSTALL,
	RP_ACT_DOWNGRADE,
	RP_ACT_REMOVE
};

struct rp_trans_done_pkg {
	int action;       /* enum rp_trans_action */
	char *name;
	char *old_version;/* non-NULL for UPGRADE and DOWNGRADE */
	char *version;    /* committed (or removed) version */
};

struct rp_trans_summary {
	struct rp_trans_done_pkg *pkgs;
	size_t npkgs;
	size_t cap;
	size_t ninstalled;
	size_t nupgraded;
	size_t nreinstalled;
	size_t ndowngraded;
	size_t nremoved;
};

void rp_trans_summary_init(struct rp_trans_summary *s);
void rp_trans_summary_free(struct rp_trans_summary *s);

/* Optional per-package commit progress callback (1-based idx..total). */
typedef void (*rp_trans_progress_fn)(size_t idx, size_t total, int action,
    const char *name, const char *old_ver, const char *ver, void *ctx);

/* Optional test hook invoked at named transaction milestones. */
typedef void (*rp_trans_step_hook)(const char *step, const char *pkg,
    void *ctx);

/* Optional confirmation callback: returns 1 to proceed, 0 to abort. */
typedef int (*rp_trans_confirm_fn)(const struct rp_plan *plan, void *ctx);

struct rp_trans_opts {
	const char *root;
	const char *dbpath;
	const char *cachedir;
	const char *logfile;
	const char *arch;
	int dbonly;           /* --dbonly */
	int noscriptlet;      /* --noscriptlet */
	int nosave;           /* -Rn */
	int downloadonly;     /* -Sw */
	int noconfirm;        /* --noconfirm */
	int remove_stale_lock;/* --remove-stale-lock */
	int quiet;
	int verbose;
	struct rp_sl overwrite; /* --overwrite glob patterns */
	rp_trans_confirm_fn confirm;
	void *confirm_ctx;
	rp_trans_progress_fn progress;
	void *progress_ctx;
	struct rp_trans_summary *summary;
	rp_trans_step_hook step_hook;
	void *step_ctx;
};

void rp_trans_opts_init(struct rp_trans_opts *o);
void rp_trans_opts_free(struct rp_trans_opts *o);

/*
 * Checks file conflicts for incoming verified packages against each other,
 * staying packages in ldb, and the filesystem below root.  All conflicts are
 * appended to conflicts_out; returns RP_E_SYSTEM if any conflict exists.
 */
int rp_trans_check_file_conflicts(const struct rp_conf *conf,
    const struct rp_localdb *ldb, const struct rp_plan *plan,
    const struct rp_pkgfile *pfs, const char *root,
    const struct rp_sl *overwrite, struct rp_sl *conflicts_out,
    struct rp_err *e);

/*
 * Executes a resolved plan in the design's order:
 * lock -> confirm -> fetch -> integrity pass -> file conflicts ->
 * log begin -> per-pkg (pre_scriptlet, extract/remove, localdb, post_scriptlet)
 * -> log end -> unlock.
 * Returns 0 on success, negative RP_E_* error code, or -(128 + sig) if
 * interrupted by SIGINT/SIGTERM.
 */
int rp_trans_run(const struct rp_conf *conf, const struct rp_policy *pol,
    int pol_loaded, const struct rp_truststore *ts, struct rp_localdb *ldb,
    const struct rp_plan *plan, const struct rp_trans_opts *to,
    struct rp_sl *warnings_out, struct rp_err *e);

#endif
