/* SPDX-License-Identifier: 0BSD */
/* Copyright 2025 buhflipexplode */
/*
 * Build driver, in-sandbox worker, source verification/unpacking and phase
 * runner.  docs/repoc-design.rst, "Build driver", "Build phases".
 */
#ifndef RP_BUILD_H
#define RP_BUILD_H

#include "conf.h"
#include "finalize.h"
#include "policy.h"
#include "recipe.h"
#include "sandbox_podman.h"
#include "util.h"

struct rp_driver_opts {
	const char *recipe_dir;   /* source recipe directory */
	const char *policy_path;  /* explicit --policy override, or NULL */
	const char *dbpath;       /* explicit -b DBPATH, or NULL */
	const char *podman_bin;   /* NULL -> "podman" (for tests) */
	int64_t sde;              /* SOURCE_DATE_EPOCH */
	int force;                /* -f */
	int clean;                /* -c */
	int cleanbuild;           /* -C */
	int noextract;            /* -e */
	int noprepare;            /* --noprepare */
	int nobuild;              /* -o */
	int nocheck;              /* --nocheck */
	int repackage;            /* -R */
	int noarchive;            /* --noarchive */
	int ignorearch;           /* -A */
	int skipchecksums;        /* --skipchecksums */
	int verifysource;         /* --verifysource */
	int log;                  /* -L */
	int fs_owner;             /* --fs-owner */
	int quiet;
};

struct rp_build_timing {
	pid_t state_pid;
	const char *pkgbase;
	const char *version;
	const char *arch;
	int64_t start_epoch;
	double prepare_sec;
	double build_sec;
	double check_sec;
	double package_sec;
};

struct rp_worker_opts {
	const char *recipe_dir;
	const char *sources_dir;
	const char *srcdir;
	const char *pkgroot;      /* TREE: holds <pkgname>/ directories */
	const char *outdir;
	const char *homedir;
	const char *dbpath;       /* optional */
	const char *repo;         /* optional */
	const char *image_digest; /* optional */
	struct rp_build_timing *timing; /* optional live/phase timing collector */
	int64_t sde;
	unsigned walk_flags;
	int noextract;
	int noprepare;
	int nobuild;
	int nocheck;
	int repackage;
	int noarchive;
	int quiet;
};

/* Parses a recipe source entry ("file", "URL", or "name::URL"). */
int rp_source_parse(const char *spec, char **filename, char **url,
    struct rp_err *e);

/* Evaluates a recipe inside the podman sandbox. */
int rp_build_eval_podman(const struct rp_conf *conf, const char *dir,
    const char *podman_bin, struct rp_recipe *r, struct rp_err *e);

/* Copies/locates sources into sources_dir and verifies SHA-256 sums. */
int rp_build_prepare_sources(const struct rp_recipe *r,
    const struct rp_conf *conf, const char *sources_dir, int skip_checksums,
    struct rp_err *e);

/* Computes sha256sums='...' text for -g / --geninteg. */
int rp_build_geninteg(const struct rp_recipe *r, const struct rp_conf *conf,
    struct rp_buf *out, struct rp_err *e);

/* Unpacks archives (libarchive, secure flags, no owner restore) or copies files. */
int rp_build_unpack_sources(const struct rp_recipe *r,
    const char *sources_dir, const char *srcdir, struct rp_err *e);

/* Runs one phase function under /bin/sh with the clean build environment. */
int rp_build_run_phase(const char *recipe_dir, const char *srcdir,
    const char *pkgdir, const char *homedir, const char *func,
    const char *logfile, const struct rp_sandbox_env *env,
    int quiet, struct rp_err *e);

/*
 * Runs the full in-sandbox worker: unpack sources, run phases into
 * pkgroot/<pkgname>/, finalize into outdir, and write outdir/result.
 */
int rp_build_worker(const struct rp_conf *conf, const struct rp_policy *pol,
    int pol_loaded, const struct rp_recipe *r, const struct rp_worker_opts *wo,
    struct rp_sl *outfiles, struct rp_sl *warnings, struct rp_err *e);

/*
 * Reads a driver-written worker job file (.worker.job) into wo.
 * Returns 0 on success; caller frees owned strings via rp_worker_job_free().
 */
struct rp_worker_job {
	struct rp_worker_opts opts;
	char *sources_dir, *srcdir, *outdir, *homedir, *dbpath, *repo, *digest;
};
void rp_worker_job_free(struct rp_worker_job *j);
int rp_worker_job_read(const char *path, struct rp_worker_job *j,
    struct rp_err *e);

/*
 * Runs the build driver end-to-end (Sandbox = podman or Sandbox = current):
 * stages recipe read-only, evaluates in sandbox, checks targets, verifies
 * sources, runs the sandboxed worker, verifies built packages with strict -Qk,
 * moves them to PKGDEST, and cleans up according to -c.
 */
int rp_build_driver(const struct rp_conf *conf, const struct rp_policy *pol,
    int pol_loaded, const struct rp_driver_opts *o, struct rp_sl *outfiles,
    struct rp_sl *warnings, struct rp_err *e);

/* Recursively removes a directory tree (making read-only dirs writable first). */
int rp_build_rm_tree(const char *path);

#endif
