/* SPDX-License-Identifier: 0BSD */
/* Copyright 2025 buhflipexplode */
/*
 * Local database (var/lib/repoc/local/): pacman-compatible layout, atomic
 * directory writes, backup checksums (SHA-256 written, MD5 or SHA-256 read),
 * mtree/install access, ownership lookup, and consistency checks.
 * docs/repoc-design.rst, "Local database".
 */
#ifndef RP_LOCALDB_H
#define RP_LOCALDB_H

#include "meta.h"
#include "mtree.h"
#include "pkg.h"
#include "util.h"
#include "vercmp.h"

#define RP_ALPM_DB_VERSION "9\n"

struct rp_backup_ent {
	char *path;           /* relative path without leading '/' */
	char hash[65];        /* 64 hex (SHA-256) or 32 hex (legacy MD5) */
	int is_md5;           /* 1 when strlen(hash) == 32 */
};

struct rp_local_pkg {
	struct rp_pmeta meta;
	int64_t installdate;
	int reason;           /* 0 explicit, 1 dependency */
	struct rp_sl validation;
	struct rp_sl files;   /* sorted paths; dirs have trailing '/' */
	struct rp_backup_ent *backup;
	size_t nbackup;
	int has_mtree;
	int has_install;
	char *dir_name;       /* "<name>-<version>" */
};

struct rp_localdb {
	char *dbpath;         /* parent of local/ (e.g. ".../var/lib/repoc") */
	struct rp_local_pkg *p;
	size_t n;
	size_t cap;
};

void rp_local_pkg_init(struct rp_local_pkg *pkg);
void rp_local_pkg_free(struct rp_local_pkg *pkg);
void rp_local_pkg_copy(struct rp_local_pkg *dst, const struct rp_local_pkg *src);
const struct rp_backup_ent *rp_local_pkg_find_backup(
    const struct rp_local_pkg *pkg, const char *relpath);
int rp_local_pkg_has_file(const struct rp_local_pkg *pkg, const char *relpath);
int rp_local_pkg_satisfies(const struct rp_local_pkg *pkg,
    const struct rp_rel *r, int ignore_ver);

void rp_localdb_init(struct rp_localdb *ldb, const char *dbpath);
void rp_localdb_free(struct rp_localdb *ldb);

/* Loads every package under <dbpath>/local/.  Missing directory = empty DB. */
int rp_localdb_load(const char *dbpath, struct rp_localdb *ldb,
    struct rp_err *e);

/* Removes leftover .repoc-tmp-* / .repoc-old-* directories under local/. */
void rp_localdb_cleanup_temps(const char *dbpath, struct rp_sl *cleaned);

/* Returns index in ldb->p, or -1 if not found. */
long rp_localdb_find(const struct rp_localdb *ldb, const char *name);

/*
 * Returns index of the first package owning relpath (matching either exact
 * file path or directory path with trailing '/'), or -1 if unowned.
 */
long rp_localdb_owner(const struct rp_localdb *ldb, const char *relpath);

/*
 * Returns 1 if relpath is owned as a symlink by any installed package
 * (checking stored mtree or files list).
 */
int rp_localdb_owns_dir_symlink(const struct rp_localdb *ldb,
    const char *relpath);

/*
 * Renders canonical local desc and files text into out.
 */
int rp_localdb_desc_text(const struct rp_local_pkg *pkg, struct rp_buf *out,
    struct rp_err *e);
void rp_localdb_files_text(const struct rp_local_pkg *pkg, struct rp_buf *out);

/*
 * Atomically writes pkg into <dbpath>/local/<name>-<version>/, ensuring
 * ALPM_DB_VERSION exists.  If old_dir_name is non-NULL, replaces it atomically
 * (reinstall if equal, upgrade if different).  mtree_gz and install_text may
 * be NULL.  Updates in-memory ldb if non-NULL.
 */
int rp_localdb_write_pkg(struct rp_localdb *ldb, const char *dbpath,
    const struct rp_local_pkg *pkg, const char *mtree_gz, size_t mtree_gz_len,
    const char *install_text, const char *old_dir_name, struct rp_err *e);

/* Removes <dbpath>/local/<pkg->dir_name>/ and updates ldb if non-NULL. */
int rp_localdb_remove_pkg(struct rp_localdb *ldb, const char *dbpath,
    const char *pkg_name, struct rp_err *e);

/* Updates %REASON% (0 explicit, 1 dep) atomically on disk and in ldb. */
int rp_localdb_set_reason(struct rp_localdb *ldb, const char *dbpath,
    const char *pkg_name, int reason, struct rp_err *e);

/* Reads and parses the stored gzip mtree for pkg.  Returns 1 if no mtree. */
int rp_localdb_read_mtree(const char *dbpath, const struct rp_local_pkg *pkg,
    struct rp_mtree *mt, struct rp_err *e);

/* Reads the stored install scriptlet text for pkg.  Returns 1 if none. */
int rp_localdb_read_install(const char *dbpath, const struct rp_local_pkg *pkg,
    char **text, size_t *len, struct rp_err *e);

/* Checks if rel is satisfied by any package in ldb (excluding skip_idx). */
int rp_localdb_satisfies(const struct rp_localdb *ldb, const struct rp_rel *r,
    long skip_idx, int ignore_ver);

/*
 * Checks local database consistency (-Dk): all dependencies satisfied, no
 * conflicts among installed packages, no duplicate non-directory file owners.
 */
int rp_localdb_check_consistency(const struct rp_localdb *ldb,
    struct rp_sl *errors);

/* Builds a rp_local_pkg record from a verified package file. */
void rp_local_pkg_from_pkgfile(const struct rp_pkgfile *pf, int64_t installdate,
    int reason, const struct rp_sl *validation, struct rp_local_pkg *out);

#endif
