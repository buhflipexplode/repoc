/* SPDX-License-Identifier: 0BSD */
/* Copyright 2025 buhflipexplode */
/*
 * Repository sync database (<repo>.db.tar.zst) and file database
 * (<repo>.files.tar.zst): reading, reproducible writing, updates,
 * rollback check, and core closure verification.
 * docs/repoc-design.rst, "Repositories and databases" and "Rollback and freshness".
 */
#ifndef RP_DB_H
#define RP_DB_H

#include "meta.h"
#include "pkg.h"
#include "policy.h"
#include "util.h"

#define RP_DB_MAXFILE ((uint64_t)1 << 30)
#define RP_DB_MAXENTRIES 2000000u
#define RP_DB_MAXDESC (4u << 20)

enum {
	RP_DB_STRICT = 1      /* require all Curve desc fields & dir matching */
};

struct rp_dbent {
	struct rp_pmeta meta;
	char *filename;
	uint64_t csize;
	int has_csize;
	char sha256sum[65];
	int has_sha256;
	char *md5sum;         /* foreign DBs only; never written */
	char *pgpsig;         /* foreign DBs only; never written */
	int is_recipe;        /* 1: recipe archive (%ISIZE% omitted) */
	struct rp_sl files;   /* %FILES% lines (dirs with trailing '/') */
	int has_files;
};

struct rp_db {
	char *repo;
	struct rp_dbent *e;
	size_t n;
	size_t cap;
	int64_t newest_builddate;
	int has_newest;
};

void rp_dbent_init(struct rp_dbent *ent);
void rp_dbent_free(struct rp_dbent *ent);
void rp_dbent_copy(struct rp_dbent *dst, const struct rp_dbent *src);

void rp_db_init(struct rp_db *db, const char *repo);
void rp_db_free(struct rp_db *db);

/* Finds entry index by package name, or -1. */
long rp_db_find(const struct rp_db *db, const char *name);

/*
 * Inserts or replaces an entry by package name.
 * If replaced_filename is non-NULL and an existing entry was replaced,
 * *replaced_filename gets a malloc'ed copy of the old %FILENAME%.
 */
void rp_db_upsert(struct rp_db *db, const struct rp_dbent *ent,
    char **replaced_filename);

/* Removes an entry by package name.  Returns 1 if found and removed, 0 else. */
int rp_db_remove_name(struct rp_db *db, const char *name,
    char **removed_filename);

/* Recomputes newest_builddate from current entries. */
void rp_db_recalc_newest(struct rp_db *db);

/* Builds a database entry from a verified package or recipe archive. */
int rp_db_ent_from_pkg(const struct rp_pkgfile *pf, const char *pkg_path,
    const char *repo, struct rp_dbent *out, struct rp_err *e);

/* Renders the desc and files texts in Curve's canonical section order. */
int rp_db_desc_text(const struct rp_dbent *ent, struct rp_buf *out,
    struct rp_err *e);
void rp_db_files_text(const struct rp_dbent *ent, struct rp_buf *out);

/* Reads a sync database or file database (any libarchive filter). */
int rp_db_read(const char *path, const char *repo, unsigned flags,
    struct rp_db *db, struct rp_err *e);

/*
 * Writes a reproducible sync database (with_files == 0) or file database
 * (with_files == 1) as a single zstd frame (level 19, 1 thread), pax
 * restricted tar, sorted entries, builddate mtime, owner 0:0, atomic rename.
 */
int rp_db_write(const struct rp_db *db, const char *path, int with_files,
    struct rp_err *e);

/*
 * Refuses a new database whose newest entry time is strictly older than
 * old_db's newest entry time.  Returns 0 or RP_E_VERIFY.
 */
int rp_db_check_rollback(const struct rp_db *old_db,
    const struct rp_db *new_db, struct rp_err *e);

/*
 * Checks every package in a core database against the license policy and runs
 * the ADR 0031 closure walk over core (with optional extra databases so
 * violations can name external providers).
 */
int rp_db_verify_core(const struct rp_db *core_db, const struct rp_policy *pol,
    const struct rp_db *other_dbs, size_t nother, struct rp_sl *report,
    struct rp_err *e);

/*
 * Derives companion paths from db_path:
 *   "dir/core.db.tar.zst" -> sync_link="dir/core.db",
 *                            files_path="dir/core.files.tar.zst",
 *                            files_link="dir/core.files"
 *   "dir/core.db"         -> sync_link=NULL,
 *                            files_path="dir/core.files",
 *                            files_link=NULL
 */
void rp_db_derive_paths(const char *db_path, char **sync_link,
    char **files_path, char **files_link);

/* Atomically creates/updates symlink link_path -> basename(target_path). */
int rp_db_link_alias(const char *target_path, const char *link_path,
    struct rp_err *e);

/* Lock helper with optional wait (-w). */
int rp_db_lock_take(const char *lock_path, int wait, struct rp_err *e);

#endif
