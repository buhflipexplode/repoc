/* SPDX-License-Identifier: 0BSD */
/* Copyright 2025 buhflipexplode */
/*
 * Repository synchronization (-Sy, -Fy) and local package/recipe fetching into
 * the package cache.  Remote downloads are not available (libcurl is not
 * linked); only local directories and file:// URLs are supported.
 * docs/repoc-design.rst, "Repositories and databases", "Client use",
 * "Signatures and keys".
 */
#ifndef RP_SYNC_H
#define RP_SYNC_H

#include "conf.h"
#include "db.h"
#include "policy.h"
#include "sig.h"
#include "util.h"

/* Effective SigLevel for repo (or local file when is_local != 0). */
int rp_sync_effective_siglevel(const struct rp_conf *conf, const char *repo,
    int kind, int is_local);

/*
 * Resolves a Server URL (expanding $repo and $arch) to a local filesystem
 * directory.  Accepts file:// URLs and plain filesystem paths.  Returns
 * RP_E_NETWORK for remote schemes (http://, https://, etc.).
 */
int rp_sync_server_dir(const char *server, const char *repo, const char *arch,
    char **dir_out, struct rp_err *e);

/*
 * Refreshes sync databases (<repo>.db) or file databases (<repo>.files when
 * files_db != 0) into <dbpath>/sync/.  Verifies signatures under SigLevel,
 * enforces the rollback check, and runs the core closure check for "core".
 */
int rp_sync_refresh(const struct rp_conf *conf, const struct rp_policy *pol,
    int pol_loaded, const struct rp_truststore *ts, const char *dbpath,
    const char *arch, int files_db, struct rp_sl *notes, struct rp_err *e);

/*
 * Loads all enabled sync (or file) databases from <dbpath>/sync/ in
 * configuration order.  Missing database files produce a warning and an empty
 * rp_db slot.
 */
int rp_sync_load_dbs(const struct rp_conf *conf, const char *dbpath,
    int files_db, struct rp_db **dbs_out, size_t *ndbs_out,
    struct rp_sl *warnings, struct rp_err *e);

void rp_sync_free_dbs(struct rp_db *dbs, size_t ndbs);

/*
 * Ensures ent->filename is present in cachedir and verified (SigLevel,
 * %CSIZE%, %SHA256SUM%).  Deletes corrupt cache entries and re-fetches from
 * the repository's configured local/file:// server.
 */
int rp_sync_fetch_pkg(const struct rp_conf *conf,
    const struct rp_truststore *ts, const char *cachedir, const char *arch,
    const char *repo, const struct rp_dbent *ent, char **cache_path_out,
    struct rp_sl *validation_out, struct rp_err *e);

#endif
