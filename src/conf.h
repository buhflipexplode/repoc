/* SPDX-License-Identifier: 0BSD */
/* Copyright 2025 buhflipexplode */
/*
 * The configuration file (repoc.conf), in the syntax of pacman.conf.
 * docs/repoc-design.rst, "Configuration file".
 */
#ifndef RP_CONF_H
#define RP_CONF_H

#include "kv.h"
#include "util.h"

#define RP_CONF_MAXLINE 4096
#define RP_CONF_MAXINCLUDE 8

struct rp_repo_conf {
	char *name;
	struct rp_sl servers;
	char *siglevel;       /* NULL: use the global one */
};

struct rp_conf {
	char *rootdir;
	char *dbpath;
	char *cachedir;
	char *logfile;
	int dbpath_set;
	int cachedir_set;
	int logfile_set;
	char *architecture;   /* "auto" or a name */
	struct rp_sl holdpkg, ignorepkg, ignoregroup, noextract, noupgrade;
	char *cleanmethod;
	long parallel_downloads;
	char *siglevel;
	char *localfilesiglevel;
	struct rp_sl allow;   /* AllowLicense, repeated */
	char *policy_file;    /* PolicyFile */
	char *sandbox;        /* Sandbox */
	char *image;          /* BuildImage */
	char *cpus, *memory, *pids, *timeout;
	/* [build]: CARCH, CFLAGS, ... as written, in order */
	struct rp_kv build;
	struct rp_repo_conf *repos;
	size_t nrepos;
};

void rp_conf_init(struct rp_conf *c);   /* sets the defaults */
void rp_conf_free(struct rp_conf *c);
int rp_conf_parse(const char *text, size_t len, const char *obj,
    struct rp_conf *c, struct rp_err *e);
/* Reads the file and, recursively, its Include files. */
int rp_conf_load(const char *path, struct rp_conf *c, struct rp_err *e);
/* Value of a [build] key, or NULL. */
const char *rp_conf_build(const struct rp_conf *c, const char *key);
/* Splits a [build] list value into words. */
void rp_conf_build_words(const struct rp_conf *c, const char *key,
    struct rp_sl *out);
const struct rp_repo_conf *rp_conf_repo(const struct rp_conf *c,
    const char *name);
/*
 * Resolves effective client paths given CLI overrides.  When root is changed
 * from "/" and dbpath/cachedir/logfile were not explicitly configured or given
 * on the command line, they are placed under root so nothing touches the host.
 */
void rp_conf_resolve_paths(const struct rp_conf *c, const char *cli_root,
    const char *cli_dbpath, const char *cli_cachedir, const char *cli_logfile,
    char **root_out, char **dbpath_out, char **cachedir_out,
    char **logfile_out);

#endif
