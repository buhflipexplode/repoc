/* SPDX-License-Identifier: 0BSD */
/* Copyright 2025 buhflipexplode */
/*
 * Packages: entries, the ownership table, the tree walk, the archive writer
 * and the verifying reader.  docs/repoc-design.rst, "Package format",
 * "Ownership without fakeroot" and "Verification of a package file".
 */
#ifndef RP_PKG_H
#define RP_PKG_H

#include "elf.h"
#include "kv.h"
#include "meta.h"
#include "mtree.h"
#include "util.h"

#define RP_PKG_MAXFILE ((uint64_t)8 << 30)           /* 8 GiB */
#define RP_PKG_MAXENTRIES 1000000
#define RP_PKG_MAXDATA ((uint64_t)64 << 30)          /* 64 GiB */
#define RP_PKG_MAXMETA (1u << 20)                    /* .PKGINFO, .INSTALL */
#define RP_PKG_MAXBUILDINFO (16u << 20)
#define RP_PKG_MAXMTREE (256u << 20)

/* One entry of a package: a path, its type, owner, mode and content. */
struct rp_ent {
	char *path;           /* no trailing slash */
	int type;             /* RP_MT_FILE, RP_MT_DIR or RP_MT_LINK */
	unsigned mode;        /* permission and set-id bits */
	unsigned long uid, gid;
	uint64_t size;        /* regular files */
	char *link;           /* symbolic links */
	char *hardlink;       /* reader: the entry is a hard link to this path */
	char *src;            /* file on disk (writer), or NULL */
	int64_t time;         /* reader: modification time */
	char sha256[65];      /* regular files, when known */
	int has_sha256;
};

struct rp_ents {
	struct rp_ent *e;
	size_t n;
	size_t cap;
};

void rp_ents_init(struct rp_ents *l);
void rp_ents_free(struct rp_ents *l);
struct rp_ent *rp_ents_add(struct rp_ents *l, const char *path, int type);
void rp_ents_sort(struct rp_ents *l);                 /* the sorting rule */
const struct rp_ent *rp_ents_find(const struct rp_ents *l, const char *path);

/*
 * The ownership table: lines "<path-pattern> <uid>:<gid> [<mode>]", applied
 * in order, the last match wins.  The pattern is matched against the whole
 * path (no leading slash) with "*" matching any run of bytes, "/" included.
 */
struct rp_own_rule {
	char *pattern;
	unsigned long uid, gid;
	int has_mode;
	unsigned mode;
};

struct rp_own {
	struct rp_own_rule *r;
	size_t n;
};

void rp_own_init(struct rp_own *o);
void rp_own_free(struct rp_own *o);
int rp_own_parse(const char *text, struct rp_own *o, struct rp_err *e);
void rp_own_apply(const struct rp_own *o, struct rp_ents *ents);

enum {
	RP_WALK_FS_OWNER = 1  /* the initial owner is what the tree says */
};

/*
 * Collects the entries below root, sorted by the sorting rule.  Special
 * files, bad paths, names that start with "." in the first component and
 * links that cannot be read are errors.
 */
int rp_tree_walk(const char *root, unsigned flags, struct rp_ents *out,
    struct rp_err *e);

/* ---- writer ---- */

struct rp_pkgspec {
	struct rp_pmeta meta;       /* size is computed by the writer */
	int64_t sde;                /* SOURCE_DATE_EPOCH, the time of every entry */
	char *buildinfo;            /* text of .BUILDINFO (NULL: none) */
	char *install;              /* text of .INSTALL (NULL: none) */
	struct rp_ents ents;        /* data entries, sorted, with src */
	int recipe_archive;         /* "src": no .MTREE, no .BUILDINFO */
};

void rp_pkgspec_init(struct rp_pkgspec *s);
void rp_pkgspec_free(struct rp_pkgspec *s);
/*
 * Writes the package to path (a temporary name in the same directory, then a
 * rename).  The content of regular files is hashed and written from entry
 * src; a file that changes in between is an error.
 */
int rp_pkg_write(struct rp_pkgspec *s, const char *path, struct rp_err *e);

/* ---- reader ---- */

enum {
	RP_PKG_STRICT = 1,          /* a package written by repoc: order, times */
	RP_PKG_KEEPDATA = 2,        /* keep the head of notice files */
	RP_PKG_SCAN_ELF = 4         /* scan ELF entries in the same pass */
};

struct rp_pkgfile {
	struct rp_pmeta meta;
	struct rp_kv pkginfo;
	struct rp_kv buildinfo;
	int has_buildinfo;
	char *pkginfo_text;
	char *buildinfo_text;
	char *install_text;         /* NULL when none */
	char *mtree_text;           /* decompressed, NULL when none */
	char *mtree_gz;             /* the stored bytes of .MTREE */
	size_t mtree_gz_len;
	struct rp_mtree mtree;
	int has_mtree;
	struct rp_ents ents;        /* data entries in archive order */
	struct rp_elf_list elfs;    /* populated when RP_PKG_SCAN_ELF is set */
	struct rp_sl warnings;
	uint64_t file_size;
	char sha256[65];            /* of the package file */
	/* heads of regular files that a caller asked for with keep() */
	struct rp_sl head_paths;
	struct rp_sl head_data;
	size_t *head_len;
};

void rp_pkgfile_init(struct rp_pkgfile *p);
void rp_pkgfile_free(struct rp_pkgfile *p);
/*
 * Reads and verifies a package file (the checks of "Verification of a
 * package file", except the license checks).  keep, when given, says which
 * paths to keep the first megabyte of (for the notice check).
 */
typedef int (*rp_keep_fn)(void *ctx, const char *path);
int rp_pkg_read(const char *path, unsigned flags, rp_keep_fn keep, void *kctx,
    struct rp_pkgfile *out, struct rp_err *e);
/* The head kept for path, or NULL. */
const char *rp_pkgfile_head(const struct rp_pkgfile *p, const char *path,
    size_t *len);

/* "name-ver-arch" taken from a file name; the suffix must be .pkg.tar[.*]. */
int rp_pkg_filename_check(const char *file, const struct rp_pmeta *m,
    struct rp_err *e);

#endif
