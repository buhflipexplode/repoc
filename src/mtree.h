/* SPDX-License-Identifier: 0BSD */
/* Copyright 2025 buhflipexplode */
/*
 * The subset of mtree that a package .MTREE uses.
 * docs/repoc-design.rst, "The .MTREE file".
 */
#ifndef RP_MTREE_H
#define RP_MTREE_H

#include "util.h"

enum rp_mt_type {
	RP_MT_NONE = 0,
	RP_MT_FILE,
	RP_MT_DIR,
	RP_MT_LINK
};

struct rp_mt_ent {
	char *path;           /* no "./" prefix, no trailing slash */
	int type;
	unsigned mode;        /* permission and set-id bits */
	unsigned long uid, gid;
	int has_size;
	uint64_t size;
	int has_time;
	int64_t time;         /* seconds; a fraction is dropped */
	char *link;
	int has_sha256;
	char sha256[65];
	int has_md5;
	char md5[33];
};

struct rp_mtree {
	struct rp_mt_ent *e;
	size_t n;
	size_t cap;
};

void rp_mtree_init(struct rp_mtree *mt);
void rp_mtree_free(struct rp_mtree *mt);
/* Appends a zeroed entry (path copied) and returns it. */
struct rp_mt_ent *rp_mtree_add(struct rp_mtree *mt, const char *path);
const struct rp_mt_ent *rp_mtree_find(const struct rp_mtree *mt,
    const char *path);

/*
 * Parses mtree text.  "/set" and "/unset" are applied; the result has every
 * default resolved.  Keywords other than type, uid, gid, mode, size, link,
 * md5digest, sha256digest and time are errors, as are a missing type or
 * mode and a repeated path.  The entry for "." is skipped.
 */
int rp_mtree_parse(const char *text, size_t len, const char *obj,
    struct rp_mtree *mt, struct rp_err *e);

/*
 * Writes the text form used by repoc: "#mtree", one "/set" line, then the
 * entries in the order given.  A keyword equal to the default is omitted.
 */
void rp_mtree_write(const struct rp_mtree *mt, struct rp_buf *out);

/* Octal escapes for the bytes that the libarchive writer escapes. */
void rp_mtree_escape(const char *s, struct rp_buf *out);
/* Decodes "\ooo", "\s", "\t", "\r", "\n", "\#" and "\\". */
int rp_mtree_unescape(const char *s, size_t n, struct rp_buf *out,
    struct rp_err *e);

/* gzip with the header of the observed packages (time 0, OS byte 3). */
int rp_gzip(const void *data, size_t len, struct rp_buf *out,
    struct rp_err *e);
int rp_gunzip(const void *data, size_t len, size_t max, struct rp_buf *out,
    struct rp_err *e);

#endif
