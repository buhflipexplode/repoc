/* SPDX-License-Identifier: 0BSD */
/* Copyright 2025 buhflipexplode */
/*
 * "key = value" files (.PKGINFO, .BUILDINFO) and "%SECTION%" files (desc,
 * files).  docs/repoc-design.rst, "The .PKGINFO file" and "Sync database".
 */
#ifndef RP_KV_H
#define RP_KV_H

#include "util.h"

#define RP_KV_MAXLINE 65536

struct rp_kvent {
	char *key;
	char *val;
	long line;
};

struct rp_kv {
	struct rp_kvent *e;
	size_t n;
	size_t cap;
};

void rp_kv_init(struct rp_kv *kv);
void rp_kv_free(struct rp_kv *kv);
void rp_kv_add(struct rp_kv *kv, const char *key, const char *val);
/*
 * Parses text.  '#' starts a comment line; blank lines are ignored; a line
 * is "key = value" with a non-empty value; a NUL byte, text that is not
 * UTF-8, a line longer than RP_KV_MAXLINE, or a line without "=" is an error.
 */
int rp_kv_parse(const char *text, size_t len, const char *obj,
    struct rp_kv *kv, struct rp_err *e);
const char *rp_kv_get(const struct rp_kv *kv, const char *key);
/* Appends every value of key, in order. */
void rp_kv_getall(const struct rp_kv *kv, const char *key, struct rp_sl *out);
void rp_kv_write(const struct rp_kv *kv, struct rp_buf *out);

struct rp_sec {
	char *name;
	struct rp_sl lines;
};

struct rp_secs {
	struct rp_sec *s;
	size_t n;
	size_t cap;
};

void rp_secs_init(struct rp_secs *s);
void rp_secs_free(struct rp_secs *s);
/* Adds an empty section and returns it (for the writer). */
struct rp_sec *rp_secs_add(struct rp_secs *s, const char *name);
/*
 * Parses "%NAME%" sections.  A section occurs once and is not empty; text
 * before the first section, a repeated or an empty section is an error.
 * Unknown sections are kept.
 */
int rp_secs_parse(const char *text, size_t len, const char *obj,
    struct rp_secs *s, struct rp_err *e);
const struct rp_sec *rp_secs_get(const struct rp_secs *s, const char *name);
void rp_secs_write(const struct rp_secs *s, struct rp_buf *out);

#endif
