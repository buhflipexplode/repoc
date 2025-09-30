/* SPDX-License-Identifier: 0BSD */
/* Copyright 2025 buhflipexplode */
/*
 * Common code: error records, allocation wrappers, buffers, string lists,
 * path rules, hashes, file helpers, lock file and log.  Library code returns
 * 0 or a negative code and fills a struct rp_err; it never prints or exits,
 * except the allocation wrappers.
 */
#ifndef RP_UTIL_H
#define RP_UTIL_H

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

/*
 * Error codes.  The negated code is the exit status of the command line
 * (docs/repoc-design.rst, "Exit status").
 */
enum {
	RP_OK = 0,
	RP_E_FAIL = -1,       /* failure with no more specific status */
	RP_E_USAGE = -2,
	RP_E_CONFIG = -3,
	RP_E_NETWORK = -4,
	RP_E_VERIFY = -5,
	RP_E_POLICY = -6,
	RP_E_RESOLVE = -7,
	RP_E_BUILD = -8,
	RP_E_LOCK = -9,
	RP_E_SYSTEM = -10
};

struct rp_err {
	int code;
	long line;            /* 0 when unknown */
	char obj[256];        /* file, package, relation or path */
	char msg[512];
};

/* All three return code, so a caller can write "return rp_err_set(...)". */
int rp_err_set(struct rp_err *e, int code, const char *obj,
    const char *fmt, ...);
/* Like rp_err_set and appends ": " and strerror(errno). */
int rp_err_sys(struct rp_err *e, int code, const char *obj,
    const char *fmt, ...);
void rp_err_clear(struct rp_err *e);

/* Allocation: these stop the program with status 10 on failure. */
void *rp_xmalloc(size_t n);
void *rp_xcalloc(size_t n, size_t m);
void *rp_xrealloc(void *p, size_t n);
char *rp_xstrdup(const char *s);
char *rp_xstrndup(const char *s, size_t n);
char *rp_xprintf(const char *fmt, ...);

/* Growable byte buffer; the contents are always followed by a NUL. */
struct rp_buf {
	char *p;
	size_t len;
	size_t cap;
};
void rp_buf_init(struct rp_buf *b);
void rp_buf_reset(struct rp_buf *b);
void rp_buf_addn(struct rp_buf *b, const void *s, size_t n);
void rp_buf_adds(struct rp_buf *b, const char *s);
void rp_buf_addc(struct rp_buf *b, int c);
void rp_buf_printf(struct rp_buf *b, const char *fmt, ...);
char *rp_buf_steal(struct rp_buf *b);
void rp_buf_free(struct rp_buf *b);

/* List of owned strings. */
struct rp_sl {
	char **v;
	size_t n;
	size_t cap;
};
void rp_sl_init(struct rp_sl *l);
void rp_sl_free(struct rp_sl *l);
void rp_sl_add(struct rp_sl *l, const char *s);
void rp_sl_addn(struct rp_sl *l, const char *s, size_t n);
void rp_sl_addown(struct rp_sl *l, char *s);      /* takes ownership */
int rp_sl_has(const struct rp_sl *l, const char *s);
void rp_sl_sort(struct rp_sl *l);                  /* bytes, ascending */
/* Split at blanks and newlines (words), or at newlines (lines). */
void rp_sl_split_words(struct rp_sl *l, const char *s);
void rp_sl_split_lines(struct rp_sl *l, const char *s);

/* Strings. */
int rp_starts(const char *s, const char *prefix);
int rp_ends(const char *s, const char *suffix);
int rp_ieq(const char *a, const char *b);          /* ASCII case-fold */
char *rp_trim(char *s);                            /* in place */
/* Strict decimal: digits only, no sign, no overflow of uint64. */
int rp_parse_u64(const char *s, uint64_t *out);
/* Match with '*' as the only wildcard (any run of bytes). */
int rp_glob(const char *pat, const char *s, int ci);
int rp_utf8_valid(const char *s, size_t n);

/*
 * Paths inside a package.  A valid path is relative, UTF-8, has no NUL, no
 * empty, "." or ".." component, and at most 4096 bytes.  One trailing slash
 * (a directory) is allowed.
 */
int rp_path_check(const char *p, struct rp_err *e);
/* The sorting rule: unsigned bytes, trailing slash ignored. */
int rp_path_cmp(const char *a, const char *b);

/* SHA-256 and SHA-512 (libcrypto). */
struct rp_sha256;
struct rp_sha256 *rp_sha256_new(void);
void rp_sha256_update(struct rp_sha256 *c, const void *d, size_t n);
void rp_sha256_final_hex(struct rp_sha256 *c, char out[65]); /* frees c */
void rp_sha256_raw(const void *d, size_t n, unsigned char out[32]);
void rp_sha256_hex(const void *d, size_t n, char out[65]);
int rp_sha256_file(const char *path, char out[65], struct rp_err *e);

struct rp_sha512;
struct rp_sha512 *rp_sha512_new(void);
void rp_sha512_update(struct rp_sha512 *c, const void *d, size_t n);
void rp_sha512_final(struct rp_sha512 *c, unsigned char out[64]); /* frees c */
void rp_sha512_raw(const void *d, size_t n, unsigned char out[64]);
int rp_sha512_file(const char *path, unsigned char out[64], struct rp_err *e);
/* MD5 is ONLY for comparing legacy %BACKUP% entries in foreign local DBs. */
int rp_md5_file(const char *path, char out[33], struct rp_err *e);
void rp_hex_encode(const unsigned char *in, size_t n, char *out);
int rp_hex_decode(const char *hex, unsigned char *out, size_t outlen);

/* Files. */
int rp_read_file(const char *path, size_t max, char **data, size_t *len,
    struct rp_err *e);
/* Writes to a temporary name in the same directory, fsyncs, renames. */
int rp_write_atomic(const char *path, const void *data, size_t len,
    unsigned mode, struct rp_err *e);
int rp_mkdir_p(const char *path, unsigned mode, struct rp_err *e);
char *rp_dirname(const char *path);                /* malloc'ed */
const char *rp_basename(const char *path);

/*
 * libarchive converts path names through the locale.  A package writer and
 * reader must not depend on the environment, so they switch LC_CTYPE to
 * C.UTF-8 for the time they work (the build environment sets LC_ALL to the
 * same value, R11).  push returns the old name (malloc'ed) or NULL.
 */
char *rp_locale_push(void);
void rp_locale_pop(char *old);

/* Lock file: created with O_EXCL; holds "pid boot-id\n". */
int rp_lock_take(const char *path, struct rp_err *e);
/*
 * Client lock: detects a stale lock (same boot-id, PID does not exist).
 * A stale lock is removed only when remove_stale != 0.
 */
#define STALE_LOCK_OPT "remove-stale-lock"
int rp_lock_check_stale(const char *path, int *is_stale, long *pid_out);
int rp_lock_take_client(const char *path, int remove_stale, struct rp_err *e);
void rp_lock_release(const char *path);
/* One line: time, text.  Append only. */
int rp_log_append(const char *path, const char *fmt, ...);
/* Effective architecture ("auto" -> uname machine).  Returns malloc'ed string. */
char *rp_arch_resolve(const char *configured);

#endif
