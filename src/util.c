/* SPDX-License-Identifier: 0BSD */
/* Copyright 2025 buhflipexplode */
#include "posix.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <locale.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/utsname.h>
#include <time.h>
#include <unistd.h>

#include <openssl/evp.h>

#include "util.h"

/* ---- error records ---- */

void
rp_err_clear(struct rp_err *e)
{
	if (e == NULL)
		return;
	e->code = 0;
	e->line = 0;
	e->obj[0] = '\0';
	e->msg[0] = '\0';
}

static int
err_va(struct rp_err *e, int code, const char *obj, int sys, int sverrno,
    const char *fmt, va_list ap)
{
	size_t n;

	if (e == NULL)
		return code;
	e->code = code;
	e->line = 0;
	snprintf(e->obj, sizeof e->obj, "%s", obj != NULL ? obj : "");
	vsnprintf(e->msg, sizeof e->msg, fmt, ap);
	if (sys) {
		n = strlen(e->msg);
		snprintf(e->msg + n, sizeof e->msg - n, ": %s",
		    strerror(sverrno));
	}
	return code;
}

int
rp_err_set(struct rp_err *e, int code, const char *obj, const char *fmt, ...)
{
	va_list ap;

	va_start(ap, fmt);
	err_va(e, code, obj, 0, 0, fmt, ap);
	va_end(ap);
	return code;
}

int
rp_err_sys(struct rp_err *e, int code, const char *obj, const char *fmt, ...)
{
	va_list ap;
	int se = errno;

	va_start(ap, fmt);
	err_va(e, code, obj, 1, se, fmt, ap);
	va_end(ap);
	return code;
}

/* ---- allocation ---- */

static void
oom(void)
{
	static const char m[] = "repoc: error: out of memory\n";

	if (write(2, m, sizeof m - 1) < 0)
		_exit(10);
	_exit(10);
}

void *
rp_xmalloc(size_t n)
{
	void *p = malloc(n != 0 ? n : 1);

	if (p == NULL)
		oom();
	return p;
}

void *
rp_xcalloc(size_t n, size_t m)
{
	void *p;

	if (n == 0 || m == 0)
		n = m = 1;
	p = calloc(n, m);
	if (p == NULL)
		oom();
	return p;
}

void *
rp_xrealloc(void *p, size_t n)
{
	void *q = realloc(p, n != 0 ? n : 1);

	if (q == NULL)
		oom();
	return q;
}

char *
rp_xstrdup(const char *s)
{
	return rp_xstrndup(s, strlen(s));
}

char *
rp_xstrndup(const char *s, size_t n)
{
	char *p = rp_xmalloc(n + 1);

	memcpy(p, s, n);
	p[n] = '\0';
	return p;
}

char *
rp_xprintf(const char *fmt, ...)
{
	va_list ap, ap2;
	int n;
	char *p;

	va_start(ap, fmt);
	va_copy(ap2, ap);
	n = vsnprintf(NULL, 0, fmt, ap);
	va_end(ap);
	if (n < 0)
		oom();
	p = rp_xmalloc((size_t)n + 1);
	vsnprintf(p, (size_t)n + 1, fmt, ap2);
	va_end(ap2);
	return p;
}

/* ---- buffer ---- */

void
rp_buf_init(struct rp_buf *b)
{
	b->p = NULL;
	b->len = 0;
	b->cap = 0;
}

void
rp_buf_reset(struct rp_buf *b)
{
	b->len = 0;
	if (b->p != NULL)
		b->p[0] = '\0';
}

static void
buf_room(struct rp_buf *b, size_t extra)
{
	size_t need = b->len + extra + 1;

	if (need < b->len)
		oom();
	if (need > b->cap) {
		size_t c = b->cap != 0 ? b->cap : 64;

		while (c < need)
			c *= 2;
		b->p = rp_xrealloc(b->p, c);
		b->cap = c;
	}
}

void
rp_buf_addn(struct rp_buf *b, const void *s, size_t n)
{
	buf_room(b, n);
	if (n != 0)
		memcpy(b->p + b->len, s, n);
	b->len += n;
	b->p[b->len] = '\0';
}

void
rp_buf_adds(struct rp_buf *b, const char *s)
{
	rp_buf_addn(b, s, strlen(s));
}

void
rp_buf_addc(struct rp_buf *b, int c)
{
	buf_room(b, 1);
	b->p[b->len++] = (char)c;
	b->p[b->len] = '\0';
}

void
rp_buf_printf(struct rp_buf *b, const char *fmt, ...)
{
	va_list ap, ap2;
	int n;

	va_start(ap, fmt);
	va_copy(ap2, ap);
	n = vsnprintf(NULL, 0, fmt, ap);
	va_end(ap);
	if (n < 0)
		oom();
	buf_room(b, (size_t)n);
	vsnprintf(b->p + b->len, (size_t)n + 1, fmt, ap2);
	va_end(ap2);
	b->len += (size_t)n;
}

char *
rp_buf_steal(struct rp_buf *b)
{
	char *p;

	if (b->p == NULL)
		return rp_xstrdup("");
	p = b->p;
	b->p = NULL;
	b->len = b->cap = 0;
	return p;
}

void
rp_buf_free(struct rp_buf *b)
{
	free(b->p);
	b->p = NULL;
	b->len = b->cap = 0;
}

/* ---- string list ---- */

void
rp_sl_init(struct rp_sl *l)
{
	l->v = NULL;
	l->n = 0;
	l->cap = 0;
}

void
rp_sl_free(struct rp_sl *l)
{
	size_t i;

	for (i = 0; i < l->n; i++)
		free(l->v[i]);
	free(l->v);
	rp_sl_init(l);
}

void
rp_sl_addown(struct rp_sl *l, char *s)
{
	if (l->n == l->cap) {
		l->cap = l->cap != 0 ? l->cap * 2 : 8;
		l->v = rp_xrealloc(l->v, l->cap * sizeof *l->v);
	}
	l->v[l->n++] = s;
}

void
rp_sl_add(struct rp_sl *l, const char *s)
{
	rp_sl_addown(l, rp_xstrdup(s));
}

void
rp_sl_addn(struct rp_sl *l, const char *s, size_t n)
{
	rp_sl_addown(l, rp_xstrndup(s, n));
}

int
rp_sl_has(const struct rp_sl *l, const char *s)
{
	size_t i;

	for (i = 0; i < l->n; i++)
		if (strcmp(l->v[i], s) == 0)
			return 1;
	return 0;
}

static int
cmp_str(const void *a, const void *b)
{
	return strcmp(*(char *const *)a, *(char *const *)b);
}

void
rp_sl_sort(struct rp_sl *l)
{
	if (l->n > 1)
		qsort(l->v, l->n, sizeof *l->v, cmp_str);
}

void
rp_sl_split_words(struct rp_sl *l, const char *s)
{
	while (*s != '\0') {
		const char *e;

		while (*s == ' ' || *s == '\t' || *s == '\n' || *s == '\r')
			s++;
		if (*s == '\0')
			break;
		e = s;
		while (*e != '\0' && *e != ' ' && *e != '\t' && *e != '\n' &&
		    *e != '\r')
			e++;
		rp_sl_addn(l, s, (size_t)(e - s));
		s = e;
	}
}

void
rp_sl_split_lines(struct rp_sl *l, const char *s)
{
	while (*s != '\0') {
		const char *e = strchr(s, '\n'), *a = s, *b;

		if (e == NULL)
			e = s + strlen(s);
		b = e;
		while (a < b && (*a == ' ' || *a == '\t' || *a == '\r'))
			a++;
		while (b > a && (b[-1] == ' ' || b[-1] == '\t' ||
		    b[-1] == '\r'))
			b--;
		if (b > a)
			rp_sl_addn(l, a, (size_t)(b - a));
		s = *e == '\0' ? e : e + 1;
	}
}

/* ---- strings ---- */

int
rp_starts(const char *s, const char *prefix)
{
	return strncmp(s, prefix, strlen(prefix)) == 0;
}

int
rp_ends(const char *s, const char *suffix)
{
	size_t a = strlen(s), b = strlen(suffix);

	return a >= b && strcmp(s + a - b, suffix) == 0;
}

static int
lower(int c)
{
	return c >= 'A' && c <= 'Z' ? c + ('a' - 'A') : c;
}

int
rp_ieq(const char *a, const char *b)
{
	for (; *a != '\0' && *b != '\0'; a++, b++)
		if (lower((unsigned char)*a) != lower((unsigned char)*b))
			return 0;
	return *a == *b;
}

char *
rp_trim(char *s)
{
	size_t n;

	while (*s == ' ' || *s == '\t' || *s == '\r' || *s == '\n')
		s++;
	n = strlen(s);
	while (n > 0 && (s[n - 1] == ' ' || s[n - 1] == '\t' ||
	    s[n - 1] == '\r' || s[n - 1] == '\n'))
		s[--n] = '\0';
	return s;
}

int
rp_parse_u64(const char *s, uint64_t *out)
{
	uint64_t v = 0;

	if (*s == '\0')
		return -1;
	for (; *s != '\0'; s++) {
		unsigned d;

		if (*s < '0' || *s > '9')
			return -1;
		d = (unsigned)(*s - '0');
		if (v > (UINT64_MAX - d) / 10)
			return -1;
		v = v * 10 + d;
	}
	*out = v;
	return 0;
}

static int
glob_at(const char *p, const char *s, int ci)
{
	for (;;) {
		if (*p == '*') {
			while (*p == '*')
				p++;
			if (*p == '\0')
				return 1;
			for (; ; s++) {
				if (glob_at(p, s, ci))
					return 1;
				if (*s == '\0')
					return 0;
			}
		}
		if (*p == '\0')
			return *s == '\0';
		if (*s == '\0')
			return 0;
		if (ci ? lower((unsigned char)*p) != lower((unsigned char)*s) :
		    *p != *s)
			return 0;
		p++;
		s++;
	}
}

int
rp_glob(const char *pat, const char *s, int ci)
{
	return glob_at(pat, s, ci);
}

int
rp_utf8_valid(const char *s, size_t n)
{
	const unsigned char *p = (const unsigned char *)s, *e = p + n;

	while (p < e) {
		unsigned c = *p;

		if (c < 0x80) {
			p++;
		} else if (c >= 0xC2 && c <= 0xDF) {
			if (e - p < 2 || (p[1] & 0xC0) != 0x80)
				return 0;
			p += 2;
		} else if (c >= 0xE0 && c <= 0xEF) {
			if (e - p < 3 || (p[1] & 0xC0) != 0x80 ||
			    (p[2] & 0xC0) != 0x80)
				return 0;
			if (c == 0xE0 && p[1] < 0xA0)
				return 0;
			if (c == 0xED && p[1] > 0x9F)
				return 0;
			p += 3;
		} else if (c >= 0xF0 && c <= 0xF4) {
			if (e - p < 4 || (p[1] & 0xC0) != 0x80 ||
			    (p[2] & 0xC0) != 0x80 || (p[3] & 0xC0) != 0x80)
				return 0;
			if (c == 0xF0 && p[1] < 0x90)
				return 0;
			if (c == 0xF4 && p[1] > 0x8F)
				return 0;
			p += 4;
		} else {
			return 0;
		}
	}
	return 1;
}

/* ---- paths ---- */

int
rp_path_check(const char *p, struct rp_err *e)
{
	size_t n = strlen(p), i, start = 0;

	if (n == 0)
		return rp_err_set(e, RP_E_VERIFY, p, "empty path");
	if (n > 4096)
		return rp_err_set(e, RP_E_VERIFY, "(long path)",
		    "path is longer than 4096 bytes");
	if (p[0] == '/')
		return rp_err_set(e, RP_E_VERIFY, p, "absolute path");
	if (!rp_utf8_valid(p, n))
		return rp_err_set(e, RP_E_VERIFY, p,
		    "path is not valid UTF-8");
	if (p[n - 1] == '/')
		n--;
	if (n == 0)
		return rp_err_set(e, RP_E_VERIFY, p, "empty path");
	for (i = 0; i <= n; i++) {
		if (i == n || p[i] == '/') {
			size_t cl = i - start;

			if (cl == 0)
				return rp_err_set(e, RP_E_VERIFY, p,
				    "empty path component");
			if (cl == 1 && p[start] == '.')
				return rp_err_set(e, RP_E_VERIFY, p,
				    "path component \".\"");
			if (cl == 2 && p[start] == '.' && p[start + 1] == '.')
				return rp_err_set(e, RP_E_VERIFY, p,
				    "path component \"..\"");
			start = i + 1;
		}
	}
	return 0;
}

int
rp_path_cmp(const char *a, const char *b)
{
	size_t na = strlen(a), nb = strlen(b), i, n;

	if (na > 0 && a[na - 1] == '/')
		na--;
	if (nb > 0 && b[nb - 1] == '/')
		nb--;
	n = na < nb ? na : nb;
	for (i = 0; i < n; i++) {
		unsigned char x = (unsigned char)a[i], y = (unsigned char)b[i];

		if (x != y)
			return x < y ? -1 : 1;
	}
	return na < nb ? -1 : na > nb ? 1 : 0;
}

/* ---- SHA-256 ---- */

struct rp_sha256 {
	EVP_MD_CTX *ctx;
};

struct rp_sha256 *
rp_sha256_new(void)
{
	struct rp_sha256 *c = rp_xmalloc(sizeof *c);

	c->ctx = EVP_MD_CTX_new();
	if (c->ctx == NULL || EVP_DigestInit_ex(c->ctx, EVP_sha256(), NULL) != 1)
		oom();
	return c;
}

void
rp_sha256_update(struct rp_sha256 *c, const void *d, size_t n)
{
	if (n != 0 && EVP_DigestUpdate(c->ctx, d, n) != 1)
		oom();
}

void
rp_hex_encode(const unsigned char *in, size_t n, char *out)
{
	static const char hx[] = "0123456789abcdef";
	size_t i;

	for (i = 0; i < n; i++) {
		out[2 * i] = hx[in[i] >> 4];
		out[2 * i + 1] = hx[in[i] & 15];
	}
	out[2 * n] = '\0';
}

static int
hex_val(int c)
{
	if (c >= '0' && c <= '9')
		return c - '0';
	if (c >= 'a' && c <= 'f')
		return c - 'a' + 10;
	if (c >= 'A' && c <= 'F')
		return c - 'A' + 10;
	return -1;
}

int
rp_hex_decode(const char *hex, unsigned char *out, size_t outlen)
{
	size_t i;

	if (strlen(hex) != outlen * 2)
		return -1;
	for (i = 0; i < outlen; i++) {
		int hi = hex_val((unsigned char)hex[2 * i]);
		int lo = hex_val((unsigned char)hex[2 * i + 1]);

		if (hi < 0 || lo < 0)
			return -1;
		out[i] = (unsigned char)((hi << 4) | lo);
	}
	return 0;
}

void
rp_sha256_final_hex(struct rp_sha256 *c, char out[65])
{
	unsigned char md[EVP_MAX_MD_SIZE];
	unsigned int len = 0;

	if (EVP_DigestFinal_ex(c->ctx, md, &len) != 1 || len != 32)
		oom();
	rp_hex_encode(md, 32, out);
	EVP_MD_CTX_free(c->ctx);
	free(c);
}

void
rp_sha256_raw(const void *d, size_t n, unsigned char out[32])
{
	EVP_MD_CTX *ctx = EVP_MD_CTX_new();
	unsigned char md[EVP_MAX_MD_SIZE];
	unsigned int len = 0;

	if (ctx == NULL || EVP_DigestInit_ex(ctx, EVP_sha256(), NULL) != 1)
		oom();
	if (n != 0 && EVP_DigestUpdate(ctx, d, n) != 1)
		oom();
	if (EVP_DigestFinal_ex(ctx, md, &len) != 1 || len != 32)
		oom();
	memcpy(out, md, 32);
	EVP_MD_CTX_free(ctx);
}

void
rp_sha256_hex(const void *d, size_t n, char out[65])
{
	struct rp_sha256 *c = rp_sha256_new();

	rp_sha256_update(c, d, n);
	rp_sha256_final_hex(c, out);
}

int
rp_sha256_file(const char *path, char out[65], struct rp_err *e)
{
	struct rp_sha256 *c;
	char buf[65536];
	int fd = open(path, O_RDONLY | O_CLOEXEC);
	ssize_t n;

	if (fd < 0)
		return rp_err_sys(e, RP_E_SYSTEM, path, "cannot open file");
	c = rp_sha256_new();
	while ((n = read(fd, buf, sizeof buf)) > 0)
		rp_sha256_update(c, buf, (size_t)n);
	if (n < 0) {
		rp_err_sys(e, RP_E_SYSTEM, path, "read error");
		close(fd);
		rp_sha256_final_hex(c, out);
		return RP_E_SYSTEM;
	}
	close(fd);
	rp_sha256_final_hex(c, out);
	return 0;
}

/* ---- SHA-512 ---- */

struct rp_sha512 {
	EVP_MD_CTX *ctx;
};

struct rp_sha512 *
rp_sha512_new(void)
{
	struct rp_sha512 *c = rp_xmalloc(sizeof *c);

	c->ctx = EVP_MD_CTX_new();
	if (c->ctx == NULL || EVP_DigestInit_ex(c->ctx, EVP_sha512(), NULL) != 1)
		oom();
	return c;
}

void
rp_sha512_update(struct rp_sha512 *c, const void *d, size_t n)
{
	if (n != 0 && EVP_DigestUpdate(c->ctx, d, n) != 1)
		oom();
}

void
rp_sha512_final(struct rp_sha512 *c, unsigned char out[64])
{
	unsigned char md[EVP_MAX_MD_SIZE];
	unsigned int len = 0;

	if (EVP_DigestFinal_ex(c->ctx, md, &len) != 1 || len != 64)
		oom();
	memcpy(out, md, 64);
	EVP_MD_CTX_free(c->ctx);
	free(c);
}

void
rp_sha512_raw(const void *d, size_t n, unsigned char out[64])
{
	struct rp_sha512 *c = rp_sha512_new();

	rp_sha512_update(c, d, n);
	rp_sha512_final(c, out);
}

int
rp_sha512_file(const char *path, unsigned char out[64], struct rp_err *e)
{
	struct rp_sha512 *c;
	char buf[65536];
	int fd = open(path, O_RDONLY | O_CLOEXEC);
	ssize_t n;

	if (fd < 0)
		return rp_err_sys(e, RP_E_SYSTEM, path, "cannot open file");
	c = rp_sha512_new();
	while ((n = read(fd, buf, sizeof buf)) > 0)
		rp_sha512_update(c, buf, (size_t)n);
	if (n < 0) {
		rp_err_sys(e, RP_E_SYSTEM, path, "read error");
		close(fd);
		rp_sha512_final(c, out);
		return RP_E_SYSTEM;
	}
	close(fd);
	rp_sha512_final(c, out);
	return 0;
}

int
rp_md5_file(const char *path, char out[33], struct rp_err *e)
{
	EVP_MD_CTX *ctx;
	char buf[65536];
	unsigned char md[EVP_MAX_MD_SIZE];
	unsigned int mdlen = 0;
	int fd = open(path, O_RDONLY | O_CLOEXEC);
	ssize_t n;

	if (fd < 0)
		return rp_err_sys(e, RP_E_SYSTEM, path, "cannot open file");
	ctx = EVP_MD_CTX_new();
	if (ctx == NULL || EVP_DigestInit_ex(ctx, EVP_md5(), NULL) != 1)
		oom();
	while ((n = read(fd, buf, sizeof buf)) > 0) {
		if (EVP_DigestUpdate(ctx, buf, (size_t)n) != 1)
			oom();
	}
	if (n < 0) {
		rp_err_sys(e, RP_E_SYSTEM, path, "read error");
		close(fd);
		EVP_MD_CTX_free(ctx);
		return RP_E_SYSTEM;
	}
	close(fd);
	if (EVP_DigestFinal_ex(ctx, md, &mdlen) != 1 || mdlen != 16)
		oom();
	EVP_MD_CTX_free(ctx);
	rp_hex_encode(md, 16, out);
	return 0;
}

/* ---- files ---- */

int
rp_read_file(const char *path, size_t max, char **data, size_t *len,
    struct rp_err *e)
{
	struct rp_buf b;
	char tmp[65536];
	int fd = open(path, O_RDONLY | O_CLOEXEC);
	ssize_t n;

	if (fd < 0)
		return rp_err_sys(e, RP_E_SYSTEM, path, "cannot open file");
	rp_buf_init(&b);
	while ((n = read(fd, tmp, sizeof tmp)) > 0) {
		if (b.len + (size_t)n > max) {
			close(fd);
			rp_buf_free(&b);
			return rp_err_set(e, RP_E_VERIFY, path,
			    "file is larger than the limit of %lu bytes",
			    (unsigned long)max);
		}
		rp_buf_addn(&b, tmp, (size_t)n);
	}
	if (n < 0) {
		rp_err_sys(e, RP_E_SYSTEM, path, "read error");
		close(fd);
		rp_buf_free(&b);
		return RP_E_SYSTEM;
	}
	close(fd);
	if (b.p == NULL)
		rp_buf_adds(&b, "");
	if (len != NULL)
		*len = b.len;
	*data = rp_buf_steal(&b);
	return 0;
}

char *
rp_dirname(const char *path)
{
	const char *s = strrchr(path, '/');

	if (s == NULL)
		return rp_xstrdup(".");
	if (s == path)
		return rp_xstrdup("/");
	return rp_xstrndup(path, (size_t)(s - path));
}

const char *
rp_basename(const char *path)
{
	const char *s = strrchr(path, '/');

	return s != NULL ? s + 1 : path;
}

int
rp_write_atomic(const char *path, const void *data, size_t len, unsigned mode,
    struct rp_err *e)
{
	char *dir = rp_dirname(path), *tmpl;
	int fd, rc = 0;
	const char *p = data;

	tmpl = rp_xprintf("%s/.repoc-tmp-XXXXXX", dir);
	free(dir);
	fd = mkstemp(tmpl);
	if (fd < 0) {
		rc = rp_err_sys(e, RP_E_SYSTEM, path,
		    "cannot create temporary file");
		free(tmpl);
		return rc;
	}
	while (len > 0) {
		ssize_t n = write(fd, p, len);

		if (n < 0) {
			if (errno == EINTR)
				continue;
			rc = rp_err_sys(e, RP_E_SYSTEM, path, "write error");
			break;
		}
		p += n;
		len -= (size_t)n;
	}
	if (rc == 0 && fchmod(fd, (mode_t)mode) != 0)
		rc = rp_err_sys(e, RP_E_SYSTEM, path, "cannot set mode");
	if (rc == 0 && fsync(fd) != 0)
		rc = rp_err_sys(e, RP_E_SYSTEM, path, "fsync failed");
	if (close(fd) != 0 && rc == 0)
		rc = rp_err_sys(e, RP_E_SYSTEM, path, "close failed");
	if (rc == 0 && rename(tmpl, path) != 0)
		rc = rp_err_sys(e, RP_E_SYSTEM, path, "rename failed");
	if (rc != 0)
		unlink(tmpl);
	free(tmpl);
	return rc;
}

int
rp_mkdir_p(const char *path, unsigned mode, struct rp_err *e)
{
	char *s = rp_xstrdup(path), *p;
	int rc = 0;

	for (p = s + 1; *p != '\0' && rc == 0; p++) {
		if (*p != '/')
			continue;
		*p = '\0';
		if (mkdir(s, (mode_t)mode) != 0 && errno != EEXIST)
			rc = rp_err_sys(e, RP_E_SYSTEM, s,
			    "cannot create directory");
		*p = '/';
	}
	if (rc == 0 && mkdir(s, (mode_t)mode) != 0 && errno != EEXIST)
		rc = rp_err_sys(e, RP_E_SYSTEM, s, "cannot create directory");
	free(s);
	return rc;
}

/* ---- locale ---- */

char *
rp_locale_push(void)
{
	const char *cur = setlocale(LC_CTYPE, NULL);
	char *old = cur != NULL ? rp_xstrdup(cur) : NULL;

	if (setlocale(LC_CTYPE, "C.UTF-8") == NULL) {
		free(old);
		return NULL;
	}
	return old != NULL ? old : rp_xstrdup("C");
}

void
rp_locale_pop(char *old)
{
	if (old != NULL) {
		setlocale(LC_CTYPE, old);
		free(old);
	}
}

/* ---- lock and log ---- */

static void
boot_id(char *out, size_t n)
{
	FILE *f = fopen("/proc/sys/kernel/random/boot_id", "r");

	out[0] = '\0';
	if (f != NULL) {
		if (fgets(out, (int)n, f) == NULL)
			out[0] = '\0';
		fclose(f);
	}
	out[strcspn(out, "\n")] = '\0';
	if (out[0] == '\0')
		snprintf(out, n, "unknown");
}

int
rp_lock_take(const char *path, struct rp_err *e)
{
	char id[128], line[256];
	int fd = open(path, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0644);
	int n;

	if (fd < 0) {
		if (errno == EEXIST)
			return rp_err_set(e, RP_E_LOCK, path,
			    "the lock file exists; another process may be "
			    "running");
		return rp_err_sys(e, RP_E_LOCK, path,
		    "cannot create the lock file");
	}
	boot_id(id, sizeof id);
	n = snprintf(line, sizeof line, "%ld %s\n", (long)getpid(), id);
	if (write(fd, line, (size_t)n) != n) {
		close(fd);
		unlink(path);
		return rp_err_sys(e, RP_E_LOCK, path,
		    "cannot write the lock file");
	}
	close(fd);
	return 0;
}

int
rp_lock_check_stale(const char *path, int *is_stale, long *pid_out)
{
	FILE *f;
	char line[256], cur_id[128], lock_id[128];
	long pid = 0;

	*is_stale = 0;
	if (pid_out != NULL)
		*pid_out = 0;
	f = fopen(path, "r");
	if (f == NULL)
		return -1;
	if (fgets(line, sizeof line, f) == NULL) {
		fclose(f);
		return 0;
	}
	fclose(f);
	lock_id[0] = '\0';
	if (sscanf(line, "%ld %127s", &pid, lock_id) < 2 || pid <= 0)
		return 0;
	if (pid_out != NULL)
		*pid_out = pid;
	boot_id(cur_id, sizeof cur_id);
	if (strcmp(cur_id, lock_id) != 0)
		return 0;
	if (kill((pid_t)pid, 0) != 0 && errno == ESRCH)
		*is_stale = 1;
	return 0;
}

int
rp_lock_take_client(const char *path, int remove_stale, struct rp_err *e)
{
	int rc = rp_lock_take(path, e);

	if (rc == 0)
		return 0;
	if (rc == RP_E_LOCK) {
		int stale = 0;
		long pid = 0;

		if (rp_lock_check_stale(path, &stale, &pid) == 0 && stale) {
			if (remove_stale) {
				if (unlink(path) != 0 && errno != ENOENT)
					return rp_err_sys(e, RP_E_LOCK, path,
					    "cannot remove stale lock file");
				return rp_lock_take(path, e);
			}
			return rp_err_set(e, RP_E_LOCK, path,
			    "stale lock file (process %ld no longer exists); "
			    "pass --%s to remove it",
			    pid, STALE_LOCK_OPT);
		}
	}
	return rc;
}

void
rp_lock_release(const char *path)
{
	unlink(path);
}

char *
rp_arch_resolve(const char *configured)
{
	if (configured != NULL && configured[0] != '\0' &&
	    strcmp(configured, "auto") != 0)
		return rp_xstrdup(configured);
	{
		struct utsname u;

		if (uname(&u) == 0 && u.machine[0] != '\0')
			return rp_xstrdup(u.machine);
	}
	return rp_xstrdup("x86_64");
}

int
rp_log_append(const char *path, const char *fmt, ...)
{
	va_list ap;
	char ts[64], line[2048];
	time_t t = time(NULL);
	struct tm tm;
	int fd, n, m;

	if (gmtime_r(&t, &tm) == NULL)
		return -1;
	strftime(ts, sizeof ts, "%Y-%m-%dT%H:%M:%SZ", &tm);
	n = snprintf(line, sizeof line, "[%s] ", ts);
	va_start(ap, fmt);
	m = vsnprintf(line + n, sizeof line - (size_t)n - 1, fmt, ap);
	va_end(ap);
	if (m < 0)
		return -1;
	n += m;
	if ((size_t)n > sizeof line - 2)
		n = (int)sizeof line - 2;
	line[n++] = '\n';
	fd = open(path, O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0644);
	if (fd < 0)
		return -1;
	if (write(fd, line, (size_t)n) != n) {
		close(fd);
		return -1;
	}
	close(fd);
	return 0;
}
