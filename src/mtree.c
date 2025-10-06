/* SPDX-License-Identifier: 0BSD */
/* Copyright 2025 buhflipexplode */
#include "posix.h"

#include <stdlib.h>
#include <string.h>

#include <zlib.h>

#include "mtree.h"

void
rp_mtree_init(struct rp_mtree *mt)
{
	mt->e = NULL;
	mt->n = mt->cap = 0;
}

void
rp_mtree_free(struct rp_mtree *mt)
{
	size_t i;

	for (i = 0; i < mt->n; i++) {
		free(mt->e[i].path);
		free(mt->e[i].link);
	}
	free(mt->e);
	rp_mtree_init(mt);
}

struct rp_mt_ent *
rp_mtree_add(struct rp_mtree *mt, const char *path)
{
	struct rp_mt_ent *x;

	if (mt->n == mt->cap) {
		mt->cap = mt->cap != 0 ? mt->cap * 2 : 64;
		mt->e = rp_xrealloc(mt->e, mt->cap * sizeof *mt->e);
	}
	x = &mt->e[mt->n++];
	memset(x, 0, sizeof *x);
	x->path = rp_xstrdup(path);
	return x;
}

const struct rp_mt_ent *
rp_mtree_find(const struct rp_mtree *mt, const char *path)
{
	size_t i;

	for (i = 0; i < mt->n; i++)
		if (strcmp(mt->e[i].path, path) == 0)
			return &mt->e[i];
	return NULL;
}

/* ---- escapes ---- */

void
rp_mtree_escape(const char *s, struct rp_buf *out)
{
	for (; *s != '\0'; s++) {
		unsigned char c = (unsigned char)*s;

		if (c < 0x20 || c == ' ' || c == '#' || c == '*' || c == '=' ||
		    c == '?' || c == '[' || c == '\\' || c >= 0x7f)
			rp_buf_printf(out, "\\%03o", (unsigned)c);
		else
			rp_buf_addc(out, c);
	}
}

int
rp_mtree_unescape(const char *s, size_t n, struct rp_buf *out,
    struct rp_err *e)
{
	size_t i;

	for (i = 0; i < n; i++) {
		if (s[i] != '\\') {
			rp_buf_addc(out, s[i]);
			continue;
		}
		if (i + 1 >= n)
			return rp_err_set(e, RP_E_VERIFY, NULL,
			    "a path ends in a backslash");
		i++;
		if (s[i] >= '0' && s[i] <= '3') {
			unsigned v;

			if (i + 2 >= n || s[i + 1] < '0' || s[i + 1] > '7' ||
			    s[i + 2] < '0' || s[i + 2] > '7')
				return rp_err_set(e, RP_E_VERIFY, NULL,
				    "a path has a bad octal escape");
			v = (unsigned)(s[i] - '0') * 64 +
			    (unsigned)(s[i + 1] - '0') * 8 +
			    (unsigned)(s[i + 2] - '0');
			if (v == 0)
				return rp_err_set(e, RP_E_VERIFY, NULL,
				    "a path has a NUL byte");
			rp_buf_addc(out, (int)v);
			i += 2;
		} else if (s[i] == 's') {
			rp_buf_addc(out, ' ');
		} else if (s[i] == 't') {
			rp_buf_addc(out, '\t');
		} else if (s[i] == 'r') {
			rp_buf_addc(out, '\r');
		} else if (s[i] == 'n') {
			rp_buf_addc(out, '\n');
		} else if (s[i] == '#') {
			rp_buf_addc(out, '#');
		} else if (s[i] == '\\') {
			rp_buf_addc(out, '\\');
		} else {
			return rp_err_set(e, RP_E_VERIFY, NULL,
			    "a path has an unknown escape \"\\%c\"", s[i]);
		}
	}
	return 0;
}

/* ---- parser ---- */

struct mt_defs {
	int type;
	int has_mode;
	unsigned mode;
	int has_uid, has_gid;
	unsigned long uid, gid;
	int has_time;
	int64_t time;
	int has_size;
	uint64_t size;
	int has_sha256;
	char sha256[65];
};

static int
parse_octal(const char *v, unsigned *out)
{
	size_t n = strlen(v), i;
	unsigned m = 0;

	if (n < 3 || n > 5)
		return -1;
	for (i = 0; i < n; i++) {
		if (v[i] < '0' || v[i] > '7')
			return -1;
		m = m * 8 + (unsigned)(v[i] - '0');
	}
	if (m & ~07777u)
		return -1;
	*out = m;
	return 0;
}

static int
parse_time(const char *v, int64_t *out)
{
	const char *dot = strchr(v, '.');
	char *ip = dot != NULL ? rp_xstrndup(v, (size_t)(dot - v)) : rp_xstrdup(v);
	uint64_t t;
	int rc = rp_parse_u64(ip, &t);
	const char *f;

	free(ip);
	if (rc != 0 || t > (uint64_t)INT64_MAX)
		return -1;
	if (dot != NULL) {
		if (dot[1] == '\0')
			return -1;
		for (f = dot + 1; *f != '\0'; f++)
			if (*f < '0' || *f > '9')
				return -1;
	}
	*out = (int64_t)t;
	return 0;
}

static int
parse_hex(const char *v, size_t n)
{
	size_t i;

	if (strlen(v) != n)
		return -1;
	for (i = 0; i < n; i++)
		if (!((v[i] >= '0' && v[i] <= '9') || (v[i] >= 'a' && v[i] <= 'f')))
			return -1;
	return 0;
}

static int
parse_type(const char *v)
{
	if (strcmp(v, "file") == 0)
		return RP_MT_FILE;
	if (strcmp(v, "dir") == 0)
		return RP_MT_DIR;
	if (strcmp(v, "link") == 0)
		return RP_MT_LINK;
	return -1;
}

/* One keyword=value applied to either the defaults or an entry. */
static int
apply_kw(const char *kw, const char *val, struct mt_defs *d,
    struct rp_mt_ent *x, struct rp_err *e, const char *obj, long line)
{
	uint64_t u;
	int t;

#define BAD(what) do { \
	rp_err_set(e, RP_E_VERIFY, obj, "line %ld: bad %s value \"%s\"", \
	    line, what, val); \
	if (e != NULL) \
		e->line = line; \
	return RP_E_VERIFY; \
} while (0)

	if (strcmp(kw, "type") == 0) {
		t = parse_type(val);
		if (t < 0)
			BAD("type");
		if (d != NULL)
			d->type = t;
		else
			x->type = t;
	} else if (strcmp(kw, "mode") == 0) {
		unsigned m;

		if (parse_octal(val, &m) != 0)
			BAD("mode");
		if (d != NULL) {
			d->mode = m;
			d->has_mode = 1;
		} else {
			x->mode = m;
		}
	} else if (strcmp(kw, "uid") == 0 || strcmp(kw, "gid") == 0) {
		if (rp_parse_u64(val, &u) != 0 || u > 0xffffffffu)
			BAD(kw);
		if (d != NULL) {
			if (kw[0] == 'u') {
				d->uid = (unsigned long)u;
				d->has_uid = 1;
			} else {
				d->gid = (unsigned long)u;
				d->has_gid = 1;
			}
		} else if (kw[0] == 'u') {
			x->uid = (unsigned long)u;
		} else {
			x->gid = (unsigned long)u;
		}
	} else if (strcmp(kw, "time") == 0) {
		int64_t tm;

		if (parse_time(val, &tm) != 0)
			BAD("time");
		if (d != NULL) {
			d->time = tm;
			d->has_time = 1;
		} else {
			x->time = tm;
			x->has_time = 1;
		}
	} else if (strcmp(kw, "size") == 0) {
		if (rp_parse_u64(val, &u) != 0)
			BAD("size");
		if (d != NULL) {
			d->size = u;
			d->has_size = 1;
		} else {
			x->size = u;
			x->has_size = 1;
		}
	} else if (strcmp(kw, "sha256digest") == 0) {
		if (parse_hex(val, 64) != 0)
			BAD("sha256digest");
		if (d != NULL) {
			memcpy(d->sha256, val, 65);
			d->has_sha256 = 1;
		} else {
			memcpy(x->sha256, val, 65);
			x->has_sha256 = 1;
		}
	} else if (strcmp(kw, "md5digest") == 0) {
		if (parse_hex(val, 32) != 0)
			BAD("md5digest");
		if (d != NULL) {
			/* md5 is not kept as a default */
		} else {
			memcpy(x->md5, val, 33);
			x->has_md5 = 1;
		}
	} else if (strcmp(kw, "link") == 0) {
		struct rp_buf b;
		int rc;

		if (d != NULL)
			BAD("link (not allowed in /set)");
		rp_buf_init(&b);
		rc = rp_mtree_unescape(val, strlen(val), &b, e);
		if (rc != 0) {
			rp_buf_free(&b);
			if (e != NULL) {
				snprintf(e->obj, sizeof e->obj, "%s", obj);
				e->line = line;
			}
			return rc;
		}
		free(x->link);
		x->link = rp_buf_steal(&b);
	} else {
		rp_err_set(e, RP_E_VERIFY, obj,
		    "line %ld: the keyword \"%s\" is not accepted", line, kw);
		if (e != NULL)
			e->line = line;
		return RP_E_VERIFY;
	}
#undef BAD
	return 0;
}

static void
unset_kw(struct mt_defs *d, const char *kw)
{
	if (strcmp(kw, "all") == 0)
		memset(d, 0, sizeof *d);
	else if (strcmp(kw, "type") == 0)
		d->type = 0;
	else if (strcmp(kw, "mode") == 0)
		d->has_mode = 0;
	else if (strcmp(kw, "uid") == 0)
		d->has_uid = 0;
	else if (strcmp(kw, "gid") == 0)
		d->has_gid = 0;
	else if (strcmp(kw, "time") == 0)
		d->has_time = 0;
	else if (strcmp(kw, "size") == 0)
		d->has_size = 0;
	else if (strcmp(kw, "sha256digest") == 0)
		d->has_sha256 = 0;
}

int
rp_mtree_parse(const char *text, size_t len, const char *obj,
    struct rp_mtree *mt, struct rp_err *e)
{
	const char *p = text, *end = text + len;
	struct mt_defs d;
	long line = 0;

	rp_mtree_init(mt);
	memset(&d, 0, sizeof d);
	if (memchr(text, '\0', len) != NULL)
		return rp_err_set(e, RP_E_VERIFY, obj, "the file has a NUL byte");
	while (p < end) {
		const char *nl = memchr(p, '\n', (size_t)(end - p));
		const char *le = nl != NULL ? nl : end;
		char *ln = rp_xstrndup(p, (size_t)(le - p)), *tok, *sp;
		struct rp_sl toks;
		size_t i;

		line++;
		p = nl != NULL ? nl + 1 : end;
		tok = rp_trim(ln);
		if (*tok == '\0' || *tok == '#') {
			free(ln);
			continue;
		}
		rp_sl_init(&toks);
		sp = tok;
		while (*sp != '\0') {
			char *q = sp;

			while (*q != '\0' && *q != ' ' && *q != '\t')
				q++;
			rp_sl_addn(&toks, sp, (size_t)(q - sp));
			while (*q == ' ' || *q == '\t')
				q++;
			sp = q;
		}
		free(ln);
		if (toks.v[0][0] == '/') {
			int rc = 0;

			if (strcmp(toks.v[0], "/set") == 0) {
				for (i = 1; i < toks.n && rc == 0; i++) {
					char *eq = strchr(toks.v[i], '=');

					if (eq == NULL) {
						rc = rp_err_set(e, RP_E_VERIFY, obj,
						    "line %ld: \"%s\" is not keyword=value",
						    line, toks.v[i]);
						if (e != NULL)
							e->line = line;
						break;
					}
					*eq = '\0';
					rc = apply_kw(toks.v[i], eq + 1, &d, NULL, e,
					    obj, line);
				}
			} else if (strcmp(toks.v[0], "/unset") == 0) {
				for (i = 1; i < toks.n; i++)
					unset_kw(&d, toks.v[i]);
			} else {
				rc = rp_err_set(e, RP_E_VERIFY, obj,
				    "line %ld: unknown command \"%s\"", line,
				    toks.v[0]);
				if (e != NULL)
					e->line = line;
			}
			rp_sl_free(&toks);
			if (rc != 0) {
				rp_mtree_free(mt);
				return rc;
			}
			continue;
		}
		/* an entry */
		{
			struct rp_buf pb;
			struct rp_mt_ent *x;
			int rc = 0, have_mode;
			const char *name = toks.v[0];
			size_t nl2 = strlen(name);

			rp_buf_init(&pb);
			if (rp_mtree_unescape(name, nl2, &pb, e) != 0) {
				if (e != NULL) {
					snprintf(e->obj, sizeof e->obj, "%s", obj);
					e->line = line;
				}
				rp_buf_free(&pb);
				rp_sl_free(&toks);
				rp_mtree_free(mt);
				return RP_E_VERIFY;
			}
			if (pb.len == 1 && pb.p[0] == '.') {
				rp_buf_free(&pb);
				rp_sl_free(&toks);
				continue;
			}
			if (pb.len < 3 || pb.p[0] != '.' || pb.p[1] != '/') {
				rc = rp_err_set(e, RP_E_VERIFY, obj,
				    "line %ld: a path does not start with \"./\"",
				    line);
				if (e != NULL)
					e->line = line;
				rp_buf_free(&pb);
				rp_sl_free(&toks);
				rp_mtree_free(mt);
				return rc;
			}
			x = rp_mtree_add(mt, pb.p + 2);
			rp_buf_free(&pb);
			have_mode = d.has_mode;
			x->type = d.type;
			x->mode = d.mode;
			x->uid = d.has_uid ? d.uid : 0;
			x->gid = d.has_gid ? d.gid : 0;
			x->has_time = d.has_time;
			x->time = d.time;
			x->has_size = d.has_size;
			x->size = d.size;
			x->has_sha256 = d.has_sha256;
			if (d.has_sha256)
				memcpy(x->sha256, d.sha256, 65);
			for (i = 1; i < toks.n && rc == 0; i++) {
				char *eq = strchr(toks.v[i], '=');

				if (eq == NULL) {
					rc = rp_err_set(e, RP_E_VERIFY, obj,
					    "line %ld: \"%s\" is not keyword=value",
					    line, toks.v[i]);
					if (e != NULL)
						e->line = line;
					break;
				}
				*eq = '\0';
				if (strcmp(toks.v[i], "mode") == 0)
					have_mode = 1;
				rc = apply_kw(toks.v[i], eq + 1, NULL, x, e, obj,
				    line);
			}
			if (rc == 0 && x->type == RP_MT_NONE) {
				rc = rp_err_set(e, RP_E_VERIFY, obj,
				    "line %ld: the entry has no type", line);
				if (e != NULL)
					e->line = line;
			}
			if (rc == 0 && !have_mode) {
				rc = rp_err_set(e, RP_E_VERIFY, obj,
				    "line %ld: the entry has no mode", line);
				if (e != NULL)
					e->line = line;
			}
			if (rc == 0 && x->type == RP_MT_LINK && x->link == NULL) {
				rc = rp_err_set(e, RP_E_VERIFY, obj,
				    "line %ld: a link has no link keyword", line);
				if (e != NULL)
					e->line = line;
			}
			rp_sl_free(&toks);
			if (rc != 0) {
				rp_mtree_free(mt);
				return rc;
			}
			{
				size_t j;

				for (j = 0; j + 1 < mt->n; j++)
					if (strcmp(mt->e[j].path, x->path) == 0) {
						rc = rp_err_set(e, RP_E_VERIFY, obj,
						    "line %ld: the path \"%s\" occurs twice",
						    line, x->path);
						if (e != NULL)
							e->line = line;
						rp_mtree_free(mt);
						return rc;
					}
			}
		}
	}
	return 0;
}

void
rp_mtree_write(const struct rp_mtree *mt, struct rp_buf *out)
{
	size_t i;

	rp_buf_adds(out, "#mtree\n/set type=file uid=0 gid=0 mode=644\n");
	for (i = 0; i < mt->n; i++) {
		const struct rp_mt_ent *x = &mt->e[i];

		rp_buf_adds(out, "./");
		rp_mtree_escape(x->path, out);
		if (x->has_time)
			rp_buf_printf(out, " time=%lld.0", (long long)x->time);
		if (x->uid != 0)
			rp_buf_printf(out, " uid=%lu", x->uid);
		if (x->gid != 0)
			rp_buf_printf(out, " gid=%lu", x->gid);
		if (x->type != RP_MT_FILE || x->mode != 0644)
			rp_buf_printf(out, " mode=%o", x->mode);
		if (x->type == RP_MT_DIR)
			rp_buf_adds(out, " type=dir");
		else if (x->type == RP_MT_LINK)
			rp_buf_adds(out, " type=link");
		if (x->type == RP_MT_LINK && x->link != NULL) {
			rp_buf_adds(out, " link=");
			rp_mtree_escape(x->link, out);
		}
		if (x->type == RP_MT_FILE) {
			if (x->has_size)
				rp_buf_printf(out, " size=%llu",
				    (unsigned long long)x->size);
			if (x->has_sha256)
				rp_buf_printf(out, " sha256digest=%s", x->sha256);
		}
		rp_buf_addc(out, '\n');
	}
}

/* ---- gzip ---- */

int
rp_gzip(const void *data, size_t len, struct rp_buf *out, struct rp_err *e)
{
	static const unsigned char hdr[10] = {
		0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 3
	};
	z_stream z;
	unsigned char tmp[16384];
	uLong crc = crc32(0L, Z_NULL, 0);
	unsigned char tr[8];
	int rc;
	size_t i;

	memset(&z, 0, sizeof z);
	if (deflateInit2(&z, 9, Z_DEFLATED, -15, 9, Z_DEFAULT_STRATEGY) != Z_OK)
		return rp_err_set(e, RP_E_SYSTEM, NULL,
		    "cannot initialize deflate");
	rp_buf_addn(out, hdr, sizeof hdr);
	if (len > 0)
		crc = crc32(crc, data, (uInt)len);
	z.next_in = (Bytef *)(uintptr_t)data;
	z.avail_in = (uInt)len;
	if (len > 0xffffffffu) {
		deflateEnd(&z);
		return rp_err_set(e, RP_E_FAIL, NULL, "data too large to compress");
	}
	do {
		z.next_out = tmp;
		z.avail_out = sizeof tmp;
		rc = deflate(&z, Z_FINISH);
		if (rc != Z_OK && rc != Z_STREAM_END) {
			deflateEnd(&z);
			return rp_err_set(e, RP_E_SYSTEM, NULL,
			    "deflate failed");
		}
		rp_buf_addn(out, tmp, sizeof tmp - z.avail_out);
	} while (rc != Z_STREAM_END);
	deflateEnd(&z);
	for (i = 0; i < 4; i++)
		tr[i] = (unsigned char)((crc >> (8 * i)) & 0xff);
	for (i = 0; i < 4; i++)
		tr[4 + i] = (unsigned char)(((uint32_t)len >> (8 * i)) & 0xff);
	rp_buf_addn(out, tr, sizeof tr);
	return 0;
}

int
rp_gunzip(const void *data, size_t len, size_t max, struct rp_buf *out,
    struct rp_err *e)
{
	z_stream z;
	unsigned char tmp[16384];
	int rc;

	memset(&z, 0, sizeof z);
	if (inflateInit2(&z, 15 + 16) != Z_OK)
		return rp_err_set(e, RP_E_SYSTEM, NULL,
		    "cannot initialize inflate");
	z.next_in = (Bytef *)(uintptr_t)data;
	z.avail_in = (uInt)len;
	do {
		size_t got;

		z.next_out = tmp;
		z.avail_out = sizeof tmp;
		rc = inflate(&z, Z_NO_FLUSH);
		if (rc != Z_OK && rc != Z_STREAM_END) {
			inflateEnd(&z);
			return rp_err_set(e, RP_E_VERIFY, NULL,
			    "the gzip data is damaged");
		}
		got = sizeof tmp - z.avail_out;
		if (out->len + got > max) {
			inflateEnd(&z);
			return rp_err_set(e, RP_E_VERIFY, NULL,
			    "the gzip data expands beyond %lu bytes",
			    (unsigned long)max);
		}
		rp_buf_addn(out, tmp, got);
		if (rc == Z_OK && z.avail_in == 0 && got == 0) {
			inflateEnd(&z);
			return rp_err_set(e, RP_E_VERIFY, NULL,
			    "the gzip data is truncated");
		}
	} while (rc != Z_STREAM_END);
	inflateEnd(&z);
	return 0;
}
