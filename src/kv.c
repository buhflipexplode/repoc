/* SPDX-License-Identifier: 0BSD */
/* Copyright 2025 buhflipexplode */
#include "posix.h"

#include <stdlib.h>
#include <string.h>

#include "kv.h"

void
rp_kv_init(struct rp_kv *kv)
{
	kv->e = NULL;
	kv->n = kv->cap = 0;
}

void
rp_kv_free(struct rp_kv *kv)
{
	size_t i;

	for (i = 0; i < kv->n; i++) {
		free(kv->e[i].key);
		free(kv->e[i].val);
	}
	free(kv->e);
	rp_kv_init(kv);
}

void
rp_kv_add(struct rp_kv *kv, const char *key, const char *val)
{
	if (kv->n == kv->cap) {
		kv->cap = kv->cap != 0 ? kv->cap * 2 : 16;
		kv->e = rp_xrealloc(kv->e, kv->cap * sizeof *kv->e);
	}
	kv->e[kv->n].key = rp_xstrdup(key);
	kv->e[kv->n].val = rp_xstrdup(val);
	kv->e[kv->n].line = 0;
	kv->n++;
}

static int
key_char(int c)
{
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
	    (c >= '0' && c <= '9') || c == '_' || c == '-';
}

int
rp_kv_parse(const char *text, size_t len, const char *obj, struct rp_kv *kv,
    struct rp_err *e)
{
	const char *p = text, *end = text + len;
	long line = 0;

	rp_kv_init(kv);
	if (memchr(text, '\0', len) != NULL)
		return rp_err_set(e, RP_E_VERIFY, obj, "the file has a NUL byte");
	if (!rp_utf8_valid(text, len))
		return rp_err_set(e, RP_E_VERIFY, obj,
		    "the file is not valid UTF-8");
	while (p < end) {
		const char *nl = memchr(p, '\n', (size_t)(end - p)), *eq, *k, *v;
		const char *le = nl != NULL ? nl : end;
		size_t n = (size_t)(le - p);
		char *key, *val;
		size_t kl;

		line++;
		if (n > RP_KV_MAXLINE) {
			rp_err_set(e, RP_E_VERIFY, obj,
			    "line %ld is longer than %d bytes", line,
			    RP_KV_MAXLINE);
			goto fail;
		}
		k = p;
		while (k < le && (*k == ' ' || *k == '\t'))
			k++;
		if (k == le || *k == '#') {
			p = nl != NULL ? nl + 1 : end;
			continue;
		}
		eq = memchr(k, '=', (size_t)(le - k));
		if (eq == NULL) {
			rp_err_set(e, RP_E_VERIFY, obj,
			    "line %ld has no \"=\"", line);
			goto fail;
		}
		kl = (size_t)(eq - k);
		while (kl > 0 && (k[kl - 1] == ' ' || k[kl - 1] == '\t'))
			kl--;
		{
			size_t i;

			if (kl == 0) {
				rp_err_set(e, RP_E_VERIFY, obj,
				    "line %ld has no key", line);
				goto fail;
			}
			for (i = 0; i < kl; i++)
				if (!key_char((unsigned char)k[i])) {
					rp_err_set(e, RP_E_VERIFY, obj,
					    "line %ld: the key has a character "
					    "that is not allowed", line);
					goto fail;
				}
		}
		v = eq + 1;
		while (v < le && (*v == ' ' || *v == '\t'))
			v++;
		{
			const char *ve = le;

			while (ve > v && (ve[-1] == ' ' || ve[-1] == '\t' ||
			    ve[-1] == '\r'))
				ve--;
			if (ve == v) {
				rp_err_set(e, RP_E_VERIFY, obj,
				    "line %ld: the value is empty", line);
				goto fail;
			}
			val = rp_xstrndup(v, (size_t)(ve - v));
		}
		key = rp_xstrndup(k, kl);
		rp_kv_add(kv, key, val);
		kv->e[kv->n - 1].line = line;
		free(key);
		free(val);
		p = nl != NULL ? nl + 1 : end;
	}
	return 0;
fail:
	if (e != NULL)
		e->line = line;
	rp_kv_free(kv);
	return RP_E_VERIFY;
}

const char *
rp_kv_get(const struct rp_kv *kv, const char *key)
{
	size_t i;

	for (i = 0; i < kv->n; i++)
		if (strcmp(kv->e[i].key, key) == 0)
			return kv->e[i].val;
	return NULL;
}

void
rp_kv_getall(const struct rp_kv *kv, const char *key, struct rp_sl *out)
{
	size_t i;

	for (i = 0; i < kv->n; i++)
		if (strcmp(kv->e[i].key, key) == 0)
			rp_sl_add(out, kv->e[i].val);
}

void
rp_kv_write(const struct rp_kv *kv, struct rp_buf *out)
{
	size_t i;

	for (i = 0; i < kv->n; i++)
		rp_buf_printf(out, "%s = %s\n", kv->e[i].key, kv->e[i].val);
}

/* ---- sections ---- */

void
rp_secs_init(struct rp_secs *s)
{
	s->s = NULL;
	s->n = s->cap = 0;
}

void
rp_secs_free(struct rp_secs *s)
{
	size_t i;

	for (i = 0; i < s->n; i++) {
		free(s->s[i].name);
		rp_sl_free(&s->s[i].lines);
	}
	free(s->s);
	rp_secs_init(s);
}

struct rp_sec *
rp_secs_add(struct rp_secs *s, const char *name)
{
	struct rp_sec *x;

	if (s->n == s->cap) {
		s->cap = s->cap != 0 ? s->cap * 2 : 16;
		s->s = rp_xrealloc(s->s, s->cap * sizeof *s->s);
	}
	x = &s->s[s->n++];
	x->name = rp_xstrdup(name);
	rp_sl_init(&x->lines);
	return x;
}

const struct rp_sec *
rp_secs_get(const struct rp_secs *s, const char *name)
{
	size_t i;

	for (i = 0; i < s->n; i++)
		if (strcmp(s->s[i].name, name) == 0)
			return &s->s[i];
	return NULL;
}

static int
is_sec_header(const char *p, size_t n)
{
	size_t i;

	if (n < 3 || p[0] != '%' || p[n - 1] != '%')
		return 0;
	for (i = 1; i + 1 < n; i++)
		if (!((p[i] >= 'A' && p[i] <= 'Z') || (p[i] >= '0' && p[i] <= '9') ||
		    p[i] == '_'))
			return 0;
	return 1;
}

int
rp_secs_parse(const char *text, size_t len, const char *obj, struct rp_secs *s,
    struct rp_err *e)
{
	const char *p = text, *end = text + len;
	struct rp_sec *cur = NULL;
	long line = 0;

	rp_secs_init(s);
	if (memchr(text, '\0', len) != NULL)
		return rp_err_set(e, RP_E_VERIFY, obj, "the file has a NUL byte");
	if (!rp_utf8_valid(text, len))
		return rp_err_set(e, RP_E_VERIFY, obj,
		    "the file is not valid UTF-8");
	while (p < end) {
		const char *nl = memchr(p, '\n', (size_t)(end - p));
		const char *le = nl != NULL ? nl : end;
		size_t n = (size_t)(le - p);

		line++;
		if (n > RP_KV_MAXLINE) {
			rp_err_set(e, RP_E_VERIFY, obj,
			    "line %ld is longer than %d bytes", line,
			    RP_KV_MAXLINE);
			goto fail;
		}
		if (n == 0) {
			if (cur != NULL && cur->lines.n == 0) {
				rp_err_set(e, RP_E_VERIFY, obj,
				    "line %ld: the section %s is empty", line,
				    cur->name);
				goto fail;
			}
			cur = NULL;
		} else if (cur == NULL) {
			char *nm;

			if (!is_sec_header(p, n)) {
				rp_err_set(e, RP_E_VERIFY, obj,
				    "line %ld: expected a %%SECTION%% line",
				    line);
				goto fail;
			}
			nm = rp_xstrndup(p + 1, n - 2);
			if (rp_secs_get(s, nm) != NULL) {
				rp_err_set(e, RP_E_VERIFY, obj,
				    "line %ld: the section %s occurs twice",
				    line, nm);
				free(nm);
				goto fail;
			}
			cur = rp_secs_add(s, nm);
			free(nm);
		} else {
			rp_sl_addn(&cur->lines, p, n);
		}
		p = nl != NULL ? nl + 1 : end;
	}
	if (cur != NULL && cur->lines.n == 0) {
		rp_err_set(e, RP_E_VERIFY, obj, "the section %s is empty",
		    cur->name);
		goto fail;
	}
	return 0;
fail:
	if (e != NULL)
		e->line = line;
	rp_secs_free(s);
	return RP_E_VERIFY;
}

void
rp_secs_write(const struct rp_secs *s, struct rp_buf *out)
{
	size_t i, j;

	for (i = 0; i < s->n; i++) {
		rp_buf_printf(out, "%%%s%%\n", s->s[i].name);
		for (j = 0; j < s->s[i].lines.n; j++) {
			rp_buf_adds(out, s->s[i].lines.v[j]);
			rp_buf_addc(out, '\n');
		}
		rp_buf_addc(out, '\n');
	}
}
