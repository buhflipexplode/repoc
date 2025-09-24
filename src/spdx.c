/* SPDX-License-Identifier: 0BSD */
/* Copyright 2025 buhflipexplode */
#include "posix.h"

#include <stdlib.h>
#include <string.h>

#include "spdx.h"

/*
 * Deprecated identifiers of the GPL, LGPL, AGPL and GFDL families and their
 * current spelling.  A combined deprecated identifier carries the exception.
 */
struct norm {
	const char *old;
	const char *id;
	const char *exc;
};

static const struct norm norm_table[] = {
	{ "GPL-1.0", "GPL-1.0-only", NULL },
	{ "GPL-1.0+", "GPL-1.0-or-later", NULL },
	{ "GPL-2.0", "GPL-2.0-only", NULL },
	{ "GPL-2.0+", "GPL-2.0-or-later", NULL },
	{ "GPL-3.0", "GPL-3.0-only", NULL },
	{ "GPL-3.0+", "GPL-3.0-or-later", NULL },
	{ "GPL-2.0-with-autoconf-exception", "GPL-2.0-only",
	    "Autoconf-exception-2.0" },
	{ "GPL-2.0-with-bison-exception", "GPL-2.0-only",
	    "Bison-exception-2.2" },
	{ "GPL-2.0-with-classpath-exception", "GPL-2.0-only",
	    "Classpath-exception-2.0" },
	{ "GPL-2.0-with-font-exception", "GPL-2.0-only", "Font-exception-2.0" },
	{ "GPL-2.0-with-GCC-exception", "GPL-2.0-only", "GCC-exception-2.0" },
	{ "GPL-3.0-with-autoconf-exception", "GPL-3.0-only",
	    "Autoconf-exception-3.0" },
	{ "GPL-3.0-with-GCC-exception", "GPL-3.0-only", "GCC-exception-3.1" },
	{ "LGPL-2.0", "LGPL-2.0-only", NULL },
	{ "LGPL-2.0+", "LGPL-2.0-or-later", NULL },
	{ "LGPL-2.1", "LGPL-2.1-only", NULL },
	{ "LGPL-2.1+", "LGPL-2.1-or-later", NULL },
	{ "LGPL-3.0", "LGPL-3.0-only", NULL },
	{ "LGPL-3.0+", "LGPL-3.0-or-later", NULL },
	{ "AGPL-1.0", "AGPL-1.0-only", NULL },
	{ "AGPL-1.0+", "AGPL-1.0-or-later", NULL },
	{ "AGPL-3.0", "AGPL-3.0-only", NULL },
	{ "AGPL-3.0+", "AGPL-3.0-or-later", NULL },
	{ "GFDL-1.1", "GFDL-1.1-only", NULL },
	{ "GFDL-1.1+", "GFDL-1.1-or-later", NULL },
	{ "GFDL-1.2", "GFDL-1.2-only", NULL },
	{ "GFDL-1.2+", "GFDL-1.2-or-later", NULL },
	{ "GFDL-1.3", "GFDL-1.3-only", NULL },
	{ "GFDL-1.3+", "GFDL-1.3-or-later", NULL },
	/* "+" written after a current "-only" identifier */
	{ "GPL-1.0-only+", "GPL-1.0-or-later", NULL },
	{ "GPL-2.0-only+", "GPL-2.0-or-later", NULL },
	{ "GPL-3.0-only+", "GPL-3.0-or-later", NULL },
	{ "LGPL-2.0-only+", "LGPL-2.0-or-later", NULL },
	{ "LGPL-2.1-only+", "LGPL-2.1-or-later", NULL },
	{ "LGPL-3.0-only+", "LGPL-3.0-or-later", NULL },
	{ "AGPL-3.0-only+", "AGPL-3.0-or-later", NULL },
	{ "GFDL-1.1-only+", "GFDL-1.1-or-later", NULL },
	{ "GFDL-1.2-only+", "GFDL-1.2-or-later", NULL },
	{ "GFDL-1.3-only+", "GFDL-1.3-or-later", NULL },
};

const char *
rp_spdx_normalize(const char *id, const char **exc)
{
	size_t i;

	for (i = 0; i < sizeof norm_table / sizeof norm_table[0]; i++)
		if (rp_ieq(norm_table[i].old, id)) {
			if (exc != NULL)
				*exc = norm_table[i].exc;
			return norm_table[i].id;
		}
	return NULL;
}

/* ---- parser ---- */

enum { T_END, T_LP, T_RP, T_WORD };

struct lex {
	const char *s;
	size_t pos;
	int tok;
	char *word;
	size_t nodes;
	int depth;
	struct rp_err *e;
};

static void
lex_next(struct lex *lx)
{
	const char *s = lx->s;
	size_t p = lx->pos, q;

	free(lx->word);
	lx->word = NULL;
	while (s[p] == ' ' || s[p] == '\t')
		p++;
	if (s[p] == '\0') {
		lx->tok = T_END;
	} else if (s[p] == '(') {
		lx->tok = T_LP;
		p++;
	} else if (s[p] == ')') {
		lx->tok = T_RP;
		p++;
	} else {
		q = p;
		while (s[q] != '\0' && s[q] != ' ' && s[q] != '\t' &&
		    s[q] != '(' && s[q] != ')')
			q++;
		lx->tok = T_WORD;
		lx->word = rp_xstrndup(s + p, q - p);
		p = q;
	}
	lx->pos = p;
}

static int
syn(struct lex *lx, const char *fmt, const char *arg)
{
	char m[256];

	snprintf(m, sizeof m, fmt, arg != NULL ? arg : "");
	return rp_err_set(lx->e, RP_E_VERIFY, lx->s, "%s", m);
}

static int
idchar(int c)
{
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
	    (c >= '0' && c <= '9') || c == '.' || c == '-';
}

static int
is_op_word(const char *w, int *exact)
{
	const char *ops[] = { "AND", "OR", "WITH" };
	size_t i;

	for (i = 0; i < 3; i++)
		if (rp_ieq(w, ops[i])) {
			*exact = strcmp(w, ops[i]) == 0;
			return 1;
		}
	return 0;
}

static struct rp_spdx_node *
node_new(struct lex *lx, int kind)
{
	struct rp_spdx_node *n;

	if (++lx->nodes > RP_SPDX_MAXNODES) {
		syn(lx, "the expression has more than 1024 nodes", NULL);
		return NULL;
	}
	n = rp_xcalloc(1, sizeof *n);
	n->kind = kind;
	return n;
}

static struct rp_spdx_node *parse_or(struct lex *lx);

static struct rp_spdx_node *
parse_simple(struct lex *lx)
{
	struct rp_spdx_node *n;
	char *w;
	size_t len;
	int plus = 0, ex;

	if (lx->tok == T_LP) {
		if (++lx->depth > RP_SPDX_MAXDEPTH) {
			syn(lx, "the expression nests deeper than 32", NULL);
			return NULL;
		}
		lex_next(lx);
		n = parse_or(lx);
		if (n == NULL)
			return NULL;
		if (lx->tok != T_RP) {
			syn(lx, "missing \")\"", NULL);
			rp_spdx_free(n);
			return NULL;
		}
		lx->depth--;
		lex_next(lx);
		return n;
	}
	if (lx->tok != T_WORD) {
		syn(lx, "an identifier was expected", NULL);
		return NULL;
	}
	w = lx->word;
	if (is_op_word(w, &ex)) {
		syn(lx, "an identifier was expected before \"%s\"", w);
		return NULL;
	}
	len = strlen(w);
	if (len > 0 && w[len - 1] == '+') {
		plus = 1;
		len--;
	}
	if (len == 0) {
		syn(lx, "an empty identifier", NULL);
		return NULL;
	}
	{
		size_t i;

		for (i = 0; i < len; i++)
			if (!idchar((unsigned char)w[i])) {
				syn(lx, "the identifier \"%s\" has a character "
				    "that is not allowed", w);
				return NULL;
			}
	}
	if (rp_starts(w, "DocumentRef-")) {
		syn(lx, "DocumentRef is not supported (\"%s\")", w);
		return NULL;
	}
	n = node_new(lx, RP_SPDX_ATOM);
	if (n == NULL)
		return NULL;
	n->id = rp_xstrndup(w, len);
	n->plus = plus;
	n->is_ref = rp_starts(w, "LicenseRef-");
	if (n->is_ref && (plus || len == strlen("LicenseRef-"))) {
		syn(lx, "bad LicenseRef \"%s\"", w);
		rp_spdx_free(n);
		return NULL;
	}
	lex_next(lx);
	if (lx->tok == T_WORD && strcmp(lx->word, "WITH") == 0) {
		size_t i, el;

		lex_next(lx);
		if (lx->tok != T_WORD || is_op_word(lx->word, &ex)) {
			syn(lx, "an exception identifier was expected", NULL);
			rp_spdx_free(n);
			return NULL;
		}
		el = strlen(lx->word);
		for (i = 0; i < el; i++)
			if (!idchar((unsigned char)lx->word[i])) {
				syn(lx, "the exception \"%s\" has a character "
				    "that is not allowed", lx->word);
				rp_spdx_free(n);
				return NULL;
			}
		n->exc = rp_xstrdup(lx->word);
		lex_next(lx);
	}
	if (!n->is_ref) {
		char *full = rp_xprintf("%s%s", n->id, n->plus ? "+" : "");
		const char *x = NULL, *norm = rp_spdx_normalize(full, &x);

		if (norm != NULL) {
			n->nid = rp_xstrdup(norm);
			if (x != NULL && n->exc == NULL)
				n->nexc = rp_xstrdup(x);
			else if (x != NULL) {
				/* two exceptions: keep what was written */
				free(n->nid);
				n->nid = rp_xstrdup(n->id);
			}
		} else {
			n->nid = rp_xstrdup(n->id);
		}
		free(full);
	} else {
		n->nid = rp_xstrdup(n->id);
	}
	if (n->nexc == NULL && n->exc != NULL)
		n->nexc = rp_xstrdup(n->exc);
	return n;
}

static struct rp_spdx_node *
parse_and(struct lex *lx)
{
	struct rp_spdx_node *l = parse_simple(lx);

	while (l != NULL && lx->tok == T_WORD && strcmp(lx->word, "AND") == 0) {
		struct rp_spdx_node *r, *n;

		lex_next(lx);
		r = parse_simple(lx);
		if (r == NULL) {
			rp_spdx_free(l);
			return NULL;
		}
		n = node_new(lx, RP_SPDX_AND);
		if (n == NULL) {
			rp_spdx_free(l);
			rp_spdx_free(r);
			return NULL;
		}
		n->l = l;
		n->r = r;
		l = n;
	}
	return l;
}

static struct rp_spdx_node *
parse_or(struct lex *lx)
{
	struct rp_spdx_node *l = parse_and(lx);

	while (l != NULL && lx->tok == T_WORD && strcmp(lx->word, "OR") == 0) {
		struct rp_spdx_node *r, *n;

		lex_next(lx);
		r = parse_and(lx);
		if (r == NULL) {
			rp_spdx_free(l);
			return NULL;
		}
		n = node_new(lx, RP_SPDX_OR);
		if (n == NULL) {
			rp_spdx_free(l);
			rp_spdx_free(r);
			return NULL;
		}
		n->l = l;
		n->r = r;
		l = n;
	}
	return l;
}

int
rp_spdx_parse(const char *s, unsigned flags, struct rp_spdx_node **out,
    struct rp_err *e)
{
	struct lex lx;
	struct rp_spdx_node *n;
	size_t len = strlen(s);
	int ex;

	*out = NULL;
	lx.s = s;
	lx.pos = 0;
	lx.word = NULL;
	lx.nodes = 0;
	lx.depth = 0;
	lx.e = e;
	lx.tok = T_END;
	if (len > RP_SPDX_MAXLEN) {
		rp_err_set(e, RP_E_VERIFY, "(license)",
		    "the expression is longer than %d bytes", RP_SPDX_MAXLEN);
		goto fail;
	}
	if (!rp_utf8_valid(s, len)) {
		rp_err_set(e, RP_E_VERIFY, "(license)",
		    "the expression is not valid UTF-8");
		goto fail;
	}
	lex_next(&lx);
	if (lx.tok == T_END) {
		syn(&lx, "the expression is empty", NULL);
		goto fail;
	}
	/* a lower-case operator is an error, not an identifier */
	{
		const char *p = s;

		while (*p != '\0') {
			size_t k;

			while (*p == ' ' || *p == '\t' || *p == '(' || *p == ')')
				p++;
			k = strcspn(p, " \t()");
			if (k > 0) {
				char *w = rp_xstrndup(p, k);

				if (is_op_word(w, &ex) && !ex) {
					syn(&lx, "the operator \"%s\" must be "
					    "upper case", w);
					free(w);
					goto fail;
				}
				free(w);
			}
			p += k;
		}
	}
	n = parse_or(&lx);
	if (n == NULL)
		goto fail;
	if (lx.tok != T_END) {
		if (lx.tok == T_RP)
			syn(&lx, "unbalanced \")\"", NULL);
		else
			syn(&lx, "unexpected \"%s\"",
			    lx.word != NULL ? lx.word : "?");
		rp_spdx_free(n);
		goto fail;
	}
	free(lx.word);
	*out = n;
	return 0;
fail:
	free(lx.word);
	if ((flags & RP_SPDX_FOREIGN) != 0) {
		n = rp_xcalloc(1, sizeof *n);
		n->kind = RP_SPDX_ATOM;
		n->id = rp_xstrdup("<unparsed>");
		n->nid = rp_xstrdup("<unparsed>");
		n->unparsed = 1;
		*out = n;
		return 0;
	}
	return RP_E_VERIFY;
}

void
rp_spdx_free(struct rp_spdx_node *n)
{
	if (n == NULL)
		return;
	rp_spdx_free(n->l);
	rp_spdx_free(n->r);
	free(n->id);
	free(n->exc);
	free(n->nid);
	free(n->nexc);
	free(n);
}

static void
print_rec(const struct rp_spdx_node *n, struct rp_buf *out, int parent)
{
	if (n->kind == RP_SPDX_ATOM) {
		rp_buf_adds(out, n->id);
		if (n->plus)
			rp_buf_addc(out, '+');
		if (n->exc != NULL)
			rp_buf_printf(out, " WITH %s", n->exc);
		return;
	}
	if (n->kind == RP_SPDX_OR) {
		if (parent == RP_SPDX_AND)
			rp_buf_addc(out, '(');
		print_rec(n->l, out, RP_SPDX_OR);
		rp_buf_adds(out, " OR ");
		print_rec(n->r, out, RP_SPDX_OR);
		if (parent == RP_SPDX_AND)
			rp_buf_addc(out, ')');
		return;
	}
	print_rec(n->l, out, RP_SPDX_AND);
	rp_buf_adds(out, " AND ");
	print_rec(n->r, out, RP_SPDX_AND);
}

void
rp_spdx_print(const struct rp_spdx_node *n, struct rp_buf *out)
{
	print_rec(n, out, 0);
}

char *
rp_spdx_atom_str(const struct rp_spdx_node *a)
{
	if (a->nexc != NULL)
		return rp_xprintf("%s WITH %s", a->nid, a->nexc);
	return rp_xstrdup(a->nid);
}

int
rp_spdx_equal(const struct rp_spdx_node *a, const struct rp_spdx_node *b)
{
	if (a->kind != b->kind)
		return 0;
	if (a->kind == RP_SPDX_ATOM) {
		return rp_ieq(a->nid, b->nid) &&
		    ((a->nexc == NULL) == (b->nexc == NULL)) &&
		    (a->nexc == NULL || rp_ieq(a->nexc, b->nexc));
	}
	return rp_spdx_equal(a->l, b->l) && rp_spdx_equal(a->r, b->r);
}

size_t
rp_spdx_count(const struct rp_spdx_node *n)
{
	if (n->kind == RP_SPDX_ATOM)
		return 1;
	return rp_spdx_count(n->l) + rp_spdx_count(n->r);
}

void
rp_spdx_atoms(const struct rp_spdx_node *n, struct rp_sl *l)
{
	if (n->kind == RP_SPDX_ATOM) {
		rp_sl_addown(l, rp_spdx_atom_str(n));
		return;
	}
	rp_spdx_atoms(n->l, l);
	rp_spdx_atoms(n->r, l);
}

int
rp_spdx_rank(const struct rp_spdx_node *n, rp_atom_rank_fn fn, void *ctx,
    struct rp_sl *decisive)
{
	struct rp_sl dl, dr;
	int rl, rr, r;
	size_t i;

	if (n->kind == RP_SPDX_ATOM) {
		r = fn(ctx, n);
		if (decisive != NULL)
			rp_sl_addown(decisive, rp_spdx_atom_str(n));
		return r;
	}
	rp_sl_init(&dl);
	rp_sl_init(&dr);
	rl = rp_spdx_rank(n->l, fn, ctx, decisive != NULL ? &dl : NULL);
	rr = rp_spdx_rank(n->r, fn, ctx, decisive != NULL ? &dr : NULL);
	if (n->kind == RP_SPDX_AND)
		r = rl > rr ? rl : rr;
	else
		r = rl < rr ? rl : rr;
	if (decisive != NULL) {
		int takel = rl == r, taker = rr == r;

		for (i = 0; takel && i < dl.n; i++)
			rp_sl_add(decisive, dl.v[i]);
		for (i = 0; taker && i < dr.n; i++)
			rp_sl_add(decisive, dr.v[i]);
	}
	rp_sl_free(&dl);
	rp_sl_free(&dr);
	return r;
}
