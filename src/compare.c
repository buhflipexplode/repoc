/* SPDX-License-Identifier: 0BSD */
/* Copyright 2025 buhflipexplode */
#include "posix.h"

#include <stdlib.h>
#include <string.h>

#include "compare.h"
#include "pkg.h"

static void
say(struct rp_buf *r, const char *what, const char *a, const char *b)
{
	rp_buf_printf(r, "%s: %s", what, a != NULL ? a : "");
	if (b != NULL)
		rp_buf_printf(r, " | %s", b);
	rp_buf_addc(r, '\n');
}

/* Fields of two key lists, one report line for the first difference. */
static int
cmp_kv(const struct rp_kv *a, const struct rp_kv *b, const char *skip,
    const char *what, struct rp_buf *r, int *builddate_differs)
{
	size_t i, n = a->n > b->n ? a->n : b->n;

	for (i = 0; i < n; i++) {
		const char *ka = i < a->n ? a->e[i].key : NULL;
		const char *kb = i < b->n ? b->e[i].key : NULL;
		const char *va = i < a->n ? a->e[i].val : NULL;
		const char *vb = i < b->n ? b->e[i].val : NULL;

		if (ka != NULL && kb != NULL && strcmp(ka, kb) == 0 &&
		    strcmp(va, vb) == 0)
			continue;
		if (ka != NULL && kb != NULL && strcmp(ka, kb) == 0 &&
		    skip != NULL && strcmp(ka, skip) == 0) {
			*builddate_differs = 1;
			continue;
		}
		{
			char *x = rp_xprintf("%s = %s", ka != NULL ? ka : "(none)",
			    va != NULL ? va : ""), *y = rp_xprintf("%s = %s",
			    kb != NULL ? kb : "(none)", vb != NULL ? vb : "");

			say(r, what, x, y);
			free(x);
			free(y);
		}
		return 1;
	}
	return 0;
}

int
rp_compare(const char *a, const char *b, const struct rp_sl *varying,
    struct rp_buf *report, struct rp_err *e)
{
	struct rp_pkgfile pa, pb;
	int rc, differ = 0, bd = 0;
	size_t i;

	rc = rp_pkg_read(a, 0, NULL, NULL, &pa, e);
	if (rc != 0)
		return rc;
	rc = rp_pkg_read(b, 0, NULL, NULL, &pb, e);
	if (rc != 0) {
		rp_pkgfile_free(&pa);
		return rc;
	}
	/* 1. the entry names */
	{
		size_t n = pa.ents.n < pb.ents.n ? pa.ents.n : pb.ents.n;

		for (i = 0; i < n; i++)
			if (strcmp(pa.ents.e[i].path, pb.ents.e[i].path) != 0) {
				say(report, "entry names differ at position",
				    pa.ents.e[i].path, pb.ents.e[i].path);
				differ = 1;
				break;
			}
		if (!differ && pa.ents.n != pb.ents.n) {
			say(report, "the number of entries differs",
			    pa.ents.n > pb.ents.n ? pa.ents.e[n].path : "(end)",
			    pa.ents.n < pb.ents.n ? pb.ents.e[n].path : "(end)");
			differ = 1;
		}
	}
	/* 2. metadata */
	if (cmp_kv(&pa.pkginfo, &pb.pkginfo, "builddate", ".PKGINFO", report,
	    &bd))
		differ = 1;
	if (pa.has_buildinfo != pb.has_buildinfo) {
		say(report, ".BUILDINFO is present in only one package", NULL,
		    NULL);
		differ = 1;
	} else if (pa.has_buildinfo &&
	    cmp_kv(&pa.buildinfo, &pb.buildinfo, "builddate", ".BUILDINFO",
	    report, &bd)) {
		differ = 1;
	}
	if (bd) {
		say(report, "builddate differs", NULL, NULL);
		differ = 1;
	}
	if ((pa.install_text == NULL) != (pb.install_text == NULL) ||
	    (pa.install_text != NULL && strcmp(pa.install_text, pb.install_text) != 0)) {
		say(report, ".INSTALL differs", NULL, NULL);
		differ = 1;
	}
	/* 3. mode, owner, link; 4. content */
	if (!differ || pa.ents.n == pb.ents.n) {
		int d_mode = 0, d_link = 0, d_content = 0;

		for (i = 0; i < pa.ents.n && i < pb.ents.n; i++) {
			const struct rp_ent *x = &pa.ents.e[i], *y = &pb.ents.e[i];

			if (strcmp(x->path, y->path) != 0)
				break;
			if (!d_mode && (x->type != y->type || x->mode != y->mode ||
			    x->uid != y->uid || x->gid != y->gid)) {
				say(report, "type, mode or owner differs", x->path,
				    NULL);
				d_mode = 1;
				differ = 1;
			}
			if (!d_link && x->type == RP_MT_LINK && y->type == RP_MT_LINK &&
			    strcmp(x->link, y->link) != 0) {
				say(report, "link target differs", x->path, NULL);
				d_link = 1;
				differ = 1;
			}
			if (x->type == RP_MT_FILE && y->type == RP_MT_FILE &&
			    strcmp(x->sha256, y->sha256) != 0) {
				if (varying != NULL && rp_sl_has(varying, x->path)) {
					say(report, "ignored (known to vary)", x->path,
					    NULL);
				} else if (!d_content) {
					say(report, "content differs", x->path, NULL);
					d_content = 1;
					differ = 1;
				}
			}
		}
	}
	/* 5. the whole file */
	if (differ) {
		rc = RP_CMP_DIFFER;
	} else if (strcmp(pa.sha256, pb.sha256) != 0) {
		/* every field is equal: only the compressed bytes differ */
		int ignored = 0;

		for (i = 0; i < pa.ents.n; i++)
			if (pa.ents.e[i].type == RP_MT_FILE &&
			    strcmp(pa.ents.e[i].sha256, pb.ents.e[i].sha256) != 0)
				ignored = 1;
		if (ignored) {
			rc = RP_CMP_EQUAL;
		} else {
			say(report, "the package files differ in bytes only",
			    pa.sha256, pb.sha256);
			rc = RP_CMP_BYTES_ONLY;
		}
	} else {
		rc = RP_CMP_EQUAL;
	}
	rp_pkgfile_free(&pa);
	rp_pkgfile_free(&pb);
	return rc;
}
