/* SPDX-License-Identifier: 0BSD */
/* Copyright 2025 buhflipexplode */
#include "posix.h"

#include <dirent.h>
#include <limits.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "build.h"
#include "cli.h"
#include "cmdcommon.h"
#include "kv.h"
#include "lint.h"
#include "pkg.h"

int
rp_cmd_load_conf(const char *path, struct rp_conf *c, struct rp_err *e)
{
	rp_conf_init(c);
	if (path == NULL) {
		if (access(RP_DEFAULT_CONF, R_OK) != 0)
			return 0;
		path = RP_DEFAULT_CONF;
	}
	return rp_conf_load(path, c, e);
}

int
rp_cmd_load_policy(const struct rp_conf *c, const char *override,
    struct rp_policy *p, int *loaded, struct rp_err *e)
{
	char *path = NULL;
	int explicit_path = 0, rc;

	rp_policy_init(p);
	*loaded = 0;
	if (override != NULL) {
		path = rp_xstrdup(override);
		explicit_path = 1;
	} else if (c->policy_file != NULL) {
		path = rp_xstrdup(c->policy_file);
		explicit_path = 1;
	} else {
		path = rp_xprintf("%s/license-policy.conf",
		    RP_DEFAULT_POLICY_DIR);
	}
	if (!explicit_path && access(path, R_OK) != 0) {
		free(path);
		return 0;
	}
	rc = rp_policy_load(path, p, e);
	free(path);
	if (rc == 0)
		*loaded = 1;
	return rc;
}

int
rp_cmd_sandbox_ok(const struct rp_conf *c, struct rp_err *e)
{
	if (c->sandbox != NULL &&
	    (strcmp(c->sandbox, "current") == 0 ||
	    strcmp(c->sandbox, "podman") == 0))
		return 0;
	if (c->sandbox == NULL)
		return rp_err_set(e, RP_E_BUILD, "Sandbox",
		    "evaluating a recipe runs its code; set %s to podman, or "
		    "to %s only when repoc already runs inside the build "
		    "sandbox", "Sandbox", "current");
	if (strcmp(c->sandbox, "userns") == 0)
		return rp_err_set(e, RP_E_BUILD, "userns",
		    "the user-namespace sandbox backend is not yet "
		    "implemented");
	return rp_err_set(e, RP_E_BUILD, c->sandbox,
	    "unknown Sandbox backend");
}

int
rp_cmd_eval_recipe(const struct rp_conf *c, const char *dir,
    struct rp_recipe *r, struct rp_err *e)
{
	size_t i;
	int rc;

	rp_recipe_init(r);
	rc = rp_cmd_sandbox_ok(c, e);
	if (rc != 0)
		return rc;
	if (strcmp(c->sandbox, "podman") == 0)
		rc = rp_build_eval_podman(c, dir, NULL, r, e);
	else
		rc = rp_recipe_eval(dir, NULL, r, e);
	for (i = 0; i < r->errors.n; i++)
		rp_cli_errorf("%s: %s", dir, r->errors.v[i]);
	for (i = 0; i < r->warnings.n; i++)
		rp_cli_warn("%s: %s", dir, r->warnings.v[i]);
	return rc;
}

int
rp_cmd_installed(const char *dbpath, struct rp_sl *out, struct rp_err *e)
{
	char *dir = rp_xprintf("%s/local", dbpath);
	DIR *d = opendir(dir);
	struct dirent *de;
	struct rp_sl names;
	size_t i;

	rp_sl_init(&names);
	if (d == NULL) {
		free(dir);
		return 0;
	}
	while ((de = readdir(d)) != NULL)
		if (de->d_name[0] != '.' && strcmp(de->d_name, "ALPM_DB_VERSION") != 0)
			rp_sl_add(&names, de->d_name);
	closedir(d);
	rp_sl_sort(&names);
	for (i = 0; i < names.n; i++) {
		char *p = rp_xprintf("%s/%s/desc", dir, names.v[i]), *txt;
		size_t len;
		struct rp_secs s;
		const struct rp_sec *nm, *ver, *arch;

		if (rp_read_file(p, 1u << 22, &txt, &len, e) != 0) {
			free(p);
			rp_sl_free(&names);
			free(dir);
			return e != NULL ? e->code : RP_E_SYSTEM;
		}
		free(p);
		if (rp_secs_parse(txt, len, names.v[i], &s, e) != 0) {
			free(txt);
			rp_sl_free(&names);
			free(dir);
			return RP_E_VERIFY;
		}
		nm = rp_secs_get(&s, "NAME");
		ver = rp_secs_get(&s, "VERSION");
		arch = rp_secs_get(&s, "ARCH");
		if (nm != NULL && ver != NULL && arch != NULL &&
		    nm->lines.n > 0 && ver->lines.n > 0 && arch->lines.n > 0)
			rp_sl_addown(out, rp_xprintf("%s-%s-%s", nm->lines.v[0],
			    ver->lines.v[0], arch->lines.v[0]));
		rp_secs_free(&s);
		free(txt);
	}
	rp_sl_free(&names);
	free(dir);
	return 0;
}

int
rp_cmd_installed_provides(const char *dbpath, struct rp_sl *out,
    struct rp_err *e)
{
	char *dir = rp_xprintf("%s/local", dbpath);
	DIR *d = opendir(dir);
	struct dirent *de;
	struct rp_sl names;
	size_t i, j;

	rp_sl_init(&names);
	if (d == NULL) {
		free(dir);
		return 0;
	}
	while ((de = readdir(d)) != NULL)
		if (de->d_name[0] != '.' &&
		    strcmp(de->d_name, "ALPM_DB_VERSION") != 0)
			rp_sl_add(&names, de->d_name);
	closedir(d);
	rp_sl_sort(&names);
	for (i = 0; i < names.n; i++) {
		char *p = rp_xprintf("%s/%s/desc", dir, names.v[i]), *txt;
		size_t len;
		struct rp_secs s;
		const struct rp_sec *pv;

		if (rp_read_file(p, 1u << 22, &txt, &len, e) != 0) {
			free(p);
			rp_sl_free(&names);
			free(dir);
			return e != NULL ? e->code : RP_E_SYSTEM;
		}
		free(p);
		if (rp_secs_parse(txt, len, names.v[i], &s, e) != 0) {
			free(txt);
			rp_sl_free(&names);
			free(dir);
			return RP_E_VERIFY;
		}
		pv = rp_secs_get(&s, "PROVIDES");
		if (pv != NULL) {
			for (j = 0; j < pv->lines.n; j++)
				if (!rp_sl_has(out, pv->lines.v[j]))
					rp_sl_add(out, pv->lines.v[j]);
		}
		rp_secs_free(&s);
		free(txt);
	}
	rp_sl_free(&names);
	free(dir);
	return 0;
}

char *
rp_cmd_repo_of_dir(const char *dir)
{
	char real[PATH_MAX], *up, *res;

	if (realpath(dir, real) == NULL)
		return NULL;
	up = rp_dirname(real);
	res = rp_xstrdup(rp_basename(up));
	free(up);
	return res;
}

/* head reader for notice checks on a package read from a file */
int
rp_cmd_head_pkg(void *ctx, const struct rp_ent *x, char **data, size_t *len)
{
	size_t l;
	const char *h = rp_pkgfile_head(ctx, x->path, &l);

	if (h == NULL)
		return -1;
	*data = rp_xstrndup(h, l);
	*len = l;
	return 0;
}

int
rp_cmd_keep_cb(void *ctx, const char *path)
{
	return ctx != NULL && rp_lint_wants_head_any(ctx, path);
}

const char *
rp_cmd_repo_from_db(const char *path, char *buf, size_t n)
{
	const char *b = rp_basename(path), *dot = strstr(b, ".db");
	size_t l = dot != NULL ? (size_t)(dot - b) : strlen(b);

	if (l >= n)
		l = n - 1;
	memcpy(buf, b, l);
	buf[l] = '\0';
	return buf;
}
