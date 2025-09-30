/* SPDX-License-Identifier: 0BSD */
/* Copyright 2025 buhflipexplode */
#include "posix.h"

#include <stdlib.h>
#include <string.h>

#include "conf.h"

static void
setstr(char **dst, const char *v)
{
	free(*dst);
	*dst = rp_xstrdup(v);
}

void
rp_conf_init(struct rp_conf *c)
{
	memset(c, 0, sizeof *c);
	c->rootdir = rp_xstrdup("/");
	c->dbpath = rp_xstrdup("/var/lib/repoc/");
	c->cachedir = rp_xstrdup("/var/cache/repoc/pkg/");
	c->logfile = rp_xstrdup("/var/log/repoc.log");
	c->architecture = rp_xstrdup("auto");
	c->cleanmethod = rp_xstrdup("KeepInstalled");
	c->parallel_downloads = 1;
	c->siglevel = rp_xstrdup("Never");
	c->localfilesiglevel = rp_xstrdup("Optional");
	rp_sl_init(&c->holdpkg);
	rp_sl_init(&c->ignorepkg);
	rp_sl_init(&c->ignoregroup);
	rp_sl_init(&c->noextract);
	rp_sl_init(&c->noupgrade);
	rp_sl_init(&c->allow);
	rp_kv_init(&c->build);
}

void
rp_conf_free(struct rp_conf *c)
{
	size_t i;

	free(c->rootdir);
	free(c->dbpath);
	free(c->cachedir);
	free(c->logfile);
	free(c->architecture);
	free(c->cleanmethod);
	free(c->siglevel);
	free(c->localfilesiglevel);
	free(c->policy_file);
	free(c->sandbox);
	free(c->image);
	free(c->cpus);
	free(c->memory);
	free(c->pids);
	free(c->timeout);
	rp_sl_free(&c->holdpkg);
	rp_sl_free(&c->ignorepkg);
	rp_sl_free(&c->ignoregroup);
	rp_sl_free(&c->noextract);
	rp_sl_free(&c->noupgrade);
	rp_sl_free(&c->allow);
	rp_kv_free(&c->build);
	for (i = 0; i < c->nrepos; i++) {
		free(c->repos[i].name);
		rp_sl_free(&c->repos[i].servers);
		free(c->repos[i].siglevel);
	}
	free(c->repos);
	memset(c, 0, sizeof *c);
}

const char *
rp_conf_build(const struct rp_conf *c, const char *key)
{
	return rp_kv_get(&c->build, key);
}

void
rp_conf_build_words(const struct rp_conf *c, const char *key,
    struct rp_sl *out)
{
	const char *v = rp_kv_get(&c->build, key);

	if (v != NULL)
		rp_sl_split_words(out, v);
}

const struct rp_repo_conf *
rp_conf_repo(const struct rp_conf *c, const char *name)
{
	size_t i;

	for (i = 0; i < c->nrepos; i++)
		if (strcmp(c->repos[i].name, name) == 0)
			return &c->repos[i];
	return NULL;
}

static const char *const build_keys[] = {
	"CARCH", "CFLAGS", "CXXFLAGS", "LDFLAGS", "MAKEFLAGS", "BUILDENV",
	"OPTIONS", "PKGDEST", "SRCDEST", "BUILDDIR", "PACKAGER",
	"STRIP_BINARIES", "STRIP_SHARED", "STRIP_STATIC", "MAN_DIRS",
	"DOC_DIRS", "PURGE_TARGETS", "LIB_DIRS", "PKGEXT", "SRCEXT", NULL
};

/* Flags of pacman.conf that repoc accepts and ignores. */
static const char *const ignored_flags[] = {
	"Color", "CheckSpace", "VerbosePkgLists", "ILoveCandy", "UseSyslog",
	"DisableDownloadTimeout", NULL
};

static int
in_list(const char *const *l, const char *s)
{
	for (; *l != NULL; l++)
		if (strcmp(*l, s) == 0)
			return 1;
	return 0;
}

static int
siglevel_ok(const char *v)
{
	struct rp_sl w;
	size_t i;
	int ok = 1;
	static const char *const allowed[] = {
		"Never", "Optional", "Required", "PackageNever",
		"PackageOptional", "PackageRequired", "DatabaseNever",
		"DatabaseOptional", "DatabaseRequired", NULL
	};

	rp_sl_init(&w);
	rp_sl_split_words(&w, v);
	if (w.n == 0)
		ok = 0;
	for (i = 0; i < w.n; i++)
		if (!in_list(allowed, w.v[i]))
			ok = 0;
	rp_sl_free(&w);
	return ok;
}

static int
cerr(struct rp_err *e, const char *obj, long line, const char *fmt,
    const char *a, const char *b)
{
	char m[400];

	snprintf(m, sizeof m, fmt, a != NULL ? a : "", b != NULL ? b : "");
	rp_err_set(e, RP_E_CONFIG, obj, "line %ld: %s", line, m);
	if (e != NULL)
		e->line = line;
	return RP_E_CONFIG;
}

static int
build_image_ok(const char *s)
{
	size_t i;

	if (s[0] == '\0' || s[0] == '-')
		return 0;
	for (i = 0; s[i] != '\0'; i++) {
		unsigned char ch = (unsigned char)s[i];

		if (ch <= 0x20 || ch == 0x7f)
			return 0;
	}
	return 1;
}

static int
build_cpus_ok(const char *s)
{
	size_t i;
	int dots = 0, digits = 0, nonzero = 0;

	for (i = 0; s[i] != '\0'; i++) {
		char ch = s[i];

		if (ch >= '0' && ch <= '9') {
			digits++;
			if (ch != '0')
				nonzero = 1;
		} else if (ch == '.') {
			dots++;
			if (dots > 1 || i == 0 || s[i + 1] == '\0')
				return 0;
		} else {
			return 0;
		}
	}
	return digits > 0 && nonzero;
}

static int
build_memory_ok(const char *s)
{
	size_t n = strlen(s), nl;
	char last;
	char *num;
	uint64_t u;
	int ok;

	if (n == 0)
		return 0;
	last = s[n - 1];
	nl = (last == 'b' || last == 'B' || last == 'k' || last == 'K' ||
	    last == 'm' || last == 'M' || last == 'g' || last == 'G') ?
	    n - 1 : n;
	if (nl == 0)
		return 0;
	num = rp_xstrndup(s, nl);
	ok = rp_parse_u64(num, &u) == 0 && u > 0;
	free(num);
	return ok;
}

static int
repo_name_ok(const char *s)
{
	size_t i;

	if (*s == '\0')
		return 0;
	for (i = 0; s[i] != '\0'; i++) {
		unsigned char ch = (unsigned char)s[i];

		if (!((ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') ||
		    ch == '_' || ch == '-'))
			return 0;
	}
	return 1;
}

static int
parse_depth(const char *text, size_t len, const char *obj, struct rp_conf *c,
    struct rp_err *e, int depth)
{
	const char *q = text, *end = text + len;
	long line = 0;
	/* section: 0 none, 1 options, 2 build, 3 repository */
	int sect = 0;
	struct rp_repo_conf *repo = NULL;

	if (memchr(text, '\0', len) != NULL)
		return rp_err_set(e, RP_E_CONFIG, obj, "the file has a NUL byte");
	if (!rp_utf8_valid(text, len))
		return rp_err_set(e, RP_E_CONFIG, obj,
		    "the file is not valid UTF-8");
	while (q < end) {
		const char *nl = memchr(q, '\n', (size_t)(end - q));
		const char *le = nl != NULL ? nl : end;
		size_t n = (size_t)(le - q);
		char *ln, *s, *key, *val = NULL, *eq;
		int rc = 0;

		line++;
		if (n > RP_CONF_MAXLINE)
			return cerr(e, obj, line,
			    "the line is longer than 4096 bytes", NULL, NULL);
		ln = rp_xstrndup(q, n);
		q = nl != NULL ? nl + 1 : end;
		s = rp_trim(ln);
		if (*s == '\0' || *s == '#') {
			free(ln);
			continue;
		}
		if (*s == '[') {
			size_t sl = strlen(s);

			if (s[sl - 1] != ']' || sl < 3) {
				{
					int r_ = cerr(e, obj, line,
				    "bad section header \"%s\"", s, NULL);

					free(ln);
					return r_;
				}
			}
			s[sl - 1] = '\0';
			s++;
			if (strcmp(s, "options") == 0) {
				sect = 1;
			} else if (strcmp(s, "build") == 0) {
				sect = 2;
			} else if (!repo_name_ok(s)) {
				{
					int r_ = cerr(e, obj, line,
				    "bad repository name \"%s\"", s, NULL);

					free(ln);
					return r_;
				}
			} else if (rp_conf_repo(c, s) != NULL) {
				{
					int r_ = cerr(e, obj, line,
				    "the repository \"%s\" is defined twice",
				    s, NULL);

					free(ln);
					return r_;
				}
			} else {
				c->repos = rp_xrealloc(c->repos,
				    (c->nrepos + 1) * sizeof *c->repos);
				repo = &c->repos[c->nrepos++];
				memset(repo, 0, sizeof *repo);
				repo->name = rp_xstrdup(s);
				rp_sl_init(&repo->servers);
				sect = 3;
			}
			if (sect == 3 && repo != &c->repos[c->nrepos - 1])
				repo = &c->repos[c->nrepos - 1];
			free(ln);
			continue;
		}
		if (sect == 0) {
			{
				int r_ = cerr(e, obj, line,
			    "\"%s\" is outside any section", s, NULL);

				free(ln);
				return r_;
			}
		}
		key = s;
		eq = strchr(s, '=');
		if (eq != NULL) {
			*eq = '\0';
			val = rp_trim(eq + 1);
			key = rp_trim(key);
		}
		if (val != NULL && *val == '\0') {
			{
				int r_ = cerr(e, obj, line, "the key \"%s\" has no value",
			    key, NULL);

				free(ln);
				return r_;
			}
		}
		if (strcmp(key, "Include") == 0) {
			char *data;
			size_t dl;
			struct rp_conf *cc = c;

			if (val == NULL) {
				{
					int r_ = cerr(e, obj, line,
				    "\"Include\" needs a path", NULL, NULL);

					free(ln);
					return r_;
				}
			}
			if (depth >= RP_CONF_MAXINCLUDE) {
				{
					int r_ = cerr(e, obj, line,
				    "Include nests deeper than %s files", "8",
				    NULL);

					free(ln);
					return r_;
				}
			}
			rc = rp_read_file(val, 1 << 20, &data, &dl, e);
			if (rc != 0) {
				rc = RP_E_CONFIG;
				if (e != NULL)
					e->code = rc;
			}
			if (rc == 0) {
				/*
				 * An included file continues the current
				 * section, as in pacman.conf: it holds keys or
				 * Server lines only.
				 */
				struct rp_buf b;
				const char *hdr = sect == 1 ? "[options]\n" :
				    sect == 2 ? "[build]\n" : NULL;
				int r2;

				rp_buf_init(&b);
				if (hdr != NULL)
					rp_buf_adds(&b, hdr);
				else
					rp_buf_printf(&b, "[%s]\n", repo->name);
				rp_buf_adds(&b, data);
				if (hdr == NULL) {
					/* the section exists already: parse into a
					 * scratch conf and merge the servers */
					struct rp_conf tmp;

					rp_conf_init(&tmp);
					r2 = parse_depth(b.p, b.len, val, &tmp, e,
					    depth + 1);
					if (r2 == 0 && tmp.nrepos == 1) {
						size_t k;

						for (k = 0; k < tmp.repos[0].servers.n; k++)
							rp_sl_add(&repo->servers,
							    tmp.repos[0].servers.v[k]);
						if (tmp.repos[0].siglevel != NULL)
							setstr(&repo->siglevel,
							    tmp.repos[0].siglevel);
					}
					rp_conf_free(&tmp);
				} else {
					r2 = parse_depth(b.p, b.len, val, cc, e,
					    depth + 1);
				}
				rp_buf_free(&b);
				rc = r2;
				free(data);
			}
			free(ln);
			if (rc != 0)
				return rc;
			continue;
		}
		if (sect == 3) {
			if (strcmp(key, "Server") == 0 && val != NULL) {
				rp_sl_add(&repo->servers, val);
			} else if (strcmp(key, "SigLevel") == 0 && val != NULL) {
				if (!siglevel_ok(val)) {
					{
						int r_ = cerr(e, obj, line,
					    "bad SigLevel \"%s\"", val, NULL);

						free(ln);
						return r_;
					}
				}
				setstr(&repo->siglevel, val);
			} else {
				rc = cerr(e, obj, line,
				    "the key \"%s\" is not valid in a repository "
				    "section", key, NULL);
			}
		} else if (sect == 2) {
			if (!in_list(build_keys, key) || val == NULL) {
				rc = cerr(e, obj, line,
				    "the key \"%s\" is not valid in [build]", key,
				    NULL);
			} else if ((strcmp(key, "PKGEXT") == 0 &&
			    strcmp(val, ".pkg.tar.zst") != 0) ||
			    (strcmp(key, "SRCEXT") == 0 &&
			    strcmp(val, ".src.tar.zst") != 0)) {
				rc = cerr(e, obj, line,
				    "%s cannot be changed in this version", key,
				    NULL);
			} else {
				rp_kv_add(&c->build, key, val);
			}
		} else {
			/* [options] */
			if (val == NULL) {
				if (!in_list(ignored_flags, key))
					rc = cerr(e, obj, line,
					    "the flag \"%s\" is not known", key, NULL);
			} else if (strcmp(key, "RootDir") == 0) {
				setstr(&c->rootdir, val);
			} else if (strcmp(key, "DBPath") == 0) {
				setstr(&c->dbpath, val);
				c->dbpath_set = 1;
			} else if (strcmp(key, "CacheDir") == 0) {
				setstr(&c->cachedir, val);
				c->cachedir_set = 1;
			} else if (strcmp(key, "LogFile") == 0) {
				setstr(&c->logfile, val);
				c->logfile_set = 1;
			} else if (strcmp(key, "Architecture") == 0) {
				setstr(&c->architecture, val);
			} else if (strcmp(key, "HoldPkg") == 0) {
				rp_sl_split_words(&c->holdpkg, val);
			} else if (strcmp(key, "IgnorePkg") == 0) {
				rp_sl_split_words(&c->ignorepkg, val);
			} else if (strcmp(key, "IgnoreGroup") == 0) {
				rp_sl_split_words(&c->ignoregroup, val);
			} else if (strcmp(key, "NoExtract") == 0) {
				rp_sl_split_words(&c->noextract, val);
			} else if (strcmp(key, "NoUpgrade") == 0) {
				rp_sl_split_words(&c->noupgrade, val);
			} else if (strcmp(key, "CleanMethod") == 0) {
				if (strcmp(val, "KeepInstalled") != 0 &&
				    strcmp(val, "KeepCurrent") != 0)
					rc = cerr(e, obj, line,
					    "bad CleanMethod \"%s\"", val, NULL);
				else
					setstr(&c->cleanmethod, val);
			} else if (strcmp(key, "ParallelDownloads") == 0) {
				uint64_t u;

				if (rp_parse_u64(val, &u) != 0 || u < 1 || u > 64)
					rc = cerr(e, obj, line,
					    "ParallelDownloads must be 1 to 64, got "
					    "\"%s\"", val, NULL);
				else
					c->parallel_downloads = (long)u;
			} else if (strcmp(key, "SigLevel") == 0 ||
			    strcmp(key, "LocalFileSigLevel") == 0) {
				if (!siglevel_ok(val))
					rc = cerr(e, obj, line,
					    "bad %s value \"%s\"", key, val);
				else if (key[0] == 'S')
					setstr(&c->siglevel, val);
				else
					setstr(&c->localfilesiglevel, val);
			} else if (strcmp(key, "AllowLicense") == 0) {
				rp_sl_split_words(&c->allow, val);
			} else if (strcmp(key, "PolicyFile") == 0) {
				setstr(&c->policy_file, val);
			} else if (strcmp(key, "Sandbox") == 0) {
				setstr(&c->sandbox, val);
			} else if (strcmp(key, "BuildImage") == 0) {
				if (!build_image_ok(val))
					rc = cerr(e, obj, line,
					    "bad BuildImage \"%s\"", val, NULL);
				else
					setstr(&c->image, val);
			} else if (strcmp(key, "BuildCpus") == 0) {
				if (!build_cpus_ok(val))
					rc = cerr(e, obj, line,
					    "bad BuildCpus \"%s\"", val, NULL);
				else
					setstr(&c->cpus, val);
			} else if (strcmp(key, "BuildMemory") == 0) {
				if (!build_memory_ok(val))
					rc = cerr(e, obj, line,
					    "bad BuildMemory \"%s\"", val, NULL);
				else
					setstr(&c->memory, val);
			} else if (strcmp(key, "BuildPids") == 0) {
				uint64_t u;

				if (rp_parse_u64(val, &u) != 0 || u == 0)
					rc = cerr(e, obj, line,
					    "bad BuildPids \"%s\"", val, NULL);
				else
					setstr(&c->pids, val);
			} else if (strcmp(key, "BuildTimeout") == 0) {
				uint64_t u;

				if (rp_parse_u64(val, &u) != 0 || u == 0)
					rc = cerr(e, obj, line,
					    "bad BuildTimeout \"%s\"", val, NULL);
				else
					setstr(&c->timeout, val);
			} else if (strcmp(key, "Server") == 0) {
				rc = cerr(e, obj, line,
				    "\"Server\" belongs in a repository section",
				    NULL, NULL);
			} else {
				rc = cerr(e, obj, line,
				    "the key \"%s\" is not known", key, NULL);
			}
		}
		free(ln);
		if (rc != 0)
			return rc;
	}
	return 0;
}

int
rp_conf_parse(const char *text, size_t len, const char *obj,
    struct rp_conf *c, struct rp_err *e)
{
	return parse_depth(text, len, obj, c, e, 0);
}

int
rp_conf_load(const char *path, struct rp_conf *c, struct rp_err *e)
{
	char *data;
	size_t len;
	int rc = rp_read_file(path, 1 << 20, &data, &len, e);

	if (rc != 0) {
		if (e != NULL)
			e->code = RP_E_CONFIG;
		return RP_E_CONFIG;
	}
	rc = parse_depth(data, len, path, c, e, 0);
	free(data);
	return rc;
}

static char *
join_root(const char *root, const char *rel)
{
	size_t rl = strlen(root);

	while (rl > 1 && root[rl - 1] == '/')
		rl--;
	while (*rel == '/')
		rel++;
	if (rl == 1 && root[0] == '/')
		return rp_xprintf("/%s", rel);
	return rp_xprintf("%.*s/%s", (int)rl, root, rel);
}

void
rp_conf_resolve_paths(const struct rp_conf *c, const char *cli_root,
    const char *cli_dbpath, const char *cli_cachedir, const char *cli_logfile,
    char **root_out, char **dbpath_out, char **cachedir_out,
    char **logfile_out)
{
	const char *r = cli_root != NULL ? cli_root : c->rootdir;
	size_t rl;
	char *norm_root;
	int non_root;

	if (r == NULL || r[0] == '\0')
		r = "/";
	rl = strlen(r);
	while (rl > 1 && r[rl - 1] == '/')
		rl--;
	norm_root = rp_xstrndup(r, rl);
	non_root = strcmp(norm_root, "/") != 0;

	if (root_out != NULL)
		*root_out = rp_xstrdup(norm_root);

	if (dbpath_out != NULL) {
		if (cli_dbpath != NULL)
			*dbpath_out = rp_xstrdup(cli_dbpath);
		else if (c->dbpath_set)
			*dbpath_out = rp_xstrdup(c->dbpath);
		else if (non_root)
			*dbpath_out = join_root(norm_root, "var/lib/repoc");
		else
			*dbpath_out = rp_xstrdup(c->dbpath);
	}
	if (cachedir_out != NULL) {
		if (cli_cachedir != NULL)
			*cachedir_out = rp_xstrdup(cli_cachedir);
		else if (c->cachedir_set)
			*cachedir_out = rp_xstrdup(c->cachedir);
		else if (non_root)
			*cachedir_out = join_root(norm_root,
			    "var/cache/repoc/pkg");
		else
			*cachedir_out = rp_xstrdup(c->cachedir);
	}
	if (logfile_out != NULL) {
		if (cli_logfile != NULL)
			*logfile_out = rp_xstrdup(cli_logfile);
		else if (c->logfile_set)
			*logfile_out = rp_xstrdup(c->logfile);
		else if (non_root)
			*logfile_out = join_root(norm_root,
			    "var/log/repoc.log");
		else
			*logfile_out = rp_xstrdup(c->logfile);
	}
	free(norm_root);
}
