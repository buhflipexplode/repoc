/* SPDX-License-Identifier: 0BSD */
/* Copyright 2025 buhflipexplode */
#include "posix.h"

#include <fcntl.h>
#include <stdarg.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#include <archive.h>
#include <archive_entry.h>

#include "pkg.h"
#include "test.h"

static char tmp[] = "/tmp/rp-t-pkg-XXXXXX";

static char *
tp(const char *name)
{
	return rp_xprintf("%s/%s", tmp, name);
}

static void
sh(const char *fmt, ...)
{
	char cmd[4096];
	va_list ap;

	va_start(ap, fmt);
	vsnprintf(cmd, sizeof cmd, fmt, ap);
	va_end(ap);
	if (system(cmd) != 0)
		printf("# command failed: %s\n", cmd);
}

/* ---- entries and the ownership table ---- */

static void
test_ents(void)
{
	struct rp_ents l;
	struct rp_ent *x;

	rp_ents_init(&l);
	rp_ents_add(&l, "usr/bin/x", RP_MT_FILE);
	rp_ents_add(&l, "usr/bin-x", RP_MT_FILE);
	rp_ents_add(&l, "usr/bin", RP_MT_DIR);
	rp_ents_add(&l, "usr", RP_MT_DIR);
	rp_ents_add(&l, "etc", RP_MT_DIR);
	rp_ents_sort(&l);
	CHECK_STR(l.e[0].path, "etc");
	CHECK_STR(l.e[1].path, "usr");
	CHECK_STR(l.e[2].path, "usr/bin");
	CHECK_STR(l.e[3].path, "usr/bin-x");
	CHECK_STR(l.e[4].path, "usr/bin/x");
	x = (struct rp_ent *)rp_ents_find(&l, "usr");
	CHECK(x != NULL && x->type == RP_MT_DIR);
	CHECK(rp_ents_find(&l, "nope") == NULL);
	rp_ents_free(&l);
}

static void
test_own(void)
{
	struct rp_own o;
	struct rp_ents l;
	struct rp_err e;

	CHECK_INT(rp_own_parse("# c\nusr/lib/foo 5:6\nvar/* 0:10 750\n"
	    "var/lib/special 7:8 700\n", &o, &e), 0);
	CHECK_INT(o.n, 3);
	rp_ents_init(&l);
	rp_ents_add(&l, "usr/lib/foo", RP_MT_FILE)->mode = 0644;
	rp_ents_add(&l, "var/lib", RP_MT_DIR)->mode = 0755;
	rp_ents_add(&l, "var/lib/special", RP_MT_FILE)->mode = 0644;
	rp_ents_add(&l, "var/lnk", RP_MT_LINK)->mode = 0777;
	rp_ents_add(&l, "etc/x", RP_MT_FILE)->mode = 0644;
	rp_own_apply(&o, &l);
	CHECK_INT(l.e[0].uid, 5);
	CHECK_INT(l.e[0].gid, 6);
	CHECK_INT(l.e[0].mode, 0644);             /* no mode given */
	CHECK_INT(l.e[1].gid, 10);
	CHECK_INT(l.e[1].mode, 0750);
	CHECK_INT(l.e[2].uid, 7);                 /* the later line wins */
	CHECK_INT(l.e[2].gid, 8);
	CHECK_INT(l.e[2].mode, 0700);
	CHECK_INT(l.e[3].gid, 10);
	CHECK_INT(l.e[3].mode, 0777);             /* a link keeps 777 */
	CHECK_INT(l.e[4].uid, 0);
	rp_ents_free(&l);
	rp_own_free(&o);
	CHECK_INT(rp_own_parse("a\n", &o, &e), RP_E_VERIFY);
	CHECK_INT(rp_own_parse("a 1\n", &o, &e), RP_E_VERIFY);
	CHECK_INT(rp_own_parse("a 1:x\n", &o, &e), RP_E_VERIFY);
	CHECK_INT(rp_own_parse("a 1:2 99\n", &o, &e), RP_E_VERIFY);
	CHECK_INT(rp_own_parse("a 1:2 17777\n", &o, &e), RP_E_VERIFY);
	CHECK_INT(rp_own_parse("a 1:2 644 x\n", &o, &e), RP_E_VERIFY);
	CHECK_INT(rp_own_parse("/abs 1:2\n", &o, &e), RP_E_VERIFY);
	CHECK_INT(rp_own_parse("a 99999999999:2\n", &o, &e), RP_E_VERIFY);
	CHECK_INT(rp_own_parse("", &o, &e), 0);
	CHECK_INT(o.n, 0);
}

/* ---- the tree walk ---- */

static void
test_walk(void)
{
	char *root = tp("tree");
	struct rp_ents l;
	struct rp_err e;
	char *p;
	size_t i;

	p = rp_xprintf("mkdir -p %s/usr/bin %s/etc %s/empty %s/usr/share/caf\xc3\xa9 "
	    "&& printf 'x' > %s/usr/bin/prog && chmod 4755 %s/usr/bin/prog "
	    "&& ln -s prog %s/usr/bin/p2 && printf 'c' > %s/etc/conf "
	    "&& printf 'u' > '%s/usr/share/caf\xc3\xa9/a b#c' && chmod 700 %s/empty",
	    root, root, root, root, root, root, root, root, root, root);
	CHECK(system(p) == 0);
	free(p);
	CHECK_INT(rp_tree_walk(root, 0, &l, &e), 0);
	CHECK_INT(l.n, 10);
	{
		const char *want[] = { "empty", "etc", "etc/conf", "usr", "usr/bin",
		    "usr/bin/p2", "usr/bin/prog", "usr/share", "usr/share/caf\xc3\xa9",
		    "usr/share/caf\xc3\xa9/a b#c" };

		for (i = 0; i < l.n && i < 10; i++)
			CHECK_STR(l.e[i].path, want[i]);
	}
	CHECK_INT(rp_ents_find(&l, "usr/bin/prog")->mode, 04755);
	CHECK_INT(rp_ents_find(&l, "usr/bin/prog")->size, 1);
	CHECK_INT(rp_ents_find(&l, "usr/bin/prog")->uid, 0);
	CHECK_INT(rp_ents_find(&l, "usr/bin/p2")->type, RP_MT_LINK);
	CHECK_STR(rp_ents_find(&l, "usr/bin/p2")->link, "prog");
	CHECK_INT(rp_ents_find(&l, "empty")->mode, 0700);
	CHECK_INT(rp_ents_find(&l, "empty")->type, RP_MT_DIR);
	rp_ents_free(&l);
	/* the owner of the file system is not used unless asked for */
	CHECK_INT(rp_tree_walk(root, RP_WALK_FS_OWNER, &l, &e), 0);
	CHECK_INT(rp_ents_find(&l, "etc/conf")->uid, (long)getuid());
	rp_ents_free(&l);
	/* rejections */
	{
		char *fifo = rp_xprintf("%s/usr/fifo", root);

		CHECK(mkfifo(fifo, 0600) == 0);
		CHECK_INT(rp_tree_walk(root, 0, &l, &e), RP_E_VERIFY);
		CHECK(strstr(e.msg, "FIFO") != NULL);
		unlink(fifo);
		free(fifo);
	}
	sh("touch %s/.hidden", root);
	CHECK_INT(rp_tree_walk(root, 0, &l, &e), RP_E_VERIFY);
	CHECK(strstr(e.msg, "\".\"") != NULL);
	sh("rm %s/.hidden && touch %s/.PKGINFO", root, root);
	sh("rm -f %s/.PKGINFO", root);
	{
		char *bad = rp_xprintf("%s/bad\xff", root);
		FILE *f = fopen(bad, "w");

		if (f != NULL)
			fclose(f);
		CHECK_INT(rp_tree_walk(root, 0, &l, &e), RP_E_VERIFY);
		CHECK(strstr(e.msg, "UTF-8") != NULL);
		unlink(bad);
		free(bad);
	}
	CHECK_INT(rp_tree_walk(root, 0, &l, &e), 0);
	rp_ents_free(&l);
	CHECK_INT(rp_tree_walk("/nonexistent/dir", 0, &l, &e), RP_E_SYSTEM);
	free(root);
}

/* ---- a package: write, read, list, repeat ---- */

static char *
make_tree(const char *name)
{
	char *root = tp(name);
	char *p = rp_xprintf("rm -rf %s && mkdir -p %s/usr/bin %s/etc "
	    "%s/usr/share/licenses/pk && printf '#!/bin/sh\\necho hi\\n' > "
	    "%s/usr/bin/prog && chmod 755 %s/usr/bin/prog && ln -s prog "
	    "%s/usr/bin/p2 && printf 'conf\\n' > %s/etc/pk.conf && printf "
	    "'MIT\\n' > %s/usr/share/licenses/pk/LICENSE", root, root, root,
	    root, root, root, root, root, root);

	CHECK(system(p) == 0);
	free(p);
	return root;
}

static void
fill_spec(struct rp_pkgspec *s, const char *root)
{
	struct rp_err e;

	rp_pkgspec_init(s);
	CHECK_INT(rp_tree_walk(root, 0, &s->ents, &e), 0);
	s->meta.name = rp_xstrdup("pk");
	s->meta.base = rp_xstrdup("pk");
	s->meta.version = rp_xstrdup("1:1.0-2");
	s->meta.desc = rp_xstrdup("A test package");
	s->meta.url = rp_xstrdup("https://example.org/");
	s->meta.arch = rp_xstrdup("x86_64");
	s->meta.packager = rp_xstrdup("Test");
	rp_sl_add(&s->meta.license, "MIT");
	rp_sl_add(&s->meta.depends, "libz.so=1-64");
	rp_sl_add(&s->meta.backup, "etc/pk.conf");
	rp_sl_add(&s->meta.xdata, "pkgtype=pkg");
	s->sde = 1700000000;
	s->buildinfo = rp_xstrdup("format = 2\npkgname = pk\n");
	s->install = rp_xstrdup("post_install() {\n\techo hi\n}\n");
}

static char *
slurp_cmd(const char *fmt, const char *a)
{
	char *cmd = rp_xprintf(fmt, a), buf[8192];
	FILE *f = popen(cmd, "r");
	struct rp_buf b;
	size_t n;

	rp_buf_init(&b);
	if (f != NULL) {
		while ((n = fread(buf, 1, sizeof buf, f)) > 0)
			rp_buf_addn(&b, buf, n);
		pclose(f);
	}
	free(cmd);
	return rp_buf_steal(&b);
}

static void
test_write_read(void)
{
	char *root = make_tree("t1"), *file = tp("pk-1:1.0-2-x86_64.pkg.tar.zst");
	char *file2 = tp("copy/pk-1:1.0-2-x86_64.pkg.tar.zst");
	struct rp_pkgspec s;
	struct rp_pkgfile p;
	struct rp_err e;
	char *list;

	sh("mkdir -p %s/copy", tmp);
	fill_spec(&s, root);
	CHECK_INT(rp_pkg_write(&s, file, &e), 0);
	CHECK_INT(rp_pkg_read(file, RP_PKG_STRICT, NULL, NULL, &p, &e), 0);
	if (e.code != 0 && p.meta.name == NULL)
		printf("# read: %s\n", e.msg);
	CHECK_STR(p.meta.name, "pk");
	CHECK_STR(p.meta.version, "1:1.0-2");
	CHECK_INT(p.meta.isize, 18 + 5 + 4);
	CHECK_INT(p.meta.builddate, 1700000000);
	CHECK_INT(p.ents.n, 10);
	CHECK(p.has_mtree && p.has_buildinfo);
	CHECK_STR(p.install_text, "post_install() {\n\techo hi\n}\n");
	CHECK_STR(rp_kv_get(&p.pkginfo, "xdata"), "pkgtype=pkg");
	CHECK_STR(rp_kv_get(&p.pkginfo, "depend"), "libz.so=1-64");
	CHECK_INT(p.warnings.n, 0);
	/* the .MTREE of the package is the text of the writer */
	if (strncmp(p.mtree_text, "#mtree\n/set type=file uid=0 gid=0 mode=644\n"
	    "./.BUILDINFO time=1700000000.0 size=", 79) != 0)
		printf("# mtree text:\n%s\n", p.mtree_text);
	CHECK(strncmp(p.mtree_text, "#mtree\n/set type=file uid=0 gid=0 mode=644\n"
	    "./.BUILDINFO time=1700000000.0 size=", 79) == 0);
	CHECK(strstr(p.mtree_text, "./usr/bin/p2 time=1700000000.0 mode=777 "
	    "type=link link=prog\n") != NULL);
	CHECK(strstr(p.mtree_text, "./etc time=1700000000.0 mode=755 type=dir\n")
	    != NULL);
	rp_pkgfile_free(&p);

	/* what the oracle archiver sees: order, owners, times, slashes */
	list = slurp_cmd("bsdtar -tvf '%s'", file);
	CHECK(list != NULL);
	{
		const char *want[] = { ".BUILDINFO", ".INSTALL", ".MTREE", ".PKGINFO",
		    "etc/", "etc/pk.conf", "usr/", "usr/bin/", "usr/bin/p2 -> prog",
		    "usr/bin/prog", "usr/share/", "usr/share/licenses/",
		    "usr/share/licenses/pk/", "usr/share/licenses/pk/LICENSE" };
		const char *pp = list;
		size_t i;

		for (i = 0; i < sizeof want / sizeof want[0]; i++) {
			const char *nl = strchr(pp, '\n');
			char *ln = nl != NULL ? rp_xstrndup(pp, (size_t)(nl - pp)) :
			    rp_xstrdup(pp);

			if (strstr(ln, want[i]) == NULL)
				printf("# listing line %lu: \"%s\" lacks \"%s\"\n",
				    (unsigned long)i, ln, want[i]);
			CHECK(strstr(ln, want[i]) != NULL);
			CHECK(strstr(ln, "root") != NULL && strstr(ln, "root  ") != NULL);
			CHECK(strstr(ln, "Nov 14  2023") != NULL);
			free(ln);
			pp = nl != NULL ? nl + 1 : pp + strlen(pp);
		}
	}
	free(list);

	/* determinism: the same bytes from another process */
	{
		pid_t pid = fork();

		if (pid == 0) {
			struct rp_pkgspec s2;
			struct rp_err e2;

			fill_spec(&s2, root);
			_exit(rp_pkg_write(&s2, file2, &e2) == 0 ? 0 : 1);
		}
		{
			int st = 0;

			waitpid(pid, &st, 0);
			CHECK(WIFEXITED(st) && WEXITSTATUS(st) == 0);
		}
		{
			char a[65], b[65];

			CHECK_INT(rp_sha256_file(file, a, &e), 0);
			CHECK_INT(rp_sha256_file(file2, b, &e), 0);
			CHECK_STR(a, b);
		}
	}
	rp_pkgspec_free(&s);
	free(root);
	free(file);
	free(file2);
}

static void
test_pax_and_hardlinks(void)
{
	char *root = tp("t2"), *a = tp("l1/pk-1.0-1-x86_64.pkg.tar.zst"),
	    *b = tp("l2/pk-1.0-1-x86_64.pkg.tar.zst");
	struct rp_pkgspec s;
	struct rp_pkgfile p;
	struct rp_err e;
	struct rp_buf deep;
	size_t i;
	char *cmd;

	sh("rm -rf %s; mkdir -p %s/etc", root, root);
	/* a path longer than the ustar limits, a hard-linked pair, a non-ASCII name */
	rp_buf_init(&deep);
	rp_buf_adds(&deep, "usr/share/");
	for (i = 0; i < 6; i++)
		rp_buf_adds(&deep, "a-rather-long-directory-name-for-testing-pax/");
	cmd = rp_xprintf("mkdir -p %s/%s && printf 'deep' > %s/%sfile && "
	    "printf 'same' > %s/etc/one && ln %s/etc/one %s/etc/two && "
	    "printf 'u' > '%s/etc/caf\xc3\xa9'", root, deep.p, root, deep.p, root,
	    root, root, root);
	CHECK(system(cmd) == 0);
	free(cmd);
	sh("mkdir -p %s/l1 %s/l2", tmp, tmp);
	rp_pkgspec_init(&s);
	CHECK_INT(rp_tree_walk(root, 0, &s.ents, &e), 0);
	s.meta.name = rp_xstrdup("pk");
	s.meta.base = rp_xstrdup("pk");
	s.meta.version = rp_xstrdup("1.0-1");
	s.meta.arch = rp_xstrdup("x86_64");
	rp_sl_add(&s.meta.license, "MIT");
	rp_sl_add(&s.meta.xdata, "pkgtype=pkg");
	s.sde = 1700000000;
	s.buildinfo = rp_xstrdup("format = 2\n");
	CHECK_INT(rp_pkg_write(&s, a, &e), 0);
	{
		/* the same package from a second process and another locale */
		pid_t pid = fork();

		if (pid == 0) {
			struct rp_err e2;

			setenv("LC_ALL", "C", 1);
			_exit(rp_pkg_write(&s, b, &e2) == 0 ? 0 : 1);
		}
		{
			int st = 0;
			char ha[65], hb[65];

			waitpid(pid, &st, 0);
			CHECK(WIFEXITED(st) && WEXITSTATUS(st) == 0);
			CHECK_INT(rp_sha256_file(a, ha, &e), 0);
			CHECK_INT(rp_sha256_file(b, hb, &e), 0);
			CHECK_STR(ha, hb);
		}
	}
	CHECK_INT(rp_pkg_read(a, RP_PKG_STRICT, NULL, NULL, &p, &e), 0);
	CHECK(rp_ents_find(&p.ents, "etc/caf\xc3\xa9") != NULL);
	CHECK_INT(rp_ents_find(&p.ents, "etc/one")->size, 4);
	CHECK_INT(rp_ents_find(&p.ents, "etc/two")->size, 4);   /* a copy */
	CHECK_STR(rp_ents_find(&p.ents, "etc/one")->sha256,
	    rp_ents_find(&p.ents, "etc/two")->sha256);
	{
		char *path = rp_xprintf("%sfile", deep.p);

		CHECK(rp_ents_find(&p.ents, path) != NULL);
		free(path);
	}
	rp_pkgfile_free(&p);
	rp_pkgspec_free(&s);
	rp_buf_free(&deep);
	free(root);
	free(a);
	free(b);
}

/* ---- rejections: a test package for each ---- */

enum fault {
	F_NONE, F_BADSHA, F_MTREE_MISSING, F_MTREE_EXTRA, F_MTREE_SIZE,
	F_MTREE_MODE, F_MTREE_TIME, F_MTREE_LINK, F_MTREE_OWNER, F_NO_MTREE,
	F_DUP, F_DOTDOT, F_ABS, F_DOTSLASH_PKGINFO, F_FIFO, F_HARDLINK,
	F_CHRDEV, F_ISIZE, F_NO_PKGINFO, F_BAD_PKGINFO, F_NAME_MISMATCH,
	F_BACKUP_MISSING, F_HIDDEN, F_ORDER, F_META_AFTER, F_UNSORTED,
	F_MTREE_KEYWORD, F_BAD_GZ, F_TIME_NOT_BUILDDATE, F_NO_BUILDINFO,
	F_DOUBLE_PKGINFO, F_DIR_NO_SLASH, F_EMPTY_LINK, F_NOTAR, F_ISIZE_MISSING,
	F_BAD_MODE_BITS_DIR
};

struct raw {
	char *name;
	char kind;              /* f d l p h c */
	unsigned mode;
	char *data;
	size_t len;
	char *link;
	long time;
};

static void
raw_add(struct rp_buf *list, const char *name, char kind, unsigned mode,
    const char *data, size_t len, const char *link)
{
	struct raw r;

	r.name = rp_xstrdup(name);
	r.kind = kind;
	r.mode = mode;
	r.data = rp_xmalloc(len + 1);
	memcpy(r.data, data, len);
	r.data[len] = '\0';
	r.len = len;
	r.link = link != NULL ? rp_xstrdup(link) : NULL;
	r.time = 1700000000;
	rp_buf_addn(list, &r, sizeof r);
}

static int
raw_write(const char *path, struct rp_buf *list)
{
	struct archive *a = archive_write_new();
	size_t i, n = list->len / sizeof(struct raw);
	struct raw *r = (struct raw *)(void *)list->p;
	int rc = 0;

	archive_write_set_format_pax_restricted(a);
	archive_write_add_filter_zstd(a);
	if (archive_write_open_filename(a, path) != ARCHIVE_OK)
		return -1;
	for (i = 0; i < n; i++) {
		struct archive_entry *en = archive_entry_new();

		archive_entry_update_pathname_utf8(en, r[i].name);
		archive_entry_set_mtime(en, r[i].time, 0);
		archive_entry_set_uid(en, 0);
		archive_entry_set_gid(en, 0);
		switch (r[i].kind) {
		case 'd':
			archive_entry_set_filetype(en, AE_IFDIR);
			archive_entry_set_perm(en, r[i].mode);
			break;
		case 'l':
			archive_entry_set_filetype(en, AE_IFLNK);
			archive_entry_set_perm(en, 0777);
			archive_entry_update_symlink_utf8(en, r[i].link != NULL ?
			    r[i].link : "");
			break;
		case 'p':
			archive_entry_set_filetype(en, AE_IFIFO);
			archive_entry_set_perm(en, r[i].mode);
			break;
		case 'c':
			archive_entry_set_filetype(en, AE_IFCHR);
			archive_entry_set_perm(en, r[i].mode);
			archive_entry_set_rdev(en, 0x0101);
			break;
		case 'h':
			archive_entry_set_filetype(en, AE_IFREG);
			archive_entry_set_perm(en, r[i].mode);
			archive_entry_set_hardlink(en, r[i].link);
			archive_entry_set_size(en, 0);
			break;
		default:
			archive_entry_set_filetype(en, AE_IFREG);
			archive_entry_set_perm(en, r[i].mode);
			archive_entry_set_size(en, (la_int64_t)r[i].len);
			break;
		}
		if (archive_write_header(a, en) != ARCHIVE_OK)
			rc = -1;
		if (r[i].kind == 'f' && r[i].len > 0)
			archive_write_data(a, r[i].data, r[i].len);
		archive_entry_free(en);
	}
	archive_write_close(a);
	archive_write_free(a);
	for (i = 0; i < n; i++) {
		free(r[i].name);
		free(r[i].data);
		free(r[i].link);
	}
	rp_buf_free(list);
	return rc;
}

struct dent {
	const char *path;
	char kind;
	unsigned mode;
	const char *data;
	const char *link;
};

static const struct dent dents[] = {
	{ "etc", 'd', 0755, NULL, NULL },
	{ "etc/conf", 'f', 0644, "hello\n", NULL },
	{ "usr", 'd', 0755, NULL, NULL },
	{ "usr/bin", 'd', 0755, NULL, NULL },
	{ "usr/bin/p2", 'l', 0777, NULL, "prog" },
	{ "usr/bin/prog", 'f', 0755, "#!/bin/sh\n", NULL },
};

/* Writes a package with the fault; the good package has fault F_NONE. */
static int
make_fault(const char *path, int fault)
{
	struct rp_buf list;
	struct rp_mtree mt;
	struct rp_buf mtt, gz, pi;
	size_t i, nd = sizeof dents / sizeof dents[0];
	uint64_t size = 0;
	char sha[65], num[32];
	const char *bi = "format = 2\npkgname = pk\n";
	struct rp_mt_ent *m;

	rp_buf_init(&list);
	rp_mtree_init(&mt);
	rp_buf_init(&mtt);
	rp_buf_init(&gz);
	rp_buf_init(&pi);
	for (i = 0; i < nd; i++)
		if (dents[i].kind == 'f')
			size += strlen(dents[i].data);
	if (fault == F_ISIZE)
		size += 1;
	rp_buf_adds(&pi, "pkgname = pk\npkgbase = pk\nxdata = pkgtype=pkg\n"
	    "pkgver = 1.0-1\npkgdesc = t\nbuilddate = 1700000000\npackager = t\n");
	if (fault != F_ISIZE_MISSING) {
		snprintf(num, sizeof num, "%llu", (unsigned long long)size);
		rp_buf_printf(&pi, "size = %s\n", num);
	}
	rp_buf_adds(&pi, "arch = x86_64\nlicense = MIT\nbackup = etc/conf\n");
	if (fault == F_BACKUP_MISSING)
		rp_buf_adds(&pi, "backup = etc/gone\n");
	if (fault == F_BAD_PKGINFO)
		rp_buf_adds(&pi, "this line has no equals sign\n");
	/* the mtree */
#define MTM(name, text, len) do { \
	m = rp_mtree_add(&mt, name); m->type = RP_MT_FILE; m->mode = 0644; \
	m->has_time = 1; m->time = 1700000000; m->has_size = 1; m->size = (len); \
	m->has_sha256 = 1; rp_sha256_hex(text, len, m->sha256); } while (0)
	if (fault != F_NO_BUILDINFO)
		MTM(".BUILDINFO", bi, strlen(bi));
	MTM(".PKGINFO", pi.p, pi.len);
	for (i = 0; i < nd; i++) {
		m = rp_mtree_add(&mt, dents[i].path);
		m->has_time = 1;
		m->time = 1700000000;
		m->mode = dents[i].mode;
		m->type = dents[i].kind == 'd' ? RP_MT_DIR :
		    dents[i].kind == 'l' ? RP_MT_LINK : RP_MT_FILE;
		if (dents[i].kind == 'l')
			m->link = rp_xstrdup(dents[i].link);
		if (dents[i].kind == 'f') {
			m->has_size = 1;
			m->size = strlen(dents[i].data);
			m->has_sha256 = 1;
			rp_sha256_hex(dents[i].data, strlen(dents[i].data), m->sha256);
		}
	}
	switch (fault) {
	case F_BADSHA:
		mt.e[3].sha256[0] = mt.e[3].sha256[0] == 'a' ? 'b' : 'a';
		break;
	case F_MTREE_MISSING:
		free(mt.e[5].path);
		memmove(&mt.e[5], &mt.e[6], (mt.n - 6) * sizeof mt.e[0]);
		mt.n--;
		break;
	case F_MTREE_EXTRA:
		m = rp_mtree_add(&mt, "usr/extra");
		m->type = RP_MT_DIR;
		m->mode = 0755;
		m->has_time = 1;
		m->time = 1700000000;
		break;
	case F_MTREE_SIZE:
		mt.e[3].size += 1;
		break;
	case F_MTREE_MODE:
		mt.e[3].mode = 0600;
		break;
	case F_MTREE_TIME:
		mt.e[3].time += 1;
		break;
	case F_MTREE_LINK:
		free(mt.e[6].link);
		mt.e[6].link = rp_xstrdup("other");
		break;
	case F_MTREE_OWNER:
		mt.e[3].uid = 5;
		break;
	default:
		break;
	}
	rp_mtree_write(&mt, &mtt);
	if (fault == F_MTREE_KEYWORD) {
		struct rp_buf t2;

		rp_buf_init(&t2);
		rp_buf_adds(&t2, "#mtree\n/set type=file uid=0 gid=0 mode=644\n"
		    "./.PKGINFO nlink=1\n");
		rp_buf_free(&mtt);
		mtt = t2;
	}
	rp_gzip(mtt.p, mtt.len, &gz, NULL);
	if (fault == F_BAD_GZ)
		gz.p[gz.len - 6] ^= 0x55;
	/* the archive */
	if (fault != F_NO_BUILDINFO)
		raw_add(&list, ".BUILDINFO", 'f', 0644, bi, strlen(bi), NULL);
	if (fault != F_NO_MTREE && fault != F_ORDER)
		raw_add(&list, ".MTREE", 'f', 0644, gz.p, gz.len, NULL);
	if (fault == F_META_AFTER)
		raw_add(&list, "aaa", 'f', 0644, "x", 1, NULL);
	if (fault == F_ORDER) {
		raw_add(&list, ".PKGINFO", 'f', 0644, pi.p, pi.len, NULL);
		raw_add(&list, ".MTREE", 'f', 0644, gz.p, gz.len, NULL);
	} else if (fault == F_DOTSLASH_PKGINFO) {
		raw_add(&list, "./.PKGINFO", 'f', 0644, pi.p, pi.len, NULL);
	} else if (fault != F_NO_PKGINFO) {
		raw_add(&list, ".PKGINFO", 'f', 0644, pi.p, pi.len, NULL);
		if (fault == F_DOUBLE_PKGINFO)
			raw_add(&list, ".PKGINFO", 'f', 0644, pi.p, pi.len, NULL);
	}
	for (i = 0; i < nd; i++) {
		const struct dent *d = &dents[i];
		char *nm = d->kind == 'd' ? rp_xprintf("%s/", d->path) :
		    rp_xstrdup(d->path);

		if (fault == F_DIR_NO_SLASH && d->kind == 'd') {
			free(nm);
			nm = rp_xstrdup(d->path);
		}
		if (fault == F_UNSORTED && i == 1) {
			/* swap the next two entries */
			free(nm);
			nm = rp_xstrdup("usr/bin/zzz");
			raw_add(&list, nm, 'f', 0644, "", 0, NULL);
			free(nm);
			nm = rp_xstrdup(d->path);
		}
		raw_add(&list, nm, d->kind, d->mode, d->data != NULL ? d->data : "",
		    d->data != NULL ? strlen(d->data) : 0, d->link);
		if (fault == F_TIME_NOT_BUILDDATE && i == 1) {
			struct raw *r = (struct raw *)(void *)list.p;

			r[list.len / sizeof(struct raw) - 1].time += 5;
		}
		free(nm);
	}
	switch (fault) {
	case F_DUP:
		raw_add(&list, "etc/conf", 'f', 0644, "hello\n", 6, NULL);
		break;
	case F_DOTDOT:
		raw_add(&list, "usr/../etc/x", 'f', 0644, "", 0, NULL);
		break;
	case F_ABS:
		raw_add(&list, "/etc/x", 'f', 0644, "", 0, NULL);
		break;
	case F_FIFO:
		raw_add(&list, "usr/fifo", 'p', 0644, "", 0, NULL);
		break;
	case F_HARDLINK:
		raw_add(&list, "usr/hard", 'h', 0644, "", 0, "etc/conf");
		break;
	case F_CHRDEV:
		raw_add(&list, "usr/dev", 'c', 0644, "", 0, NULL);
		break;
	case F_HIDDEN:
		raw_add(&list, ".hidden", 'f', 0644, "", 0, NULL);
		break;
	case F_EMPTY_LINK:
		raw_add(&list, "usr/emptylink", 'l', 0777, "", 0, "");
		break;
	default:
		break;
	}
	rp_mtree_free(&mt);
	rp_buf_free(&mtt);
	rp_buf_free(&gz);
	rp_buf_free(&pi);
	if (fault == F_NOTAR) {
		FILE *f = fopen(path, "w");

		rp_buf_free(&list);
		if (f != NULL) {
			fputs("this is not an archive at all\n", f);
			fclose(f);
		}
		return 0;
	}
	(void)sha;
	return raw_write(path, &list);
}

static void
try_fault(const char *name, int fault, int want, const char *needle)
{
	char *path = tp("f/pk-1.0-1-x86_64.pkg.tar.zst");
	struct rp_pkgfile p;
	struct rp_err e;
	int rc;

	unlink(path);
	CHECK_INT(make_fault(path, fault), 0);
	e.msg[0] = '\0';
	rc = rp_pkg_read(path, RP_PKG_STRICT, NULL, NULL, &p, &e);
	if (rc != want || (needle != NULL && strstr(e.msg, needle) == NULL))
		printf("# fault %s: rc %d (want %d): %s\n", name, rc, want, e.msg);
	CHECK_INT(rc, want);
	if (needle != NULL)
		CHECK(strstr(e.msg, needle) != NULL);
	if (rc == 0)
		rp_pkgfile_free(&p);
	free(path);
}

static void
test_faults(void)
{
	sh("mkdir -p %s/f", tmp);
	try_fault("good package", F_NONE, 0, NULL);
	try_fault("bad sha256digest", F_BADSHA, RP_E_VERIFY, "sha256digest");
	try_fault("mtree line missing", F_MTREE_MISSING, RP_E_VERIFY, "no line");
	try_fault("mtree extra line", F_MTREE_EXTRA, RP_E_VERIFY, "no entry");
	try_fault("mtree size", F_MTREE_SIZE, RP_E_VERIFY, "size");
	try_fault("mtree mode", F_MTREE_MODE, RP_E_VERIFY, "mode");
	try_fault("mtree time", F_MTREE_TIME, RP_E_VERIFY, "time");
	try_fault("mtree link", F_MTREE_LINK, RP_E_VERIFY, "link target");
	try_fault("mtree owner", F_MTREE_OWNER, RP_E_VERIFY, "owner");
	try_fault("mtree keyword", F_MTREE_KEYWORD, RP_E_VERIFY, "keyword");
	try_fault("mtree not gzip", F_BAD_GZ, RP_E_VERIFY, "gzip");
	try_fault("no mtree (strict)", F_NO_MTREE, RP_E_VERIFY, ".MTREE is missing");
	try_fault("no buildinfo (strict)", F_NO_BUILDINFO, RP_E_VERIFY,
	    ".BUILDINFO is missing");
	try_fault("duplicate path (sorted order is checked first)", F_DUP,
	    RP_E_VERIFY, "sorting order");
	try_fault("dotdot", F_DOTDOT, RP_E_VERIFY, "\"..\"");
	try_fault("absolute", F_ABS, RP_E_VERIFY, "absolute");
	try_fault("./.PKGINFO", F_DOTSLASH_PKGINFO, RP_E_VERIFY, "\".\"");
	try_fault("fifo", F_FIFO, RP_E_VERIFY, "only files");
	try_fault("hard link", F_HARDLINK, RP_E_VERIFY, "hard-link");
	try_fault("device", F_CHRDEV, RP_E_VERIFY, "only files");
	try_fault("hidden name", F_HIDDEN, RP_E_VERIFY, "starts with");
	try_fault("size does not add up", F_ISIZE, RP_E_VERIFY, "size is");
	try_fault("size missing (strict)", F_ISIZE_MISSING, RP_E_VERIFY, "size");
	try_fault("no .PKGINFO", F_NO_PKGINFO, RP_E_VERIFY, ".PKGINFO");
	try_fault("two .PKGINFO", F_DOUBLE_PKGINFO, RP_E_VERIFY, "twice");
	try_fault("bad .PKGINFO", F_BAD_PKGINFO, RP_E_VERIFY, "\"=\"");
	try_fault("backup file missing (strict)", F_BACKUP_MISSING, RP_E_VERIFY,
	    "backup");
	try_fault("metadata out of order", F_ORDER, RP_E_VERIFY, "out of order");
	try_fault("data before .PKGINFO", F_META_AFTER, RP_E_VERIFY,
	    "before .PKGINFO");
	try_fault("unsorted data", F_UNSORTED, RP_E_VERIFY, "sorting order");
	try_fault("entry time not builddate", F_TIME_NOT_BUILDDATE, RP_E_VERIFY,
	    "time");
	try_fault("empty link target", F_EMPTY_LINK, RP_E_VERIFY, "link target");
	try_fault("not an archive", F_NOTAR, RP_E_VERIFY, NULL);
}

/* The same faults without strictness: a foreign package is read leniently. */
static void
test_lenient(void)
{
	char *path = tp("f/pk-1.0-1-x86_64.pkg.tar.zst");
	struct rp_pkgfile p;
	struct rp_err e;

	unlink(path);
	CHECK_INT(make_fault(path, F_NO_MTREE), 0);
	CHECK_INT(rp_pkg_read(path, 0, NULL, NULL, &p, &e), 0);
	CHECK(!p.has_mtree);
	CHECK(p.warnings.n > 0);
	rp_pkgfile_free(&p);
	unlink(path);
	CHECK_INT(make_fault(path, F_BACKUP_MISSING), 0);
	CHECK_INT(rp_pkg_read(path, 0, NULL, NULL, &p, &e), 0);
	CHECK(p.warnings.n > 0);
	rp_pkgfile_free(&p);
	unlink(path);
	CHECK_INT(make_fault(path, F_ORDER), 0);
	CHECK_INT(rp_pkg_read(path, 0, NULL, NULL, &p, &e), 0);
	rp_pkgfile_free(&p);
	unlink(path);
	CHECK_INT(make_fault(path, F_NO_BUILDINFO), 0);
	CHECK_INT(rp_pkg_read(path, 0, NULL, NULL, &p, &e), 0);
	CHECK(!p.has_buildinfo);
	rp_pkgfile_free(&p);
	/* a repeated path is refused in any mode, with its own message */
	unlink(path);
	CHECK_INT(make_fault(path, F_DUP), 0);
	CHECK_INT(rp_pkg_read(path, 0, NULL, NULL, &p, &e), RP_E_VERIFY);
	CHECK(strstr(e.msg, "twice") != NULL);
	/* but never the dangerous ones */
	unlink(path);
	CHECK_INT(make_fault(path, F_DOTDOT), 0);
	CHECK_INT(rp_pkg_read(path, 0, NULL, NULL, &p, &e), RP_E_VERIFY);
	unlink(path);
	CHECK_INT(make_fault(path, F_BADSHA), 0);
	CHECK_INT(rp_pkg_read(path, 0, NULL, NULL, &p, &e), RP_E_VERIFY);
	free(path);
}

static void
test_filename(void)
{
	struct rp_pmeta m;
	struct rp_err e;

	rp_pmeta_init(&m);
	m.name = rp_xstrdup("zlib");
	m.version = rp_xstrdup("1:1.3-2");
	m.arch = rp_xstrdup("x86_64");
	CHECK_INT(rp_pkg_filename_check("/x/zlib-1:1.3-2-x86_64.pkg.tar.zst", &m,
	    &e), 0);
	CHECK_INT(rp_pkg_filename_check("zlib-1%3A1.3-2-x86_64.pkg.tar.zst", &m,
	    &e), 0);
	CHECK_INT(rp_pkg_filename_check("zlib-1:1.3-2-x86_64.pkg.tar.xz", &m, &e), 0);
	CHECK_INT(rp_pkg_filename_check("zlib-1:1.3-2-any.pkg.tar.zst", &m, &e),
	    RP_E_VERIFY);
	CHECK_INT(rp_pkg_filename_check("zlib-1.3-2-x86_64.pkg.tar.zst", &m, &e),
	    RP_E_VERIFY);
	CHECK_INT(rp_pkg_filename_check("zlib-1:1.3-2-x86_64.tar.zst", &m, &e),
	    RP_E_VERIFY);
	rp_pmeta_free(&m);
}

int
main(void)
{
	T_BEGIN("pkg");
	if (mkdtemp(tmp) == NULL)
		return 1;
	test_ents();
	test_own();
	test_walk();
	test_write_read();
	test_pax_and_hardlinks();
	test_faults();
	test_lenient();
	test_filename();
	sh("rm -rf %s", tmp);
	return t_done();
}
