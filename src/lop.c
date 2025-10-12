/* SPDX-License-Identifier: 0BSD */
/* Copyright 2026 buhflipexplode */
#include "posix.h"

#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#include "lop.h"
#include "util.h"

double
rp_lop_mono_now(void)
{
	struct timespec ts;

	if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0)
		return (double)time(NULL);
	return (double)ts.tv_sec + (double)ts.tv_nsec / 1e9;
}

char *
rp_lop_user_log_path(void)
{
	const char *xdg = getenv("XDG_STATE_HOME");
	const char *home = getenv("HOME");

	if (xdg != NULL && xdg[0] != '\0')
		return rp_xprintf("%s/repoc-build.log", xdg);
	if (home != NULL && home[0] != '\0')
		return rp_xprintf("%s/.local/state/repoc-build.log", home);
	return NULL;
}

static const char *
lop_cur_dir(void)
{
	const char *env = getenv("REPOC_BUILD_CURRENT_DIR");

	if (env != NULL && env[0] != '\0')
		return env;
	return RP_LOP_CUR_DIR;
}

static int
write_all_fd(int fd, const char *p, size_t n)
{
	while (n > 0) {
		ssize_t w = write(fd, p, n);

		if (w < 0) {
			if (errno == EINTR)
				continue;
			return -1;
		}
		p += w;
		n -= (size_t)w;
	}
	return 0;
}

static int
try_append_line(const char *path, const char *line, size_t len)
{
	char *dir;
	struct rp_err e;
	int fd, rc;

	if (path == NULL || path[0] == '\0')
		return -1;
	dir = rp_dirname(path);
	if (dir != NULL) {
		if (rp_mkdir_p(dir, 0755, &e) != 0) {
			free(dir);
			return -1;
		}
		free(dir);
	}
	fd = open(path, O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0644);
	if (fd < 0)
		return -1;
	rc = write_all_fd(fd, line, len);
	if (close(fd) != 0)
		rc = -1;
	return rc;
}

int
rp_lop_append(const struct rp_lop_rec *rec)
{
	const char *env = getenv("REPOC_BUILD_LOG");
	char *line;
	size_t len;
	int rc;

	if (rec == NULL || rec->pkgbase == NULL || rec->version == NULL ||
	    rec->arch == NULL || rec->status == NULL)
		return -1;
	line = rp_xprintf("%lld\t%lld\t%s\t%s\t%s\t%s\t%.2f\t%.2f\t%.2f\t%.2f\t%.2f\n",
	    (long long)rec->start_epoch, (long long)rec->end_epoch,
	    rec->pkgbase, rec->version, rec->arch, rec->status,
	    rec->total_sec >= 0.0 ? rec->total_sec : 0.0,
	    rec->prepare_sec >= 0.0 ? rec->prepare_sec : 0.0,
	    rec->build_sec >= 0.0 ? rec->build_sec : 0.0,
	    rec->check_sec >= 0.0 ? rec->check_sec : 0.0,
	    rec->package_sec >= 0.0 ? rec->package_sec : 0.0);
	len = strlen(line);

	if (env != NULL && env[0] != '\0') {
		rc = try_append_line(env, line, len);
		free(line);
		return rc;
	}
	rc = try_append_line(RP_LOP_SYS_LOG, line, len);
	if (rc != 0) {
		char *upath = rp_lop_user_log_path();

		if (upath != NULL) {
			rc = try_append_line(upath, line, len);
			free(upath);
		}
	}
	free(line);
	return rc;
}

int
rp_lop_state_write(pid_t pid, const char *pkgbase, const char *version,
    const char *arch, int64_t start_epoch, const char *phase,
    int64_t phase_start_epoch)
{
	const char *dir = lop_cur_dir();
	struct rp_err e;
	char *path, *content;
	int rc;

	if (mkdir(dir, 01777) == 0)
		chmod(dir, 01777);
	else if (errno != EEXIST)
		return -1;

	path = rp_xprintf("%s/%ld.state", dir, (long)pid);
	content = rp_xprintf(
	    "pid=%ld\n"
	    "pkgbase=%s\n"
	    "version=%s\n"
	    "arch=%s\n"
	    "start_epoch=%lld\n"
	    "phase=%s\n"
	    "phase_start_epoch=%lld\n",
	    (long)pid,
	    pkgbase != NULL ? pkgbase : "",
	    version != NULL ? version : "",
	    arch != NULL ? arch : "",
	    (long long)start_epoch,
	    phase != NULL ? phase : "build",
	    (long long)phase_start_epoch);
	rc = rp_write_atomic(path, content, strlen(content), 0644, &e);
	free(content);
	free(path);
	return rc == 0 ? 0 : -1;
}

void
rp_lop_state_remove(pid_t pid)
{
	const char *dir = lop_cur_dir();
	char *path = rp_xprintf("%s/%ld.state", dir, (long)pid);

	unlink(path);
	free(path);
}

void
rp_lop_rec_free(struct rp_lop_rec *rec)
{
	if (rec == NULL)
		return;
	free(rec->pkgbase);
	free(rec->version);
	free(rec->arch);
	free(rec->status);
	memset(rec, 0, sizeof *rec);
}

static int
parse_i64(const char *s, int64_t *out)
{
	char *end = NULL;
	long long v;

	if (s == NULL || s[0] == '\0')
		return -1;
	errno = 0;
	v = strtoll(s, &end, 10);
	if (errno != 0 || end == s || *end != '\0')
		return -1;
	*out = (int64_t)v;
	return 0;
}

static int
parse_dbl(const char *s, double *out)
{
	char *end = NULL;
	double v;

	if (s == NULL || s[0] == '\0')
		return -1;
	errno = 0;
	v = strtod(s, &end);
	if (errno != 0 || end == s || *end != '\0' || v < 0.0)
		return -1;
	*out = v;
	return 0;
}

int
rp_lop_parse_line(const char *line, struct rp_lop_rec *out)
{
	char *dup, *p, *fields[12];
	size_t nf = 0, len;
	int64_t s_ep = 0, e_ep = 0;
	double tot = 0.0, prep = 0.0, bld = 0.0, chk = 0.0, pkg = 0.0;

	memset(out, 0, sizeof *out);
	if (line == NULL)
		return -1;
	while (*line == ' ' || *line == '\t')
		line++;
	if (*line == '\0' || *line == '#' || *line == '\n' || *line == '\r')
		return -1;
	dup = rp_xstrdup(line);
	len = strlen(dup);
	while (len > 0 && (dup[len - 1] == '\n' || dup[len - 1] == '\r'))
		dup[--len] = '\0';

	p = dup;
	while (nf < 11) {
		char *tab = strchr(p, '\t');

		fields[nf++] = p;
		if (tab == NULL)
			break;
		*tab = '\0';
		p = tab + 1;
	}
	if (nf < 7) {
		free(dup);
		return -1;
	}
	if (parse_i64(fields[0], &s_ep) != 0 ||
	    parse_i64(fields[1], &e_ep) != 0 ||
	    fields[2][0] == '\0' || fields[3][0] == '\0' ||
	    fields[4][0] == '\0' || fields[5][0] == '\0' ||
	    parse_dbl(fields[6], &tot) != 0) {
		free(dup);
		return -1;
	}
	if (nf >= 11) {
		if (parse_dbl(fields[7], &prep) != 0 ||
		    parse_dbl(fields[8], &bld) != 0 ||
		    parse_dbl(fields[9], &chk) != 0 ||
		    parse_dbl(fields[10], &pkg) != 0) {
			free(dup);
			return -1;
		}
	}
	out->start_epoch = s_ep;
	out->end_epoch = e_ep;
	out->pkgbase = rp_xstrdup(fields[2]);
	out->version = rp_xstrdup(fields[3]);
	out->arch = rp_xstrdup(fields[4]);
	out->status = rp_xstrdup(fields[5]);
	out->total_sec = tot;
	out->prepare_sec = prep;
	out->build_sec = bld;
	out->check_sec = chk;
	out->package_sec = pkg;
	free(dup);
	return 0;
}

void
rp_lop_list_init(struct rp_lop_list *l)
{
	memset(l, 0, sizeof *l);
}

void
rp_lop_list_free(struct rp_lop_list *l)
{
	size_t i;

	for (i = 0; i < l->n; i++)
		rp_lop_rec_free(&l->v[i]);
	free(l->v);
	memset(l, 0, sizeof *l);
}

static void
lop_list_push(struct rp_lop_list *l, const struct rp_lop_rec *rec)
{
	if (l->n == l->cap) {
		l->cap = l->cap == 0 ? 32 : l->cap * 2;
		l->v = rp_xrealloc(l->v, l->cap * sizeof *l->v);
	}
	l->v[l->n++] = *rec;
}

int
rp_lop_load_file(const char *path, struct rp_lop_list *l)
{
	FILE *fp;
	char buf[4096];

	if (path == NULL)
		return -1;
	fp = fopen(path, "r");
	if (fp == NULL)
		return -1;
	while (fgets(buf, sizeof buf, fp) != NULL) {
		struct rp_lop_rec rec;

		if (rp_lop_parse_line(buf, &rec) == 0)
			lop_list_push(l, &rec);
	}
	fclose(fp);
	return 0;
}

static int
cmp_rec(const void *a, const void *b)
{
	const struct rp_lop_rec *ra = a;
	const struct rp_lop_rec *rb = b;
	int c;

	if (ra->start_epoch != rb->start_epoch)
		return ra->start_epoch < rb->start_epoch ? -1 : 1;
	if (ra->end_epoch != rb->end_epoch)
		return ra->end_epoch < rb->end_epoch ? -1 : 1;
	c = strcmp(ra->pkgbase, rb->pkgbase);
	if (c != 0)
		return c;
	c = strcmp(ra->version, rb->version);
	if (c != 0)
		return c;
	return strcmp(ra->status, rb->status);
}

static int
rec_same(const struct rp_lop_rec *a, const struct rp_lop_rec *b)
{
	return a->start_epoch == b->start_epoch &&
	    a->end_epoch == b->end_epoch &&
	    strcmp(a->pkgbase, b->pkgbase) == 0 &&
	    strcmp(a->version, b->version) == 0 &&
	    strcmp(a->status, b->status) == 0;
}

void
rp_lop_dedup_and_sort(struct rp_lop_list *l)
{
	size_t i, out = 0;

	if (l->n <= 1)
		return;
	qsort(l->v, l->n, sizeof *l->v, cmp_rec);
	for (i = 0; i < l->n; i++) {
		if (out > 0 && rec_same(&l->v[out - 1], &l->v[i])) {
			rp_lop_rec_free(&l->v[i]);
			continue;
		}
		if (out != i)
			l->v[out] = l->v[i];
		out++;
	}
	l->n = out;
}

int
rp_lop_load_default(struct rp_lop_list *l)
{
	const char *env = getenv("REPOC_BUILD_LOG");
	int loaded = 0;

	if (env != NULL && env[0] != '\0') {
		if (rp_lop_load_file(env, l) == 0)
			loaded = 1;
		rp_lop_dedup_and_sort(l);
		return loaded ? 0 : -1;
	}
	if (rp_lop_load_file(RP_LOP_SYS_LOG, l) == 0)
		loaded = 1;
	{
		char *upath = rp_lop_user_log_path();

		if (upath != NULL) {
			if (rp_lop_load_file(upath, l) == 0)
				loaded = 1;
			free(upath);
		}
	}
	rp_lop_dedup_and_sort(l);
	return loaded ? 0 : -1;
}

void
rp_lop_cur_list_init(struct rp_lop_cur_list *l)
{
	memset(l, 0, sizeof *l);
}

void
rp_lop_cur_list_free(struct rp_lop_cur_list *l)
{
	size_t i;

	for (i = 0; i < l->n; i++) {
		free(l->v[i].pkgbase);
		free(l->v[i].version);
		free(l->v[i].arch);
		free(l->v[i].phase);
	}
	free(l->v);
	memset(l, 0, sizeof *l);
}

static int
parse_state_file(const char *path, struct rp_lop_cur *out)
{
	FILE *fp;
	char buf[512];
	int64_t v = 0;

	memset(out, 0, sizeof *out);
	fp = fopen(path, "r");
	if (fp == NULL)
		return -1;
	while (fgets(buf, sizeof buf, fp) != NULL) {
		size_t len = strlen(buf);
		char *eq;

		while (len > 0 && (buf[len - 1] == '\n' || buf[len - 1] == '\r'))
			buf[--len] = '\0';
		eq = strchr(buf, '=');
		if (eq == NULL)
			continue;
		*eq++ = '\0';
		if (strcmp(buf, "pid") == 0) {
			if (parse_i64(eq, &v) == 0 && v > 0)
				out->pid = (pid_t)v;
		} else if (strcmp(buf, "pkgbase") == 0) {
			free(out->pkgbase);
			out->pkgbase = rp_xstrdup(eq);
		} else if (strcmp(buf, "version") == 0) {
			free(out->version);
			out->version = rp_xstrdup(eq);
		} else if (strcmp(buf, "arch") == 0) {
			free(out->arch);
			out->arch = rp_xstrdup(eq);
		} else if (strcmp(buf, "phase") == 0) {
			free(out->phase);
			out->phase = rp_xstrdup(eq);
		} else if (strcmp(buf, "start_epoch") == 0) {
			if (parse_i64(eq, &v) == 0)
				out->start_epoch = v;
		} else if (strcmp(buf, "phase_start_epoch") == 0) {
			if (parse_i64(eq, &v) == 0)
				out->phase_start_epoch = v;
		}
	}
	fclose(fp);
	if (out->pid <= 0 || out->pkgbase == NULL || out->pkgbase[0] == '\0') {
		free(out->pkgbase);
		free(out->version);
		free(out->arch);
		free(out->phase);
		memset(out, 0, sizeof *out);
		return -1;
	}
	if (out->version == NULL)
		out->version = rp_xstrdup("");
	if (out->arch == NULL)
		out->arch = rp_xstrdup("");
	if (out->phase == NULL)
		out->phase = rp_xstrdup("build");
	return 0;
}

int
rp_lop_scan_current(struct rp_lop_cur_list *l)
{
	const char *dir = lop_cur_dir();
	DIR *d;
	struct dirent *de;

	d = opendir(dir);
	if (d == NULL)
		return 0;
	while ((de = readdir(d)) != NULL) {
		char *p;
		struct rp_lop_cur c;

		if (!rp_ends(de->d_name, ".state"))
			continue;
		p = rp_xprintf("%s/%s", dir, de->d_name);
		if (parse_state_file(p, &c) == 0) {
			if (kill(c.pid, 0) == 0 || errno == EPERM) {
				if (l->n == l->cap) {
					l->cap = l->cap == 0 ? 8 : l->cap * 2;
					l->v = rp_xrealloc(l->v,
					    l->cap * sizeof *l->v);
				}
				l->v[l->n++] = c;
			} else {
				/* Dead process left a stale state file. */
				unlink(p);
				free(c.pkgbase);
				free(c.version);
				free(c.arch);
				free(c.phase);
			}
		}
		free(p);
	}
	closedir(d);
	return 0;
}

void
rp_lop_fmt_dur(double sec, char *buf, size_t sz)
{
	long long total, h, m, s;

	if (sec < 0.0)
		sec = 0.0;
	if (sec > 0.0 && sec < 1.0) {
		snprintf(buf, sz, "<1s");
		return;
	}
	total = (long long)(sec + 0.5);
	h = total / 3600;
	m = (total % 3600) / 60;
	s = total % 60;
	if (h > 0)
		snprintf(buf, sz, "%lldh %lldm %llds", h, m, s);
	else if (m > 0)
		snprintf(buf, sz, "%lldm %llds", m, s);
	else
		snprintf(buf, sz, "%llds", s);
}

void
rp_lop_fmt_time(int64_t epoch, char *buf, size_t sz)
{
	time_t t = (time_t)epoch;
	struct tm tm_val;

	if (localtime_r(&t, &tm_val) != NULL)
		strftime(buf, sz, "%Y-%m-%d %H:%M:%S", &tm_val);
	else
		snprintf(buf, sz, "%lld", (long long)epoch);
}
