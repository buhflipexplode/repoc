/* SPDX-License-Identifier: 0BSD */
/* Copyright 2025 buhflipexplode */
#include "posix.h"

#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include "sandbox_podman.h"

static volatile sig_atomic_t rp_podman_sig;

static void
on_signal(int sig)
{
	rp_podman_sig = sig;
}

/* ---- validation ---- */

int
rp_sandbox_image_ok(const char *s)
{
	size_t i;

	if (s == NULL || s[0] == '\0' || s[0] == '-')
		return 0;
	for (i = 0; s[i] != '\0'; i++) {
		unsigned char c = (unsigned char)s[i];

		if (c <= 0x20 || c == 0x7f)
			return 0;
	}
	return 1;
}

int
rp_sandbox_cpus_ok(const char *s)
{
	size_t i;
	int dots = 0, digits = 0, nonzero = 0;

	if (s == NULL || s[0] == '\0')
		return 0;
	for (i = 0; s[i] != '\0'; i++) {
		char c = s[i];

		if (c >= '0' && c <= '9') {
			digits++;
			if (c != '0')
				nonzero = 1;
		} else if (c == '.') {
			dots++;
			if (dots > 1 || i == 0 || s[i + 1] == '\0')
				return 0;
		} else {
			return 0;
		}
	}
	return digits > 0 && nonzero;
}

int
rp_sandbox_memory_ok(const char *s)
{
	size_t n, numlen;
	char last;
	char *num;
	uint64_t u;
	int ok;

	if (s == NULL || s[0] == '\0')
		return 0;
	n = strlen(s);
	last = s[n - 1];
	if (last == 'b' || last == 'B' || last == 'k' || last == 'K' ||
	    last == 'm' || last == 'M' || last == 'g' || last == 'G')
		numlen = n - 1;
	else
		numlen = n;
	if (numlen == 0)
		return 0;
	num = rp_xstrndup(s, numlen);
	ok = rp_parse_u64(num, &u) == 0 && u > 0;
	free(num);
	return ok;
}

int
rp_sandbox_posint_ok(const char *s, uint64_t *out)
{
	uint64_t u;

	if (s == NULL || rp_parse_u64(s, &u) != 0 || u == 0)
		return 0;
	if (out != NULL)
		*out = u;
	return 1;
}

static int
host_path_ok(const char *p)
{
	if (p == NULL || p[0] != '/')
		return 0;
	if (strchr(p, ':') != NULL || strchr(p, '\n') != NULL ||
	    strchr(p, '\r') != NULL)
		return 0;
	return 1;
}

int
rp_podman_selinux_enforcing(void)
{
	int fd = open("/sys/fs/selinux/enforce", O_RDONLY | O_CLOEXEC);
	char c = 0;
	ssize_t n;

	if (fd < 0)
		return 0;
	n = read(fd, &c, 1);
	close(fd);
	return n == 1 && c == '1';
}

void
rp_podman_cfg_from_conf(struct rp_podman_cfg *cfg, const struct rp_conf *c)
{
	memset(cfg, 0, sizeof *cfg);
	cfg->selinux = -1;
	if (c == NULL)
		return;
	cfg->image = c->image;
	cfg->cpus = c->cpus;
	cfg->memory = c->memory;
	cfg->pids = c->pids;
	cfg->timeout = c->timeout;
}

void
rp_sandbox_env_from_conf(struct rp_sandbox_env *env, const struct rp_conf *c,
    int has_sde, int64_t sde)
{
	memset(env, 0, sizeof *env);
	env->has_sde = has_sde;
	env->sde = sde;
	if (c == NULL)
		return;
	env->carch = rp_conf_build(c, "CARCH");
	env->cflags = rp_conf_build(c, "CFLAGS");
	env->cxxflags = rp_conf_build(c, "CXXFLAGS");
	env->ldflags = rp_conf_build(c, "LDFLAGS");
	env->makeflags = rp_conf_build(c, "MAKEFLAGS");
}

/* ---- argv construction ---- */

static void
add_mount(struct rp_sl *out, const char *host, const char *ctr, const char *rw,
    int selinux)
{
	rp_sl_add(out, "-v");
	rp_sl_addown(out, rp_xprintf("%s:%s:%s%s", host, ctr, rw,
	    selinux ? ",Z" : ""));
}

int
rp_podman_build_argv(const struct rp_podman_cfg *cfg,
    const struct rp_sandbox_mounts *mounts, const struct rp_sandbox_env *env,
    const struct rp_sl *cmd, struct rp_sl *out, struct rp_err *e)
{
	const char *podman, *tmpfs;
	const char *srcdir, *pkgdir, *startdir;
	int selinux;
	size_t i;

	if (cfg == NULL || mounts == NULL || cmd == NULL || cmd->n == 0)
		return rp_err_set(e, RP_E_BUILD, "podman",
		    "incomplete sandbox configuration");
	if (!rp_sandbox_image_ok(cfg->image))
		return rp_err_set(e, RP_E_BUILD, "BuildImage",
		    cfg->image == NULL ? "BuildImage is not set" :
		    "BuildImage \"%s\" is not valid", cfg->image);
	if (cfg->cpus != NULL && !rp_sandbox_cpus_ok(cfg->cpus))
		return rp_err_set(e, RP_E_CONFIG, "BuildCpus",
		    "bad BuildCpus value \"%s\"", cfg->cpus);
	if (cfg->memory != NULL && !rp_sandbox_memory_ok(cfg->memory))
		return rp_err_set(e, RP_E_CONFIG, "BuildMemory",
		    "bad BuildMemory value \"%s\"", cfg->memory);
	if (cfg->pids != NULL && !rp_sandbox_posint_ok(cfg->pids, NULL))
		return rp_err_set(e, RP_E_CONFIG, "BuildPids",
		    "bad BuildPids value \"%s\"", cfg->pids);
	if (cfg->timeout != NULL && !rp_sandbox_posint_ok(cfg->timeout, NULL))
		return rp_err_set(e, RP_E_CONFIG, "BuildTimeout",
		    "bad BuildTimeout value \"%s\"", cfg->timeout);
	tmpfs = cfg->tmpfs_size != NULL ? cfg->tmpfs_size :
	    cfg->memory != NULL ? cfg->memory : "512m";
	if (!rp_sandbox_memory_ok(tmpfs))
		return rp_err_set(e, RP_E_CONFIG, "tmpfs",
		    "bad tmpfs size \"%s\"", tmpfs);
	if (!host_path_ok(mounts->cidfile))
		return rp_err_set(e, RP_E_BUILD, "cidfile",
		    "cidfile must be an absolute path without ':'");
	if (!host_path_ok(mounts->recipe))
		return rp_err_set(e, RP_E_BUILD, "recipe",
		    "recipe mount must be an absolute path without ':'");
	if (!host_path_ok(mounts->out))
		return rp_err_set(e, RP_E_BUILD, "out",
		    "output mount must be an absolute path without ':'");
	if (mounts->sources != NULL && !host_path_ok(mounts->sources))
		return rp_err_set(e, RP_E_BUILD, "sources",
		    "sources mount must be an absolute path without ':'");
	if (mounts->src != NULL && !host_path_ok(mounts->src))
		return rp_err_set(e, RP_E_BUILD, "src",
		    "src mount must be an absolute path without ':'");
	if (mounts->pkgcache != NULL && !host_path_ok(mounts->pkgcache))
		return rp_err_set(e, RP_E_BUILD, "pkgcache",
		    "pkgcache mount must be an absolute path without ':'");
	if (strchr(cmd->v[0], '=') != NULL)
		return rp_err_set(e, RP_E_BUILD, cmd->v[0],
		    "sandbox command name must not contain '='");

	podman = cfg->podman != NULL && cfg->podman[0] != '\0' ?
	    cfg->podman : "podman";
	selinux = cfg->selinux >= 0 ? (cfg->selinux != 0) :
	    rp_podman_selinux_enforcing();

	rp_sl_add(out, podman);
	rp_sl_add(out, "run");
	rp_sl_add(out, "--rm");
	rp_sl_add(out, "--cidfile");
	rp_sl_add(out, mounts->cidfile);
	rp_sl_add(out, "--pull=never");
	rp_sl_add(out, "--network=none");
	if (cfg->cpus != NULL)
		rp_sl_addown(out, rp_xprintf("--cpus=%s", cfg->cpus));
	if (cfg->memory != NULL) {
		rp_sl_addown(out, rp_xprintf("--memory=%s", cfg->memory));
		rp_sl_addown(out, rp_xprintf("--memory-swap=%s", cfg->memory));
	}
	if (cfg->pids != NULL)
		rp_sl_addown(out, rp_xprintf("--pids-limit=%s", cfg->pids));
	if (cfg->timeout != NULL)
		rp_sl_addown(out, rp_xprintf("--timeout=%s", cfg->timeout));
	rp_sl_add(out, "--security-opt=no-new-privileges");
	rp_sl_add(out, "--hostname=build");
	rp_sl_add(out, "--tz=UTC");
	rp_sl_add(out, "--umask=022");
	rp_sl_add(out, "--no-hosts");
	rp_sl_add(out, "--workdir=/build");
	rp_sl_add(out, "--tmpfs");
	rp_sl_addown(out, rp_xprintf("/tmp:rw,nosuid,nodev,size=%s", tmpfs));

	add_mount(out, mounts->recipe, "/build/recipe", "ro", selinux);
	if (mounts->sources != NULL)
		add_mount(out, mounts->sources, "/build/sources", "ro", selinux);
	if (mounts->src != NULL)
		add_mount(out, mounts->src, "/build/src", "rw", selinux);
	add_mount(out, mounts->out, "/build/out", "rw", selinux);
	if (mounts->pkgcache != NULL)
		add_mount(out, mounts->pkgcache, "/build/pkgcache", "ro", selinux);

	rp_sl_add(out, cfg->image);
	rp_sl_add(out, "/bin/sh");
	rp_sl_add(out, "-c");
	rp_sl_add(out,
	    "mkdir -p /build/home /build/pkg && exec env -i \"PATH=$PATH\" \"$@\"");
	rp_sl_add(out, "repoc-sandbox");

	/* Build environment (docs/repoc-design.rst, "Build environment"). */
	srcdir = env != NULL && env->srcdir != NULL ? env->srcdir : "/build/src";
	pkgdir = env != NULL && env->pkgdir != NULL ? env->pkgdir : "/build/pkg";
	startdir = env != NULL && env->startdir != NULL ?
	    env->startdir : "/build/recipe";

	rp_sl_add(out, "HOME=/build/home");
	rp_sl_add(out, "LC_ALL=C.UTF-8");
	rp_sl_add(out, "TZ=UTC");
	rp_sl_add(out, "TERM=dumb");
	if (env != NULL && env->has_sde)
		rp_sl_addown(out, rp_xprintf("SOURCE_DATE_EPOCH=%lld",
		    (long long)env->sde));
	rp_sl_addown(out, rp_xprintf("srcdir=%s", srcdir));
	rp_sl_addown(out, rp_xprintf("pkgdir=%s", pkgdir));
	rp_sl_addown(out, rp_xprintf("startdir=%s", startdir));
	if (env != NULL && env->carch != NULL)
		rp_sl_addown(out, rp_xprintf("CARCH=%s", env->carch));
	if (env != NULL && env->cflags != NULL)
		rp_sl_addown(out, rp_xprintf("CFLAGS=%s", env->cflags));
	if (env != NULL && env->cxxflags != NULL)
		rp_sl_addown(out, rp_xprintf("CXXFLAGS=%s", env->cxxflags));
	if (env != NULL && env->ldflags != NULL)
		rp_sl_addown(out, rp_xprintf("LDFLAGS=%s", env->ldflags));
	if (env != NULL && env->makeflags != NULL)
		rp_sl_addown(out, rp_xprintf("MAKEFLAGS=%s", env->makeflags));

	for (i = 0; i < cmd->n; i++)
		rp_sl_add(out, cmd->v[i]);
	return 0;
}

/* ---- image inspect & cleanup ---- */

static char **
sl_to_argv(const struct rp_sl *l)
{
	char **a = rp_xmalloc((l->n + 1) * sizeof *a);
	size_t i;

	for (i = 0; i < l->n; i++)
		a[i] = l->v[i];
	a[l->n] = NULL;
	return a;
}

static int
write_all_fd(int fd, const char *buf, size_t n)
{
	while (n > 0) {
		ssize_t w = write(fd, buf, n);

		if (w < 0) {
			if (errno == EINTR)
				continue;
			return -1;
		}
		buf += w;
		n -= (size_t)w;
	}
	return 0;
}

static void
first_line(const struct rp_buf *b, char *dst, size_t n)
{
	const char *p, *nl;
	size_t l;

	dst[0] = '\0';
	if (b == NULL || b->p == NULL || b->len == 0)
		return;
	p = b->p;
	while (*p == ' ' || *p == '\t' || *p == '\n' || *p == '\r')
		p++;
	nl = strchr(p, '\n');
	l = nl != NULL ? (size_t)(nl - p) : strlen(p);
	while (l > 0 && (p[l - 1] == '\r' || p[l - 1] == ' ' || p[l - 1] == '\t'))
		l--;
	if (l >= n)
		l = n - 1;
	memcpy(dst, p, l);
	dst[l] = '\0';
}

int
rp_podman_image_digest(const struct rp_podman_cfg *cfg, char *out,
    size_t outsz, struct rp_err *e)
{
	const char *podman;
	int p1[2], p2[2], status;
	pid_t pid;
	struct rp_buf b1, b2;
	int open1 = 1, open2 = 1;
	char *argv[6];

	if (out != NULL && outsz > 0)
		out[0] = '\0';
	if (cfg == NULL || !rp_sandbox_image_ok(cfg->image))
		return rp_err_set(e, RP_E_BUILD, "BuildImage",
		    cfg == NULL || cfg->image == NULL ?
		    "BuildImage is not set" : "BuildImage \"%s\" is not valid",
		    cfg != NULL ? cfg->image : "");
	podman = cfg->podman != NULL && cfg->podman[0] != '\0' ?
	    cfg->podman : "podman";
	if (pipe(p1) != 0)
		return rp_err_sys(e, RP_E_SYSTEM, "podman",
		    "cannot create a pipe");
	if (pipe(p2) != 0) {
		close(p1[0]);
		close(p1[1]);
		return rp_err_sys(e, RP_E_SYSTEM, "podman",
		    "cannot create a pipe");
	}
	argv[0] = (char *)podman;
	argv[1] = (char *)"image";
	argv[2] = (char *)"inspect";
	argv[3] = (char *)"--format";
	argv[4] = (char *)"{{.Digest}}";
	argv[5] = NULL;
	{
		char *full[7];

		full[0] = argv[0];
		full[1] = argv[1];
		full[2] = argv[2];
		full[3] = argv[3];
		full[4] = argv[4];
		full[5] = (char *)cfg->image;
		full[6] = NULL;
		pid = fork();
		if (pid < 0) {
			close(p1[0]);
			close(p1[1]);
			close(p2[0]);
			close(p2[1]);
			return rp_err_sys(e, RP_E_SYSTEM, podman, "cannot fork");
		}
		if (pid == 0) {
			int nul = open("/dev/null", O_RDONLY);

			close(p1[0]);
			close(p2[0]);
			if (nul >= 0) {
				dup2(nul, 0);
				if (nul > 2)
					close(nul);
			}
			dup2(p1[1], 1);
			dup2(p2[1], 2);
			if (p1[1] > 2)
				close(p1[1]);
			if (p2[1] > 2)
				close(p2[1]);
			execvp(podman, full);
			_exit(127);
		}
	}
	close(p1[1]);
	close(p2[1]);
	rp_buf_init(&b1);
	rp_buf_init(&b2);
	while (open1 || open2) {
		struct pollfd pf[2];
		int n = 0, k;
		char buf[4096];

		if (open1) {
			pf[n].fd = p1[0];
			pf[n].events = POLLIN;
			n++;
		}
		if (open2) {
			pf[n].fd = p2[0];
			pf[n].events = POLLIN;
			n++;
		}
		k = poll(pf, (nfds_t)n, -1);
		if (k < 0) {
			if (errno == EINTR)
				continue;
			break;
		}
		for (k = 0; k < n; k++) {
			ssize_t r;

			if (!(pf[k].revents & (POLLIN | POLLHUP | POLLERR)))
				continue;
			r = read(pf[k].fd, buf, sizeof buf);
			if (r <= 0) {
				if (pf[k].fd == p1[0])
					open1 = 0;
				else
					open2 = 0;
				continue;
			}
			if (pf[k].fd == p1[0]) {
				if (b1.len < 4096)
					rp_buf_addn(&b1, buf, (size_t)r);
			} else if (b2.len < 4096) {
				rp_buf_addn(&b2, buf, (size_t)r);
			}
		}
	}
	close(p1[0]);
	close(p2[0]);
	while (waitpid(pid, &status, 0) < 0 && errno == EINTR)
		;
	if (WIFEXITED(status) && WEXITSTATUS(status) == 0) {
		if (out != NULL && outsz > 0) {
			char line[256];

			first_line(&b1, line, sizeof line);
			snprintf(out, outsz, "%s", line);
		}
		rp_buf_free(&b1);
		rp_buf_free(&b2);
		return 0;
	}
	if (WIFEXITED(status) && WEXITSTATUS(status) == 127 && b2.len == 0) {
		rp_buf_free(&b1);
		rp_buf_free(&b2);
		return rp_err_set(e, RP_E_BUILD, podman,
		    "cannot run %s", podman);
	}
	rp_buf_free(&b1);
	rp_buf_free(&b2);
	return rp_err_set(e, RP_E_BUILD, cfg->image,
	    "build image \"%s\" is not available (repoc does not pull images)",
	    cfg->image);
}

static int
cid_ok(const char *s)
{
	size_t i, n;

	if (s == NULL || s[0] == '\0' || s[0] == '-')
		return 0;
	n = strlen(s);
	if (n > 128)
		return 0;
	for (i = 0; i < n; i++) {
		unsigned char c = (unsigned char)s[i];

		if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') ||
		    (c >= 'A' && c <= 'Z') || c == '_' || c == '-'))
			return 0;
	}
	return 1;
}

void
rp_podman_cleanup(const char *podman_bin, const char *cidfile)
{
	char *data = NULL, *cid;
	size_t len = 0;
	const char *podman = podman_bin != NULL && podman_bin[0] != '\0' ?
	    podman_bin : "podman";

	if (cidfile == NULL)
		return;
	if (rp_read_file(cidfile, 512, &data, &len, NULL) == 0) {
		cid = rp_trim(data);
		if (cid_ok(cid)) {
			pid_t pid = fork();

			if (pid == 0) {
				int nul = open("/dev/null", O_RDWR);
				char *argv[5];

				if (nul >= 0) {
					dup2(nul, 0);
					dup2(nul, 1);
					dup2(nul, 2);
					if (nul > 2)
						close(nul);
				}
				argv[0] = (char *)podman;
				argv[1] = (char *)"rm";
				argv[2] = (char *)"-f";
				argv[3] = cid;
				argv[4] = NULL;
				execvp(podman, argv);
				_exit(127);
			}
			if (pid > 0) {
				int st;

				while (waitpid(pid, &st, 0) < 0 &&
				    errno == EINTR)
					;
			}
		}
		free(data);
	}
	unlink(cidfile);
}

/* ---- running the container ---- */

static void
terminate_child(pid_t pid, int *status, int *reaped)
{
	int i;
	struct timespec ts;

	kill(pid, SIGTERM);
	ts.tv_sec = 0;
	ts.tv_nsec = 100000000L; /* 100 ms */
	for (i = 0; i < 30; i++) {
		pid_t r = waitpid(pid, status, WNOHANG);

		if (r == pid) {
			*reaped = 1;
			return;
		}
		nanosleep(&ts, NULL);
	}
	kill(pid, SIGKILL);
	while (waitpid(pid, status, 0) < 0 && errno == EINTR)
		;
	*reaped = 1;
}

int
rp_podman_run(const struct rp_podman_cfg *cfg,
    const struct rp_sandbox_mounts *mounts, const struct rp_sandbox_env *env,
    const struct rp_sl *cmd, unsigned flags, struct rp_buf *err_capture,
    int *exit_status, struct rp_err *e)
{
	struct rp_sl args;
	char **argv;
	int p1[2], p2[2], status = 0, reaped = 0, rc = 0;
	int open1 = 1, open2 = 1;
	int sig_caught = 0;
	pid_t pid;
	struct sigaction sa, old_int, old_term;
	struct timespec t0, t1;
	struct rp_buf errbuf;
	uint64_t timeout_sec = 0;
	const char *podman;

	if (exit_status != NULL)
		*exit_status = -1;
	rp_sl_init(&args);
	rc = rp_podman_build_argv(cfg, mounts, env, cmd, &args, e);
	if (rc != 0) {
		rp_sl_free(&args);
		return rc;
	}
	if (cfg->timeout != NULL)
		rp_sandbox_posint_ok(cfg->timeout, &timeout_sec);
	podman = args.v[0];

	/* Podman refuses to run if --cidfile already exists. */
	unlink(mounts->cidfile);

	if (pipe(p1) != 0) {
		rp_sl_free(&args);
		return rp_err_sys(e, RP_E_SYSTEM, "podman",
		    "cannot create a pipe");
	}
	if (pipe(p2) != 0) {
		close(p1[0]);
		close(p1[1]);
		rp_sl_free(&args);
		return rp_err_sys(e, RP_E_SYSTEM, "podman",
		    "cannot create a pipe");
	}

	argv = sl_to_argv(&args);
	rp_podman_sig = 0;
	memset(&sa, 0, sizeof sa);
	sa.sa_handler = on_signal;
	sigemptyset(&sa.sa_mask);
	sa.sa_flags = 0;
	sigaction(SIGINT, &sa, &old_int);
	sigaction(SIGTERM, &sa, &old_term);

	clock_gettime(CLOCK_MONOTONIC, &t0);
	pid = fork();
	if (pid < 0) {
		rc = rp_err_sys(e, RP_E_SYSTEM, podman, "cannot fork");
		close(p1[0]);
		close(p1[1]);
		close(p2[0]);
		close(p2[1]);
		sigaction(SIGINT, &old_int, NULL);
		sigaction(SIGTERM, &old_term, NULL);
		free(argv);
		rp_sl_free(&args);
		return rc;
	}
	if (pid == 0) {
		int nul = open("/dev/null", O_RDONLY);
		struct sigaction d;

		memset(&d, 0, sizeof d);
		d.sa_handler = SIG_DFL;
		sigemptyset(&d.sa_mask);
		sigaction(SIGINT, &d, NULL);
		sigaction(SIGTERM, &d, NULL);
		close(p1[0]);
		close(p2[0]);
		if (nul >= 0) {
			dup2(nul, 0);
			if (nul > 2)
				close(nul);
		}
		dup2(p1[1], 1);
		dup2(p2[1], 2);
		if (p1[1] > 2)
			close(p1[1]);
		if (p2[1] > 2)
			close(p2[1]);
		execvp(podman, argv);
		_exit(127);
	}
	close(p1[1]);
	close(p2[1]);
	free(argv);

	rp_buf_init(&errbuf);
	while (open1 || open2) {
		struct pollfd pf[2];
		int n = 0, k;
		char buf[8192];

		if (rp_podman_sig != 0) {
			sig_caught = (int)rp_podman_sig;
			terminate_child(pid, &status, &reaped);
			break;
		}
		if (open1) {
			pf[n].fd = p1[0];
			pf[n].events = POLLIN;
			n++;
		}
		if (open2) {
			pf[n].fd = p2[0];
			pf[n].events = POLLIN;
			n++;
		}
		k = poll(pf, (nfds_t)n, 200);
		if (k < 0) {
			if (errno == EINTR)
				continue;
			break;
		}
		if (k == 0)
			continue;
		for (k = 0; k < n; k++) {
			ssize_t r;

			if (!(pf[k].revents & (POLLIN | POLLHUP | POLLERR)))
				continue;
			r = read(pf[k].fd, buf, sizeof buf);
			if (r <= 0) {
				if (pf[k].fd == p1[0])
					open1 = 0;
				else
					open2 = 0;
				continue;
			}
			if (pf[k].fd == p1[0]) {
				if ((flags & RP_PODMAN_RELAY) &&
				    !(flags & RP_PODMAN_QUIET))
					write_all_fd(1, buf, (size_t)r);
			} else {
				if (flags & RP_PODMAN_RELAY)
					write_all_fd(2, buf, (size_t)r);
				if (errbuf.len < 8192)
					rp_buf_addn(&errbuf, buf, (size_t)r);
			}
		}
	}
	close(p1[0]);
	close(p2[0]);
	if (!reaped) {
		while (waitpid(pid, &status, 0) < 0) {
			if (errno != EINTR)
				break;
			if (rp_podman_sig != 0) {
				sig_caught = (int)rp_podman_sig;
				terminate_child(pid, &status, &reaped);
				break;
			}
		}
	}
	clock_gettime(CLOCK_MONOTONIC, &t1);
	rp_podman_cleanup(podman, mounts->cidfile);
	sigaction(SIGINT, &old_int, NULL);
	sigaction(SIGTERM, &old_term, NULL);

	if (err_capture != NULL && errbuf.len > 0)
		rp_buf_addn(err_capture, errbuf.p, errbuf.len);

	if (sig_caught != 0) {
		rc = rp_err_set(e, -(128 + sig_caught), "podman",
		    "interrupted by signal %d", sig_caught);
	} else if (WIFEXITED(status)) {
		int code = WEXITSTATUS(status);
		long elapsed = (long)(t1.tv_sec - t0.tv_sec);
		char line[256];

		if (exit_status != NULL)
			*exit_status = code;
		first_line(&errbuf, line, sizeof line);
		if (code == 0) {
			rc = 0;
		} else if (code == 127 && errbuf.len == 0) {
			rc = rp_err_set(e, RP_E_BUILD, podman,
			    "cannot run %s", podman);
		} else if (timeout_sec > 0 && (code == 124 ||
		    ((code == 255 || code == 137 || code == 143) &&
		    elapsed >= (long)timeout_sec))) {
			rc = rp_err_set(e, RP_E_BUILD, cfg->image,
			    "the build sandbox timed out after %s seconds",
			    cfg->timeout);
		} else if (code == 137) {
			rc = rp_err_set(e, RP_E_BUILD, cfg->image,
			    "the build container was killed (status 137), "
			    "probably by the memory limit");
		} else if (code == 125 && errbuf.p != NULL &&
		    (strstr(errbuf.p, "image") != NULL ||
		    strstr(errbuf.p, "pull") != NULL ||
		    strstr(errbuf.p, "not known") != NULL)) {
			rc = rp_err_set(e, RP_E_BUILD, cfg->image,
			    "build image \"%s\" is not available (repoc does "
			    "not pull images)", cfg->image);
		} else if (code == -RP_E_VERIFY || code == -RP_E_POLICY ||
		    code == -RP_E_BUILD || code == -RP_E_SYSTEM) {
			rc = rp_err_set(e, -code, "sandbox", "%s",
			    line[0] != '\0' ? line :
			    "the sandbox worker failed");
		} else if (line[0] != '\0') {
			rc = rp_err_set(e, RP_E_BUILD, "sandbox",
			    "the build sandbox failed (status %d): %s",
			    code, line);
		} else {
			rc = rp_err_set(e, RP_E_BUILD, "sandbox",
			    "the build sandbox failed (status %d)", code);
		}
	} else if (WIFSIGNALED(status)) {
		int sig = WTERMSIG(status);
		long elapsed = (long)(t1.tv_sec - t0.tv_sec);

		if (timeout_sec > 0 && elapsed >= (long)timeout_sec)
			rc = rp_err_set(e, RP_E_BUILD, cfg->image,
			    "the build sandbox timed out after %s seconds",
			    cfg->timeout);
		else
			rc = rp_err_set(e, RP_E_BUILD, podman,
			    "podman died of signal %d", sig);
	} else {
		rc = rp_err_set(e, RP_E_BUILD, podman,
		    "podman ended abnormally");
	}
	rp_buf_free(&errbuf);
	rp_sl_free(&args);
	return rc;
}
