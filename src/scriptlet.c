/* SPDX-License-Identifier: 0BSD */
/* Copyright 2025 buhflipexplode */
#include "posix.h"

#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#include "cli.h"
#include "scriptlet.h"

/*
 * chroot(2) is a standard Unix syscall in libc, removed from POSIX.1-2001/2008
 * strict headers when _DEFAULT_SOURCE is not defined.
 */
int chroot(const char *path);

static void
log_lines(const char *logfile, const char *buf, size_t len)
{
	const char *p = buf, *end = buf + len;

	if (logfile == NULL)
		return;
	while (p < end) {
		const char *nl = memchr(p, '\n', (size_t)(end - p));
		size_t n = nl != NULL ? (size_t)(nl - p) : (size_t)(end - p);
		char *line = rp_xstrndup(p, n);

		rp_log_append(logfile, "scriptlet: %s", line);
		free(line);
		p = nl != NULL ? nl + 1 : end;
	}
}

int
rp_scriptlet_run(const char *root, const char *install_text, const char *func,
    const char *arg1, const char *arg2, const char *logfile,
    int *warned_nochroot, volatile sig_atomic_t *interrupted, struct rp_err *e)
{
	int is_slash = (strcmp(root, "/") == 0);
	char *tmpdir, *tmpl, *inner_path;
	int fd, pfd[2];
	pid_t pid;
	int st = 0, rc = 0;
	size_t slen;
	const char *p;

	if (install_text == NULL || install_text[0] == '\0')
		return 0;

	if (!is_slash && geteuid() != 0) {
		if (warned_nochroot != NULL && !*warned_nochroot) {
			rp_cli_warn("not running as root: skipping scriptlets "
			    "under alternate root %s", root);
			*warned_nochroot = 1;
		}
		return 0;
	}

	/* Create <root>/tmp if missing and write scriptlet with mode 0600. */
	tmpdir = is_slash ? rp_xstrdup("/tmp") : rp_xprintf("%s/tmp", root);
	if (rp_mkdir_p(tmpdir, 01777, e) != 0) {
		free(tmpdir);
		return RP_E_SYSTEM;
	}
	tmpl = rp_xprintf("%s/.repoc-inst-XXXXXX", tmpdir);
	fd = mkstemp(tmpl);
	if (fd < 0) {
		rc = rp_err_sys(e, RP_E_SYSTEM, tmpdir,
		    "cannot create temporary scriptlet file");
		free(tmpl);
		free(tmpdir);
		return rc;
	}
	(void)fchmod(fd, 0600);
	p = install_text;
	slen = strlen(install_text);
	while (slen > 0) {
		ssize_t w = write(fd, p, slen);

		if (w < 0) {
			if (errno == EINTR)
				continue;
			rc = rp_err_sys(e, RP_E_SYSTEM, tmpl,
			    "cannot write scriptlet file");
			break;
		}
		p += w;
		slen -= (size_t)w;
	}
	close(fd);
	if (rc != 0) {
		unlink(tmpl);
		free(tmpl);
		free(tmpdir);
		return rc;
	}

	inner_path = rp_xprintf("/tmp/%s", rp_basename(tmpl));
	free(tmpdir);

	if (pipe(pfd) != 0) {
		rc = rp_err_sys(e, RP_E_SYSTEM, func, "pipe failed");
		unlink(tmpl);
		free(tmpl);
		free(inner_path);
		return rc;
	}

	pid = fork();
	if (pid < 0) {
		rc = rp_err_sys(e, RP_E_SYSTEM, func, "fork failed");
		close(pfd[0]);
		close(pfd[1]);
		unlink(tmpl);
		free(tmpl);
		free(inner_path);
		return rc;
	}

	if (pid == 0) {
		int devnull, k;
		char *argv[10];
		char *envp[3];
		int ac = 0;

		close(pfd[0]);
		devnull = open("/dev/null", O_RDONLY);
		if (devnull >= 0) {
			dup2(devnull, 0);
			if (devnull > 2)
				close(devnull);
		}
		dup2(pfd[1], 1);
		dup2(pfd[1], 2);
		if (pfd[1] > 2)
			close(pfd[1]);
		for (k = 3; k < 256; k++)
			close(k);

		if (!is_slash) {
			if (chroot(root) != 0) {
				const char *m = "chroot failed\n";

				if (write(2, m, strlen(m)) < 0)
					_exit(126);
				_exit(126);
			}
		}
		if (chdir("/") != 0)
			_exit(126);

		argv[ac++] = "/bin/sh";
		argv[ac++] = "-c";
		argv[ac++] =
		    ". \"$1\"; _rp_chk=$(command -v \"$2\" 2>&1) || exit 0; "
		    "shift; \"$@\"";
		argv[ac++] = "sh";
		argv[ac++] = inner_path;
		argv[ac++] = (char *)func;
		if (arg1 != NULL)
			argv[ac++] = (char *)arg1;
		if (arg2 != NULL)
			argv[ac++] = (char *)arg2;
		argv[ac] = NULL;

		envp[0] = "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:"
		    "/usr/bin:/sbin:/bin";
		envp[1] = "LC_ALL=C.UTF-8";
		envp[2] = NULL;

		execve("/bin/sh", argv, envp);
		{
			char msg[256];
			int n = snprintf(msg, sizeof msg,
			    "call to execve /bin/sh failed (%s)\n",
			    strerror(errno));

			if (n > 0 && write(2, msg, (size_t)n) < 0)
				_exit(127);
		}
		_exit(127);
	}

	close(pfd[1]);
	{
		char buf[4096];
		ssize_t n;

		for (;;) {
			if (interrupted != NULL && *interrupted) {
				kill(pid, SIGTERM);
				break;
			}
			n = read(pfd[0], buf, sizeof buf);
			if (n > 0) {
				(void)fwrite(buf, 1, (size_t)n, stdout);
				fflush(stdout);
				log_lines(logfile, buf, (size_t)n);
			} else if (n == 0) {
				break;
			} else if (errno != EINTR) {
				break;
			}
		}
	}
	close(pfd[0]);

	while (waitpid(pid, &st, 0) < 0) {
		if (errno != EINTR) {
			st = 1 << 8;
			break;
		}
		if (interrupted != NULL && *interrupted)
			kill(pid, SIGKILL);
	}

	unlink(tmpl);
	free(tmpl);
	free(inner_path);

	if (WIFEXITED(st)) {
		int code = WEXITSTATUS(st);

		if (code == 0)
			return 0;
		return rp_err_set(e, RP_E_FAIL, func,
		    "scriptlet %s exited with status %d", func, code);
	}
	if (WIFSIGNALED(st))
		return rp_err_set(e, RP_E_FAIL, func,
		    "scriptlet %s killed by signal %d", func, WTERMSIG(st));
	return rp_err_set(e, RP_E_FAIL, func,
	    "scriptlet %s failed", func);
}
