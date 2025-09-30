/* SPDX-License-Identifier: 0BSD */
/* Copyright 2025 buhflipexplode */
/*
 * Package install scriptlet execution (.INSTALL).
 * Runs pre_install, post_install, pre_upgrade, post_upgrade, pre_remove,
 * post_remove under the target root's /bin/sh with chroot and chdir("/").
 * docs/repoc-design.rst, "Scriptlets".
 */
#ifndef RP_SCRIPTLET_H
#define RP_SCRIPTLET_H

#include <signal.h>

#include "util.h"

/*
 * Executes func from install_text inside root (chroot when root != "/").
 * arg1 is required (new_ver or old_ver); arg2 is optional (old_ver on upgrade).
 * Output is relayed to stdout and appended to logfile (when non-NULL).
 * When running unprivileged with root != "/", skips with one warning.
 * Returns 0 on success or absent function, RP_E_FAIL if the scriptlet exited
 * non-zero or failed to exec, or RP_E_SYSTEM on setup errors.
 */
int rp_scriptlet_run(const char *root, const char *install_text,
    const char *func, const char *arg1, const char *arg2, const char *logfile,
    int *warned_nochroot, volatile sig_atomic_t *interrupted,
    struct rp_err *e);

#endif
