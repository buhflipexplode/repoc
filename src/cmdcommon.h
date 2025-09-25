/* SPDX-License-Identifier: 0BSD */
/* Copyright 2025 buhflipexplode */
/* Helpers that both programs use: configuration, policy, sandbox guard. */
#ifndef RP_CMDCOMMON_H
#define RP_CMDCOMMON_H

#include "conf.h"
#include "policy.h"
#include "recipe.h"
#include "util.h"

#define RP_DEFAULT_CONF "/etc/repoc.conf"
#define RP_DEFAULT_POLICY_DIR "/usr/share/repoc"

/* path NULL: the default file, and a missing default is not an error. */
int rp_cmd_load_conf(const char *path, struct rp_conf *c, struct rp_err *e);
/*
 * Loads the policy file: override, else the configuration key, else the
 * default location.  *loaded is 0 when none was given and the default does
 * not exist.
 */
int rp_cmd_load_policy(const struct rp_conf *c, const char *override,
    struct rp_policy *p, int *loaded, struct rp_err *e);
/* Evaluating a recipe runs its code: only in the sandbox of the current tree. */
int rp_cmd_sandbox_ok(const struct rp_conf *c, struct rp_err *e);
/* Evaluates the recipe in dir and prints the lint messages. */
int rp_cmd_eval_recipe(const struct rp_conf *c, const char *dir,
    struct rp_recipe *r, struct rp_err *e);
/* "name-ver-arch" of the packages recorded under dbpath/local. */
int rp_cmd_installed(const char *dbpath, struct rp_sl *out, struct rp_err *e);
/* Repository name of a recipe directory: the name of its parent directory. */
char *rp_cmd_repo_of_dir(const char *dir);

#endif
