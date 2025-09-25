/* SPDX-License-Identifier: 0BSD */
/* Copyright 2025 buhflipexplode */
/*
 * Read-only access to a sync database (the real Arch databases among them):
 * the desc file of every entry becomes one rp_pmeta.  The database writer
 * and the file database belong to work item W7.
 */
#ifndef RP_DBREAD_H
#define RP_DBREAD_H

#include "meta.h"
#include "util.h"

struct rp_dbset {
	struct rp_pmeta *pk;
	size_t n;
};

void rp_dbset_init(struct rp_dbset *d);
void rp_dbset_free(struct rp_dbset *d);
/* Appends the entries of the database file; repo is stored in each entry. */
int rp_dbset_read(struct rp_dbset *d, const char *path, const char *repo,
    struct rp_err *e);
/* Appends a copy of one package. */
void rp_dbset_add(struct rp_dbset *d, const struct rp_pmeta *m);

#endif
