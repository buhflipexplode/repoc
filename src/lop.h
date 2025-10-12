/* SPDX-License-Identifier: 0BSD */
/* Copyright 2026 buhflipexplode */
/*
 * Build compile-time log and live-progress helpers for repoc-build and repolop.
 */
#ifndef RP_LOP_H
#define RP_LOP_H

#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

#define RP_LOP_SYS_LOG "/var/log/repoc-build.log"
#define RP_LOP_CUR_DIR "/tmp/repoc-build-current"

struct rp_lop_rec {
	int64_t start_epoch;
	int64_t end_epoch;
	char *pkgbase;
	char *version;
	char *arch;
	char *status;
	double total_sec;
	double prepare_sec;
	double build_sec;
	double check_sec;
	double package_sec;
};

struct rp_lop_list {
	struct rp_lop_rec *v;
	size_t n;
	size_t cap;
};

struct rp_lop_cur {
	pid_t pid;
	char *pkgbase;
	char *version;
	char *arch;
	char *phase;
	int64_t start_epoch;
	int64_t phase_start_epoch;
};

struct rp_lop_cur_list {
	struct rp_lop_cur *v;
	size_t n;
	size_t cap;
};

double rp_lop_mono_now(void);
char *rp_lop_user_log_path(void);
int rp_lop_append(const struct rp_lop_rec *rec);

int rp_lop_state_write(pid_t pid, const char *pkgbase, const char *version,
    const char *arch, int64_t start_epoch, const char *phase,
    int64_t phase_start_epoch);
void rp_lop_state_remove(pid_t pid);

int rp_lop_parse_line(const char *line, struct rp_lop_rec *out);
void rp_lop_rec_free(struct rp_lop_rec *rec);

void rp_lop_list_init(struct rp_lop_list *l);
void rp_lop_list_free(struct rp_lop_list *l);
int rp_lop_load_file(const char *path, struct rp_lop_list *l);
int rp_lop_load_default(struct rp_lop_list *l);
void rp_lop_dedup_and_sort(struct rp_lop_list *l);

void rp_lop_cur_list_init(struct rp_lop_cur_list *l);
void rp_lop_cur_list_free(struct rp_lop_cur_list *l);
int rp_lop_scan_current(struct rp_lop_cur_list *l);

void rp_lop_fmt_dur(double sec, char *buf, size_t sz);
void rp_lop_fmt_time(int64_t epoch, char *buf, size_t sz);

#endif
