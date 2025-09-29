/* SPDX-License-Identifier: 0BSD */
/* Copyright 2025 buhflipexplode */
/*
 * ELF reader (32-bit and 64-bit little-endian, no libelf) and soname relation
 * conversion.  docs/repoc-design.rst, "Soname scan".
 */
#ifndef RP_ELF_H
#define RP_ELF_H

#include "util.h"

#define RP_ELF_MAXSIZE ((size_t)128u << 20)
#define RP_ELF_MAXPHDR 512u
#define RP_ELF_MAXDYN 4096u

/* Non-negative outcomes of rp_elf_parse / rp_elf_read_file. */
enum {
	RP_ELF_OK = 0,        /* ET_EXEC or ET_DYN parsed */
	RP_ELF_NOT_ELF = 1,   /* does not start with \x7fELF */
	RP_ELF_IGNORED = 2,   /* ELF, but not ET_EXEC or ET_DYN (e.g. ET_REL) */
	RP_ELF_TOOLARGE = 3   /* exceeds max_size; not scanned */
};

struct rp_elf {
	char *path;           /* optional entry path */
	int bits;             /* 32 or 64 */
	int type;             /* 2 (ET_EXEC) or 3 (ET_DYN) */
	int is_static;        /* 1 when there is no PT_DYNAMIC */
	char *interp;         /* PT_INTERP, or NULL */
	char *soname;         /* DT_SONAME, or NULL */
	char *rpath;          /* DT_RPATH, or NULL */
	char *runpath;        /* DT_RUNPATH, or NULL */
	struct rp_sl needed;  /* DT_NEEDED entries, in file order */
};

struct rp_elf_list {
	struct rp_elf *v;
	size_t n;
	size_t cap;
	struct rp_sl errors;    /* malformed ELF reports (by path) */
	struct rp_sl warnings;  /* ignored / oversized / static ELF notes */
};

void rp_elf_init(struct rp_elf *el);
void rp_elf_free(struct rp_elf *el);
void rp_elf_list_init(struct rp_elf_list *l);
void rp_elf_list_free(struct rp_elf_list *l);
struct rp_elf *rp_elf_list_add(struct rp_elf_list *l);

/*
 * Parses an ELF image from memory.  Works on stripped files (no section
 * headers needed).  Returns RP_ELF_OK, RP_ELF_NOT_ELF, RP_ELF_IGNORED, or
 * negative RP_E_VERIFY on a truncated or malformed ELF.
 */
int rp_elf_parse(const void *data, size_t len, const char *obj,
    struct rp_elf *out, struct rp_err *e);

/*
 * Reads and parses an ELF file from disk.  max_size == 0 uses RP_ELF_MAXSIZE.
 * Non-ELF files stop after checking the 4-byte magic.
 */
int rp_elf_read_file(const char *path, size_t max_size, struct rp_elf *out,
    struct rp_err *e);

/*
 * Turns a soname and bit width (32 or 64) into a relation string:
 *   "libz.so.1", 64          -> "libz.so=1-64"
 *   "libwlroots-0.20.so", 64 -> "libwlroots-0.20.so=libwlroots-0.20.so-64"
 * Returns malloc'ed string.
 */
char *rp_soname_to_rel(const char *soname, int bits);

/*
 * Returns 1 when path (no leading slash) lies under any directory listed in
 * lib_dirs (each entry may optionally have a "prefix:" before the path, as in
 * makepkg.conf's LIB_DIRS, e.g. "lib:usr/lib" or "usr/lib").
 */
int rp_elf_in_libdirs(const char *path, const struct rp_sl *lib_dirs);

#endif
