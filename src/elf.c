/* SPDX-License-Identifier: 0BSD */
/* Copyright 2025 buhflipexplode */
#include "posix.h"

#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "elf.h"

/* Standard ELF numeric constants (no system <elf.h> assumption needed). */
enum {
	ELF_CLASS32 = 1,
	ELF_CLASS64 = 2,
	ELF_DATA2LSB = 1,
	ELF_EV_CURRENT = 1,
	ELF_ET_EXEC = 2,
	ELF_ET_DYN = 3,
	ELF_PT_LOAD = 1,
	ELF_PT_DYNAMIC = 2,
	ELF_PT_INTERP = 3,
	ELF_DT_NULL = 0,
	ELF_DT_NEEDED = 1,
	ELF_DT_STRTAB = 5,
	ELF_DT_STRSZ = 10,
	ELF_DT_SONAME = 14,
	ELF_DT_RPATH = 15,
	ELF_DT_RUNPATH = 29
};

static uint16_t
u16le(const unsigned char *p)
{
	return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
}

static uint32_t
u32le(const unsigned char *p)
{
	return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
	    ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static uint64_t
u64le(const unsigned char *p)
{
	return (uint64_t)u32le(p) | ((uint64_t)u32le(p + 4) << 32);
}

void
rp_elf_init(struct rp_elf *el)
{
	memset(el, 0, sizeof *el);
	rp_sl_init(&el->needed);
}

void
rp_elf_free(struct rp_elf *el)
{
	free(el->path);
	free(el->interp);
	free(el->soname);
	free(el->rpath);
	free(el->runpath);
	rp_sl_free(&el->needed);
	rp_elf_init(el);
}

void
rp_elf_list_init(struct rp_elf_list *l)
{
	l->v = NULL;
	l->n = l->cap = 0;
	rp_sl_init(&l->errors);
	rp_sl_init(&l->warnings);
}

void
rp_elf_list_free(struct rp_elf_list *l)
{
	size_t i;

	for (i = 0; i < l->n; i++)
		rp_elf_free(&l->v[i]);
	free(l->v);
	rp_sl_free(&l->errors);
	rp_sl_free(&l->warnings);
	rp_elf_list_init(l);
}

struct rp_elf *
rp_elf_list_add(struct rp_elf_list *l)
{
	struct rp_elf *el;

	if (l->n == l->cap) {
		l->cap = l->cap != 0 ? l->cap * 2 : 16;
		l->v = rp_xrealloc(l->v, l->cap * sizeof *l->v);
	}
	el = &l->v[l->n++];
	rp_elf_init(el);
	return el;
}

struct load_seg {
	uint64_t offset;
	uint64_t vaddr;
	uint64_t filesz;
};

static int
read_dynstr(const unsigned char *buf, size_t len, uint64_t strtab_off,
    uint64_t strsz, uint64_t off, const char *obj, char **out,
    struct rp_err *e)
{
	const unsigned char *p;
	const void *nul;
	size_t maxn;

	if (off >= strsz)
		return rp_err_set(e, RP_E_VERIFY, obj,
		    "ELF dynamic string offset exceeds DT_STRSZ");
	if (strtab_off > len || strsz > len - strtab_off)
		return rp_err_set(e, RP_E_VERIFY, obj,
		    "ELF dynamic string table lies outside the file");
	p = buf + (size_t)(strtab_off + off);
	maxn = (size_t)(strsz - off);
	nul = memchr(p, '\0', maxn);
	if (nul == NULL)
		return rp_err_set(e, RP_E_VERIFY, obj,
		    "ELF dynamic string is not NUL-terminated inside DT_STRTAB");
	*out = rp_xstrndup((const char *)p,
	    (size_t)((const unsigned char *)nul - p));
	return 0;
}

int
rp_elf_parse(const void *data, size_t len, const char *obj,
    struct rp_elf *out, struct rp_err *e)
{
	const unsigned char *buf = data;
	int cls, is64;
	uint16_t etype, phentsize, phnum;
	uint64_t phoff;
	size_t hdr_min, ph_min, dyn_entsz;
	struct load_seg loads[RP_ELF_MAXPHDR];
	size_t nloads = 0, i;
	int has_dyn = 0;
	uint64_t dyn_off = 0, dyn_sz = 0;
	int has_strtab = 0, has_strsz = 0;
	uint64_t strtab_va = 0, strsz = 0, strtab_off = 0;
	int strtab_mapped = 0;
	size_t ndyn, d;
	int need_str = 0;

	rp_elf_init(out);
	if (len < 4 || buf[0] != 0x7f || buf[1] != 'E' || buf[2] != 'L' ||
	    buf[3] != 'F')
		return RP_ELF_NOT_ELF;
	if (len < 16)
		return rp_err_set(e, RP_E_VERIFY, obj,
		    "ELF file is truncated inside e_ident");
	cls = buf[4];
	if (cls != ELF_CLASS32 && cls != ELF_CLASS64)
		return rp_err_set(e, RP_E_VERIFY, obj,
		    "unsupported ELF class %d", cls);
	if (buf[5] != ELF_DATA2LSB)
		return rp_err_set(e, RP_E_VERIFY, obj,
		    "unsupported ELF data encoding %d (little-endian only)",
		    buf[5]);
	if (buf[6] != ELF_EV_CURRENT)
		return rp_err_set(e, RP_E_VERIFY, obj,
		    "unsupported ELF version %d", buf[6]);

	is64 = cls == ELF_CLASS64;
	hdr_min = is64 ? 64u : 52u;
	ph_min = is64 ? 56u : 32u;
	dyn_entsz = is64 ? 16u : 8u;
	if (len < hdr_min)
		return rp_err_set(e, RP_E_VERIFY, obj,
		    "ELF file is shorter than its %d-bit header",
		    is64 ? 64 : 32);

	etype = u16le(buf + 16);
	if (etype != ELF_ET_EXEC && etype != ELF_ET_DYN)
		return RP_ELF_IGNORED;

	out->bits = is64 ? 64 : 32;
	out->type = (int)etype;

	if (is64) {
		phoff = u64le(buf + 32);
		phentsize = u16le(buf + 54);
		phnum = u16le(buf + 56);
	} else {
		phoff = u32le(buf + 28);
		phentsize = u16le(buf + 42);
		phnum = u16le(buf + 44);
	}

	if (phnum == 0) {
		out->is_static = 1;
		return RP_ELF_OK;
	}
	if (phnum > RP_ELF_MAXPHDR) {
		rp_elf_free(out);
		return rp_err_set(e, RP_E_VERIFY, obj,
		    "ELF program header count %u exceeds %u",
		    (unsigned)phnum, RP_ELF_MAXPHDR);
	}
	if (phentsize < ph_min) {
		rp_elf_free(out);
		return rp_err_set(e, RP_E_VERIFY, obj,
		    "ELF program header entry size %u is too small",
		    (unsigned)phentsize);
	}
	if (phoff > len || (uint64_t)phnum * (uint64_t)phentsize > len - phoff) {
		rp_elf_free(out);
		return rp_err_set(e, RP_E_VERIFY, obj,
		    "ELF program header table lies outside the file");
	}

	for (i = 0; i < phnum; i++) {
		const unsigned char *ph = buf + (size_t)phoff +
		    i * (size_t)phentsize;
		uint32_t ptype = u32le(ph);
		uint64_t poff, pvaddr, pfilesz;

		if (is64) {
			poff = u64le(ph + 8);
			pvaddr = u64le(ph + 16);
			pfilesz = u64le(ph + 32);
		} else {
			poff = u32le(ph + 4);
			pvaddr = u32le(ph + 8);
			pfilesz = u32le(ph + 16);
		}

		if (ptype == ELF_PT_LOAD) {
			if (poff > len || pfilesz > len - poff) {
				rp_elf_free(out);
				return rp_err_set(e, RP_E_VERIFY, obj,
				    "ELF PT_LOAD segment lies outside the file");
			}
			loads[nloads].offset = poff;
			loads[nloads].vaddr = pvaddr;
			loads[nloads].filesz = pfilesz;
			nloads++;
		} else if (ptype == ELF_PT_DYNAMIC) {
			if (poff > len || pfilesz > len - poff) {
				rp_elf_free(out);
				return rp_err_set(e, RP_E_VERIFY, obj,
				    "ELF PT_DYNAMIC segment lies outside the file");
			}
			has_dyn = 1;
			dyn_off = poff;
			dyn_sz = pfilesz;
		} else if (ptype == ELF_PT_INTERP && out->interp == NULL) {
			const void *nul;

			if (poff > len || pfilesz > len - poff || pfilesz == 0 ||
			    pfilesz > 4096) {
				rp_elf_free(out);
				return rp_err_set(e, RP_E_VERIFY, obj,
				    "ELF PT_INTERP segment is invalid");
			}
			nul = memchr(buf + (size_t)poff, '\0', (size_t)pfilesz);
			if (nul == NULL) {
				rp_elf_free(out);
				return rp_err_set(e, RP_E_VERIFY, obj,
				    "ELF PT_INTERP is not NUL-terminated");
			}
			out->interp = rp_xstrndup(
			    (const char *)(buf + (size_t)poff),
			    (size_t)((const unsigned char *)nul -
			    (buf + (size_t)poff)));
		}
	}

	if (!has_dyn) {
		out->is_static = 1;
		return RP_ELF_OK;
	}

	ndyn = (size_t)(dyn_sz / dyn_entsz);
	if (ndyn > RP_ELF_MAXDYN)
		ndyn = RP_ELF_MAXDYN;

	/* First pass over PT_DYNAMIC: locate DT_STRTAB and DT_STRSZ. */
	for (d = 0; d < ndyn; d++) {
		const unsigned char *de = buf + (size_t)dyn_off + d * dyn_entsz;
		uint64_t tag = is64 ? u64le(de) : u32le(de);
		uint64_t val = is64 ? u64le(de + 8) : u32le(de + 4);

		if (tag == ELF_DT_NULL)
			break;
		if (tag == ELF_DT_STRTAB) {
			strtab_va = val;
			has_strtab = 1;
		} else if (tag == ELF_DT_STRSZ) {
			strsz = val;
			has_strsz = 1;
		} else if (tag == ELF_DT_NEEDED || tag == ELF_DT_SONAME ||
		    tag == ELF_DT_RPATH || tag == ELF_DT_RUNPATH) {
			need_str = 1;
		}
	}
	if (d == RP_ELF_MAXDYN && ndyn == RP_ELF_MAXDYN &&
	    (uint64_t)RP_ELF_MAXDYN * dyn_entsz < dyn_sz) {
		rp_elf_free(out);
		return rp_err_set(e, RP_E_VERIFY, obj,
		    "ELF dynamic table exceeds %u entries", RP_ELF_MAXDYN);
	}
	ndyn = d;

	if (!need_str)
		return RP_ELF_OK;

	if (!has_strtab || !has_strsz || strsz == 0) {
		rp_elf_free(out);
		return rp_err_set(e, RP_E_VERIFY, obj,
		    "ELF has dynamic strings but no DT_STRTAB/DT_STRSZ");
	}

	/* Translate DT_STRTAB virtual address via PT_LOAD. */
	for (i = 0; i < nloads; i++) {
		if (strtab_va >= loads[i].vaddr &&
		    strtab_va - loads[i].vaddr < loads[i].filesz) {
			uint64_t delta = strtab_va - loads[i].vaddr;

			if (strsz > loads[i].filesz - delta)
				continue;
			strtab_off = loads[i].offset + delta;
			strtab_mapped = 1;
			break;
		}
	}
	if (!strtab_mapped || strtab_off > len || strsz > len - strtab_off) {
		rp_elf_free(out);
		return rp_err_set(e, RP_E_VERIFY, obj,
		    "ELF DT_STRTAB cannot be mapped into a PT_LOAD segment");
	}

	/* Second pass: extract DT_NEEDED, DT_SONAME, DT_RPATH, DT_RUNPATH. */
	for (d = 0; d < ndyn; d++) {
		const unsigned char *de = buf + (size_t)dyn_off + d * dyn_entsz;
		uint64_t tag = is64 ? u64le(de) : u32le(de);
		uint64_t val = is64 ? u64le(de + 8) : u32le(de + 4);
		char *s = NULL;
		int rc;

		if (tag == ELF_DT_NEEDED) {
			rc = read_dynstr(buf, len, strtab_off, strsz, val, obj,
			    &s, e);
			if (rc != 0) {
				rp_elf_free(out);
				return rc;
			}
			rp_sl_addown(&out->needed, s);
		} else if (tag == ELF_DT_SONAME) {
			rc = read_dynstr(buf, len, strtab_off, strsz, val, obj,
			    &s, e);
			if (rc != 0) {
				rp_elf_free(out);
				return rc;
			}
			free(out->soname);
			out->soname = s;
		} else if (tag == ELF_DT_RPATH) {
			rc = read_dynstr(buf, len, strtab_off, strsz, val, obj,
			    &s, e);
			if (rc != 0) {
				rp_elf_free(out);
				return rc;
			}
			free(out->rpath);
			out->rpath = s;
		} else if (tag == ELF_DT_RUNPATH) {
			rc = read_dynstr(buf, len, strtab_off, strsz, val, obj,
			    &s, e);
			if (rc != 0) {
				rp_elf_free(out);
				return rc;
			}
			free(out->runpath);
			out->runpath = s;
		}
	}
	return RP_ELF_OK;
}

int
rp_elf_read_file(const char *path, size_t max_size, struct rp_elf *out,
    struct rp_err *e)
{
	unsigned char magic[4];
	struct stat st;
	int fd, rc;
	ssize_t n;
	char *data;
	size_t total = 0, sz;

	rp_elf_init(out);
	if (max_size == 0)
		max_size = RP_ELF_MAXSIZE;
	fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
	if (fd < 0)
		return rp_err_sys(e, RP_E_SYSTEM, path, "cannot open file");
	n = read(fd, magic, sizeof magic);
	if (n < 0) {
		rc = rp_err_sys(e, RP_E_SYSTEM, path, "read error");
		close(fd);
		return rc;
	}
	if (n < 4 || magic[0] != 0x7f || magic[1] != 'E' || magic[2] != 'L' ||
	    magic[3] != 'F') {
		close(fd);
		return RP_ELF_NOT_ELF;
	}
	if (fstat(fd, &st) != 0) {
		rc = rp_err_sys(e, RP_E_SYSTEM, path, "cannot stat file");
		close(fd);
		return rc;
	}
	if ((uint64_t)st.st_size > max_size) {
		close(fd);
		return RP_ELF_TOOLARGE;
	}
	sz = (size_t)st.st_size;
	data = rp_xmalloc(sz > 0 ? sz : 1);
	memcpy(data, magic, 4);
	total = 4;
	while (total < sz) {
		n = read(fd, data + total, sz - total);
		if (n < 0) {
			rc = rp_err_sys(e, RP_E_SYSTEM, path, "read error");
			free(data);
			close(fd);
			return rc;
		}
		if (n == 0)
			break;
		total += (size_t)n;
	}
	close(fd);
	rc = rp_elf_parse(data, total, path, out, e);
	free(data);
	return rc;
}

char *
rp_soname_to_rel(const char *soname, int bits)
{
	const char *p = soname;

	while ((p = strstr(p, ".so")) != NULL) {
		if (p[3] == '\0')
			return rp_xprintf("%s=%s-%d", soname, soname, bits);
		if (p[3] == '.') {
			const char *ver = p + 4;

			if (ver[0] == '\0')
				return rp_xprintf("%s=%s-%d", soname, soname,
				    bits);
			return rp_xprintf("%.*s=%s-%d",
			    (int)(p - soname + 3), soname, ver, bits);
		}
		p += 3;
	}
	return rp_xprintf("%s=%s-%d", soname, soname, bits);
}

int
rp_elf_in_libdirs(const char *path, const struct rp_sl *lib_dirs)
{
	size_t i;

	for (i = 0; i < lib_dirs->n; i++) {
		const char *d = lib_dirs->v[i];
		const char *colon = strchr(d, ':');
		size_t dl;

		if (colon != NULL)
			d = colon + 1;
		while (*d == '/')
			d++;
		dl = strlen(d);
		while (dl > 0 && d[dl - 1] == '/')
			dl--;
		if (dl == 0)
			continue;
		if (strncmp(path, d, dl) == 0 && path[dl] == '/')
			return 1;
	}
	return 0;
}
