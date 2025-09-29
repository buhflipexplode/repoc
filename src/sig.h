/* SPDX-License-Identifier: 0BSD */
/* Copyright 2025 buhflipexplode */
/*
 * Detached Ed25519 signatures, PKCS#8 PEM secret keys, base64 public keys,
 * the trust store, and SigLevel evaluation.
 * docs/repoc-design.rst, "Signatures and keys" and ADR 0032.
 */
#ifndef RP_SIG_H
#define RP_SIG_H

#include <time.h>

#include "util.h"

/* Signature file layout: 2-byte magic "CS" + 8-byte keyid + 64-byte sig. */
#define RP_SIG_MAGIC0 'C'
#define RP_SIG_MAGIC1 'S'
#define RP_SIG_SIZE 74u
#define RP_KEYID_LEN 8u
#define RP_PUBKEY_LEN 32u
#define RP_ED25519_SIGLEN 64u

/* Owner-approved keyring layout under RootDir. */
#define RP_KEYRING_DIR "usr/share/repoc/keyrings"
#define RP_KEYRING_PUB "curve.pub"
#define RP_KEYRING_TRUSTED "curve-trusted"
#define RP_KEYRING_REVOKED "curve-revoked"

/* Owner-approved %VALIDATION% value for a verified Ed25519 signature. */
#define RP_VALIDATION_ED25519 "ed25519"

/*
 * repoc-key --populate copies keyring files into the trust store under
 * etc/repoc.d/keyrings (owner decision).
 */
#define TRUSTSTORE_DIR "etc/repoc.d/keyrings"

/* Effective signature policy levels and target kinds. */
enum rp_siglevel {
	RP_SIG_NEVER = 0,
	RP_SIG_OPTIONAL = 1,
	RP_SIG_REQUIRED = 2
};

enum rp_sigkind {
	RP_SIG_PACKAGE = 1,
	RP_SIG_DATABASE = 2
};

/* Outcomes of rp_sig_check_file. */
enum rp_sigstatus {
	RP_SIG_SKIPPED = 0,   /* SigLevel Never */
	RP_SIG_ABSENT = 1,    /* SigLevel Optional, no .sig present */
	RP_SIG_VERIFIED = 2   /* valid Ed25519 signature ("ed25519") */
};

struct rp_pubkey_ent {
	unsigned char pub[RP_PUBKEY_LEN];
	unsigned char keyid[RP_KEYID_LEN];
	char keyid_hex[17];
	char *comment;        /* NULL when none */
};

struct rp_trust_ent {
	unsigned char keyid[RP_KEYID_LEN];
	char keyid_hex[17];
	struct rp_sl repos;   /* repository names or "*" */
	int has_expiry;
	int exp_year;
	int exp_month;
	int exp_day;
};

struct rp_revoke_ent {
	unsigned char keyid[RP_KEYID_LEN];
	char keyid_hex[17];
	char *comment;        /* NULL when none */
};

struct rp_truststore {
	struct rp_pubkey_ent *keys;
	size_t nkeys;
	struct rp_trust_ent *trusted;
	size_t ntrusted;
	struct rp_revoke_ent *revoked;
	size_t nrevoked;
};

/* ---- low-level base64, keyid, and Ed25519 primitives (for tests/vectors) ---- */

void rp_b64_encode_32(const unsigned char in[32], char out[45]);
int rp_b64_decode_32(const char *in, unsigned char out[32]);

void rp_sig_keyid(const unsigned char pub[32], unsigned char keyid[8]);
void rp_sig_keyid_hex(const unsigned char pub[32], char hex[17]);

int rp_ed25519_pubkey_from_seed(const unsigned char seed[32],
    unsigned char pub[32], struct rp_err *e);
int rp_ed25519_sign_raw(const unsigned char seed[32], const void *msg,
    size_t msglen, unsigned char sig[64], struct rp_err *e);
int rp_ed25519_verify_raw(const unsigned char pub[32], const void *msg,
    size_t msglen, const unsigned char sig[64], struct rp_err *e);

/* ---- detached signature encoding ---- */

void rp_sig_encode(const unsigned char keyid[8], const unsigned char sig[64],
    unsigned char out[RP_SIG_SIZE]);
int rp_sig_decode(const void *data, size_t len, const char *obj,
    unsigned char keyid[8], unsigned char sig[64], struct rp_err *e);

/* ---- key generation and file signing ---- */

/*
 * Generates an Ed25519 key pair.  Writes the encrypted PKCS#8 PEM secret key
 * (AES-256 + PBKDF2-SHA256, mode 0600) to sec_path and the base64 public key
 * (mode 0644) to pub_path.  passphrase must be non-empty.
 */
int rp_sig_keygen(const char *sec_path, const char *pub_path,
    const char *passphrase, const char *comment, char keyid_hex[17],
    struct rp_err *e);

/*
 * Computes SHA-512 of file_path, signs the 64-byte digest with the PKCS#8 PEM
 * secret key at sec_key_path, and writes the 74-byte signature to sig_path
 * (or <file_path>.sig when sig_path is NULL).  sha512_hex_out may be NULL.
 */
int rp_sig_sign_file(const char *file_path, const char *sig_path,
    const char *sec_key_path, const char *passphrase,
    char sha512_hex_out[129], struct rp_err *e);

/* ---- trust store ---- */

void rp_trust_init(struct rp_truststore *ts);
void rp_trust_free(struct rp_truststore *ts);

int rp_trust_parse_pub(const char *text, size_t len, const char *obj,
    struct rp_truststore *ts, struct rp_err *e);
int rp_trust_parse_trusted(const char *text, size_t len, const char *obj,
    struct rp_truststore *ts, struct rp_err *e);
int rp_trust_parse_revoked(const char *text, size_t len, const char *obj,
    struct rp_truststore *ts, struct rp_err *e);

/* Helper paths under root (malloc'ed). */
char *rp_trust_default_dir(const char *root);
char *rp_keyring_default_dir(const char *root);

/* Loads curve.pub, curve-trusted, curve-revoked from dir.  Missing dir = empty. */
int rp_trust_load_dir(const char *dir, struct rp_truststore *ts,
    struct rp_err *e);
int rp_trust_save_dir(const char *dir, const struct rp_truststore *ts,
    struct rp_err *e);
int rp_trust_init_dir(const char *dir, struct rp_err *e);
int rp_trust_populate(const char *src_dir, const char *dst_dir,
    struct rp_err *e);
int rp_trust_import_file(const char *dst_dir, const char *pub_file,
    const struct rp_sl *repos, const char *expiry, struct rp_sl *imported_ids,
    struct rp_err *e);
int rp_trust_delete_key(const char *dst_dir, const char *keyid_hex,
    struct rp_err *e);

int rp_trust_is_revoked(const struct rp_truststore *ts,
    const unsigned char keyid[8]);
const struct rp_pubkey_ent *rp_trust_find_key(const struct rp_truststore *ts,
    const unsigned char keyid[8]);
const struct rp_trust_ent *rp_trust_find_trusted(const struct rp_truststore *ts,
    const unsigned char keyid[8]);

/* ---- verification and SigLevel ---- */

int rp_siglevel_for(const char *spec, int kind);

/*
 * Verifies detached signature of file_path against ts.
 * sig_path NULL defaults to "<file_path>.sig".
 * repo NULL or "" skips the per-repository restriction check.
 * now_utc == 0 uses time(NULL).
 * signer_keyid (optional, >= 17 bytes) receives the verified key ID.
 */
int rp_sig_verify_file(const struct rp_truststore *ts, const char *file_path,
    const char *sig_path, const char *repo, time_t now_utc,
    char signer_keyid[17], struct rp_err *e);

/*
 * Applies SigLevel policy (Never / Optional / Required) to file_path.
 * Sets *status_out to RP_SIG_SKIPPED, RP_SIG_ABSENT or RP_SIG_VERIFIED.
 */
int rp_sig_check_file(const struct rp_truststore *ts, int level,
    const char *file_path, const char *sig_path, const char *repo,
    time_t now_utc, int *status_out, struct rp_err *e);

#endif
