/* SPDX-License-Identifier: 0BSD */
/* Copyright 2025 buhflipexplode */
#include "posix.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#include <openssl/bio.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/pem.h>

#include "sig.h"

#define RP_SIG_MAXTEXT (4u << 20)

/* ---- strict RFC 4648 base64 for 32-byte keys ---- */

static const char b64_alpha[] =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

void
rp_b64_encode_32(const unsigned char in[32], char out[45])
{
	size_t i, j = 0;

	for (i = 0; i < 30; i += 3) {
		unsigned v = ((unsigned)in[i] << 16) |
		    ((unsigned)in[i + 1] << 8) | (unsigned)in[i + 2];

		out[j++] = b64_alpha[(v >> 18) & 63u];
		out[j++] = b64_alpha[(v >> 12) & 63u];
		out[j++] = b64_alpha[(v >> 6) & 63u];
		out[j++] = b64_alpha[v & 63u];
	}
	{
		unsigned v = ((unsigned)in[30] << 16) |
		    ((unsigned)in[31] << 8);

		out[j++] = b64_alpha[(v >> 18) & 63u];
		out[j++] = b64_alpha[(v >> 12) & 63u];
		out[j++] = b64_alpha[(v >> 6) & 63u];
		out[j++] = '=';
	}
	out[44] = '\0';
}

static int
b64_val(unsigned char c)
{
	if (c >= 'A' && c <= 'Z')
		return (int)(c - 'A');
	if (c >= 'a' && c <= 'z')
		return (int)(c - 'a' + 26);
	if (c >= '0' && c <= '9')
		return (int)(c - '0' + 52);
	if (c == '+')
		return 62;
	if (c == '/')
		return 63;
	return -1;
}

int
rp_b64_decode_32(const char *in, unsigned char out[32])
{
	size_t i, j = 0;
	int a, b, c, d;

	if (strlen(in) != 44 || in[43] != '=')
		return -1;
	for (i = 0; i < 40; i += 4) {
		a = b64_val((unsigned char)in[i]);
		b = b64_val((unsigned char)in[i + 1]);
		c = b64_val((unsigned char)in[i + 2]);
		d = b64_val((unsigned char)in[i + 3]);
		if (a < 0 || b < 0 || c < 0 || d < 0)
			return -1;
		out[j++] = (unsigned char)((a << 2) | (b >> 4));
		out[j++] = (unsigned char)(((b & 15) << 4) | (c >> 2));
		out[j++] = (unsigned char)(((c & 3) << 6) | d);
	}
	a = b64_val((unsigned char)in[40]);
	b = b64_val((unsigned char)in[41]);
	c = b64_val((unsigned char)in[42]);
	if (a < 0 || b < 0 || c < 0 || (c & 3) != 0)
		return -1;
	out[30] = (unsigned char)((a << 2) | (b >> 4));
	out[31] = (unsigned char)(((b & 15) << 4) | (c >> 2));
	return 0;
}

/* ---- key ID ---- */

void
rp_sig_keyid(const unsigned char pub[32], unsigned char keyid[8])
{
	unsigned char h[32];

	rp_sha256_raw(pub, 32, h);
	memcpy(keyid, h, 8);
}

void
rp_sig_keyid_hex(const unsigned char pub[32], char hex[17])
{
	unsigned char id[8];

	rp_sig_keyid(pub, id);
	rp_hex_encode(id, 8, hex);
}

/* ---- Ed25519 via OpenSSL libcrypto ---- */

static const char *
ossl_err_str(char buf[256])
{
	unsigned long code = ERR_get_error();

	if (code == 0)
		return "libcrypto error";
	ERR_error_string_n(code, buf, 256);
	return buf;
}

int
rp_ed25519_pubkey_from_seed(const unsigned char seed[32],
    unsigned char pub[32], struct rp_err *e)
{
	EVP_PKEY *pk;
	size_t len = 32;
	char eb[256];

	ERR_clear_error();
	pk = EVP_PKEY_new_raw_private_key(EVP_PKEY_ED25519, NULL, seed, 32);
	if (pk == NULL)
		return rp_err_set(e, RP_E_VERIFY, "ed25519",
		    "cannot load private key: %s", ossl_err_str(eb));
	if (EVP_PKEY_get_raw_public_key(pk, pub, &len) != 1 || len != 32) {
		EVP_PKEY_free(pk);
		return rp_err_set(e, RP_E_VERIFY, "ed25519",
		    "cannot derive public key: %s", ossl_err_str(eb));
	}
	EVP_PKEY_free(pk);
	return 0;
}

int
rp_ed25519_sign_raw(const unsigned char seed[32], const void *msg,
    size_t msglen, unsigned char sig[64], struct rp_err *e)
{
	EVP_PKEY *pk = NULL;
	EVP_MD_CTX *mctx = NULL;
	size_t siglen = 64;
	char eb[256];
	int rc = 0;

	ERR_clear_error();
	pk = EVP_PKEY_new_raw_private_key(EVP_PKEY_ED25519, NULL, seed, 32);
	if (pk == NULL)
		return rp_err_set(e, RP_E_VERIFY, "ed25519",
		    "cannot load private key: %s", ossl_err_str(eb));
	mctx = EVP_MD_CTX_new();
	if (mctx == NULL ||
	    EVP_DigestSignInit(mctx, NULL, NULL, NULL, pk) != 1 ||
	    EVP_DigestSign(mctx, sig, &siglen,
	    (const unsigned char *)msg, msglen) != 1 || siglen != 64) {
		rc = rp_err_set(e, RP_E_VERIFY, "ed25519",
		    "Ed25519 signing failed: %s", ossl_err_str(eb));
	}
	EVP_MD_CTX_free(mctx);
	EVP_PKEY_free(pk);
	return rc;
}

int
rp_ed25519_verify_raw(const unsigned char pub[32], const void *msg,
    size_t msglen, const unsigned char sig[64], struct rp_err *e)
{
	EVP_PKEY *pk = NULL;
	EVP_MD_CTX *mctx = NULL;
	int ok;
	char eb[256];

	ERR_clear_error();
	pk = EVP_PKEY_new_raw_public_key(EVP_PKEY_ED25519, NULL, pub, 32);
	if (pk == NULL)
		return rp_err_set(e, RP_E_VERIFY, "ed25519",
		    "invalid public key: %s", ossl_err_str(eb));
	mctx = EVP_MD_CTX_new();
	if (mctx == NULL ||
	    EVP_DigestVerifyInit(mctx, NULL, NULL, NULL, pk) != 1) {
		EVP_MD_CTX_free(mctx);
		EVP_PKEY_free(pk);
		return rp_err_set(e, RP_E_VERIFY, "ed25519",
		    "cannot initialize Ed25519 verification: %s",
		    ossl_err_str(eb));
	}
	ok = EVP_DigestVerify(mctx, sig, 64, (const unsigned char *)msg, msglen);
	EVP_MD_CTX_free(mctx);
	EVP_PKEY_free(pk);
	if (ok != 1)
		return rp_err_set(e, RP_E_VERIFY, "ed25519",
		    "Ed25519 signature verification failed");
	return 0;
}

/* ---- detached .sig encoding ---- */

void
rp_sig_encode(const unsigned char keyid[8], const unsigned char sig[64],
    unsigned char out[RP_SIG_SIZE])
{
	out[0] = (unsigned char)RP_SIG_MAGIC0;
	out[1] = (unsigned char)RP_SIG_MAGIC1;
	memcpy(out + 2, keyid, 8);
	memcpy(out + 10, sig, 64);
}

int
rp_sig_decode(const void *data, size_t len, const char *obj,
    unsigned char keyid[8], unsigned char sig[64], struct rp_err *e)
{
	const unsigned char *p = data;

	if (len != RP_SIG_SIZE)
		return rp_err_set(e, RP_E_VERIFY, obj,
		    "bad signature length %lu (expected %u bytes)",
		    (unsigned long)len, RP_SIG_SIZE);
	if (p[0] != (unsigned char)RP_SIG_MAGIC0 ||
	    p[1] != (unsigned char)RP_SIG_MAGIC1)
		return rp_err_set(e, RP_E_VERIFY, obj,
		    "bad signature magic (expected \"CS\")");
	memcpy(keyid, p + 2, 8);
	memcpy(sig, p + 10, 64);
	return 0;
}

/* ---- key generation and signing ---- */

static int
pass_cb(char *buf, int size, int rwflag, void *userdata)
{
	const char *pass = userdata;
	size_t n;

	(void)rwflag;
	if (pass == NULL)
		return -1;
	n = strlen(pass);
	if (n > (size_t)size)
		n = (size_t)size;
	memcpy(buf, pass, n);
	return (int)n;
}

int
rp_sig_keygen(const char *sec_path, const char *pub_path,
    const char *passphrase, const char *comment, char keyid_hex[17],
    struct rp_err *e)
{
	EVP_PKEY_CTX *kctx = NULL;
	EVP_PKEY *pkey = NULL;
	BIO *bio = NULL;
	char *pem_ptr = NULL;
	long pem_len;
	unsigned char pub[32];
	size_t publen = 32;
	char b64[45], eb[256];
	struct rp_buf pubtxt;
	int rc = 0;

	if (passphrase == NULL || passphrase[0] == '\0')
		return rp_err_set(e, RP_E_USAGE, sec_path,
		    "a non-empty passphrase is required to encrypt the secret key");
	ERR_clear_error();
	kctx = EVP_PKEY_CTX_new_id(EVP_PKEY_ED25519, NULL);
	if (kctx == NULL || EVP_PKEY_keygen_init(kctx) != 1 ||
	    EVP_PKEY_keygen(kctx, &pkey) != 1) {
		rc = rp_err_set(e, RP_E_SYSTEM, sec_path,
		    "Ed25519 key generation failed: %s", ossl_err_str(eb));
		goto out;
	}
	if (EVP_PKEY_get_raw_public_key(pkey, pub, &publen) != 1 ||
	    publen != 32) {
		rc = rp_err_set(e, RP_E_SYSTEM, pub_path,
		    "cannot extract raw Ed25519 public key: %s",
		    ossl_err_str(eb));
		goto out;
	}
	bio = BIO_new(BIO_s_mem());
	if (bio == NULL ||
	    PEM_write_bio_PKCS8PrivateKey(bio, pkey, EVP_aes_256_cbc(),
	    (char *)passphrase, (int)strlen(passphrase), NULL, NULL) != 1) {
		rc = rp_err_set(e, RP_E_SYSTEM, sec_path,
		    "cannot write encrypted PKCS#8 PEM key: %s",
		    ossl_err_str(eb));
		goto out;
	}
	pem_len = BIO_get_mem_data(bio, &pem_ptr);
	if (pem_len <= 0 || pem_ptr == NULL) {
		rc = rp_err_set(e, RP_E_SYSTEM, sec_path,
		    "empty PKCS#8 PEM output");
		goto out;
	}
	rc = rp_write_atomic(sec_path, pem_ptr, (size_t)pem_len, 0600, e);
	if (rc != 0)
		goto out;

	rp_b64_encode_32(pub, b64);
	rp_buf_init(&pubtxt);
	rp_buf_adds(&pubtxt, b64);
	if (comment != NULL && comment[0] != '\0') {
		rp_buf_addc(&pubtxt, ' ');
		rp_buf_adds(&pubtxt, comment);
	}
	rp_buf_addc(&pubtxt, '\n');
	rc = rp_write_atomic(pub_path, pubtxt.p, pubtxt.len, 0644, e);
	rp_buf_free(&pubtxt);
	if (rc != 0) {
		unlink(sec_path);
		goto out;
	}
	if (keyid_hex != NULL)
		rp_sig_keyid_hex(pub, keyid_hex);
out:
	if (bio != NULL)
		BIO_free(bio);
	EVP_PKEY_free(pkey);
	EVP_PKEY_CTX_free(kctx);
	return rc;
}

int
rp_sig_sign_file(const char *file_path, const char *sig_path,
    const char *sec_key_path, const char *passphrase,
    char sha512_hex_out[129], struct rp_err *e)
{
	char *pem = NULL, *dst = NULL, eb[256];
	size_t pemlen = 0, publen = 32, siglen = 64;
	BIO *bio = NULL;
	EVP_PKEY *pkey = NULL;
	EVP_MD_CTX *mctx = NULL;
	unsigned char pub[32], keyid[8], digest[64], sig[64], wire[RP_SIG_SIZE];
	int rc;

	rc = rp_read_file(sec_key_path, 65536, &pem, &pemlen, e);
	if (rc != 0)
		return rc;
	ERR_clear_error();
	bio = BIO_new_mem_buf(pem, (int)pemlen);
	if (bio == NULL) {
		rc = rp_err_set(e, RP_E_SYSTEM, sec_key_path,
		    "cannot allocate OpenSSL BIO");
		goto out;
	}
	pkey = PEM_read_bio_PrivateKey(bio, NULL, pass_cb, (void *)passphrase);
	if (pkey == NULL) {
		rc = rp_err_set(e, RP_E_VERIFY, sec_key_path,
		    "cannot decrypt or parse PKCS#8 secret key: %s",
		    ossl_err_str(eb));
		goto out;
	}
	if (EVP_PKEY_base_id(pkey) != EVP_PKEY_ED25519) {
		rc = rp_err_set(e, RP_E_VERIFY, sec_key_path,
		    "secret key is not an Ed25519 key");
		goto out;
	}
	if (EVP_PKEY_get_raw_public_key(pkey, pub, &publen) != 1 ||
	    publen != 32) {
		rc = rp_err_set(e, RP_E_VERIFY, sec_key_path,
		    "cannot extract public key from secret key");
		goto out;
	}
	rp_sig_keyid(pub, keyid);
	rc = rp_sha512_file(file_path, digest, e);
	if (rc != 0)
		goto out;
	if (sha512_hex_out != NULL)
		rp_hex_encode(digest, 64, sha512_hex_out);

	mctx = EVP_MD_CTX_new();
	if (mctx == NULL ||
	    EVP_DigestSignInit(mctx, NULL, NULL, NULL, pkey) != 1 ||
	    EVP_DigestSign(mctx, sig, &siglen, digest, 64) != 1 ||
	    siglen != 64) {
		rc = rp_err_set(e, RP_E_VERIFY, file_path,
		    "Ed25519 signing failed: %s", ossl_err_str(eb));
		goto out;
	}
	rp_sig_encode(keyid, sig, wire);
	dst = sig_path != NULL ? rp_xstrdup(sig_path) :
	    rp_xprintf("%s.sig", file_path);
	rc = rp_write_atomic(dst, wire, RP_SIG_SIZE, 0644, e);
out:
	free(dst);
	EVP_MD_CTX_free(mctx);
	EVP_PKEY_free(pkey);
	if (bio != NULL)
		BIO_free(bio);
	if (pem != NULL) {
		memset(pem, 0, pemlen);
		free(pem);
	}
	return rc;
}

/* ---- trust store ---- */

void
rp_trust_init(struct rp_truststore *ts)
{
	memset(ts, 0, sizeof *ts);
}

void
rp_trust_free(struct rp_truststore *ts)
{
	size_t i;

	for (i = 0; i < ts->nkeys; i++)
		free(ts->keys[i].comment);
	free(ts->keys);
	for (i = 0; i < ts->ntrusted; i++)
		rp_sl_free(&ts->trusted[i].repos);
	free(ts->trusted);
	for (i = 0; i < ts->nrevoked; i++)
		free(ts->revoked[i].comment);
	free(ts->revoked);
	rp_trust_init(ts);
}

static int
is_leap(int y)
{
	return (y % 4 == 0 && y % 100 != 0) || (y % 400 == 0);
}

static int
parse_ymd(const char *s, int *y, int *m, int *d)
{
	static const int mdays[12] = {
		31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31
	};
	int yy, mm, dd, maxd;
	size_t i;

	if (strlen(s) != 10 || s[4] != '-' || s[7] != '-')
		return -1;
	for (i = 0; i < 10; i++) {
		if (i == 4 || i == 7)
			continue;
		if (s[i] < '0' || s[i] > '9')
			return -1;
	}
	yy = (s[0] - '0') * 1000 + (s[1] - '0') * 100 +
	    (s[2] - '0') * 10 + (s[3] - '0');
	mm = (s[5] - '0') * 10 + (s[6] - '0');
	dd = (s[8] - '0') * 10 + (s[9] - '0');
	if (yy < 1970 || mm < 1 || mm > 12)
		return -1;
	maxd = mdays[mm - 1] + (mm == 2 && is_leap(yy) ? 1 : 0);
	if (dd < 1 || dd > maxd)
		return -1;
	*y = yy;
	*m = mm;
	*d = dd;
	return 0;
}

static int
repo_tok_ok(const char *s)
{
	size_t i;

	if (strcmp(s, "*") == 0)
		return 1;
	if (s[0] == '\0')
		return 0;
	for (i = 0; s[i] != '\0'; i++) {
		unsigned char c = (unsigned char)s[i];

		if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
		    c == '_' || c == '-'))
			return 0;
	}
	return 1;
}

static void
trust_add_key(struct rp_truststore *ts, const unsigned char pub[32],
    const char *comment)
{
	unsigned char id[8];
	size_t i;
	struct rp_pubkey_ent *k;

	rp_sig_keyid(pub, id);
	for (i = 0; i < ts->nkeys; i++) {
		if (memcmp(ts->keys[i].keyid, id, 8) == 0) {
			memcpy(ts->keys[i].pub, pub, 32);
			if (comment != NULL && comment[0] != '\0') {
				free(ts->keys[i].comment);
				ts->keys[i].comment = rp_xstrdup(comment);
			}
			return;
		}
	}
	ts->keys = rp_xrealloc(ts->keys, (ts->nkeys + 1) * sizeof *ts->keys);
	k = &ts->keys[ts->nkeys++];
	memcpy(k->pub, pub, 32);
	memcpy(k->keyid, id, 8);
	rp_hex_encode(id, 8, k->keyid_hex);
	k->comment = comment != NULL && comment[0] != '\0' ?
	    rp_xstrdup(comment) : NULL;
}

static void
trust_add_trusted(struct rp_truststore *ts, const unsigned char keyid[8],
    const struct rp_sl *repos, int has_exp, int y, int m, int d)
{
	size_t i;
	struct rp_trust_ent *t = NULL;

	for (i = 0; i < ts->ntrusted; i++) {
		if (memcmp(ts->trusted[i].keyid, keyid, 8) == 0) {
			t = &ts->trusted[i];
			rp_sl_free(&t->repos);
			break;
		}
	}
	if (t == NULL) {
		ts->trusted = rp_xrealloc(ts->trusted,
		    (ts->ntrusted + 1) * sizeof *ts->trusted);
		t = &ts->trusted[ts->ntrusted++];
		memset(t, 0, sizeof *t);
		memcpy(t->keyid, keyid, 8);
		rp_hex_encode(keyid, 8, t->keyid_hex);
		rp_sl_init(&t->repos);
	}
	for (i = 0; i < repos->n; i++)
		if (!rp_sl_has(&t->repos, repos->v[i]))
			rp_sl_add(&t->repos, repos->v[i]);
	t->has_expiry = has_exp;
	t->exp_year = y;
	t->exp_month = m;
	t->exp_day = d;
}

static void
trust_add_revoked(struct rp_truststore *ts, const unsigned char keyid[8],
    const char *comment)
{
	size_t i;
	struct rp_revoke_ent *r;

	for (i = 0; i < ts->nrevoked; i++)
		if (memcmp(ts->revoked[i].keyid, keyid, 8) == 0)
			return;
	ts->revoked = rp_xrealloc(ts->revoked,
	    (ts->nrevoked + 1) * sizeof *ts->revoked);
	r = &ts->revoked[ts->nrevoked++];
	memcpy(r->keyid, keyid, 8);
	rp_hex_encode(keyid, 8, r->keyid_hex);
	r->comment = comment != NULL && comment[0] != '\0' ?
	    rp_xstrdup(comment) : NULL;
}

int
rp_trust_parse_pub(const char *text, size_t len, const char *obj,
    struct rp_truststore *ts, struct rp_err *e)
{
	const char *p = text, *end = text + len;
	long line = 0;

	if (memchr(text, '\0', len) != NULL)
		return rp_err_set(e, RP_E_CONFIG, obj, "file has a NUL byte");
	if (!rp_utf8_valid(text, len))
		return rp_err_set(e, RP_E_CONFIG, obj,
		    "file is not valid UTF-8");
	while (p < end) {
		const char *nl = memchr(p, '\n', (size_t)(end - p));
		const char *le = nl != NULL ? nl : end;
		size_t n = (size_t)(le - p);
		char *ln, *s, *sp, *comment = NULL;
		unsigned char pub[32];

		line++;
		if (n > 4096)
			return rp_err_set(e, RP_E_CONFIG, obj,
			    "line %ld is longer than 4096 bytes", line);
		ln = rp_xstrndup(p, n);
		p = nl != NULL ? nl + 1 : end;
		s = rp_trim(ln);
		if (*s == '\0' || *s == '#') {
			free(ln);
			continue;
		}
		sp = s;
		while (*sp != '\0' && *sp != ' ' && *sp != '\t')
			sp++;
		if (*sp != '\0') {
			*sp++ = '\0';
			comment = rp_trim(sp);
		}
		if (rp_b64_decode_32(s, pub) != 0) {
			free(ln);
			rp_err_set(e, RP_E_CONFIG, obj,
			    "line %ld: invalid base64 Ed25519 public key",
			    line);
			if (e != NULL)
				e->line = line;
			return RP_E_CONFIG;
		}
		trust_add_key(ts, pub, comment);
		free(ln);
	}
	return 0;
}

static int
split_repo_list(const char *tok, struct rp_sl *out)
{
	const char *p = tok;

	while (*p != '\0') {
		const char *c = strchr(p, ',');
		size_t n = c != NULL ? (size_t)(c - p) : strlen(p);
		char *r = rp_xstrndup(p, n);

		if (!repo_tok_ok(r)) {
			free(r);
			return -1;
		}
		rp_sl_addown(out, r);
		if (c == NULL)
			break;
		p = c + 1;
		if (*p == '\0')
			return -1;
	}
	return out->n > 0 ? 0 : -1;
}

int
rp_trust_parse_trusted(const char *text, size_t len, const char *obj,
    struct rp_truststore *ts, struct rp_err *e)
{
	const char *p = text, *end = text + len;
	long line = 0;

	if (memchr(text, '\0', len) != NULL)
		return rp_err_set(e, RP_E_CONFIG, obj, "file has a NUL byte");
	if (!rp_utf8_valid(text, len))
		return rp_err_set(e, RP_E_CONFIG, obj,
		    "file is not valid UTF-8");
	while (p < end) {
		const char *nl = memchr(p, '\n', (size_t)(end - p));
		const char *le = nl != NULL ? nl : end;
		size_t n = (size_t)(le - p), j, repo_end;
		char *ln, *s;
		struct rp_sl words, repos;
		unsigned char id[8];
		int has_exp = 0, yy = 0, mm = 0, dd = 0;

		line++;
		if (n > 4096)
			return rp_err_set(e, RP_E_CONFIG, obj,
			    "line %ld is longer than 4096 bytes", line);
		ln = rp_xstrndup(p, n);
		p = nl != NULL ? nl + 1 : end;
		s = rp_trim(ln);
		if (*s == '\0' || *s == '#') {
			free(ln);
			continue;
		}
		rp_sl_init(&words);
		rp_sl_split_words(&words, s);
		free(ln);
		if (words.n < 2) {
			rp_sl_free(&words);
			rp_err_set(e, RP_E_CONFIG, obj,
			    "line %ld: expected \"<keyid> <repos> [YYYY-MM-DD]\"",
			    line);
			if (e != NULL)
				e->line = line;
			return RP_E_CONFIG;
		}
		if (rp_hex_decode(words.v[0], id, 8) != 0) {
			rp_sl_free(&words);
			rp_err_set(e, RP_E_CONFIG, obj,
			    "line %ld: invalid 16-hex-digit key identifier",
			    line);
			if (e != NULL)
				e->line = line;
			return RP_E_CONFIG;
		}
		repo_end = words.n;
		if (words.n >= 3 &&
		    parse_ymd(words.v[words.n - 1], &yy, &mm, &dd) == 0) {
			has_exp = 1;
			repo_end = words.n - 1;
		}
		rp_sl_init(&repos);
		for (j = 1; j < repo_end; j++) {
			if (split_repo_list(words.v[j], &repos) != 0) {
				rp_sl_free(&repos);
				rp_sl_free(&words);
				rp_err_set(e, RP_E_CONFIG, obj,
				    "line %ld: bad repository or date token",
				    line);
				if (e != NULL)
					e->line = line;
				return RP_E_CONFIG;
			}
		}
		trust_add_trusted(ts, id, &repos, has_exp, yy, mm, dd);
		rp_sl_free(&repos);
		rp_sl_free(&words);
	}
	return 0;
}

int
rp_trust_parse_revoked(const char *text, size_t len, const char *obj,
    struct rp_truststore *ts, struct rp_err *e)
{
	const char *p = text, *end = text + len;
	long line = 0;

	if (memchr(text, '\0', len) != NULL)
		return rp_err_set(e, RP_E_CONFIG, obj, "file has a NUL byte");
	if (!rp_utf8_valid(text, len))
		return rp_err_set(e, RP_E_CONFIG, obj,
		    "file is not valid UTF-8");
	while (p < end) {
		const char *nl = memchr(p, '\n', (size_t)(end - p));
		const char *le = nl != NULL ? nl : end;
		size_t n = (size_t)(le - p);
		char *ln, *s, *sp, *comment = NULL;
		unsigned char id[8];

		line++;
		if (n > 4096)
			return rp_err_set(e, RP_E_CONFIG, obj,
			    "line %ld is longer than 4096 bytes", line);
		ln = rp_xstrndup(p, n);
		p = nl != NULL ? nl + 1 : end;
		s = rp_trim(ln);
		if (*s == '\0' || *s == '#') {
			free(ln);
			continue;
		}
		sp = s;
		while (*sp != '\0' && *sp != ' ' && *sp != '\t')
			sp++;
		if (*sp != '\0') {
			*sp++ = '\0';
			comment = rp_trim(sp);
		}
		if (rp_hex_decode(s, id, 8) != 0) {
			free(ln);
			rp_err_set(e, RP_E_CONFIG, obj,
			    "line %ld: invalid 16-hex-digit revoked key ID",
			    line);
			if (e != NULL)
				e->line = line;
			return RP_E_CONFIG;
		}
		trust_add_revoked(ts, id, comment);
		free(ln);
	}
	return 0;
}

static char *
join_root(const char *root, const char *rel)
{
	size_t n;

	if (root == NULL || root[0] == '\0' || strcmp(root, "/") == 0)
		return rp_xprintf("/%s", rel);
	n = strlen(root);
	while (n > 1 && root[n - 1] == '/')
		n--;
	return rp_xprintf("%.*s/%s", (int)n, root, rel);
}

char *
rp_trust_default_dir(const char *root)
{
	return join_root(root, TRUSTSTORE_DIR);
}

char *
rp_keyring_default_dir(const char *root)
{
	return join_root(root, RP_KEYRING_DIR);
}

static int
load_opt_file(const char *path, int (*parse)(const char *, size_t, const char *,
    struct rp_truststore *, struct rp_err *), struct rp_truststore *ts,
    struct rp_err *e)
{
	char *data;
	size_t len;
	int rc;

	if (access(path, F_OK) != 0)
		return 0;
	rc = rp_read_file(path, RP_SIG_MAXTEXT, &data, &len, e);
	if (rc != 0) {
		if (e != NULL)
			e->code = RP_E_CONFIG;
		return RP_E_CONFIG;
	}
	rc = parse(data, len, path, ts, e);
	free(data);
	return rc;
}

int
rp_trust_load_dir(const char *dir, struct rp_truststore *ts, struct rp_err *e)
{
	char *p;
	int rc;

	rp_trust_init(ts);
	if (access(dir, F_OK) != 0)
		return 0;
	p = rp_xprintf("%s/%s", dir, RP_KEYRING_PUB);
	rc = load_opt_file(p, rp_trust_parse_pub, ts, e);
	free(p);
	if (rc == 0) {
		p = rp_xprintf("%s/%s", dir, RP_KEYRING_TRUSTED);
		rc = load_opt_file(p, rp_trust_parse_trusted, ts, e);
		free(p);
	}
	if (rc == 0) {
		p = rp_xprintf("%s/%s", dir, RP_KEYRING_REVOKED);
		rc = load_opt_file(p, rp_trust_parse_revoked, ts, e);
		free(p);
	}
	if (rc != 0)
		rp_trust_free(ts);
	return rc;
}

int
rp_trust_save_dir(const char *dir, const struct rp_truststore *ts,
    struct rp_err *e)
{
	struct rp_buf b;
	char *p;
	size_t i, j;
	int rc;

	if (rp_mkdir_p(dir, 0755, e) != 0)
		return RP_E_SYSTEM;

	/* curve.pub */
	rp_buf_init(&b);
	for (i = 0; i < ts->nkeys; i++) {
		char b64[45];

		rp_b64_encode_32(ts->keys[i].pub, b64);
		rp_buf_adds(&b, b64);
		if (ts->keys[i].comment != NULL &&
		    ts->keys[i].comment[0] != '\0') {
			rp_buf_addc(&b, ' ');
			rp_buf_adds(&b, ts->keys[i].comment);
		}
		rp_buf_addc(&b, '\n');
	}
	p = rp_xprintf("%s/%s", dir, RP_KEYRING_PUB);
	rc = rp_write_atomic(p, b.p != NULL ? b.p : "", b.len, 0644, e);
	free(p);
	rp_buf_free(&b);
	if (rc != 0)
		return rc;

	/* curve-trusted */
	rp_buf_init(&b);
	for (i = 0; i < ts->ntrusted; i++) {
		const struct rp_trust_ent *t = &ts->trusted[i];

		rp_buf_adds(&b, t->keyid_hex);
		rp_buf_addc(&b, ' ');
		for (j = 0; j < t->repos.n; j++) {
			if (j > 0)
				rp_buf_addc(&b, ',');
			rp_buf_adds(&b, t->repos.v[j]);
		}
		if (t->has_expiry)
			rp_buf_printf(&b, " %04d-%02d-%02d",
			    t->exp_year, t->exp_month, t->exp_day);
		rp_buf_addc(&b, '\n');
	}
	p = rp_xprintf("%s/%s", dir, RP_KEYRING_TRUSTED);
	rc = rp_write_atomic(p, b.p != NULL ? b.p : "", b.len, 0644, e);
	free(p);
	rp_buf_free(&b);
	if (rc != 0)
		return rc;

	/* curve-revoked */
	rp_buf_init(&b);
	for (i = 0; i < ts->nrevoked; i++) {
		rp_buf_adds(&b, ts->revoked[i].keyid_hex);
		if (ts->revoked[i].comment != NULL &&
		    ts->revoked[i].comment[0] != '\0') {
			rp_buf_addc(&b, ' ');
			rp_buf_adds(&b, ts->revoked[i].comment);
		}
		rp_buf_addc(&b, '\n');
	}
	p = rp_xprintf("%s/%s", dir, RP_KEYRING_REVOKED);
	rc = rp_write_atomic(p, b.p != NULL ? b.p : "", b.len, 0644, e);
	free(p);
	rp_buf_free(&b);
	return rc;
}

int
rp_trust_init_dir(const char *dir, struct rp_err *e)
{
	struct rp_truststore ts;
	int rc;

	if (rp_mkdir_p(dir, 0755, e) != 0)
		return RP_E_SYSTEM;
	rc = rp_trust_load_dir(dir, &ts, e);
	if (rc != 0)
		return rc;
	rc = rp_trust_save_dir(dir, &ts, e);
	rp_trust_free(&ts);
	return rc;
}

int
rp_trust_populate(const char *src_dir, const char *dst_dir, struct rp_err *e)
{
	struct rp_truststore src, dst;
	char *pubp;
	size_t i;
	int rc;

	pubp = rp_xprintf("%s/%s", src_dir, RP_KEYRING_PUB);
	if (access(pubp, R_OK) != 0) {
		rc = rp_err_sys(e, RP_E_CONFIG, pubp,
		    "keyring public key file is missing");
		free(pubp);
		return rc;
	}
	free(pubp);
	rc = rp_trust_load_dir(src_dir, &src, e);
	if (rc != 0)
		return rc;
	rc = rp_trust_load_dir(dst_dir, &dst, e);
	if (rc != 0) {
		rp_trust_free(&src);
		return rc;
	}
	for (i = 0; i < src.nkeys; i++)
		trust_add_key(&dst, src.keys[i].pub, src.keys[i].comment);
	for (i = 0; i < src.ntrusted; i++)
		trust_add_trusted(&dst, src.trusted[i].keyid,
		    &src.trusted[i].repos, src.trusted[i].has_expiry,
		    src.trusted[i].exp_year, src.trusted[i].exp_month,
		    src.trusted[i].exp_day);
	for (i = 0; i < src.nrevoked; i++)
		trust_add_revoked(&dst, src.revoked[i].keyid,
		    src.revoked[i].comment);
	rc = rp_trust_save_dir(dst_dir, &dst, e);
	rp_trust_free(&src);
	rp_trust_free(&dst);
	return rc;
}

int
rp_trust_import_file(const char *dst_dir, const char *pub_file,
    const struct rp_sl *repos, const char *expiry, struct rp_sl *imported_ids,
    struct rp_err *e)
{
	struct rp_truststore in, dst;
	struct rp_sl eff_repos;
	char *data;
	size_t len, i;
	int has_exp = 0, yy = 0, mm = 0, dd = 0, rc;

	if (expiry != NULL && expiry[0] != '\0') {
		if (parse_ymd(expiry, &yy, &mm, &dd) != 0)
			return rp_err_set(e, RP_E_USAGE, expiry,
			    "bad expiry date (expected YYYY-MM-DD)");
		has_exp = 1;
	}
	rp_sl_init(&eff_repos);
	if (repos != NULL && repos->n > 0) {
		for (i = 0; i < repos->n; i++) {
			if (split_repo_list(repos->v[i], &eff_repos) != 0) {
				rp_sl_free(&eff_repos);
				return rp_err_set(e, RP_E_USAGE, repos->v[i],
				    "bad repository name");
			}
		}
	} else {
		rp_sl_add(&eff_repos, "*");
	}

	rc = rp_read_file(pub_file, RP_SIG_MAXTEXT, &data, &len, e);
	if (rc != 0) {
		rp_sl_free(&eff_repos);
		return rc;
	}
	rp_trust_init(&in);
	rc = rp_trust_parse_pub(data, len, pub_file, &in, e);
	free(data);
	if (rc != 0) {
		rp_sl_free(&eff_repos);
		rp_trust_free(&in);
		return rc;
	}
	if (in.nkeys == 0) {
		rp_sl_free(&eff_repos);
		rp_trust_free(&in);
		return rp_err_set(e, RP_E_CONFIG, pub_file,
		    "no public key found in file");
	}
	rc = rp_trust_load_dir(dst_dir, &dst, e);
	if (rc != 0) {
		rp_sl_free(&eff_repos);
		rp_trust_free(&in);
		return rc;
	}
	for (i = 0; i < in.nkeys; i++) {
		trust_add_key(&dst, in.keys[i].pub, in.keys[i].comment);
		trust_add_trusted(&dst, in.keys[i].keyid, &eff_repos,
		    has_exp, yy, mm, dd);
		if (imported_ids != NULL)
			rp_sl_add(imported_ids, in.keys[i].keyid_hex);
	}
	rc = rp_trust_save_dir(dst_dir, &dst, e);
	rp_sl_free(&eff_repos);
	rp_trust_free(&in);
	rp_trust_free(&dst);
	return rc;
}

int
rp_trust_delete_key(const char *dst_dir, const char *keyid_hex,
    struct rp_err *e)
{
	struct rp_truststore ts;
	unsigned char id[8];
	size_t i, w;
	int found = 0, rc;

	if (rp_hex_decode(keyid_hex, id, 8) != 0)
		return rp_err_set(e, RP_E_USAGE, keyid_hex,
		    "expected a 16-hex-digit key identifier");
	rc = rp_trust_load_dir(dst_dir, &ts, e);
	if (rc != 0)
		return rc;
	for (i = 0, w = 0; i < ts.nkeys; i++) {
		if (memcmp(ts.keys[i].keyid, id, 8) == 0) {
			free(ts.keys[i].comment);
			found = 1;
		} else {
			ts.keys[w++] = ts.keys[i];
		}
	}
	ts.nkeys = w;
	for (i = 0, w = 0; i < ts.ntrusted; i++) {
		if (memcmp(ts.trusted[i].keyid, id, 8) == 0) {
			rp_sl_free(&ts.trusted[i].repos);
			found = 1;
		} else {
			ts.trusted[w++] = ts.trusted[i];
		}
	}
	ts.ntrusted = w;
	if (!found) {
		rp_trust_free(&ts);
		return rp_err_set(e, RP_E_FAIL, keyid_hex,
		    "key identifier not found in trust store");
	}
	rc = rp_trust_save_dir(dst_dir, &ts, e);
	rp_trust_free(&ts);
	return rc;
}

int
rp_trust_is_revoked(const struct rp_truststore *ts,
    const unsigned char keyid[8])
{
	size_t i;

	for (i = 0; i < ts->nrevoked; i++)
		if (memcmp(ts->revoked[i].keyid, keyid, 8) == 0)
			return 1;
	return 0;
}

const struct rp_pubkey_ent *
rp_trust_find_key(const struct rp_truststore *ts,
    const unsigned char keyid[8])
{
	size_t i;

	for (i = 0; i < ts->nkeys; i++)
		if (memcmp(ts->keys[i].keyid, keyid, 8) == 0)
			return &ts->keys[i];
	return NULL;
}

const struct rp_trust_ent *
rp_trust_find_trusted(const struct rp_truststore *ts,
    const unsigned char keyid[8])
{
	size_t i;

	for (i = 0; i < ts->ntrusted; i++)
		if (memcmp(ts->trusted[i].keyid, keyid, 8) == 0)
			return &ts->trusted[i];
	return NULL;
}

/* ---- SigLevel and verification ---- */

int
rp_siglevel_for(const char *spec, int kind)
{
	struct rp_sl w;
	size_t i;
	int level = RP_SIG_NEVER;

	if (spec == NULL || spec[0] == '\0')
		return RP_SIG_NEVER;
	rp_sl_init(&w);
	rp_sl_split_words(&w, spec);
	for (i = 0; i < w.n; i++) {
		const char *t = w.v[i];

		if (strcmp(t, "Never") == 0)
			level = RP_SIG_NEVER;
		else if (strcmp(t, "Optional") == 0)
			level = RP_SIG_OPTIONAL;
		else if (strcmp(t, "Required") == 0)
			level = RP_SIG_REQUIRED;
		else if (kind == RP_SIG_PACKAGE &&
		    strcmp(t, "PackageNever") == 0)
			level = RP_SIG_NEVER;
		else if (kind == RP_SIG_PACKAGE &&
		    strcmp(t, "PackageOptional") == 0)
			level = RP_SIG_OPTIONAL;
		else if (kind == RP_SIG_PACKAGE &&
		    strcmp(t, "PackageRequired") == 0)
			level = RP_SIG_REQUIRED;
		else if (kind == RP_SIG_DATABASE &&
		    strcmp(t, "DatabaseNever") == 0)
			level = RP_SIG_NEVER;
		else if (kind == RP_SIG_DATABASE &&
		    strcmp(t, "DatabaseOptional") == 0)
			level = RP_SIG_OPTIONAL;
		else if (kind == RP_SIG_DATABASE &&
		    strcmp(t, "DatabaseRequired") == 0)
			level = RP_SIG_REQUIRED;
	}
	rp_sl_free(&w);
	return level;
}

static int
is_expired(const struct rp_trust_ent *t, time_t now_utc)
{
	struct tm tm_buf;
	int ny, nm, nd;

	if (!t->has_expiry)
		return 0;
	if (now_utc == 0)
		now_utc = time(NULL);
	if (gmtime_r(&now_utc, &tm_buf) == NULL)
		return 1;
	ny = tm_buf.tm_year + 1900;
	nm = tm_buf.tm_mon + 1;
	nd = tm_buf.tm_mday;
	if (ny != t->exp_year)
		return ny > t->exp_year;
	if (nm != t->exp_month)
		return nm > t->exp_month;
	return nd > t->exp_day;
}

int
rp_sig_verify_file(const struct rp_truststore *ts, const char *file_path,
    const char *sig_path, const char *repo, time_t now_utc,
    char signer_keyid[17], struct rp_err *e)
{
	char *sp = NULL, *raw = NULL;
	size_t rawlen = 0;
	unsigned char keyid[8], sig[64], digest[64];
	char idhex[17];
	const struct rp_pubkey_ent *key;
	const struct rp_trust_ent *tr;
	int rc;

	sp = sig_path != NULL ? rp_xstrdup(sig_path) :
	    rp_xprintf("%s.sig", file_path);
	rc = rp_read_file(sp, 1024, &raw, &rawlen, e);
	if (rc != 0) {
		if (e != NULL)
			e->code = RP_E_VERIFY;
		free(sp);
		return RP_E_VERIFY;
	}
	rc = rp_sig_decode(raw, rawlen, sp, keyid, sig, e);
	free(raw);
	if (rc != 0) {
		free(sp);
		return rc;
	}
	rp_hex_encode(keyid, 8, idhex);

	if (rp_trust_is_revoked(ts, keyid)) {
		free(sp);
		return rp_err_set(e, RP_E_VERIFY, file_path,
		    "signing key %s is revoked", idhex);
	}
	key = rp_trust_find_key(ts, keyid);
	if (key == NULL) {
		free(sp);
		return rp_err_set(e, RP_E_VERIFY, file_path,
		    "signing key %s is not in the trust store", idhex);
	}
	tr = rp_trust_find_trusted(ts, keyid);
	if (tr == NULL) {
		free(sp);
		return rp_err_set(e, RP_E_VERIFY, file_path,
		    "signing key %s is not trusted", idhex);
	}
	if (is_expired(tr, now_utc)) {
		free(sp);
		return rp_err_set(e, RP_E_VERIFY, file_path,
		    "signing key %s expired on %04d-%02d-%02d",
		    idhex, tr->exp_year, tr->exp_month, tr->exp_day);
	}
	if (repo != NULL && repo[0] != '\0' &&
	    !rp_sl_has(&tr->repos, "*") && !rp_sl_has(&tr->repos, repo)) {
		free(sp);
		return rp_err_set(e, RP_E_VERIFY, file_path,
		    "signing key %s is not trusted for repository \"%s\"",
		    idhex, repo);
	}

	rc = rp_sha512_file(file_path, digest, e);
	if (rc != 0) {
		free(sp);
		return rc;
	}
	rc = rp_ed25519_verify_raw(key->pub, digest, 64, sig, e);
	if (rc != 0) {
		if (e != NULL)
			snprintf(e->obj, sizeof e->obj, "%s", file_path);
		free(sp);
		return rc;
	}
	if (signer_keyid != NULL)
		memcpy(signer_keyid, idhex, 17);
	free(sp);
	return 0;
}

int
rp_sig_check_file(const struct rp_truststore *ts, int level,
    const char *file_path, const char *sig_path, const char *repo,
    time_t now_utc, int *status_out, struct rp_err *e)
{
	char *sp;
	int exists, rc;

	if (status_out != NULL)
		*status_out = RP_SIG_SKIPPED;
	if (level == RP_SIG_NEVER)
		return 0;
	sp = sig_path != NULL ? rp_xstrdup(sig_path) :
	    rp_xprintf("%s.sig", file_path);
	exists = access(sp, F_OK) == 0;
	if (!exists) {
		free(sp);
		if (level == RP_SIG_REQUIRED)
			return rp_err_set(e, RP_E_VERIFY, file_path,
			    "required signature file is missing");
		if (status_out != NULL)
			*status_out = RP_SIG_ABSENT;
		return 0;
	}
	rc = rp_sig_verify_file(ts, file_path, sp, repo, now_utc, NULL, e);
	free(sp);
	if (rc != 0)
		return rc;
	if (status_out != NULL)
		*status_out = RP_SIG_VERIFIED;
	return 0;
}
