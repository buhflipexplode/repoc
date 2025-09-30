/* SPDX-License-Identifier: 0BSD */
/* Copyright 2025 buhflipexplode */
#include "posix.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "sig.h"
#include "test.h"

/* RFC 8032 Section 7.1 Ed25519 test vectors (TEST 1, TEST 2, TEST 3). */
static void
test_rfc8032_vectors(void)
{
	struct vec {
		const char *sk;
		const char *pk;
		const char *msg;
		const char *sig;
	};
	static const struct vec vecs[] = {
		{
			/* TEST 1: empty message */
			"9d61b19deffd5a60ba844af492ec2cc4"
			"4449c5697b326919703bac031cae7f60",
			"d75a980182b10ab7d54bfed3c964073a"
			"0ee172f3daa62325af021a68f707511a",
			"",
			"e5564300c360ac729086e2cc806e828a"
			"84877f1eb8e5d974d873e06522490155"
			"5fb8821590a33bacc61e39701cf9b46b"
			"d25bf5f0595bbe24655141438e7a100b"
		},
		{
			/* TEST 2: 1-byte message 0x72 */
			"4ccd089b28ff96da9db6c346ec114e0f"
			"5b8a319f35aba624da8cf6ed4fb8a6fb",
			"3d4017c3e843895a92b70aa74d1b7ebc"
			"9c982ccf2ec4968cc0cd55f12af4660c",
			"72",
			"92a009a9f0d4cab8720e820b5f642540"
			"a2b27b5416503f8fb3762223ebdb69da"
			"085ac1e43e15996e458f3613d0f11d8c"
			"387b2eaeb4302aeeb00d291612bb0c00"
		},
		{
			/* TEST 3: 2-byte message 0xaf82 */
			"c5aa8df43f9f837bedb7442f31dcb7b1"
			"66d38535076f094b85ce3a2e0b4458f7",
			"fc51cd8e6218a1a38da47ed00230f058"
			"0816ed13ba3303ac5deb911548908025",
			"af82",
			"6291d657deec24024827e69c3abe01a3"
			"0ce548a284743a445e3680d7db5ac3ac"
			"18ff9b538d16f290ae67f760984dc659"
			"4a7c15e9716ed28dc027beceea1ec40a"
		}
	};
	size_t i;

	for (i = 0; i < sizeof vecs / sizeof vecs[0]; i++) {
		unsigned char sk[32], pk[32], want_pk[32], sig[64], want_sig[64];
		unsigned char msg[16];
		size_t mlen = strlen(vecs[i].msg) / 2;
		struct rp_err e;

		CHECK_INT(rp_hex_decode(vecs[i].sk, sk, 32), 0);
		CHECK_INT(rp_hex_decode(vecs[i].pk, want_pk, 32), 0);
		CHECK_INT(rp_hex_decode(vecs[i].sig, want_sig, 64), 0);
		if (mlen > 0)
			CHECK_INT(rp_hex_decode(vecs[i].msg, msg, mlen), 0);
		CHECK_INT(rp_ed25519_pubkey_from_seed(sk, pk, &e), 0);
		CHECK(memcmp(pk, want_pk, 32) == 0);
		CHECK_INT(rp_ed25519_sign_raw(sk, msg, mlen, sig, &e), 0);
		CHECK(memcmp(sig, want_sig, 64) == 0);
		CHECK_INT(rp_ed25519_verify_raw(pk, msg, mlen, sig, &e), 0);
		/* Flip a bit in the signature */
		sig[31] ^= 0x01;
		CHECK_INT(rp_ed25519_verify_raw(pk, msg, mlen, sig, &e),
		    RP_E_VERIFY);
	}
}

static void
test_b64_and_wire(void)
{
	unsigned char pub[32], dec[32], keyid[8], sig[64], wire[RP_SIG_SIZE];
	unsigned char kid2[8], sig2[64];
	char b64[45];
	struct rp_err e;
	size_t i;

	for (i = 0; i < 32; i++)
		pub[i] = (unsigned char)(i * 7 + 3);
	rp_b64_encode_32(pub, b64);
	CHECK_INT(strlen(b64), 44);
	CHECK_INT(rp_b64_decode_32(b64, dec), 0);
	CHECK(memcmp(pub, dec, 32) == 0);
	/* Reject bad lengths, bad padding, non-zero trailing bits, bad chars */
	CHECK_INT(rp_b64_decode_32("short", dec), -1);
	b64[43] = 'A';
	CHECK_INT(rp_b64_decode_32(b64, dec), -1);
	rp_b64_encode_32(pub, b64);
	b64[42] = 'B'; /* non-canonical low 2 bits */
	CHECK_INT(rp_b64_decode_32(b64, dec), -1);
	rp_b64_encode_32(pub, b64);
	b64[0] = '!';
	CHECK_INT(rp_b64_decode_32(b64, dec), -1);

	rp_sig_keyid(pub, keyid);
	memset(sig, 0x5a, sizeof sig);
	rp_sig_encode(keyid, sig, wire);
	CHECK_INT(wire[0], 'C');
	CHECK_INT(wire[1], 'S');
	CHECK_INT(rp_sig_decode(wire, sizeof wire, "s", kid2, sig2, &e), 0);
	CHECK(memcmp(keyid, kid2, 8) == 0);
	CHECK(memcmp(sig, sig2, 64) == 0);
	/* Wrong lengths and wrong magic */
	CHECK_INT(rp_sig_decode(wire, 73, "s", kid2, sig2, &e), RP_E_VERIFY);
	CHECK_INT(rp_sig_decode(wire, 75, "s", kid2, sig2, &e), RP_E_VERIFY);
	CHECK_INT(rp_sig_decode(wire, 0, "s", kid2, sig2, &e), RP_E_VERIFY);
	wire[0] = 'X';
	CHECK_INT(rp_sig_decode(wire, 74, "s", kid2, sig2, &e), RP_E_VERIFY);

	/* Owner-approved names check */
	CHECK_STR(RP_KEYRING_DIR, "usr/share/repoc/keyrings");
	CHECK_STR(RP_KEYRING_PUB, "curve.pub");
	CHECK_STR(RP_KEYRING_TRUSTED, "curve-trusted");
	CHECK_STR(RP_KEYRING_REVOKED, "curve-revoked");
	CHECK_STR(RP_VALIDATION_ED25519, "ed25519");
}

static void
test_keygen_sign_trust(void)
{
	char tmp[] = "/tmp/rp-t-sig-XXXXXX";
	char *sec, *pub, *sec2, *pub2, *tdir, *kdir, *dataf, *sigf, *p;
	char id1[17], id2[17], signer[17], sha512[129];
	struct stat st;
	struct rp_truststore ts;
	struct rp_sl repos, ids;
	struct rp_err e;
	int sigst;

	CHECK(mkdtemp(tmp) != NULL);
	sec = rp_xprintf("%s/k1.pem", tmp);
	pub = rp_xprintf("%s/k1.pub", tmp);
	sec2 = rp_xprintf("%s/k2.pem", tmp);
	pub2 = rp_xprintf("%s/k2.pub", tmp);
	tdir = rp_xprintf("%s/trust", tmp);
	kdir = rp_xprintf("%s/usr/share/repoc/keyrings", tmp);
	dataf = rp_xprintf("%s/pkg.bin", tmp);
	sigf = rp_xprintf("%s/pkg.bin.sig", tmp);

	/* Empty passphrase refused */
	CHECK_INT(rp_sig_keygen(sec, pub, "", "c", id1, &e), RP_E_USAGE);

	/* Generate key 1 and verify file permissions + PEM header */
	CHECK_INT(rp_sig_keygen(sec, pub, "hunter2", "Curve Test Key 1",
	    id1, &e), 0);
	CHECK_INT(strlen(id1), 16);
	CHECK(stat(sec, &st) == 0);
	CHECK_INT((unsigned)st.st_mode & 0777u, 0600u);
	{
		char *pem;
		size_t plen;

		CHECK_INT(rp_read_file(sec, 65536, &pem, &plen, &e), 0);
		CHECK(strstr(pem, "BEGIN ENCRYPTED PRIVATE KEY") != NULL);
		free(pem);
	}
	CHECK_INT(rp_sig_keygen(sec2, pub2, "secondpass", "Extra Key 2",
	    id2, &e), 0);
	CHECK(strcmp(id1, id2) != 0);

	/* Target file and signing */
	CHECK_INT(rp_write_atomic(dataf, "payload-for-ed25519\n", 20, 0644, &e),
	    0);
	/* Wrong passphrase refused */
	CHECK_INT(rp_sig_sign_file(dataf, sigf, sec, "wrongpass", NULL, &e),
	    RP_E_VERIFY);
	/* Correct passphrase succeeds and writes 74-byte "CS" signature */
	CHECK_INT(rp_sig_sign_file(dataf, sigf, sec, "hunter2", sha512, &e), 0);
	CHECK_INT(strlen(sha512), 128);
	CHECK(stat(sigf, &st) == 0);
	CHECK_INT((long)st.st_size, 74);

	/* Trust store init & import key1 for core only */
	CHECK_INT(rp_trust_init_dir(tdir, &e), 0);
	rp_sl_init(&repos);
	rp_sl_add(&repos, "core");
	rp_sl_init(&ids);
	CHECK_INT(rp_trust_import_file(tdir, pub, &repos, "2026-06-15", &ids,
	    &e), 0);
	CHECK_INT(ids.n, 1);
	CHECK_STR(ids.v[0], id1);
	rp_sl_free(&repos);
	rp_sl_free(&ids);

	CHECK_INT(rp_trust_load_dir(tdir, &ts, &e), 0);
	/* Valid before expiry (2026-06-15 12:00:00 UTC = 1781524800) */
	CHECK_INT(rp_sig_verify_file(&ts, dataf, sigf, "core",
	    (time_t)1781524800, signer, &e), 0);
	CHECK_STR(signer, id1);
	/* Not trusted for extra */
	CHECK_INT(rp_sig_verify_file(&ts, dataf, sigf, "extra",
	    (time_t)1781524800, NULL, &e), RP_E_VERIFY);
	CHECK(strstr(e.msg, "not trusted for repository") != NULL);
	/* Expired next day (2026-06-16 00:00:01 UTC = 1781568001) */
	CHECK_INT(rp_sig_verify_file(&ts, dataf, sigf, "core",
	    (time_t)1781568001, NULL, &e), RP_E_VERIFY);
	CHECK(strstr(e.msg, "expired") != NULL);

	/* Flip a bit in signature */
	{
		char *raw;
		size_t rlen;

		CHECK_INT(rp_read_file(sigf, 1024, &raw, &rlen, &e), 0);
		raw[20] ^= 0x80;
		CHECK_INT(rp_write_atomic(sigf, raw, rlen, 0644, &e), 0);
		CHECK_INT(rp_sig_verify_file(&ts, dataf, sigf, "core",
		    (time_t)1781524800, NULL, &e), RP_E_VERIFY);
		/* Flip a bit in keyid */
		raw[20] ^= 0x80;
		raw[3] ^= 0x01;
		CHECK_INT(rp_write_atomic(sigf, raw, rlen, 0644, &e), 0);
		CHECK_INT(rp_sig_verify_file(&ts, dataf, sigf, "core",
		    (time_t)1781524800, NULL, &e), RP_E_VERIFY);
		/* Restore good sig, then flip bit in data file */
		raw[3] ^= 0x01;
		CHECK_INT(rp_write_atomic(sigf, raw, rlen, 0644, &e), 0);
		free(raw);
		CHECK_INT(rp_write_atomic(dataf, "payload-for-ed25518\n", 20,
		    0644, &e), 0);
		CHECK_INT(rp_sig_verify_file(&ts, dataf, sigf, "core",
		    (time_t)1781524800, NULL, &e), RP_E_VERIFY);
		/* Restore good data file */
		CHECK_INT(rp_write_atomic(dataf, "payload-for-ed25519\n", 20,
		    0644, &e), 0);
	}

	/* SigLevel policy matrix */
	CHECK_INT(rp_siglevel_for("Never", RP_SIG_PACKAGE), RP_SIG_NEVER);
	CHECK_INT(rp_siglevel_for("Required DatabaseNever", RP_SIG_PACKAGE),
	    RP_SIG_REQUIRED);
	CHECK_INT(rp_siglevel_for("Required DatabaseNever", RP_SIG_DATABASE),
	    RP_SIG_NEVER);
	CHECK_INT(rp_siglevel_for("Optional DatabaseRequired", RP_SIG_DATABASE),
	    RP_SIG_REQUIRED);
	CHECK_INT(rp_sig_check_file(&ts, RP_SIG_NEVER, dataf, "/nonexistent",
	    "core", (time_t)1781524800, &sigst, &e), 0);
	CHECK_INT(sigst, RP_SIG_SKIPPED);
	CHECK_INT(rp_sig_check_file(&ts, RP_SIG_OPTIONAL, dataf, "/nonexistent",
	    "core", (time_t)1781524800, &sigst, &e), 0);
	CHECK_INT(sigst, RP_SIG_ABSENT);
	CHECK_INT(rp_sig_check_file(&ts, RP_SIG_REQUIRED, dataf, "/nonexistent",
	    "core", (time_t)1781524800, &sigst, &e), RP_E_VERIFY);
	CHECK_INT(rp_sig_check_file(&ts, RP_SIG_REQUIRED, dataf, sigf,
	    "core", (time_t)1781524800, &sigst, &e), 0);
	CHECK_INT(sigst, RP_SIG_VERIFIED);
	rp_trust_free(&ts);

	/* Keyring populate + revocation always overrides trust */
	CHECK_INT(rp_mkdir_p(kdir, 0755, &e), 0);
	{
		char *p1, *p2, *comb, *tr, *rv;
		size_t l1, l2;

		CHECK_INT(rp_read_file(pub, 4096, &p1, &l1, &e), 0);
		CHECK_INT(rp_read_file(pub2, 4096, &p2, &l2, &e), 0);
		comb = rp_xprintf("%s%s", p1, p2);
		p = rp_xprintf("%s/%s", kdir, RP_KEYRING_PUB);
		CHECK_INT(rp_write_atomic(p, comb, strlen(comb), 0644, &e), 0);
		free(p);
		free(comb);
		free(p1);
		free(p2);

		tr = rp_xprintf("%s *\n%s core,extra\n", id1, id2);
		p = rp_xprintf("%s/%s", kdir, RP_KEYRING_TRUSTED);
		CHECK_INT(rp_write_atomic(p, tr, strlen(tr), 0644, &e), 0);
		free(p);
		free(tr);

		rv = rp_xprintf("%s compromised\n", id1);
		p = rp_xprintf("%s/%s", kdir, RP_KEYRING_REVOKED);
		CHECK_INT(rp_write_atomic(p, rv, strlen(rv), 0644, &e), 0);
		free(p);
		free(rv);
	}
	CHECK_INT(rp_trust_populate(kdir, tdir, &e), 0);
	CHECK_INT(rp_trust_load_dir(tdir, &ts, &e), 0);
	/* id1 is revoked even though curve-trusted lists it! */
	CHECK_INT(rp_sig_verify_file(&ts, dataf, sigf, "core", 0, NULL, &e),
	    RP_E_VERIFY);
	CHECK(strstr(e.msg, "revoked") != NULL);
	/* id2 works */
	CHECK_INT(rp_sig_sign_file(dataf, sigf, sec2, "secondpass", NULL, &e),
	    0);
	CHECK_INT(rp_sig_verify_file(&ts, dataf, sigf, "core", 0, signer, &e),
	    0);
	CHECK_STR(signer, id2);
	rp_trust_free(&ts);

	/* Delete id2 -> no longer trusted */
	CHECK_INT(rp_trust_delete_key(tdir, id2, &e), 0);
	CHECK_INT(rp_trust_load_dir(tdir, &ts, &e), 0);
	CHECK_INT(rp_sig_verify_file(&ts, dataf, sigf, "core", 0, NULL, &e),
	    RP_E_VERIFY);
	rp_trust_free(&ts);

	{
		char *cmd = rp_xprintf("rm -rf %s", tmp);

		CHECK(system(cmd) == 0);
		free(cmd);
	}
	free(sec);
	free(pub);
	free(sec2);
	free(pub2);
	free(tdir);
	free(kdir);
	free(dataf);
	free(sigf);
}

int
main(void)
{
	T_BEGIN("sig");
	test_rfc8032_vectors();
	test_b64_and_wire();
	test_keygen_sign_trust();
	return t_done();
}
