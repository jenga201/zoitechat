/* ZoiteChat
 *
 * This program is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation; either version 2 of the License, or
 * (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program; if not, write to the Free Software
 * Foundation, Inc., 51 Franklin St, Fifth Floor, Boston, MA 02110-1301, USA
 */

#include "config.h"

#include <string.h>

#include <glib.h>

#include "../sxdcc.h"

static void
test_invitation_ipv4_int (void)
{
	SxdccInvitation *inv;

	inv = sxdcc_invitation_new ("SXDCC CONNECT 3232235778 40443 9C6fToken sha256:AAAA");
	g_assert_nonnull (inv);
	g_assert_cmpuint (inv->ip, ==, 3232235778u);
	g_assert_cmpuint (inv->port, ==, 40443);
	g_assert_cmpstr (inv->token, ==, "9C6fToken");
	g_assert_cmpstr (inv->pin, ==, "sha256:AAAA");
	sxdcc_invitation_free (inv);
}

static void
test_invitation_dotted_quad (void)
{
	SxdccInvitation *inv;

	inv = sxdcc_invitation_new ("SXDCC CONNECT 192.168.1.2 40443 tok sha256:x");
	g_assert_nonnull (inv);
	g_assert_cmphex (inv->ip, ==, 0xC0A80102);
	sxdcc_invitation_free (inv);
}

static void
test_invitation_lowercase (void)
{
	SxdccInvitation *inv;

	inv = sxdcc_invitation_new ("sxdcc connect 0 1 t p");
	g_assert_nonnull (inv);
	g_assert_cmpuint (inv->ip, ==, 0);
	g_assert_cmpuint (inv->port, ==, 1);
	sxdcc_invitation_free (inv);
}

static void
test_invitation_rejects_other (void)
{
	g_assert_null (sxdcc_invitation_new ("SXDCC SEND #1"));
	g_assert_null (sxdcc_invitation_new ("DCC SEND foo 123 123"));
	g_assert_null (sxdcc_invitation_new ("SXDCC CONNECT nope 1 t p"));
	g_assert_null (sxdcc_invitation_new ("SXDCC CONNECT 1"));
	g_assert_null (sxdcc_invitation_new ("SDCC CONNECT 3232235778 3000 t p"));
	g_assert_null (sxdcc_invitation_new (NULL));
}

static void
test_data_channel_active (void)
{
	SxdccDataChannel *dc;

	dc = sxdcc_data_channel_parse (
		"SEND #7 1234567890 \"series.07.mkv\" 3232235778 40444 token");
	g_assert_nonnull (dc);
	g_assert_cmpuint (dc->pack, ==, 7);
	g_assert_cmpuint (dc->size, ==, G_GUINT64_CONSTANT (1234567890));
	g_assert_cmpstr (dc->filename, ==, "series.07.mkv");
	g_assert_cmphex (dc->ip, ==, 0xC0A80102);
	g_assert_cmpuint (dc->port, ==, 40444);
	g_assert_cmpstr (dc->datatoken, ==, "token");
	sxdcc_data_channel_free (dc);
}

static void
test_data_channel_spaces_in_filename (void)
{
	SxdccDataChannel *dc;

	dc = sxdcc_data_channel_parse ("SEND #1 100 \"my file name.mkv\" 1 2 datatoken");
	g_assert_nonnull (dc);
	g_assert_cmpstr (dc->filename, ==, "my file name.mkv");
	sxdcc_data_channel_free (dc);
}

static void
test_data_channel_passive (void)
{
	SxdccDataChannel *dc;

	dc = sxdcc_data_channel_parse ("SEND #1 100 \"a.bin\" 0 0 token");
	g_assert_nonnull (dc);
	g_assert_cmpuint (dc->port, ==, 0);
	sxdcc_data_channel_free (dc);
}

static void
test_data_channel_rejects (void)
{
	g_assert_null (sxdcc_data_channel_parse ("SEND #7 100 \"a\" 1 2"));
	g_assert_null (sxdcc_data_channel_parse ("SEND 7 100 \"a\" 1 2 t"));
	g_assert_null (sxdcc_data_channel_parse ("SEND #7 \"a\" 1 2 t"));
	g_assert_null (sxdcc_data_channel_parse ("SEND"));
	g_assert_null (sxdcc_data_channel_parse (NULL));
}

static void
test_parse_error (void)
{
	guint16 code = 0;
	char *message = NULL;

	g_assert_true (sxdcc_parse_error ("ERR 404 unknown pack", &code, &message));
	g_assert_cmpuint (code, ==, 404);
	g_assert_cmpstr (message, ==, "unknown pack");
	g_free (message);

	g_assert_false (sxdcc_parse_error ("OK s1", &code, &message));
	g_assert_false (sxdcc_parse_error ("ERR nope", &code, &message));
	g_assert_false (sxdcc_parse_error (NULL, &code, &message));
}

static void
test_pin_decode (void)
{
	guint8 out[SXDCC_PIN_BYTES];
	guint8 zeros[SXDCC_PIN_BYTES] = { 0 };

	/* 32 zero bytes encoded as base64url (43 'A's, no padding). */
	g_assert_true (sxdcc_pin_decode (
		"sha256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", out));
	g_assert_cmpint (memcmp (out, zeros, SXDCC_PIN_BYTES), ==, 0);

	/* Wrong prefix, wrong length, invalid alphabet, padding all fail. */
	g_assert_false (sxdcc_pin_decode (
		"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", out));
	g_assert_false (sxdcc_pin_decode ("sha256:AAAA", out));
	g_assert_false (sxdcc_pin_decode ("sha256:AAAA==", out));
	g_assert_false (sxdcc_pin_decode (NULL, out));
}

static void
test_host_decode (void)
{
	guint32 host;

	g_assert_true (sxdcc_host_decode ("3232235778", &host));
	g_assert_cmpuint (host, ==, 3232235778u);

	g_assert_true (sxdcc_host_decode ("192.168.1.2", &host));
	g_assert_cmphex (host, ==, 0xC0A80102);

	g_assert_false (sxdcc_host_decode ("nope", &host));
	g_assert_false (sxdcc_host_decode ("999.1.1.1", &host));
	g_assert_false (sxdcc_host_decode ("1.2.3.4.5", &host));
	g_assert_false (sxdcc_host_decode ("", &host));
	g_assert_false (sxdcc_host_decode (NULL, &host));
}

static void
test_port_decode (void)
{
	guint16 port;

	g_assert_true (sxdcc_port_decode ("40443", &port));
	g_assert_cmpuint (port, ==, 40443);
	g_assert_false (sxdcc_port_decode ("65536", &port));
	g_assert_false (sxdcc_port_decode ("", &port));
	g_assert_false (sxdcc_port_decode (NULL, &port));
}

static void
test_constant_time_eq (void)
{
	guint8 a[4] = { 1, 2, 3, 4 };
	guint8 b[4] = { 1, 2, 3, 4 };
	guint8 c[4] = { 1, 2, 3, 5 };
	guint8 d[3] = { 1, 2, 3 };

	g_assert_true (sxdcc_constant_time_eq (a, sizeof a, b, sizeof b));
	g_assert_false (sxdcc_constant_time_eq (a, sizeof a, c, sizeof c));
	g_assert_false (sxdcc_constant_time_eq (a, sizeof a, d, sizeof d));
}

#ifdef USE_OPENSSL

#include <openssl/evp.h>
#include <openssl/x509v3.h>

static EVP_PKEY *
make_ed25519_key (void)
{
	EVP_PKEY_CTX *ctx;
	EVP_PKEY *pkey = NULL;

	ctx = EVP_PKEY_CTX_new_id (EVP_PKEY_ED25519, NULL);
	g_assert_nonnull (ctx);
	g_assert_cmpint (EVP_PKEY_keygen_init (ctx), ==, 1);
	g_assert_cmpint (EVP_PKEY_keygen (ctx, &pkey), ==, 1);
	EVP_PKEY_CTX_free (ctx);
	return pkey;
}

static X509 *
make_self_signed_leaf (EVP_PKEY *pkey, const char *ip)
{
	X509 *cert;
	X509_NAME *name;
	X509_EXTENSION *ext;
	char san[128];

	cert = X509_new ();
	g_assert_nonnull (cert);

	/* Version 3 is required for the subjectAltName extension. */
	g_assert_cmpint (X509_set_version (cert, 2), ==, 1);
	g_assert_cmpint (X509_set_pubkey (cert, pkey), ==, 1);

	name = X509_get_subject_name (cert);
	X509_NAME_add_entry_by_txt (name, "CN", MBSTRING_ASC,
								(const unsigned char *) "sxdcc-test",
								-1, -1, 0);
	g_assert_cmpint (X509_set_issuer_name (cert, name), ==, 1);

	g_assert_nonnull (X509_gmtime_adj (X509_get_notBefore (cert), 0));
	g_assert_nonnull (X509_gmtime_adj (X509_get_notAfter (cert), 3600));
	g_assert_cmpint (ASN1_INTEGER_set (X509_get_serialNumber (cert), 1), ==, 1);

	g_snprintf (san, sizeof san, "IP:%s", ip);
	ext = X509V3_EXT_conf_nid (NULL, NULL, NID_subject_alt_name, san);
	g_assert_nonnull (ext);
	g_assert_cmpint (X509_add_ext (cert, ext, -1), ==, 1);
	X509_EXTENSION_free (ext);

	/* Ed25519 requires a NULL digest (its scheme is implied by the key). */
	g_assert_cmpint (X509_sign (cert, pkey, NULL), >, 0);
	return cert;
}

static void
compute_pin (X509 *cert, guint8 out[SXDCC_PIN_BYTES])
{
	X509_PUBKEY *pubkey = X509_get_X509_PUBKEY (cert);
	unsigned char *der = NULL;
	int der_len = i2d_X509_PUBKEY (pubkey, &der);
	unsigned char digest[EVP_MAX_MD_SIZE];
	unsigned int digest_len = 0;
	EVP_MD_CTX *mdctx;

	g_assert_cmpint (der_len, >, 0);

	mdctx = EVP_MD_CTX_new ();
	g_assert_nonnull (mdctx);
	g_assert_cmpint (EVP_DigestInit_ex (mdctx, EVP_sha256 (), NULL), ==, 1);
	g_assert_cmpint (EVP_DigestUpdate (mdctx, der, (size_t) der_len), ==, 1);
	g_assert_cmpint (EVP_DigestFinal_ex (mdctx, digest, &digest_len), ==, 1);
	g_assert_cmpuint (digest_len, ==, SXDCC_PIN_BYTES);

	memcpy (out, digest, SXDCC_PIN_BYTES);
	EVP_MD_CTX_free (mdctx);
	OPENSSL_free (der);
}

static void
test_verify_cert (void)
{
	EVP_PKEY *pkey;
	X509 *cert;
	guint8 pin[SXDCC_PIN_BYTES];
	guint8 wrong_pin[SXDCC_PIN_BYTES];

	pkey = make_ed25519_key ();
	cert = make_self_signed_leaf (pkey, "192.168.1.2");
	compute_pin (cert, pin);

	/* Correct pin + correct IP passes. */
	g_assert_true (sxdcc_verify_cert (cert, 0xC0A80102, pin));

	/* Wrong pin fails. */
	memcpy (wrong_pin, pin, SXDCC_PIN_BYTES);
	wrong_pin[0] ^= 0xFF;
	g_assert_false (sxdcc_verify_cert (cert, 0xC0A80102, wrong_pin));

	/* Wrong IP fails. */
	g_assert_false (sxdcc_verify_cert (cert, 0x0A000001, pin));

	X509_free (cert);
	EVP_PKEY_free (pkey);
}

#endif /* USE_OPENSSL */

int
main (int argc, char *argv[])
{
	g_test_init (&argc, &argv, NULL);

	g_test_add_func ("/sxdcc/invitation/ipv4-int", test_invitation_ipv4_int);
	g_test_add_func ("/sxdcc/invitation/dotted-quad", test_invitation_dotted_quad);
	g_test_add_func ("/sxdcc/invitation/lowercase", test_invitation_lowercase);
	g_test_add_func ("/sxdcc/invitation/rejects", test_invitation_rejects_other);
	g_test_add_func ("/sxdcc/data-channel/active", test_data_channel_active);
	g_test_add_func ("/sxdcc/data-channel/spaces", test_data_channel_spaces_in_filename);
	g_test_add_func ("/sxdcc/data-channel/passive", test_data_channel_passive);
	g_test_add_func ("/sxdcc/data-channel/rejects", test_data_channel_rejects);
	g_test_add_func ("/sxdcc/parse-error", test_parse_error);
	g_test_add_func ("/sxdcc/pin/decode", test_pin_decode);
	g_test_add_func ("/sxdcc/host/decode", test_host_decode);
	g_test_add_func ("/sxdcc/port/decode", test_port_decode);
	g_test_add_func ("/sxdcc/constant-time-eq", test_constant_time_eq);
#ifdef USE_OPENSSL
	g_test_add_func ("/sxdcc/verify-cert", test_verify_cert);
#endif

	return g_test_run ();
}