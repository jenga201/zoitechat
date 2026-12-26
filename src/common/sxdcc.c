/* ZoiteChat
 * Copyright (C) 2026 deepend-tildeclub.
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

#include "sxdcc.h"

#include <string.h>

#ifdef USE_OPENSSL
#include <openssl/evp.h>
#include <openssl/x509v3.h>
#endif

static gboolean
sxdcc_is_ws (char c)
{
	return c == ' ' || c == '\t' || c == '\r' || c == '\n';
}

static const char *
sxdcc_skip_ws (const char *s)
{
	while (sxdcc_is_ws (*s))
		s++;
	return s;
}

/* Extract the next whitespace-delimited token, advancing *cursor past it but
 * leaving *cursor at the first whitespace (or NUL) following the token. */
static char *
sxdcc_next_token (const char **cursor)
{
	const char *start;

	*cursor = sxdcc_skip_ws (*cursor);
	if (**cursor == '\0')
		return NULL;

	start = *cursor;
	while (**cursor != '\0' && !sxdcc_is_ws (**cursor))
		(*cursor)++;

	return g_strndup (start, *cursor - start);
}

/* Parse a base-10 unsigned integer, advancing *cursor past the digits. */
static gboolean
sxdcc_parse_u64 (const char **cursor, guint64 *out)
{
	const char *s = *cursor;
	guint64 value = 0;

	if (!g_ascii_isdigit (*s))
		return FALSE;

	while (g_ascii_isdigit (*s))
	{
		value = value * 10 + (guint64)(*s - '0');
		s++;
	}

	*out = value;
	*cursor = s;
	return TRUE;
}

SxdccInvitation *
sxdcc_invitation_new (const char *text)
{
	SxdccInvitation *inv;
	const char *cursor = text;
	char *cmd, *connect, *ipstr, *portstr, *token, *pin;
	guint32 ip;
	guint16 port;

	if (text == NULL)
		return NULL;

	cmd = sxdcc_next_token (&cursor);
	connect = sxdcc_next_token (&cursor);
	ipstr = sxdcc_next_token (&cursor);
	portstr = sxdcc_next_token (&cursor);
	token = sxdcc_next_token (&cursor);
	pin = sxdcc_next_token (&cursor);

	if (cmd == NULL || g_ascii_strcasecmp (cmd, "SXDCC") != 0)
	{
		g_free (cmd);
		g_free (connect);
		g_free (ipstr);
		g_free (portstr);
		g_free (token);
		g_free (pin);
		return NULL;
	}

	if (connect == NULL || g_ascii_strcasecmp (connect, "CONNECT") != 0
	    || ipstr == NULL || !sxdcc_host_decode (ipstr, &ip)
	    || portstr == NULL || !sxdcc_port_decode (portstr, &port)
	    || token == NULL || *token == '\0'
	    || pin == NULL || *pin == '\0')
	{
		g_free (cmd);
		g_free (connect);
		g_free (ipstr);
		g_free (portstr);
		g_free (token);
		g_free (pin);
		return NULL;
	}

	g_free (cmd);
	g_free (connect);
	g_free (ipstr);
	g_free (portstr);

	inv = g_new0 (SxdccInvitation, 1);
	inv->ip = ip;
	inv->port = port;
	inv->token = token;
	inv->pin = pin;

	return inv;
}

void
sxdcc_invitation_free (SxdccInvitation *inv)
{
	if (inv == NULL)
		return;

	g_free (inv->token);
	g_free (inv->pin);
	g_free (inv);
}

SxdccDataChannel *
sxdcc_data_channel_parse (const char *line)
{
	SxdccDataChannel *dc = NULL;
	const char *cursor;
	const char *quote;
	char *filename = NULL;
	char *ipstr = NULL;
	char *portstr = NULL;
	char *datatoken = NULL;
	guint32 ip;
	guint16 port;

	if (line == NULL || g_ascii_strncasecmp (line, "SEND", 4) != 0)
		return NULL;

	cursor = sxdcc_skip_ws (line + 4);

	if (*cursor != '#')
		return NULL;
	cursor++;

	dc = g_new0 (SxdccDataChannel, 1);

	if (!sxdcc_parse_u64 (&cursor, &dc->pack))
		goto fail;

	cursor = sxdcc_skip_ws (cursor);
	if (!sxdcc_parse_u64 (&cursor, &dc->size))
		goto fail;

	cursor = sxdcc_skip_ws (cursor);
	if (*cursor != '"')
		goto fail;
	cursor++;

	quote = strchr (cursor, '"');
	if (quote == NULL)
		goto fail;

	filename = g_strndup (cursor, quote - cursor);
	cursor = sxdcc_skip_ws (quote + 1);

	ipstr = sxdcc_next_token (&cursor);
	if (ipstr == NULL || !sxdcc_host_decode (ipstr, &ip))
		goto fail;
	g_clear_pointer (&ipstr, g_free);

	cursor = sxdcc_skip_ws (cursor);
	portstr = sxdcc_next_token (&cursor);
	if (portstr == NULL || !sxdcc_port_decode (portstr, &port))
		goto fail;
	g_clear_pointer (&portstr, g_free);

	cursor = sxdcc_skip_ws (cursor);
	datatoken = g_strdup (sxdcc_skip_ws (cursor));

	/* Trim trailing whitespace (the caller normally strips CR/LF, but a bot
	 * may still leave trailing spaces on the datatoken). */
	{
		char *end = datatoken + strlen (datatoken);
		while (end > datatoken && sxdcc_is_ws (end[-1]))
			*--end = '\0';
	}

	if (*datatoken == '\0')
		goto fail;

	dc->filename = filename;
	dc->ip = ip;
	dc->port = port;
	dc->datatoken = datatoken;
	return dc;

fail:
	g_free (filename);
	g_free (ipstr);
	g_free (portstr);
	g_free (datatoken);
	sxdcc_data_channel_free (dc);
	return NULL;
}

void
sxdcc_data_channel_free (SxdccDataChannel *dc)
{
	if (dc == NULL)
		return;

	g_free (dc->filename);
	g_free (dc->datatoken);
	g_free (dc);
}

gboolean
sxdcc_parse_error (const char *line, guint16 *code, char **message)
{
	const char *cursor;
	char *codestr;
	char *end = NULL;
	guint64 value;

	if (line == NULL || g_ascii_strncasecmp (line, "ERR", 3) != 0)
		return FALSE;

	cursor = line + 3;
	codestr = sxdcc_next_token (&cursor);
	if (codestr == NULL)
		return FALSE;

	value = g_ascii_strtoull (codestr, &end, 10);
	if (end == codestr || *end != '\0' || value > G_MAXUINT16)
	{
		g_free (codestr);
		return FALSE;
	}
	g_free (codestr);

	if (code != NULL)
		*code = (guint16) value;
	if (message != NULL)
		*message = g_strdup (sxdcc_skip_ws (cursor));

	return TRUE;
}

static gint
sxdcc_base64url_value (guchar c)
{
	if (c >= 'A' && c <= 'Z')
		return c - 'A';
	if (c >= 'a' && c <= 'z')
		return c - 'a' + 26;
	if (c >= '0' && c <= '9')
		return c - '0' + 52;
	if (c == '-')
		return 62;
	if (c == '_')
		return 63;
	return -1;
}

/* Decode an unpadded base64url string (SXDCC.md §6.1 uses no padding). */
static guint8 *
sxdcc_base64url_decode (const char *in, gsize in_len, gsize *out_len)
{
	guint8 *out;
	guint32 buf = 0;
	gint bits = 0;
	gsize i, o = 0;

	if (in_len % 4 == 1)
		return NULL;

	out = g_malloc ((in_len * 6) / 8 + 1);

	for (i = 0; i < in_len; i++)
	{
		gint value = sxdcc_base64url_value ((guchar) in[i]);

		if (value < 0)
		{
			g_free (out);
			return NULL;
		}

		buf = (buf << 6) | (guint32) value;
		bits += 6;

		while (bits >= 8)
		{
			bits -= 8;
			out[o++] = (guint8) (buf >> bits);
		}
	}

	*out_len = o;
	return out;
}

gboolean
sxdcc_pin_decode (const char *pin, guint8 out[SXDCC_PIN_BYTES])
{
	guint8 *decoded;
	gsize decoded_len;

	if (pin == NULL || g_ascii_strncasecmp (pin, "sha256:", 7) != 0)
		return FALSE;

	decoded = sxdcc_base64url_decode (pin + 7, strlen (pin + 7), &decoded_len);
	if (decoded == NULL)
		return FALSE;

	if (decoded_len != SXDCC_PIN_BYTES)
	{
		g_free (decoded);
		return FALSE;
	}

	memcpy (out, decoded, SXDCC_PIN_BYTES);
	g_free (decoded);
	return TRUE;
}

gboolean
sxdcc_host_decode (const char *text, guint32 *out)
{
	gboolean all_digits = TRUE;
	const char *c;

	if (text == NULL || *text == '\0')
		return FALSE;

	for (c = text; *c != '\0'; c++)
	{
		if (!g_ascii_isdigit (*c))
		{
			all_digits = FALSE;
			break;
		}
	}

	if (all_digits)
	{
		char *end = NULL;
		guint64 value = g_ascii_strtoull (text, &end, 10);

		if (end == text || *end != '\0' || value > G_MAXUINT32)
			return FALSE;

		*out = (guint32) value;
		return TRUE;
	}
	else
	{
		guint32 octets[4];
		gint n = 0;
		const char *p = text;

		while (n < 4)
		{
			char *end = NULL;
			guint64 value;

			if (!g_ascii_isdigit (*p))
				return FALSE;

			value = g_ascii_strtoull (p, &end, 10);
			if (end == p || value > 255)
				return FALSE;

			octets[n++] = (guint32) value;

			if (n < 4)
			{
				if (*end != '.')
					return FALSE;
				p = end + 1;
			}
			else
			{
				p = end;
			}
		}

		if (*p != '\0')
			return FALSE;

		*out = (octets[0] << 24) | (octets[1] << 16)
		     | (octets[2] << 8) | octets[3];
		return TRUE;
	}
}

gboolean
sxdcc_port_decode (const char *text, guint16 *out)
{
	char *end = NULL;
	guint64 value;

	if (text == NULL || *text == '\0')
		return FALSE;

	value = g_ascii_strtoull (text, &end, 10);
	if (end == text || *end != '\0' || value > G_MAXUINT16)
		return FALSE;

	*out = (guint16) value;
	return TRUE;
}

gboolean
sxdcc_constant_time_eq (const guint8 *a, gsize a_len,
						const guint8 *b, gsize b_len)
{
	guint8 diff = 0;
	gsize i;

	if (a_len != b_len)
		return FALSE;

	for (i = 0; i < a_len; i++)
		diff |= a[i] ^ b[i];

	return diff == 0;
}

#ifdef USE_OPENSSL

SSL_CTX *
sxdcc_ssl_ctx_new (void)
{
	SSL_CTX *ctx;

	ctx = SSL_CTX_new (TLS_client_method ());
	if (ctx == NULL)
		return NULL;

	/* SXDCC.md §6: TLS 1.3 only; TLS 1.2 must not be negotiated. */
	SSL_CTX_set_min_proto_version (ctx, TLS1_3_VERSION);

	/* The peer certificate is pinned by sxdcc_verify_peer() after the
	 * handshake, so OpenSSL must not reject the self-signed leaf. */
	SSL_CTX_set_verify (ctx, SSL_VERIFY_NONE, NULL);

	/* Prefer AES-256-GCM, fall back to ChaCha20-Poly1305 (§6). */
	SSL_CTX_set_ciphersuites (ctx, "TLS_AES_256_GCM_SHA384"
	                              ":TLS_CHACHA20_POLY1305_SHA256"
	                              ":TLS_AES_128_GCM_SHA256");

	return ctx;
}

gboolean
sxdcc_verify_cert (X509 *cert, guint32 expected_ip, const guint8 *expected_pin)
{
	X509_NAME *subject, *issuer;
	X509_PUBKEY *pubkey;
	unsigned char *der = NULL;
	int der_len;
	unsigned char digest[EVP_MAX_MD_SIZE];
	unsigned int digest_len = 0;
	EVP_MD_CTX *mdctx = NULL;
	gboolean pin_ok = FALSE;
	gboolean ip_ok = FALSE;
	guint8 expected[4];

	if (cert == NULL)
		return FALSE;

	/* §7.1: self-signed leaf (chain of length 1). */
	subject = X509_get_subject_name (cert);
	issuer = X509_get_issuer_name (cert);
	if (X509_NAME_cmp (subject, issuer) != 0)
		goto out;

	/* §7.1: SPKI pin, compared constant-time. */
	pubkey = X509_get_X509_PUBKEY (cert);
	der_len = i2d_X509_PUBKEY (pubkey, &der);
	if (der_len <= 0 || der == NULL)
		goto out;

	mdctx = EVP_MD_CTX_new ();
	if (mdctx == NULL)
		goto out;

	if (EVP_DigestInit_ex (mdctx, EVP_sha256 (), NULL) != 1
	    || EVP_DigestUpdate (mdctx, der, (size_t) der_len) != 1
	    || EVP_DigestFinal_ex (mdctx, digest, &digest_len) != 1
	    || digest_len != SXDCC_PIN_BYTES)
		goto out;

	pin_ok = sxdcc_constant_time_eq (digest, SXDCC_PIN_BYTES,
									 expected_pin, SXDCC_PIN_BYTES);
	if (!pin_ok)
		goto out;

	/* §7.1: certificate IP SAN == the address we connected to. */
	expected[0] = (guint8) (expected_ip >> 24);
	expected[1] = (guint8) (expected_ip >> 16);
	expected[2] = (guint8) (expected_ip >> 8);
	expected[3] = (guint8) expected_ip;

	{
		STACK_OF(GENERAL_NAME) *sans;
		int count, i;

		sans = X509_get_ext_d2i (cert, NID_subject_alt_name, NULL, NULL);
		if (sans == NULL)
			goto out;

		count = sk_GENERAL_NAME_num (sans);
		for (i = 0; i < count; i++)
		{
			GENERAL_NAME *name = sk_GENERAL_NAME_value (sans, i);

			if (name->type == GEN_IPADD
			    && ASN1_STRING_length (name->d.iPAddress) == 4
			    && memcmp (ASN1_STRING_get0_data (name->d.iPAddress),
						   expected, 4) == 0)
			{
				ip_ok = TRUE;
				break;
			}
		}

		sk_GENERAL_NAME_pop_free (sans, GENERAL_NAME_free);
	}

out:
	if (der != NULL)
		OPENSSL_free (der);
	if (mdctx != NULL)
		EVP_MD_CTX_free (mdctx);

	return pin_ok && ip_ok;
}

gboolean
sxdcc_verify_peer (SSL *ssl, guint32 expected_ip, const guint8 *expected_pin)
{
	X509 *cert;
	gboolean ok;

	cert = SSL_get1_peer_certificate (ssl);
	if (cert == NULL)
		return FALSE;

	ok = sxdcc_verify_cert (cert, expected_ip, expected_pin);
	X509_free (cert);
	return ok;
}

#endif /* USE_OPENSSL */