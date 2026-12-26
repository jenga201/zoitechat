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

#ifndef ZOITECHAT_SXDCC_H
#define ZOITECHAT_SXDCC_H

#include <glib.h>

#ifdef USE_OPENSSL
#include <openssl/ssl.h>
#endif

/*
 * Secure eXtended DCC (SXDCC) client, protocol core.
 *
 * This module implements the message parsing, trust bootstrap, and TLS
 * verification pieces of SXDCC.md. It is intentionally self-contained: the
 * only external dependency is GLib (and OpenSSL for the verification helpers),
 * so the protocol can be reviewed and tested in isolation from the rest of
 * ZoiteChat, then wired into the DCC subsystem separately.
 *
 * See IRC/dcc-protocol/SXDCC.md for the specification this module implements.
 */

/* Maximum length of a control-channel line. Mirrors SXDCC.md §9.3. */
#define SXDCC_MAX_CONTROL_LINE 8192

/* Length in bytes of a SPKI pin digest (SHA-256). */
#define SXDCC_PIN_BYTES 32

/* A parsed "SXDCC CONNECT <ip> <port> <token> <pin>" rendezvous invitation. */
typedef struct _SxdccInvitation SxdccInvitation;
struct _SxdccInvitation
{
	guint32 ip;			/* DCC 32-bit address (the integer as sent) */
	guint16 port;		/* TLS listener port */
	char *token;		/* single-use rendezvous token (owned) */
	char *pin;			/* "sha256:<base64url>" pin string (owned) */
};

/* A parsed data-channel "SEND #<pack> <size> \"<name>\" <ip> <port> <token>"
 * line received over the authenticated control channel. */
typedef struct _SxdccDataChannel SxdccDataChannel;
struct _SxdccDataChannel
{
	guint64 pack;		/* base-10 pack number */
	guint64 size;		/* file size in bytes */
	char *filename;		/* double-quoted pack filename, unescaped (owned) */
	guint32 ip;			/* DCC 32-bit address for the data channel */
	guint16 port;		/* 0 means passive/reverse */
	char *datatoken;	/* single-use data-channel token (owned) */
};

SxdccInvitation *sxdcc_invitation_new (const char *text);
void sxdcc_invitation_free (SxdccInvitation *inv);

SxdccDataChannel *sxdcc_data_channel_parse (const char *line);
void sxdcc_data_channel_free (SxdccDataChannel *dc);

gboolean sxdcc_parse_error (const char *line, guint16 *code, char **message);

/*
 * Decode a "sha256:<base64url>" pin into its 32-byte digest. On success
 * returns TRUE and copies the digest into @out (which must be at least
 * SXDCC_PIN_BYTES bytes). The base64url alphabet has no padding.
 */
gboolean sxdcc_pin_decode (const char *pin, guint8 out[SXDCC_PIN_BYTES]);

/*
 * Decode a DCC 32-bit address: either a decimal integer (network-order value)
 * or a dotted-quad IPv4 literal. On success stores the integer value in @out
 * (connect with htonl(), render with the high-to-low octets) and returns TRUE.
 */
gboolean sxdcc_host_decode (const char *text, guint32 *out);

gboolean sxdcc_port_decode (const char *text, guint16 *out);

/*
 * Constant-time byte comparison (no early exit), mirroring SXDCC.md §6.1.
 */
gboolean sxdcc_constant_time_eq (const guint8 *a, gsize a_len,
								 const guint8 *b, gsize b_len);

#ifdef USE_OPENSSL
/*
 * Create a TLS client context restricted to TLS 1.3 with the cipher order
 * required by SXDCC.md §6. The peer certificate is NOT verified here: callers
 * must run sxdcc_verify_peer() after the handshake completes, before sending
 * any application data.
 */
SSL_CTX *sxdcc_ssl_ctx_new (void);

/*
 * Verify a certificate (SXDCC.md §7.1): require a self-signed leaf, match the
 * SPKI pin constant-time, and require an IP SAN equal to @expected_ip. Fails
 * closed (returns FALSE) on any mismatch. Exposed separately from
 * sxdcc_verify_peer() so it can be unit-tested against a generated leaf.
 */
gboolean sxdcc_verify_cert (X509 *cert, guint32 expected_ip,
							const guint8 *expected_pin);

/*
 * Verify a completed TLS 1.3 peer (SXDCC.md §7.1): require a self-signed
 * leaf, match the SPKI pin constant-time, and require an IP SAN equal to
 * @expected_ip. Fails closed (returns FALSE) on any mismatch.
 */
gboolean sxdcc_verify_peer (SSL *ssl, guint32 expected_ip,
							const guint8 *expected_pin);
#endif /* USE_OPENSSL */

#endif /* ZOITECHAT_SXDCC_H */