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

#ifndef ZOITECHAT_SDCC_H
#define ZOITECHAT_SDCC_H

#include <glib.h>

/*
 * Secure DCC Chat (SDCC) client, protocol core.
 *
 * Implements the invitation parsing and interactive-console framing of
 * SDCC.md. The transport security and trust bootstrap are shared with SXDCC
 * (see sxdcc.h), so this module only adds the SDCC-specific message shapes.
 *
 * See IRC/dcc-protocol/SDCC.md for the specification.
 */

/* A parsed "SDCC CONNECT <ip> <port> <token> <pin>" rendezvous invitation. */
typedef struct _SdccInvitation SdccInvitation;
struct _SdccInvitation
{
	guint32 ip;			/* DCC 32-bit address (the integer as sent) */
	guint16 port;		/* shared TLS listener port */
	char *token;		/* single-use rendezvous token (owned) */
	char *pin;			/* "sha256:<base64url>" pin string (owned) */
};

SdccInvitation *sdcc_invitation_new (const char *text);
void sdcc_invitation_free (SdccInvitation *inv);

/*
 * Whether a control line is the bot's "> " ready prompt (SDCC.md §8).
 */
gboolean sdcc_is_prompt (const char *line);

#endif /* ZOITECHAT_SDCC_H */