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

#include "sdcc.h"
#include "sxdcc.h"

static gboolean
sdcc_is_ws (char c)
{
	return c == ' ' || c == '\t' || c == '\r' || c == '\n';
}

static const char *
sdcc_skip_ws (const char *s)
{
	while (sdcc_is_ws (*s))
		s++;
	return s;
}

static char *
sdcc_next_token (const char **cursor)
{
	const char *start;

	*cursor = sdcc_skip_ws (*cursor);
	if (**cursor == '\0')
		return NULL;

	start = *cursor;
	while (**cursor != '\0' && !sdcc_is_ws (**cursor))
		(*cursor)++;

	return g_strndup (start, *cursor - start);
}

SdccInvitation *
sdcc_invitation_new (const char *text)
{
	SdccInvitation *inv = NULL;
	const char *cursor;
	char *cmd, *connect, *ipstr, *portstr, *token, *pin;
	guint32 ip;
	guint16 port;

	if (text == NULL)
		return NULL;

	cursor = text;
	cmd = sdcc_next_token (&cursor);
	connect = sdcc_next_token (&cursor);
	ipstr = sdcc_next_token (&cursor);
	portstr = sdcc_next_token (&cursor);
	token = sdcc_next_token (&cursor);
	pin = sdcc_next_token (&cursor);

	if (cmd == NULL || g_ascii_strcasecmp (cmd, "SDCC") != 0)
		goto fail;

	if (connect == NULL || g_ascii_strcasecmp (connect, "CONNECT") != 0
	    || ipstr == NULL || !sxdcc_host_decode (ipstr, &ip)
	    || portstr == NULL || !sxdcc_port_decode (portstr, &port)
	    || token == NULL || *token == '\0'
	    || pin == NULL || *pin == '\0')
		goto fail;

	inv = g_new0 (SdccInvitation, 1);
	inv->ip = ip;
	inv->port = port;
	inv->token = token;
	inv->pin = pin;

fail:
	g_free (cmd);
	g_free (connect);
	g_free (ipstr);
	g_free (portstr);
	if (inv == NULL)
	{
		g_free (token);
		g_free (pin);
	}
	return inv;
}

void
sdcc_invitation_free (SdccInvitation *inv)
{
	if (inv == NULL)
		return;

	g_free (inv->token);
	g_free (inv->pin);
	g_free (inv);
}

gboolean
sdcc_is_prompt (const char *line)
{
	const char *p;

	if (line == NULL)
		return FALSE;

	p = line;
	while (*p == ' ' || *p == '\t')
		p++;

	return *p == '>' && (p[1] == '\0' || (p[1] == ' ' && p[2] == '\0'));
}