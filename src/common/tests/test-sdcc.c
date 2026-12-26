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

#include <glib.h>

#include "../sdcc.h"

static void
test_invitation (void)
{
	SdccInvitation *inv;

	inv = sdcc_invitation_new (
		"SDCC CONNECT 3232235778 30000 tok sha256:abcdefghijklmnopqrstuvwxyz0123456789-ABCD");
	g_assert_nonnull (inv);
	g_assert_cmpuint (inv->ip, ==, 3232235778u);
	g_assert_cmpuint (inv->port, ==, 30000);
	g_assert_cmpstr (inv->token, ==, "tok");
	g_assert_cmpstr (inv->pin, ==,
					 "sha256:abcdefghijklmnopqrstuvwxyz0123456789-ABCD");
	sdcc_invitation_free (inv);
}

static void
test_invitation_rejects (void)
{
	/* An SXDCC invitation is not an SDCC invitation. */
	g_assert_null (sdcc_invitation_new (
		"SXDCC CONNECT 3232235778 30000 tok sha256:abcdefghijklmnopqrstuvwxyz0123456789-ABCD"));
	g_assert_null (sdcc_invitation_new ("SDCC CONNECT bad 30000 tok sha256:abc"));
	g_assert_null (sdcc_invitation_new ("SDCC CHAT tok"));
	g_assert_null (sdcc_invitation_new (NULL));
}

static void
test_prompt_detection (void)
{
	g_assert_true (sdcc_is_prompt ("> "));
	g_assert_true (sdcc_is_prompt (">"));
	g_assert_false (sdcc_is_prompt ("packs: 7"));
	g_assert_false (sdcc_is_prompt (""));
	g_assert_false (sdcc_is_prompt (NULL));
}

int
main (int argc, char *argv[])
{
	g_test_init (&argc, &argv, NULL);

	g_test_add_func ("/sdcc/invitation", test_invitation);
	g_test_add_func ("/sdcc/invitation/rejects", test_invitation_rejects);
	g_test_add_func ("/sdcc/prompt", test_prompt_detection);

	return g_test_run ();
}