/*
 * Copyright (c) 2001-2027 Al Sutton
 *
 * Permission to use, copy, modify, and distribute this software for any
 * purpose with or without fee is hereby granted, provided that the above
 * copyright notice and this permission notice appear in all copies.
 *
 * THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
 * WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
 * MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR
 * ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
 * WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
 * ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF
 * OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
 */

package com.enterprisepasswordsafe.engine.users;

/**
 * The hash format a stored login credential is written in, as read from the
 * blob itself.
 *
 * <p>Superseded credentials are rewritten when an account next logs in, which
 * says nothing useful about the accounts that never log in. Counting what is
 * actually stored is the only way an administrator can see the remainder, and
 * the formats have to be named to count them.</p>
 *
 * @see PasswordHasher#classify(byte[])
 */

public enum CredentialFormat {

    /**
     * A single unsalted MD5 of the password. One precomputed table works
     * against every installation that still holds such a row, so the password
     * behind it cannot be assumed secret.
     */
    UNSALTED_MD5(true),

    /**
     * A single round of MD5 over the password and a salt. Brute-forced at GPU
     * speed, and for a password chosen from a dictionary already found.
     */
    SALTED_MD5(true),

    /**
     * PBKDF2-HMAC-SHA256 — the format written now. A credential of this format
     * written with fewer iterations than are used today is still worth
     * re-deriving, but the password behind it is not considered exposed.
     */
    PBKDF2(false),

    /**
     * Not a credential this version can read: null, truncated, or with an
     * unknown version byte. Such a row authenticates nothing, so there is no
     * password of theirs to protect — it needs a database fix, not a policy.
     */
    UNRECOGNISED(false);

    private final boolean passwordConsideredKnown;

    CredentialFormat(final boolean passwordConsideredKnown) {
        this.passwordConsideredKnown = passwordConsideredKnown;
    }

    /**
     * Whether a password stored in this format has to be treated as already
     * known, and so should not be carried into a newer format unchanged.
     *
     * <p>Migrating a credential whose hash is cheap only changes the shape of
     * the stored bytes; if the hash itself could have been cracked, the
     * password has to be replaced as well.</p>
     */
    public boolean isPasswordConsideredKnown() {
        return passwordConsideredKnown;
    }
}
