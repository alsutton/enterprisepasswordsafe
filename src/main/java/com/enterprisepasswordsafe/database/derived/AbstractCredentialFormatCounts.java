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

package com.enterprisepasswordsafe.database.derived;

import org.immutables.value.Value;

/**
 * How many stored login credentials are written in each hash format.
 *
 * <p>A credential left in a superseded format is re-hashed the next time the
 * account logs in, which is the whole of the migration — and the whole of its
 * weakness: an account nobody logs into stays as it is forever, and there is no
 * way to see that without counting what is stored. These are those counts.</p>
 *
 * <p>{@link #requiringNewPassword()} is the number that needs an administrator,
 * rather than a login: credentials hashed so cheaply that the password behind
 * them has to be assumed known.</p>
 */
@Value.Immutable
public abstract class AbstractCredentialFormatCounts {

    /** Credentials that are a single unsalted MD5. */
    @Value.Default
    public int getUnsaltedMd5() {
        return 0;
    }

    /** Credentials that are one round of MD5 over the password and a salt. */
    @Value.Default
    public int getSaltedMd5() {
        return 0;
    }

    /** Credentials that are PBKDF2-HMAC-SHA256, however many iterations. */
    @Value.Default
    public int getPbkdf2() {
        return 0;
    }

    /**
     * The PBKDF2 credentials whose cost falls short of what is used now, which
     * is a subset of {@link #getPbkdf2()}.
     */
    @Value.Default
    public int getBehindOnCost() {
        return 0;
    }

    /** Stored values that are not credentials this version can read. */
    @Value.Default
    public int getUnrecognised() {
        return 0;
    }

    /**
     * The accounts whose stored hash should be treated as already broken, so
     * that re-hashing the same password into a better format achieves nothing:
     * the password itself has to change.
     */
    public int requiringNewPassword() {
        return getUnsaltedMd5() + getSaltedMd5();
    }

    /**
     * The accounts whose stored credential changes shape when they next log in,
     * whether or not their password should change too.
     */
    public int superseded() {
        return requiringNewPassword() + getBehindOnCost();
    }
}
