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

package com.enterprisepasswordsafe.database;

/**
 * Access control resolution with group precedence: the groups' access
 * controls are consulted first, and the user's own access controls are the
 * fallback when no group holds an explicit access control for the item.
 *
 * <p>
 * The resolution algorithm lives in {@link AccessControlDAO}; this class
 * only selects the order.
 * </p>
 */
public final class AccessControlDAOGroupPrecedent
	extends AccessControlDAO {

    @Override
	protected Precedence getPrecedence() {
        return Precedence.GROUP;
    }

    //------------------------

    private static final class InstanceHolder {
        static final AccessControlDAOGroupPrecedent INSTANCE = new AccessControlDAOGroupPrecedent();
    }

    public static AccessControlDAOGroupPrecedent getInstance() {
        return InstanceHolder.INSTANCE;
    }
}
