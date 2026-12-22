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

import com.enterprisepasswordsafe.engine.accesscontrol.AccessControl;
import com.enterprisepasswordsafe.engine.users.UserClassifier;

import java.io.UnsupportedEncodingException;
import java.security.GeneralSecurityException;
import java.sql.SQLException;
import java.util.Collection;
import java.util.Map;

public abstract class AccessControlDAO {

    private final UserClassifier userClassifier = new UserClassifier();

    public abstract AccessControl getAccessControl(final User user, final AccessControledObject item)
        throws GeneralSecurityException, SQLException, UnsupportedEncodingException;

    public abstract AccessControl getAccessControl(final User user, final String itemId)
        throws GeneralSecurityException, SQLException, UnsupportedEncodingException;

    /**
     * Get the access controls a user holds for a set of items, in as few
     * statements as possible, instead of one (or several) per item via
     * {@link #getAccessControl(User, String)}.
     *
     * <p>The precedence rules of the implementing subclass apply exactly as
     * they would if this method were a loop of single-item lookups: an item
     * resolved through the first-choice source is never passed to the
     * second. Items the user has no access to are absent from the returned
     * map.
     *
     * @param user The user to get the access controls for.
     * @param itemIds The IDs of the items to get the access controls for.
     *
     * @return A map of item ID to access control.
     */

    public abstract Map<String, AccessControl> getAccessControls(final User user, final Collection<String> itemIds)
        throws GeneralSecurityException, SQLException;

    public abstract AccessControl getReadAccessControl(final User user, final String itemId)
        throws GeneralSecurityException, SQLException, UnsupportedEncodingException;

    public abstract AccessControl getAccessControlEvenIfDisabled(final User user, final String itemId)
        throws GeneralSecurityException, SQLException, UnsupportedEncodingException;

    public AccessControl getAccessControlUnlockedIfAdmin(final User user, final String itemId)
            throws SQLException, GeneralSecurityException, UnsupportedEncodingException {
        return userClassifier.isPriviledgedUser(user) ?
                AccessControlDAO.getInstance().getAccessControlEvenIfDisabled(user, itemId) :
                AccessControlDAO.getInstance().getAccessControl(user, itemId);
    }

    public abstract void deleteAllForItem(final AccessControledObject item)
    	throws SQLException;

    //------------------------

    public static AccessControlDAO getInstance()
        throws SQLException {
		String precedence = ConfigurationDAO.getValue(ConfigurationOption.PERMISSION_PRECEDENCE);

        return (precedence != null && precedence.equals("G"))
                ? AccessControlDAOGroupPrecedent.getInstance() : AccessControlDAOUserPrecedent.getInstance();
    }
}
