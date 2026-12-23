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

/**
 * Resolves a user's access to an item from the user access control and
 * group access control stores.
 *
 * <p>
 * The precedence algorithm — consult the store that takes precedence
 * first, falling back to the other store when it holds no explicit access
 * control — lives here, once; subclasses supply only the
 * {@link Precedence} order they apply.
 * </p>
 */
public abstract class AccessControlDAO {

    private final UserClassifier userClassifier = new UserClassifier();

    /**
     * The precedence order this DAO applies: the preferred store is
     * consulted first, and the other store is the fallback when the
     * preferred store has no explicit access control for the user.
     */
    protected abstract Precedence getPrecedence();

    public AccessControl getAccessControl(final User user, final AccessControledObject item)
        throws GeneralSecurityException, SQLException, UnsupportedEncodingException {
        return getAccessControl(user, item.getId());
    }

    public AccessControl getAccessControl(final User user, final String itemId)
        throws GeneralSecurityException, SQLException, UnsupportedEncodingException {
        return applyPrecedence(user, itemId,
                (theUser, id) -> UserAccessControlDAO.getInstance().get(theUser, id),
                (theUser, id) -> GroupAccessControlDAO.getInstance().get(theUser, id));
    }

    public AccessControl getReadAccessControl(final User user, final String itemId)
        throws GeneralSecurityException, SQLException, UnsupportedEncodingException {
        return applyPrecedence(user, itemId,
                (theUser, id) -> UserAccessControlDAO.getInstance().get(theUser, id),
                (theUser, id) -> GroupAccessControlDAO.getInstance().getReadGac(theUser, id));
    }

    public AccessControl getAccessControlEvenIfDisabled(final User user, final String itemId)
        throws GeneralSecurityException, SQLException, UnsupportedEncodingException {
        return applyPrecedence(user, itemId,
                (theUser, id) -> UserAccessControlDAO.getInstance().get(theUser, id),
                (theUser, id) -> GroupAccessControlDAO.getInstance().getGacEvenIfDisabled(theUser, id));
    }

    /**
     * Delete all the access controls for an item except for the admin group
     * access control. The preferred store is deleted first.
     *
     * @param item The item to delete the GACs and UACs for.
     *
     * @throws SQLException Thrown if there is a problem deleting the controls.
     */
    public void deleteAllForItem(final AccessControledObject item)
        throws SQLException {
        if (getPrecedence() == Precedence.USER) {
            UserAccessControlDAO.getInstance().deleteAllForItem(item);
            GroupAccessControlDAO.getInstance().deleteAllForItem(item);
        } else {
            GroupAccessControlDAO.getInstance().deleteAllForItem(item);
            UserAccessControlDAO.getInstance().deleteAllForItem(item);
        }
    }

    //------------------------

    /**
     * The single copy of the precedence decision: look the item up in the
     * store that takes precedence for this DAO, and fall back to the other
     * store when the first has no explicit access control for the user.
     *
     * @param theUser The user to resolve access for.
     * @param itemId The item ID to resolve access for.
     * @param userLookup Looks the item up in the user access control store.
     * @param groupLookup Looks the item up in the group access control store.
     *
     * @return The access control found, or null if neither store holds an
     *         explicit access control for the user.
     */
    private AccessControl applyPrecedence(final User theUser, final String itemId,
            final AccessControlLookup userLookup, final AccessControlLookup groupLookup)
            throws GeneralSecurityException, SQLException {
        boolean userFirst = getPrecedence() == Precedence.USER;
        AccessControlLookup firstLookup = userFirst ? userLookup : groupLookup;
        AccessControlLookup secondLookup = userFirst ? groupLookup : userLookup;

        AccessControl ac = firstLookup.lookup(theUser, itemId);
        if (ac == null) {
            ac = secondLookup.lookup(theUser, itemId);
        }

        return ac;
    }

    /**
     * Looks up a user's access control to an item in one store.
     */
    @FunctionalInterface
    private interface AccessControlLookup {
        AccessControl lookup(final User user, final String itemId)
                throws GeneralSecurityException, SQLException;
    }

    public AccessControl getAccessControlUnlockedIfAdmin(final User user, final String itemId)
            throws SQLException, GeneralSecurityException, UnsupportedEncodingException {
        return userClassifier.isPriviledgedUser(user) ?
                AccessControlDAO.getInstance().getAccessControlEvenIfDisabled(user, itemId) :
                AccessControlDAO.getInstance().getAccessControl(user, itemId);
    }

    public static AccessControlDAO getInstance()
        throws SQLException {
		String precedence = ConfigurationDAO.getValue(ConfigurationOption.PERMISSION_PRECEDENCE);

        return (precedence != null && precedence.equals("G"))
                ? AccessControlDAOGroupPrecedent.getInstance() : AccessControlDAOUserPrecedent.getInstance();
    }
}