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
import java.util.ArrayList;
import java.util.Collection;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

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
     * Get the access controls a user holds for a set of items, in as few
     * statements as possible, instead of one (or several) per item via
     * {@link #getAccessControl(User, String)}.
     *
     * <p>
     * The precedence rules of this DAO apply exactly as they would if this
     * method were a loop of single-item lookups: an item resolved through
     * the first-choice store is never passed to the second. Items the user
     * has no access to are absent from the returned map.
     * </p>
     *
     * @param user The user to get the access controls for.
     * @param itemIds The IDs of the items to get the access controls for.
     *
     * @return A map of item ID to access control.
     */
    public Map<String, AccessControl> getAccessControls(final User user, final Collection<String> itemIds)
        throws GeneralSecurityException, SQLException {
        if (user == null || itemIds == null || itemIds.isEmpty()) {
            return new HashMap<>();
        }

        return applyPrecedenceBatched(user, itemIds,
                (theUser, ids) -> UserAccessControlDAO.getInstance().getForItems(theUser, ids),
                (theUser, ids) -> GroupAccessControlDAO.getInstance().getForItems(theUser, ids));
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

    /**
     * The batched copy of the precedence decision: resolve as many items as
     * possible through the store that takes precedence for this DAO, in as
     * few statements as possible, and fall back to the other store for the
     * items the first one did not resolve.
     *
     * @param theUser The user to resolve access for.
     * @param itemIds The item IDs to resolve access for.
     * @param userLookup Batch-looks the items up in the user access control
     *                   store.
     * @param groupLookup Batch-looks the items up in the group access
     *                    control store.
     *
     * @return A map of item ID to access control, holding every item either
     *         store resolves an explicit access control for.
     */
    private Map<String, AccessControl> applyPrecedenceBatched(final User theUser, final Collection<String> itemIds,
            final BatchAccessControlLookup userLookup, final BatchAccessControlLookup groupLookup)
            throws GeneralSecurityException, SQLException {
        boolean userFirst = getPrecedence() == Precedence.USER;

        Map<String, AccessControl> accessControls = new HashMap<>();
        accessControls.putAll(userFirst
                ? userLookup.lookup(theUser, itemIds)
                : groupLookup.lookup(theUser, itemIds));

        List<String> remaining = new ArrayList<>();
        for (String itemId : itemIds) {
            if (!accessControls.containsKey(itemId)) {
                remaining.add(itemId);
            }
        }

        accessControls.putAll(userFirst
                ? groupLookup.lookup(theUser, remaining)
                : userLookup.lookup(theUser, remaining));

        return accessControls;
    }

    /**
     * Batch-looks up a user's access controls to a set of items in one
     * store, in as few statements as possible.
     */
    @FunctionalInterface
    private interface BatchAccessControlLookup {
        Map<String, ? extends AccessControl> lookup(final User user, final Collection<String> itemIds)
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