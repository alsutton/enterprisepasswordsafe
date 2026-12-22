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

import java.io.UnsupportedEncodingException;
import java.security.GeneralSecurityException;
import java.sql.SQLException;
import java.util.ArrayList;
import java.util.Collection;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/**
 * Data access object for the user access control.
 *
 * @author Compaq_Owner
 */

public final class AccessControlDAOGroupPrecedent
	extends AccessControlDAO {

    /**
     * Checks to see if a user has explicit access rights, if they don't
     * check if they have access via a group.
     *
     * @param theUser The user to get the access rights for.
     * @param item The item ID to get the rights for.
     *
     * @return The access control for the user to access the item.
     *
     * @throws GeneralSecurityException Thrown if there is a problem decrypting
     *  the access control data.
     * @throws SQLException Thrown if there is a problem getting the access control
     *  data from the database.
     */

    @Override
	public AccessControl getAccessControl(final User theUser, final AccessControledObject item)
        throws GeneralSecurityException, SQLException {
        AccessControl ac = GroupAccessControlDAO.getInstance().get(theUser, item);
        if  (ac == null) {
            ac = UserAccessControlDAO.getInstance().get(theUser, item);
        }

        return ac;
    }

    /**
     * Checks to see if a user has explicit access rights, if they don't
     * check if they have access via a group.
     *
     * @param theUser The user to get the access rights for.
     * @param itemId The item ID to get the rights for.
     *
     * @return The access control for the user to access the item.
     *
     * @throws GeneralSecurityException Thrown if there is a problem decrypting
     *  the access control data.
     * @throws SQLException Thrown if there is a problem getting the access control
     *  data from the database.
     */

    @Override
	public AccessControl getAccessControl(final User theUser, final String itemId)
        throws GeneralSecurityException, SQLException {
        AccessControl ac = GroupAccessControlDAO.getInstance().get(theUser, itemId);
        if  (ac == null) {
            ac = UserAccessControlDAO.getInstance().get(theUser, itemId);
        }

        return ac;
    }

    /**
     * Checks to see if a user has access rights, via a group or explicitly,
     * for any of a set of items — the batched equivalent of a loop of
     * {@link #getAccessControl(User, String)} calls, using one statement per
     * chunk of item IDs per source instead of one (or several) per item.
     *
     * @param theUser The user to get the access rights for.
     * @param itemIds The item IDs to get the rights for.
     *
     * @return A map of item ID to access control.
     */

    @Override
	public Map<String, AccessControl> getAccessControls(final User theUser, final Collection<String> itemIds)
        throws GeneralSecurityException, SQLException {
        Map<String, AccessControl> accessControls = new HashMap<>();
        if (theUser == null || itemIds == null || itemIds.isEmpty()) {
            return accessControls;
        }

        // Group access first, mirroring getAccessControl.
        accessControls.putAll(GroupAccessControlDAO.getInstance().getForItems(theUser, itemIds));

        // Then explicit user access for the items no group control covers.
        List<String> remaining = new ArrayList<>();
        for (String itemId : itemIds) {
            if (!accessControls.containsKey(itemId)) {
                remaining.add(itemId);
            }
        }

        accessControls.putAll(UserAccessControlDAO.getInstance().getForItems(theUser, remaining));

        return accessControls;
    }

    /**
     * Checks to see if a user has explicit access rights, if they don't
     * check if they have access via a group.
     *
     * @param theUser The user to get the access rights for.
     * @param itemId The item ID to get the rights for.
     *
     * @return The access control for the user to access the item.
     *
     * @throws GeneralSecurityException Thrown if there is a problem decrypting
     *  the access control data.
     * @throws SQLException Thrown if there is a problem getting the access control
     *  data from the database.
     */

    @Override
	public AccessControl getReadAccessControl(final User theUser, final String itemId)
        throws GeneralSecurityException, SQLException {
        AccessControl ac = GroupAccessControlDAO.getInstance().getReadGac(theUser, itemId);
        if  (ac == null) {
            ac = UserAccessControlDAO.getInstance().get(theUser, itemId);
        }

        return ac;
    }

    /**
     * Checks to see if a user has explicit access rights, if they don't
     * check if they have access via a group.
     *
     * @param theUser The user to get the access rights for.
     * @param itemId The item ID to get the rights for.
     *
     * @return The access control for the user to access the item.
     *
     * @throws GeneralSecurityException Thrown if there is a problem decrypting
     *  the access control data.
     * @throws SQLException Thrown if there is a problem getting the access control
     *  data from the database.
     */

    @Override
	public AccessControl getAccessControlEvenIfDisabled(final User theUser, final String itemId)
        throws GeneralSecurityException, SQLException {
        AccessControl ac = GroupAccessControlDAO.getInstance().getGacEvenIfDisabled(theUser, itemId);
        if (ac == null) {
            ac = UserAccessControlDAO.getInstance().get(theUser, itemId);
        }

        return ac;
    }

    /**
     * Delete all the access controls for an item except for the admin group access control.
     *
     * @param item The item to delete the GACs and UACs for.
     *
     * @throws SQLException Thrown if there is a problem deleting the controls.
     */

    @Override
	public void deleteAllForItem(final AccessControledObject item)
    	throws SQLException {
    	GroupAccessControlDAO.getInstance().deleteAllForItem(item);
    	UserAccessControlDAO.getInstance().deleteAllForItem(item);
    }

    private static final class InstanceHolder {
        static final AccessControlDAOGroupPrecedent INSTANCE = new AccessControlDAOGroupPrecedent();
    }

    public static AccessControlDAOGroupPrecedent getInstance() {
        return InstanceHolder.INSTANCE;
    }
}
