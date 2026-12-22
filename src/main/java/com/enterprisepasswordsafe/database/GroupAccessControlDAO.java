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

import com.enterprisepasswordsafe.database.schema.AccessControlDAOInterface;
import com.enterprisepasswordsafe.engine.AccessControlDecryptor;
import com.enterprisepasswordsafe.engine.accesscontrol.GroupAccessControl;
import com.enterprisepasswordsafe.engine.accesscontrol.PasswordPermission;
import com.enterprisepasswordsafe.engine.utils.KeyUtils;

import java.io.UnsupportedEncodingException;
import java.security.GeneralSecurityException;
import java.security.PrivateKey;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.ArrayList;
import java.util.Collection;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;

/**
 * Data access object for GroupAccessControl objects.
 */

public class GroupAccessControlDAO
    extends AbstractAccessControlDAO
        implements AccessControlDAOInterface<Group, GroupAccessControl> {

    /**
     * The fields needed to construct a GroupAccessControl from a ResultSet.
     */

    public static final String GAC_FIELDS = " gac.item_id, gac.mkey, gac.rkey, gac.group_id ";

    /**
     * The SQL to delete a GAC.
     */

    private static final String DELETE_SQL =
            "DELETE FROM group_access_control WHERE group_id = ? AND item_id = ?";

    /**
     * The SQL to delete all GACs for an item.
     */

    private static final String DELETE_ALL_FOR_ITEM_SQL =
            "DELETE FROM group_access_control WHERE item_id = ? AND group_id <> '"+Group.ADMIN_GROUP_ID+"'";

    /**
     * SQL To get the GAC allowing a user full access to a item.
     */

    private static final String GET_GROUP_FOR_FULL_GAC_SQL =
            "SELECT " + GAC_FIELDS + " FROM group_access_control gac, membership mem "
            + "WHERE mem.user_id = ? AND gac.item_id = ?  AND gac.group_id = mem.group_id "
            + "  AND gac.rkey IS NOT NULL AND gac.mkey IS NOT NULL ORDER BY gac.group_id";

    /**
     * SQL To get the GAC allowing a user full access to a item.
     */

    private static final String GET_GROUP_FOR_FULL_GAC_INCLUDING_DISABLED_SQL =
            "SELECT " + GAC_FIELDS + " FROM group_access_control gac, membership mem "
            + "WHERE mem.user_id = ? AND gac.item_id = ? AND gac.group_id = mem.group_id "
            + "  AND gac.rkey IS NOT NULL AND gac.mkey IS NOT NULL ";

    /**
     * SQL To get the GAC allowing a user read access to a item.
     */

    private static final String GET_GROUP_FOR_GAC_SQL =
            "SELECT " + GAC_FIELDS + "  FROM group_access_control gac, membership mem "
            + " WHERE mem.user_id = ? AND mem.group_id = gac.group_id AND gac.item_id = ? AND gac.rkey IS NOT NULL ";

    /**
     * SQL to get all the full-access group controls a user holds, via group
     * membership, for a set of items in one go. The IN clause (appended by
     * {@link #getForItems}) keeps this to one statement per chunk of item
     * IDs rather than one per item. Ordered by item and group id so that the
     * first row for each item is the one
     * {@link #GET_GROUP_FOR_FULL_GAC_SQL} (with its ORDER BY and maxRows(1))
     * would have returned.
     */

    private static final String GET_GACS_FOR_ITEMS_FULL_SQL =
            "SELECT " + GAC_FIELDS + " FROM group_access_control gac, membership mem "
            + "WHERE mem.user_id = ? AND gac.group_id = mem.group_id "
            + "  AND gac.rkey IS NOT NULL AND gac.mkey IS NOT NULL "
            + "  AND gac.item_id IN ";

    /**
     * Appended to {@link #GET_GACS_FOR_ITEMS_FULL_SQL} after the IN clause,
     * mirroring the ORDER BY of {@link #GET_GROUP_FOR_FULL_GAC_SQL}.
     */

    private static final String GET_GACS_FOR_ITEMS_FULL_SQL_ORDER_BY =
            " ORDER BY gac.item_id, gac.group_id";

    /**
     * SQL to get all the read-access group controls a user holds, via group
     * membership, for a set of items in one go — the batched equivalent of
     * {@link #GET_GROUP_FOR_GAC_SQL}. As with the single-item query there is
     * no ordering: any one of a user's groups granting read access is
     * equivalent to the others.
     */

    private static final String GET_GACS_FOR_ITEMS_READ_ONLY_SQL =
            "SELECT " + GAC_FIELDS + " FROM group_access_control gac, membership mem "
            + " WHERE mem.user_id = ? AND mem.group_id = gac.group_id "
            + " AND gac.rkey IS NOT NULL AND gac.item_id IN ";

    /**
     * SQL To get the GAC allowing users access to a item.
     */

    private static final String GET_GROUP_FOR_GAC_INCLUDING_DISABLED_SQL =
    		"SELECT "+ GAC_FIELDS + "  FROM group_access_control gac, membership mem "
            + "WHERE mem.user_id = ? AND gac.item_id = ? AND gac.group_id = mem.group_id AND gac.rkey IS NOT NULL "
            + "  AND gac.mkey IS NULL ";

    /**
     * SQL To get the GAC for a specific user and specific group.
     */

    private static final String GET_GAC_FOR_GROUP_SQL =
    		"SELECT "+ GAC_FIELDS + " FROM group_access_control gac "
            + " WHERE gac.group_id = ? AND gac.item_id = ? AND gac.rkey IS NOT NULL ";

    /**
     * The SQL to get all group access controls for all groups with access to
     * this password.
     */

    private static final String GET_GAC_SUMMARIES_GAR_SQL =
              "SELECT gar.role" + "  FROM group_access_roles gar WHERE gar.item_id = ? AND gar.actor_id = ?";

    /**
     * The SQL to get all group access controls for all groups with access to
     * this password.
     */

    private static final String GET_GAC_SUMMARIES_GAC_SQL =
              "SELECT gac.rkey, gac.mkey FROM group_access_control gac "
            +  "WHERE gac.item_id = ? AND gac.group_id = ? AND gac.rkey IS NOT NULL ";


    /**
     * The SQL statement to insert a group access control into the database.
     */

    private static final String WRITE_GAC_SQL =
            "INSERT INTO group_access_control(group_id, item_id, rkey, mkey) VALUES ( ?, ?, ?, ?)";

    /**
     * The SQL statement to update an existing group access control in place.
     */

    private static final String UPDATE_GAC_SQL =
            "UPDATE group_access_control SET rkey = ?, mkey = ? WHERE group_id = ? AND item_id = ?";

	/**
	 * Private constructor to prevent instantiation
	 */

	private GroupAccessControlDAO() {
		super();
	}


    public GroupAccessControl getReadGac(final User theUser, final String itemId)
            throws SQLException, GeneralSecurityException {
	    return get(GET_GROUP_FOR_GAC_SQL, theUser, itemId);
    }

    public GroupAccessControl get(final User theUser, final AccessControledObject item)
        throws SQLException, GeneralSecurityException {
        return get(theUser, item.getId());
    }

    public GroupAccessControl get(final User theUser, final String itemId)
        throws SQLException, GeneralSecurityException {
        return getGacWork(theUser, itemId, GET_GROUP_FOR_FULL_GAC_SQL, GET_GROUP_FOR_GAC_SQL);
    }

    public GroupAccessControl get(final User user, final Group group, final AccessControledObject item)
            throws SQLException, GeneralSecurityException {
        if(item == null) {
            return null;
        }

        return get(user, group, item.getId());
    }

    @Override
    public GroupAccessControl get(final Group group, final AccessControledObject object)
            throws SQLException, GeneralSecurityException {
        if(object == null) {
            return null;
        }

        return get(group, object.getId());
    }

    public GroupAccessControl get(final User user, final Group group, final String itemId)
            throws SQLException, GeneralSecurityException {
        if(user == null || group == null || itemId == null) {
            return null;
        }

        if( group.getAccessKey() == null ) {
            Membership membership = MembershipDAO.getInstance().getMembership(user, group.getId());
            group.updateAccessKey(membership);
        }

        return getGroupAccessControlForGroup(group, itemId);
    }


    public GroupAccessControl getGacEvenIfDisabled(final User theUser, final AccessControledObject item)
        throws SQLException, GeneralSecurityException {
        return getGacEvenIfDisabled(theUser, item.getId());
    }

    public GroupAccessControl getGacEvenIfDisabled(final User theUser,
    		final String itemId)
        throws SQLException, GeneralSecurityException {
        return getGacWork(theUser, itemId, GET_GROUP_FOR_FULL_GAC_INCLUDING_DISABLED_SQL, GET_GROUP_FOR_GAC_INCLUDING_DISABLED_SQL);
    }

    private GroupAccessControl getGacWork(final User theUser, final String itemId, final String fullSql, final String readOnlySql)
            throws SQLException, GeneralSecurityException {
        // Check for invalid parameters
        if (theUser == null || itemId == null) {
            return null;
        }

        GroupAccessControl fullAccessControl = get(fullSql, theUser, itemId);
        return fullAccessControl == null ? get(readOnlySql, theUser, itemId) : fullAccessControl;
    }

    private GroupAccessControl get(final String sql, final User theUser, final String itemId)
            throws SQLException, GeneralSecurityException {
        try(PreparedStatement ps = BOMFactory.getCurrentConntection().prepareStatement(sql)) {
            ps.setString(1, theUser.getId());
            ps.setString(2, itemId);
            ps.setMaxRows(1);
            try(ResultSet rs = ps.executeQuery()) {
                if (rs.next()) {
                    String groupId = rs.getString(4);
                    Group group = GroupDAO.getInstance().getByIdDecrypted(groupId, theUser);
                    return buildFromResultSet(rs, group);
                }
            }
        }

        return null;
    }

    /**
     * Get the group access controls a user holds, via group membership, for
     * a set of items, in as few statements as possible: one query per chunk
     * of {@link AbstractAccessControlDAO#IN_CLAUSE_CHUNK_SIZE} item IDs for
     * the full-access pass, one for the read-only pass, plus one group
     * fetch per distinct group encountered — instead of several statements
     * per item.
     *
     * <p>This is the batched equivalent of calling {@link #get(User, String)}
     * for each item in turn, including its precedence rules: an item with a
     * full-access control (both keys) never falls back to the read-only
     * query, and the first full-access group in group-id order wins, as the
     * single-item query's ORDER BY/maxRows(1) dictate. Items the user has no
     * route to are absent from the returned map.
     *
     * <p>Where the single-item path would fail on a control held by a group
     * that can no longer be decrypted (e.g. a deleted group), this method
     * skips that candidate and moves to the next one, failing closed: an
     * item whose every candidate group is unavailable is treated as no
     * access.
     *
     * @param theUser The user to get the access controls for.
     * @param itemIds The IDs of the items to get the access controls for.
     *
     * @return A map of item ID to access control, containing an entry for
     *  each item the user has access to through one of their groups.
     */

    public Map<String, GroupAccessControl> getForItems(final User theUser, final Collection<String> itemIds)
            throws SQLException, GeneralSecurityException {
        Map<String, GroupAccessControl> accessControls = new HashMap<>();
        if (theUser == null || itemIds == null || itemIds.isEmpty()) {
            return accessControls;
        }

        // Candidates per item, in the order they should be tried. Only full
        // access rows are collected first; read-only rows are added solely
        // for items that had no full-access row at all, so an item's list
        // never mixes the two.
        Map<String, List<GacRow>> candidatesByItem = new HashMap<>();

        for (List<String> chunk : chunkItemIds(itemIds)) {
            collectGacRows(candidatesByItem,
                    GET_GACS_FOR_ITEMS_FULL_SQL + inClausePlaceholders(chunk.size())
                            + GET_GACS_FOR_ITEMS_FULL_SQL_ORDER_BY,
                    theUser, chunk);
        }

        List<String> itemsNeedingReadOnly = new ArrayList<>();
        for (String itemId : itemIds) {
            if (!candidatesByItem.containsKey(itemId)) {
                itemsNeedingReadOnly.add(itemId);
            }
        }

        if (!itemsNeedingReadOnly.isEmpty()) {
            for (List<String> chunk : chunkItemIds(itemsNeedingReadOnly)) {
                collectGacRows(candidatesByItem,
                        GET_GACS_FOR_ITEMS_READ_ONLY_SQL + inClausePlaceholders(chunk.size()),
                        theUser, chunk);
            }
        }

        // Groups are fetched at most once each, however many candidate rows
        // they appear in.
        Map<String, Group> groups = new HashMap<>();
        for (Map.Entry<String, List<GacRow>> entry : candidatesByItem.entrySet()) {
            for (GacRow candidate : entry.getValue()) {
                GroupAccessControl gac = buildIfGroupAvailable(theUser, candidate, groups);
                if (gac != null) {
                    accessControls.put(entry.getKey(), gac);
                    break;
                }
            }
        }

        return accessControls;
    }

    private void collectGacRows(final Map<String, List<GacRow>> candidatesByItem, final String sql,
                                final User theUser, final List<String> chunk)
            throws SQLException, GeneralSecurityException {
        try(PreparedStatement ps = BOMFactory.getCurrentConntection().prepareStatement(sql)) {
            ps.setString(1, theUser.getId());
            for (int i = 0; i < chunk.size(); i++) {
                ps.setString(2 + i, chunk.get(i));
            }

            try(ResultSet rs = ps.executeQuery()) {
                while (rs.next()) {
                    GacRow row = new GacRow(rs.getString(1), rs.getBytes(2), rs.getBytes(3), rs.getString(4));
                    candidatesByItem.computeIfAbsent(row.itemId, key -> new ArrayList<>()).add(row);
                }
            }
        }
    }

    private GroupAccessControl buildIfGroupAvailable(final User theUser, final GacRow candidate,
                                                     final Map<String, Group> groups)
            throws SQLException, GeneralSecurityException {
        String groupId = candidate.groupId;
        if (!groups.containsKey(groupId)) {
            // The group may be unavailable (e.g. deleted); cache the null
            // too, so unavailable groups are not re-fetched per candidate.
            groups.put(groupId, GroupDAO.getInstance().getByIdDecrypted(groupId, theUser));
        }

        Group group = groups.get(groupId);
        return group == null
                ? null
                : buildFromKeyBytes(candidate.itemId, candidate.modifyKey, candidate.readKey,
                        groupId, group);
    }

    /**
     * A raw group-access-control row: the field values needed to build a
     * GroupAccessControl once the owning group has been fetched.
     */

    private static final class GacRow {
        final String itemId;
        final byte[] modifyKey;
        final byte[] readKey;
        final String groupId;

        GacRow(final String itemId, final byte[] modifyKey, final byte[] readKey, final String groupId) {
            this.itemId = itemId;
            this.modifyKey = modifyKey;
            this.readKey = readKey;
            this.groupId = groupId;
        }
    }

    public GroupAccessControl get(final Group group, final String passwordId)
            throws SQLException, GeneralSecurityException {
    	if(group == null || passwordId == null) {
    		return null;
    	}

    	if( group.getAccessKey() == null ) {
    		throw new GeneralSecurityException("Attempt to decrypt group with encoded group");
    	}

        return getGroupAccessControlForGroup(group, passwordId);
    }

    private GroupAccessControl getGroupAccessControlForGroup(Group group, String passwordId)
            throws SQLException, GeneralSecurityException {
        try(PreparedStatement ps = BOMFactory.getCurrentConntection().prepareStatement(GET_GAC_FOR_GROUP_SQL)) {
            ps.setString(1, group.getId());
            ps.setString(2, passwordId);
            ps.setMaxRows(1);
            try(ResultSet rs = ps.executeQuery()) {
	            return rs.next() ? buildFromResultSet(rs, group) : null;
            }
        }
    }

    public void delete(final GroupAccessControl gac) throws SQLException {
        try(PreparedStatement ps = BOMFactory.getCurrentConntection().prepareStatement(DELETE_SQL)) {
            ps.setString(1, gac.getGroupId());
            ps.setString(2, gac.getItemId());
            ps.executeUpdate();
        }
    }

    public void deleteAllForItem(AccessControledObject aco)
        throws SQLException {
        try(PreparedStatement ps = BOMFactory.getCurrentConntection().prepareStatement(DELETE_ALL_FOR_ITEM_SQL)) {
            ps.setString(1, aco.getId());
            ps.executeUpdate();
        }
    }

    @Override
    public GroupAccessControl create(Group group, AccessControledObject item, PasswordPermission permission)
    	throws SQLException, GeneralSecurityException {
    	return create(group, item, permission, true);
    }


    public GroupAccessControl create(Group group, AccessControledObject item,
                                     PasswordPermission permission, boolean writeToDatabase)
    	throws SQLException, GeneralSecurityException {
    	PrivateKey modifyKey = permission.allowsModification ? item.getModifyKey() : null;
    	GroupAccessControl gac =
    			new GroupAccessControl( group.getId(), item.getId(), modifyKey, item.getReadKey() );
    	if(writeToDatabase) {
    		write(group, gac);
    	}
    	return gac;
    }

    @Override
    public void write(final Group group, final GroupAccessControl gac)
    	throws SQLException, GeneralSecurityException {
        try(PreparedStatement ps = BOMFactory.getCurrentConntection().prepareStatement(WRITE_GAC_SQL)) {
            ps.setString(1,	gac.getGroupId());
            ps.setString(2,	gac.getItemId());
            ps.setBytes(3,	KeyUtils.encryptKey(gac.getReadKey(), group.getKeyEncrypter()));
            ps.setBytes(4, 	KeyUtils.encryptKey(gac.getModifyKey(), group.getKeyEncrypter()));
            ps.executeUpdate();
        }
    }

    public Set<AccessSummary> getSummaries(final AccessControledObject item)
            throws SQLException {
        Set<AccessSummary> summaries = new TreeSet<>();

        Connection conn = BOMFactory.getCurrentConntection();
    	try(PreparedStatement gacPS = conn.prepareStatement(GET_GAC_SUMMARIES_GAC_SQL)) {
        	try(PreparedStatement garPS = conn.prepareStatement(GET_GAC_SUMMARIES_GAR_SQL)) {
	    		gacPS.setString(1, item.getId());
	    		garPS.setString(1, item.getId());

	    		for(Group thisGroup :  GroupDAO.getInstance().getAll()) {
		    		boolean canRead = false;
		    		boolean canModify = false;
		    		gacPS.setString(2, thisGroup.getId());
		    		try(ResultSet rs = gacPS.executeQuery()) {
		    			if( rs.next() ) {
		    				rs.getString(1);	// Read the read key
		    				canRead = !rs.wasNull();
		    				rs.getString(2);	// Read the modify key
		    				canModify = !rs.wasNull();
		    			}
		    		}

		    		garPS.setString(2, thisGroup.getId());
		    		Permissions permissions = getPermissions(garPS);
	            	AccessSummary gas = new AccessSummary( thisGroup.getId(), thisGroup.getGroupName(),
                            canRead, canModify, permissions.canApproveRARequest, permissions.canViewHistory);
	            	summaries.add(gas);
		    	}

	    		return summaries;
        	}
    	}
    }

    static GroupAccessControl buildFromResultSet(final ResultSet rs,
                                                 final AccessControlDecryptor decryptor)
            throws SQLException, GeneralSecurityException {
        return buildFromKeyBytes(rs.getString(1), rs.getBytes(1 + 1), rs.getBytes(1 + 2),
                rs.getString(1 + 3), decryptor);
    }

    /**
     * Build a GroupAccessControl from already-fetched key material,
     * decrypting the keys with the owning group's decrypter. Shared by the
     * ResultSet-based and batched ({@link #getForItems}) read paths.
     */

    static GroupAccessControl buildFromKeyBytes(final String itemId,
                                                final byte[] encryptedModifyKey,
                                                final byte[] encryptedReadKey,
                                                final String groupId,
                                                final AccessControlDecryptor decryptor)
            throws SQLException, GeneralSecurityException {
        return GroupAccessControl.builder()
                .withItemId(itemId)
                .withModifyKey(
                        KeyUtils.decryptPrivateKey(encryptedModifyKey, decryptor.getKeyDecrypter()))
                .withReadKey(
                        KeyUtils.decryptPublicKey(encryptedReadKey, decryptor.getKeyDecrypter()))
                .withAccessorId(groupId)
                .build();
    }

    @Override
    public void update(final Group group, final GroupAccessControl gac)
            throws SQLException, GeneralSecurityException {
        // Update the existing row in place with a single statement rather
        // than deleting and re-inserting it. This keeps the update atomic
        // and avoids a window in which the group has no access to the item.
        int rowsUpdated;
        try(PreparedStatement ps = BOMFactory.getCurrentConntection().prepareStatement(UPDATE_GAC_SQL)) {
            ps.setBytes(1, KeyUtils.encryptKey(gac.getReadKey(), group.getKeyEncrypter()));
            ps.setBytes(2, KeyUtils.encryptKey(gac.getModifyKey(), group.getKeyEncrypter()));
            ps.setString(3, gac.getGroupId());
            ps.setString(4, gac.getItemId());
            rowsUpdated = ps.executeUpdate();
        }

        if(rowsUpdated == 0) {
            // No row exists for this group/item pair, so insert one. This
            // preserves the upsert behaviour of the previous delete/write
            // implementation.
            write(group, gac);
        }
    }

    //------------------------

    private static class InstanceHolder {
    	static final GroupAccessControlDAO INSTANCE = new GroupAccessControlDAO();
    }

    public static GroupAccessControlDAO getInstance() {
		return InstanceHolder.INSTANCE;
    }
}
