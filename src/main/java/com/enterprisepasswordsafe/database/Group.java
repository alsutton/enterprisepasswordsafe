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

import com.enterprisepasswordsafe.engine.utils.IDGenerator;

import java.security.GeneralSecurityException;
import java.security.NoSuchAlgorithmException;
import java.sql.ResultSet;
import java.sql.SQLException;

/**
 * Object representation of a group within the system.
 *
 * <p>The ID-keyed identity semantics, the enablement flag and the access
 * key (including its {@link AccessKeyEncryptionHandler}-based
 * encrypter/decrypter) live in {@link AbstractSecurityEntity}; this class
 * carries the group-specific deltas: the name, the tri-state status, the
 * membership-derived access key update and the well-known group IDs.</p>
 */
public final class Group
    extends AbstractSecurityEntity
    implements Comparable<Group> {

	/**
	 * The group statuses
	 */

	public static final int		STATUS_ENABLED = 0,
								STATUS_DISABLED = 1,
								STATUS_DELETED = 2;

    /**
     * The ID for the admin group.
     */

    public static final String ADMIN_GROUP_ID = "0";

    /**
     * Group use when removing an admin group from a Collection.
     */

    public static final Group ADMIN_GROUP = new Group(ADMIN_GROUP_ID, "Admin");

    /**
     * The ID for the sub-admin group.
     */

    public static final String SUBADMIN_GROUP_ID = "1";

    /**
     * The ID for the sub-admin group.
     */

    public static final String ALL_USERS_GROUP_ID = "2";

    /**
     * The ID for the non-viewing user group
     */

    public static final String NON_VIEWING_GROUP_ID = "3";

    /**
     * Object to represent a group was imported without a problem.
     */

    public static final Object IMPORTED_OK = new Object();

    /**
     * The name of the group.
     */

    private String groupName;

    /**
     * The current groups status
     */

    private int status;

    /**
     * Creates a new instance of Group using the specified values.
     *
     * @param id
     *            The ID for the group.
     * @param name
     *            The name of the group.
     * @param generateKey
     *            True if the group key should be generated, false if not.
     */

    public Group(final String id, final String name, boolean generateKey)
            throws NoSuchAlgorithmException {
        super(id);
        groupName = name;
        if( generateKey ) {
            generateKey();
        }
    }

    /**
     * Creates a new instance of Group using the specified values.
     *
     * @param id
     *            The ID for the group.
     * @param name
     *            The name of the group.
     */

    public Group(final String id, final String name) {
        super(id);
        groupName = name;
    }

    /**
     * Creates a new instance of Group using the name only. This method will
     * generate an ID and an AES key for the group.
     *
     * @param name The name of the group
     *
     * @throws NoSuchAlgorithmException Thrown if an encryption key can not be generated.
     */

    public Group(final String name)
            throws NoSuchAlgorithmException {
        this(IDGenerator.getID(), name, true);
    }

    /**
     * Creates a new instance of Group using a JDBC ResultSet.
     *
     * @param rs
     *            The JDBC result set
     * @param startIdx
     *            The index of the start of the data.
     *
     * @throws SQLException Thrown if there is a problem extracting the
     *  data from the ResultSet.
     */

    public Group(final ResultSet rs, final int startIdx) throws SQLException {
        this(rs.getString(startIdx), rs.getString(startIdx + 1));
        status = rs.getInt(startIdx+2);
    }

    /**
     * Generates the group's access key.
     *
     * @throws NoSuchAlgorithmException Thrown if the encryption algorithm is not
     *  supported.
     */

    public void generateKey() throws NoSuchAlgorithmException {
        generateAccessKey();
    }

    /**
     * Updates the access key from a group membership.
     *
     * @param membership
     *            The membership to extract the key from.
     */

    public void updateAccessKey(final Membership membership) {
        setAccessKey(membership.getAccessKey());
    }

    /**
     * Encodes some data using the groups access key.
     *
     * @param data The data to encrypt.
     *
     * @return The encrypted data.
     *
     * @throws GeneralSecurityException Thrown if there is a problem during encryption.
     */

    public byte[] encrypt(final byte[] data)
        throws GeneralSecurityException {
        return getKeyEncrypter().encrypt(data);
    }

    /**
     * Decrypts some data using the groups access key.
     *
     * @param data The data to decrypt.
     *
     * @return The decrypted data.
     *
     * @throws GeneralSecurityException Thrown if there is a problem decrypting the data.
     */

    public byte[] decrypt(final byte[] data)
        throws GeneralSecurityException {
        return getKeyDecrypter().decrypt(data);
    }

    @Override
    public int compareTo(final Group otherGroup) {
        if (getId().equals(otherGroup.getId())) {
            return 0;
        }

        return groupName.compareToIgnoreCase(otherGroup.groupName);
    }

    /**
     * Returns whether or not this group is enabled.
     *
     * @return true if the group is enabled, false if not.
     */

    @Override
    public boolean isEnabled() {
        return status == Group.STATUS_ENABLED;
    }

    /**
     * Get the status for this group.
     */

    public int getStatus() {
        return status;
    }

    /**
     * Sets the group status.
     *
     * @param status The new status.
     */

    public void setStatus(final int status) {
        this.status = status;
    }

    /**
     * Get the name of this group.
     *
     * @return The group name.
     */

    public String getGroupName() {
        return groupName;
    }

    /**
     * Set the name of this group.
     *
     * @param newGroupName The group name.
     */

    public void setGroupName(String newGroupName) {
        groupName = newGroupName;
    }
}