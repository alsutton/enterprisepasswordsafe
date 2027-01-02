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

import com.enterprisepasswordsafe.engine.users.PasswordHasher;
import com.enterprisepasswordsafe.engine.users.UserPasswordEncryptionHandler;
import com.enterprisepasswordsafe.engine.users.UserClassifier;
import com.enterprisepasswordsafe.engine.utils.IDGenerator;

import java.security.GeneralSecurityException;
import java.security.NoSuchAlgorithmException;
import java.sql.ResultSet;
import java.sql.SQLException;

/**
 * Object representing a user in the system.
 *
 * <p>The ID-keyed identity semantics, the enablement flag and the access
 * key (including its {@link AccessKeyEncryptionHandler}-based
 * encrypter/decrypter) live in {@link AbstractSecurityEntity}; this class
 * carries the user-specific deltas: the login name, the password hash and
 * its checking, the encoded access keys and the authentication source.</p>
 */
public final class User
    extends AbstractSecurityEntity
    implements Comparable<User> {

    /**
     * The size of the user access key in bits.
     *
     * @deprecated Use {@link AbstractSecurityEntity#ACCESS_KEY_SIZE}; kept
     *  for compatibility with existing callers.
     */

    @Deprecated
    public static final int USER_KEY_SIZE = ACCESS_KEY_SIZE;

    /**
     * The password last changed value designed to force a password change.
     */

    public static final long PASSWORD_LAST_CHANGED_FORCE = Long.MIN_VALUE;

    /**
     * The dummy value for when the password last changed has not been initialised.
     */

    private static final long PASSWORD_LAST_CHANGED_DUMMY = 1;

    /**
     * The value to use when users are deleted.
     */

    static final String DELETED_VALUE = "D";

    /**
     * The algorithm used for the user access key.
     *
     * @deprecated Use {@link AbstractSecurityEntity#ACCESS_KEY_ALGORITHM}; kept
     *  for compatibility with existing callers.
     */

    @Deprecated
    static public final String USER_KEY_ALGORITHM = ACCESS_KEY_ALGORITHM;

    /**
     * The users login name.
     */

    private final String userName;

    /**
     * The users Email address.
     */

    private String email;

    /**
     * The users full name.
     */

    private String fullName;

    /**
     * The users password.
     */

    private byte[] password;

    /**
     * The encoded access key.
     */

    private byte[] encodedAccessKey;

    /**
     * The encoded access key.
     */

    private byte[] encodedAdminAccessKey;

    /**
     * The last time the user logged on.
     */

    private final long lastLogin;

    /**
     * The authentication source for the user.
     */

    private String authSource;

    /**
     * The last time the users password was changed.
     */

    private long passwordLastChanged;

    /**
     * Flag to say if the user has been disabled.
     */

    private boolean disabled;

    private final PasswordHasher passwordHasher = new PasswordHasher();

    /**
     * Creates a new User object.
     *
     * @param newUserName The name of the user.
     * @param newPassword The users password.
     * @param newFullName The users full name.
     * @param newEmail The users email.
     *
     * @throws NoSuchAlgorithmException Thrown if there is a problem generating the users
     *  access key.
     */
    public User(final String newUserName, final String newPassword,
            final String newFullName, final String newEmail)
        throws NoSuchAlgorithmException {
        this(IDGenerator.getID(), newUserName, newPassword, newFullName, newEmail);
    }

    /**
     * Creates a new User object with a specific ID.
     *
     * @param id The ID for the user.
     * @param newUserName The users login name.
     * @param newPassword The users password.
     * @param newFullName The users full name.
     * @param newEmail The users email.
     *
     * @throws NoSuchAlgorithmException Thrown if there is a problem generating the users
     * access key.
     */
    public User(final String id, final String newUserName, final String newPassword,
            final String newFullName, final String newEmail)
        throws NoSuchAlgorithmException {
        super(id);
        userName = newUserName;
        fullName = newFullName;
        email = newEmail;
        lastLogin = 0;
        authSource = null;
        disabled = false;

        setLoginPassword(newPassword);

        generateAccessKey();
    }

    /**
     * Creates an instance of a user object from a ResultSet.
     *
     * @param rs
     *            The ResultSet to extract the data from.
     * @param startIdx
     *            The start index of the data in the result set.
     *
     * @throws SQLException Thrown if there is a problem extracting the data from the ResultSet.
     */
    public User(final ResultSet rs, final int startIdx)
        throws SQLException {
        super(rs.getString(startIdx));
        int idx = startIdx + 1;
        userName = rs.getString(idx++);
        password = rs.getBytes(idx++);
        email = rs.getString(idx++);
        fullName = rs.getString(idx++);
        encodedAccessKey = rs.getBytes(idx++);
        encodedAdminAccessKey = rs.getBytes(idx++);
        lastLogin = rs.getLong(idx++);
        authSource = rs.getString(idx++);

        String isDisabled = rs.getString(idx++);
        disabled = !(rs.wasNull() || isDisabled.charAt(0) == 'N');

        passwordLastChanged = rs.getLong(idx);
        if( rs.wasNull() ) {
            passwordLastChanged = PASSWORD_LAST_CHANGED_DUMMY;
        }
    }

    /**
     * Compares this object to another object by comparing the user names,
     * ignoring case.
     *
     * @param otherUser The other user to compare this one to.
     *
     * @return <0 if the other object is considered of a lesser value, 0 if it is
     *         equals, or >0 if it is greater than the value of this object.
     */

    @Override
    public int compareTo(final User otherUser) {
        return userName.compareToIgnoreCase(otherUser.userName);
    }

    /**
     * Returns whether or not this user is enabled.
     *
     * @return true if the user is enabled, false if not.
     */

    @Override
    public boolean isEnabled() {
        return !disabled;
    }

    /**
     * Sets the user enablement flag.
     *
     * @param isEnabled true if the user should be enabled, false if not.
     */

    public void setEnabled(final boolean isEnabled) {
        disabled = !isEnabled;
    }

    public AuthenticationSource getAuthenticationSource()
            throws SQLException {
        String userAuthSource = getAuthSource();
        if (!new UserClassifier().isMasterAdmin(this) && userAuthSource != null) {
            return AuthenticationSourceDAO.getInstance().getById(userAuthSource);
        } else {
            return AuthenticationSource.DEFAULT_SOURCE;
        }
    }

    public void setLoginPassword(final String newPassword)
            throws NoSuchAlgorithmException {
        password = passwordHasher.createHashWithRandomSalt(newPassword);
    }

    /**
     * Forces the user to change their password at the next login.
     */

    public void forcePasswordChangeAtNextLogin( ) {
        passwordLastChanged =  PASSWORD_LAST_CHANGED_FORCE;
    }

    /**
     * Whether or not the password given is the users password.
     *
     * <p>Prefer this to the {@link String} form whenever the caller already has
     * characters: verifying a credential should not be what puts a login
     * password in the heap permanently, and only a caller holding an array can
     * go on to clear it.</p>
     *
     * @param userPassword
     *            The password to test. Not modified.
     *
     * @return true if the password is correct, false if not.
     *
     * @throws NoSuchAlgorithmException Thrown if the password hashing algorithm is unavailable.
     */

    public boolean checkPassword(final char[] userPassword)
            throws NoSuchAlgorithmException {
        if (userPassword == null) {
            return false;
        }

        return passwordHasher.equalsSaltedHash(userPassword, getPassword());
    }

    public boolean checkPassword(final String password)
            throws NoSuchAlgorithmException {
        if (password == null) {
            return false;
        }
        return passwordHasher.equalsSaltedHash(password, getPassword());
    }

    /**
     * The access key in the form it is stored in, which may have been wrapped
     * using a format since superseded.
     *
     * @return The wrapped access key, null if this user has none.
     */
    byte[] getEncodedAccessKey() {
        return encodedAccessKey;
    }

    /**
     * Holds a replacement for the stored form of the access key, used once a
     * key has been re-wrapped in the current format.
     *
     * @param newEncodedAccessKey The wrapped access key to hold.
     */
    void setEncodedAccessKey(final byte[] newEncodedAccessKey) {
        this.encodedAccessKey = newEncodedAccessKey;
    }

    /**
     * Decrypts the access key using the specified password.
     *
     * <p>A key wrapped using a superseded format is re-wrapped as part of
     * authenticating the user, before this is reached.</p>
     *
     * @param decryptionPassword The to decrypt the access key with.
     */
    public void decryptAccessKey(final String decryptionPassword)
        throws GeneralSecurityException {
        if( getAccessKey() != null ) {
            return;
        }

        if( encodedAccessKey == null ) {
            throw new RuntimeException("Encoded access key unavailable, access key not present.");
        }

        byte[] keyBytes = new UserPasswordEncryptionHandler(decryptionPassword).decrypt(encodedAccessKey);
        setAccessKeyFrom(keyBytes);
    }

    /**
     * Decrypts the admin access key using the admin group.
     *
     * @param adminGroup The group to decrypt the access key with.
     */
    public void decryptAdminAccessKey(final Group adminGroup)
        throws GeneralSecurityException {
        if( getAccessKey() != null ) {
            return;
        }

        if( encodedAdminAccessKey == null ) {
            throw new RuntimeException("Encoded admin access key unavailable, access key not present.");
        }

        byte[] keyBytes = adminGroup.getKeyDecrypter().decrypt( encodedAdminAccessKey );
        setAccessKeyFrom(keyBytes);
    }

    /**
     * @return Returns the authSource.
     */
    public String getAuthSource() {
        return authSource;
    }

    /**
     * @return Returns the email.
     */
    public String getEmail() {
        return email;
    }

    /**
     * @return Returns the fullName.
     */
    public String getFullName() {
        return fullName;
    }

    /**
     * @return Returns the lastLogin.
     */
    public long getLastLogin() {
        return lastLogin;
    }

    public byte[] getPassword() {
        return password;
    }

    /**
     * @return Returns the userName.
     */
    public String getUserName() {
        return userName;
    }

    /**
     * Gets the last time the users password was changed
     *
     * @return A String for the last time a users password was changed.
     */

    public long getPasswordLastChanged() {
        return passwordLastChanged;
    }

    /**
     * Prints this user name.
     *
     * @return A string representation of the user.
     */

    @Override
    public String toString() {
        String theUsername = userName;
        if (theUsername == null) {
            theUsername = "<<UNKNOWN USER>>";
        }

        return theUsername;
    }

    /**
     * @param newAuthSource The authSource to set.
     */
    public void setAuthSource(final String newAuthSource) {
        authSource = newAuthSource;
    }

    /**
     * @param newEmail The email to set.
     */
    public void setEmail(final String newEmail) {
        email = newEmail;
    }

    /**
     * @param newFullName The fullName to set.
     */
    public void setFullName(final String newFullName) {
        fullName = newFullName;
    }
}