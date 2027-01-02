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

import com.enterprisepasswordsafe.database.derived.AbstractCredentialFormatCounts;
import com.enterprisepasswordsafe.database.derived.ImmutableCredentialFormatCounts;
import com.enterprisepasswordsafe.engine.jaas.EPSJAASConfiguration;
import com.enterprisepasswordsafe.engine.jaas.WebLoginCallbackHandler;
import com.enterprisepasswordsafe.engine.users.CredentialFormat;
import com.enterprisepasswordsafe.engine.users.PasswordHasher;
import com.enterprisepasswordsafe.engine.users.UserClassifier;
import com.enterprisepasswordsafe.engine.users.UserPasswordEncryptionHandler;
import com.enterprisepasswordsafe.engine.utils.KeyUtils;

import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;
import javax.security.auth.login.LoginContext;
import javax.security.auth.login.LoginException;
import java.io.UnsupportedEncodingException;
import java.security.GeneralSecurityException;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Calendar;
import java.util.List;

/**
 * Data access object for the user objects.
 */
public final class UserDAO extends StoredObjectManipulator<User>
        implements EntityWithAccessRightsDAO<User, Group> {

    public static final String USER_FIELDS = "appusers.user_id, "
            + "appusers.user_name, appusers.user_pass_b, appusers.email, appusers.full_name, "
            + "appusers.akey, appusers.aakey, appusers.last_login_l, "
            + "appusers.auth_source, appusers.disabled, appusers.pwd_last_changed_l";


    /**
     * The SQL to get a count of the number of enabled users.
     */

    static final String GET_COUNT_SQL = "SELECT count(*) FROM application_users WHERE disabled is null OR disabled = 'N'";

    /**
     * The SQL to get a particular user by their ID.
     */

    private static final String GET_BY_ID_SQL =
            "SELECT " + USER_FIELDS + " FROM application_users appusers WHERE appusers.user_id = ? ";

    /**
     * The SQL statement to get a category.
     */

    private static final String GET_BY_NAME_SQL =
            "SELECT " + USER_FIELDS + " FROM application_users appusers WHERE appusers.user_name = ?"
            + "   AND (appusers.disabled is null OR appusers.disabled = 'N')";

    /**
     * The SQL statement to get a user by name, including disabled users.
     * This is intended for login auditing, where the caller must distinguish
     * a disabled account from an unknown account.
     */

    private static final String GET_BY_NAME_INCLUDING_DISABLED_SQL =
            "SELECT " + USER_FIELDS + " FROM application_users appusers WHERE appusers.user_name = ?";

    /**
     * The SQL statement to get all users.
     */

    private static final String GET_ENABLED_USERS_SQL =
            "SELECT " + USER_FIELDS + " FROM application_users appusers WHERE appusers.user_id <> '0' "
            + "   AND (appusers.disabled is null OR appusers.disabled = 'N')"
            + " ORDER BY appusers.user_name ASC";

    /**
     * The SQL statement to get all users even if they are disabled.
     */

    private static final String GET_ALL_USERS_SQL =
            "SELECT " + USER_FIELDS + " FROM application_users appusers "
            + " WHERE appusers.user_id <> '"+UserClassifier.ADMIN_USER_ID+"' AND appusers.disabled <> 'D'"
            + " ORDER BY appusers.user_name ASC";

    /**
     * The SQL write a users details to the database.
     */

    private static final String WRITE_SQL =
              "INSERT INTO application_users( user_id, user_name, user_pass_b, full_name, " +
              " email, last_login_l, disabled, akey, aakey ) VALUES( ?, ?, ?, ?, ?, ?, ?, ?, ? )";

    /**
     * The SQL write a users details to the database.
     */

    private static final String UPDATE_SQL =
              "UPDATE	application_users" +
              "   SET	user_name = ?, user_pass_b = ?, full_name = ?, email = ?, " +
              "			last_login_l = ?, disabled = ?, pwd_last_changed_l = ?, auth_source = ? "+
              " WHERE	user_id = ?";

    private static final String GROUP_MEMBER_LIST_SQL =
            "SELECT " + USER_FIELDS + " FROM application_users appusers, membership m "
                    + " WHERE m.group_id = ? AND m.user_id = appusers.user_id AND appusers.user_id <> '0' "
                    + " AND (appusers.disabled is null OR appusers.disabled = 'N') ORDER BY appusers.user_name ASC";

    private static final String GET_LOGIN_ATTEMPTS_SQL =
            "SELECT	appusers.login_attempts FROM application_users appusers WHERE appusers.user_id = ? ";


    private static final String SET_LOGIN_FAILURE_COUNT =
            "UPDATE application_users SET login_attempts = ? WHERE user_id = ? ";

    /**
     * The SQL to see if a user is member of a particular group.
     */

    private static final String DELETE_USER_SQL = "UPDATE application_users SET DISABLED = 'D' WHERE user_id = ? ";

    /**
     * The SQL to delete a users memberships.
     */

    private static final String DELETE_USER_MEMBERSHIPS = "DELETE FROM membership WHERE user_id = ?";

    /**
     * The SQL to delete a users memberships.
     */

    private static final String DELETE_UACS = "DELETE FROM user_access_control WHERE user_id = ?";

    /**
     * The SQL to delete a users memberships.
     */

    private static final String DELETE_UARS = "DELETE FROM hierarchy_access_control WHERE user_id = ?";

    /**
     * Update the admin access key for a user
     */

    private static final String UPDATE_ADMIN_ACCESS_KEY = "UPDATE application_users SET aakey = ? WHERE user_id = ?";

    private static final String UPDATE_LOGIN_PASSWORD_SQL =
            "UPDATE application_users SET user_pass_b = ?, pwd_last_changed_l = ?, akey = ? WHERE user_id = ?";

    /**
     * Every stored credential, with the format written inside the blob rather
     * than in a column of its own.
     */
    private static final String GET_ALL_STORED_CREDENTIALS_SQL =
            "SELECT user_id, user_pass_b FROM application_users ORDER BY user_id";

    /** The statement that asks an account for a new password at its next login. */
    private static final String REQUIRE_NEW_PASSWORD_SQL =
            "UPDATE application_users SET pwd_last_changed_l = ? WHERE user_id = ?";

    private static final String UPDATE_STORED_CREDENTIAL_SQL =
            "UPDATE application_users SET user_pass_b = ? WHERE user_id = ?";

    /**
     * The SQL to rewrite only the wrapped access key of a user, leaving their
     * credential and every other column alone.
     */

    private static final String UPDATE_WRAPPED_ACCESS_KEY_SQL =
            "UPDATE application_users SET akey = ? WHERE user_id = ?";

    /**
     * The array of SQL statements run to delete a user.
     */

    private static final String[] DELETE_SQL_STATEMENTS = {
            DELETE_UACS, DELETE_UARS, DELETE_USER_MEMBERSHIPS, DELETE_USER_SQL
    };

    private final UserClassifier userClassifier = new UserClassifier();

	/**
	 * Private constructor to prevent instantiation
	 */

	private UserDAO() {
	    super(GET_BY_ID_SQL, GET_BY_NAME_SQL, GET_COUNT_SQL);
	}

	@Override
	User newInstance(ResultSet rs)
            throws SQLException {
	    return new User(rs, 1);
    }

    /**
     * Gets a user by name without filtering disabled accounts.
     *
     * <p>This lookup is deliberately separate from {@link #getByName(String)}:
     * the latter is used by general user lookups and must continue to return
     * enabled users only. The login servlet uses this method solely so it can
     * write the intended disabled-user audit event while returning the same
     * generic login error as for an unknown user.</p>
     *
     * @param name The user name to find.
     * @return The user, including a disabled user, or null if no row exists.
     * @throws SQLException If the database query fails.
     */
    public User getByNameIncludingDisabled(final String name)
            throws SQLException {
        return fetchObjectIfExists(GET_BY_NAME_INCLUDING_DISABLED_SQL, name);
    }

    /**
     * Gets the administrator user using the admin group.
     *
     * @param adminGroup group The admin group.
     *
     * @return The admin user.
     */

    public User getAdminUser(final Group adminGroup)
    	throws SQLException, GeneralSecurityException {
    	if(adminGroup == null || !adminGroup.getId().equals(Group.ADMIN_GROUP_ID)) {
    		throw new GeneralSecurityException("Attempt to get admin user with non-admin group");
    	}

        User adminUser = UserDAO.getInstance().getByName("admin");
        adminUser.decryptAdminAccessKey(adminGroup);

        return adminUser;
    }

    /**
     * Gets the administrator user using the admin group.
     *
     * @param theUser the user via which we can fetch the admin group, then the admin user.
     *
     * @return The admin user.
     */

    public User getAdminUserForUser(final User theUser)
    	throws SQLException, GeneralSecurityException {
    	Group adminGroup = GroupDAO.getInstance().getAdminGroup(theUser);
    	return getAdminUser(adminGroup);
    }

    /**
     * Mark a user as deleted.
     *
     * <p>The user row is soft-deleted (disabled) and the related rows
     * (access controls, memberships) are removed as a single
     * transaction: if any of the statements fails, the whole sequence
     * is rolled back, so the user is never left half-deleted. This
     * method manages the transaction boundary itself and restores the
     * caller's auto-commit state afterwards, so callers do not need
     * to (and should not) disable auto-commit before calling it.</p>
     *
     * @param user The user to mark as deleted.
     */

    public void delete( final User user )
            throws SQLException {
        String userId = user.getId();

        boolean committed = false;

        Connection connection = BOMFactory.getCurrentConntection();
        boolean autoCommit = connection.getAutoCommit();
        connection.setAutoCommit(false);
        try {
            for(String statement : DELETE_SQL_STATEMENTS) {
                try(PreparedStatement ps = connection.prepareStatement(statement)) {
                    ps.setString(1, userId);
                    ps.executeUpdate();
                }
            }
            connection.commit();
            committed = true;
        } finally {
            if(!committed) {
                connection.rollback();
            }
            connection.setAutoCommit(autoCommit);
        }
    }

    public void increaseFailedLogins( User user )
        throws SQLException, GeneralSecurityException, UnsupportedEncodingException {
    	int loginAttempts = getFailedLoginAttempts(user)+1;
    	setFailedLogins(user, loginAttempts);

        String maxAttempts = ConfigurationDAO.getValue(ConfigurationOption.LOGIN_ATTEMPTS);
        int maxAttemptsInt = Integer.parseInt(maxAttempts);
        if( loginAttempts >= maxAttemptsInt ) {
        	TamperproofEventLogDAO.getInstance().create(TamperproofEventLog.LOG_LEVEL_USER_MANIPULATION,
                    user, "The user "+ user.getUserName() +
                    " has been disabled to due too many failed login attempts ("+loginAttempts+").", false );
            user.setEnabled(false);
            update(user);
        }
    }

    /**
     * Update the users login password.
     *
     * @param theUser The user being updated.
     * @param newPassword The new password.
     */

    public void updatePassword(User theUser, String newPassword )
    	throws UnsupportedEncodingException, SQLException, GeneralSecurityException {

    	boolean committed = false;

    	Connection connection = BOMFactory.getCurrentConntection();
    	boolean autoCommit = connection.getAutoCommit();
    	connection.setAutoCommit(false);
    	try {

	    	if( userClassifier.isMasterAdmin(theUser) ) {
	    		Group adminGroup = GroupDAO.getInstance().getAdminGroup(theUser);

	            KeyGenerator kgen = KeyGenerator.getInstance(AbstractSecurityEntity.ACCESS_KEY_ALGORITHM);
	            kgen.init(AbstractSecurityEntity.ACCESS_KEY_SIZE);
	            SecretKey accessKey = kgen.generateKey();

	            Encrypter newEncrypter = new AccessKeyEncryptionHandler(accessKey);
	            UserAccessControlDAO.getInstance().updateEncryptionOnKeys(theUser, newEncrypter);
	            MembershipDAO.getInstance().updateEncryptionOnKeys(theUser, newEncrypter);

	            theUser.setAccessKey(accessKey);
	            updateAdminKey(theUser, adminGroup);
	    	}

	    	updateLoginPassword(theUser, newPassword);
	    	connection.commit();
	    	committed = true;
    	} finally {
    		if(!committed) {
        		connection.rollback();
    		}
    		connection.setAutoCommit(autoCommit);
    	}
    }

    /**
     * Update the admin key for a user.
     */

    private void updateAdminKey(final User user, final Group adminGroup) throws SQLException, GeneralSecurityException {
        try (PreparedStatement ps = BOMFactory.getCurrentConntection().prepareStatement(UPDATE_ADMIN_ACCESS_KEY)) {
        	final byte[] encryptedKey = KeyUtils.encryptKey(user.getAccessKey(), adminGroup.getKeyEncrypter());
        	ps.setBytes(1, encryptedKey);
        	ps.setString(2, user.getId());
        	ps.execute();
        }
    }

    public User createUser(final User creatingUser, final String username, final String fullName,
                           final String password, final String email)
            throws SQLException, GeneralSecurityException, UnsupportedEncodingException {
        if(password == null || password.isEmpty()) {
            throw new GeneralSecurityException("The user must have a password");
        }

        if (getByName(username) != null) {
            throw new GeneralSecurityException("The user already exists");
        }

        // Get the admin group from the creating user
        Group adminGroup = GroupDAO.getInstance().getAdminGroup(creatingUser);

        // Create the user object
        User createdUser = new User(username, password, fullName, email);
        write(createdUser, adminGroup, password);

        // Write to the database and log creation
        setFailedLogins(createdUser, 0);
        TamperproofEventLogDAO.getInstance().create( TamperproofEventLog.LOG_LEVEL_USER_MANIPULATION,
                creatingUser, "Created the user {user:"+ createdUser.getId() + "}", true);

        Group allUsersGroup = GroupDAO.getInstance().getById(Group.ALL_USERS_GROUP_ID);
        if( allUsersGroup != null ) {
        	MembershipDAO mDAO = MembershipDAO.getInstance();
	        Membership theMembership = mDAO.getMembership(creatingUser, allUsersGroup);
	        allUsersGroup.updateAccessKey(theMembership);
	        mDAO.create(createdUser, allUsersGroup);
        }

        String defaultSource = ConfigurationDAO.getValue(ConfigurationOption.DEFAULT_AUTHENTICATION_SOURCE_ID);
        createdUser.setAuthSource(defaultSource);
        update(createdUser);

        return createdUser;
    }


    public int getFailedLoginAttempts(User user)
            throws SQLException {
        try(PreparedStatement ps = BOMFactory.getCurrentConntection().prepareStatement(GET_LOGIN_ATTEMPTS_SQL)) {
            ps.setString(1, user.getId());
            try(ResultSet rs = ps.executeQuery()) {
                if (!rs.next()) {
                    return 0;
                }

                int fetchedAttempts = rs.getInt(1);
                return rs.wasNull() ? 0 : fetchedAttempts;
            }
        }
    }

    public void setFailedLogins(User user, int count)
            throws SQLException {
        try(PreparedStatement ps = BOMFactory.getCurrentConntection().prepareStatement(SET_LOGIN_FAILURE_COUNT)) {
            ps.setInt(1, count);
            ps.setString(2, user.getId());
            ps.executeUpdate();
        }
    }

    /**
     * Writes a user to the database.
     *
     * @param theUser The user to write.
     * @param adminGroup The admin group, used to encrypt the access key for admin access.
     * @param initialPassword The initial password, used to encrypt the access key for the users access.
     */

    public void write(final User theUser, final Group adminGroup, final String initialPassword)
        throws SQLException, GeneralSecurityException {
        try (PreparedStatement ps = BOMFactory.getCurrentConntection().prepareStatement( WRITE_SQL)) {
            ps.setString(1, theUser.getId());
            ps.setString(2, theUser.getUserName());
            ps.setBytes (3, theUser.getPassword());
            ps.setString(4, theUser.getFullName());
            ps.setString(5, theUser.getEmail());
            ps.setLong  (6, theUser.getLastLogin());
            ps.setString(7, "N");

            final byte[] keyData = theUser.getAccessKey().getEncoded();
            UserPasswordEncryptionHandler encryptionHandler = new UserPasswordEncryptionHandler(initialPassword);
            ps.setBytes (8, encryptionHandler.encrypt(keyData));
            ps.setBytes (9, adminGroup.encrypt(keyData));
            ps.executeUpdate();
        }
    }

    /**
     * Update a user in the database.
     *
     * @param theUser The user to update.
     */

    public void update(User theUser)
        throws SQLException {
        try(PreparedStatement ps = BOMFactory.getCurrentConntection().prepareStatement( UPDATE_SQL)) {
            ps.setString(1, theUser.getUserName());
            ps.setBytes (2, theUser.getPassword());
            ps.setString(3, theUser.getFullName());
            ps.setString(4, theUser.getEmail());
            ps.setLong  (5, theUser.getLastLogin());
            ps.setString(6, theUser.isEnabled() ? "N" : "Y");
            ps.setLong  (7, theUser.getPasswordLastChanged());
            ps.setString(8, theUser.getAuthSource());
            ps.setString(9, theUser.getId());
            ps.executeUpdate();
        }
    }

    /**
     * Gets a list of all users.
     *
     * @return A List of all users in the system.
     */

    public List<User> getAll()
        throws SQLException {
        return getMultiple(GET_ALL_USERS_SQL);
    }

    /**
     * Gets a list of all enabled users.
     *
     * @return A List of all enabled users in the system.
     */

    public List<User> getEnabledUsers()
        throws SQLException {
        return getMultiple(GET_ENABLED_USERS_SQL);
    }

    /**
     * Get a user and decrypt it's access key.
     *
     * @param userId The ID of the user to fetch.
     * @param adminGroup The admin group to decrypt the users access key with.
     *
     * @return The decrypted user.
     */

    @Override
	public User getByIdDecrypted(String userId, Group adminGroup)
		throws SQLException, GeneralSecurityException {
		User encryptedUser = getById(userId);
		if(encryptedUser == null) {
			return null;
		}
		encryptedUser.decryptAdminAccessKey(adminGroup);
		return encryptedUser;
	}

    /**
     * Authenticates the user.
     *
     * <p>The password is a {@code String} because that is what the servlet API
     * hands over for a request parameter and this is where every authentication
     * path meets: a String cannot be erased and its characters cannot be reached,
     * so a login password stays readable in the heap until it is collected. What
     * this method can do is make sure it is the <em>only</em> thing that stays:
     * the copy given to the login modules is destroyed before returning, and the
     * verification path never turns it into another String.</p>
     *
     * @param theUser The user to authenticate
     * @param loginPassword The password the user has logged in with.
     */

    public final void authenticateUser(final User theUser, final String loginPassword)
    	throws SQLException, GeneralSecurityException, UnsupportedEncodingException {
        if (theUser == null || !theUser.isEnabled()) {
            throw new LoginException("User unknown");
        }

        synchronized( theUser.getId().intern() )
        {
	        // The characters the login modules are given are a copy made here, so
	        // they are the ones that can be destroyed here.
	        try (WebLoginCallbackHandler callbackHandler = new WebLoginCallbackHandler(
	                theUser.getUserName(), loginPassword.toCharArray())) {
	            AuthenticationSource authSource = theUser.getAuthenticationSource();

	            EPSJAASConfiguration configuration = new EPSJAASConfiguration(authSource.getProperties());
	            javax.security.auth.login.Configuration.setConfiguration(configuration);
	            LoginContext loginContext = new LoginContext(authSource.getJaasType(), callbackHandler);
	            loginContext.login();
	        } catch(LoginException ex) {
	            if(!userClassifier.isMasterAdmin(theUser)) {
	            	increaseFailedLogins(theUser);
	            }
	            throw ex;
	        }

	        upgradeSupersededAccessKeyWrapping(theUser, loginPassword);
	        upgradeSupersededCredential(theUser, loginPassword);
        }
    }

    /**
     * Rewrites a stored login credential whose hash format has been
     * superseded, so that it is replaced the next time the password proves
     * itself rather than surviving until somebody thinks to change it.
     *
     * <p>Superseded formats stay verifiable — an account written before
     * PBKDF2 existed has to be able to log in — so without this step its hash
     * would never be improved. This is the one place every authentication path
     * (interactive login, password synchronisation and the raw API) arrives
     * with the plaintext and an accepted password.</p>
     *
     * <p>The rewrite is conditional on the submitted password matching the
     * stored credential, not merely on a login having succeeded. A user
     * authenticated by an external source need not have presented their local
     * password at all — bringing the two into step is {@code SyncPasswords}'
     * job, and it rewrites the credential explicitly — so this must not turn
     * somebody else's credential into a hash of a password that credential was
     * never checked against.</p>
     *
     * <p>The stored "password last changed" time is deliberately left alone:
     * re-encoding a credential is not the user changing their password, and
     * moving that timestamp would silently reset any expiry policy.</p>
     */

    private void upgradeSupersededCredential(final User theUser, final String loginPassword)
            throws SQLException, GeneralSecurityException {
        // The version check comes first so that a current credential costs
        // nothing, and the extra verification only ever runs for a legacy blob
        // — where it is a single MD5, not a second PBKDF2.
        if (!PasswordHasher.isUpgradeRequired(theUser.getPassword())
                || !theUser.checkPassword(loginPassword)) {
            return;
        }

        theUser.setLoginPassword(loginPassword);

        try(PreparedStatement ps = BOMFactory.getCurrentConntection().prepareStatement(UPDATE_STORED_CREDENTIAL_SQL)) {
            ps.setBytes(1, theUser.getPassword());
            ps.setString(2, theUser.getId());
            ps.executeUpdate();
        }
    }

    /**
     * Re-wraps a user's access key while it is still stored in a superseded
     * format, so that a weakened wrapping is retired as users log in rather
     * than requiring every key in the database to be replaced in one go.
     *
     * <p>This is the one place that authenticates a user while the plaintext
     * login password is to hand, and the access key is only ever opened with
     * that password, so it is the only place the blob can be rewritten without
     * asking the user for anything. Every path that unwraps an access key
     * (interactive login, password synchronisation and the raw API) arrives
     * here first.</p>
     *
     * <p>Rewriting is conditional on the submitted password matching the users
     * stored credential, and not merely on an authentication having succeeded.
     * A user authenticated by an external source need never have presented the
     * password their access key is wrapped with, and the superseded format has
     * no integrity check: about one attempt in two hundred and fifty six would
     * unpick the old padding, wrap a key made of noise and store it over the
     * real one, costing that user every password they can reach.</p>
     *
     * <p>The unwrapped key is left on the user as well as rewritten, so the
     * {@code decryptAccessKey} that follows this costs nothing and a login
     * stays at two key derivations.</p>
     */

    private void upgradeSupersededAccessKeyWrapping(final User theUser, final String loginPassword)
            throws SQLException, GeneralSecurityException {
        byte[] wrappedKey = theUser.getEncodedAccessKey();
        if (! UserPasswordEncryptionHandler.isUpgradeRequired(wrappedKey)) {
            return;
        }

        if (theUser.getPassword() == null || ! theUser.checkPassword(loginPassword)) {
            return;
        }

        UserPasswordEncryptionHandler handler = new UserPasswordEncryptionHandler(loginPassword);
        byte[] accessKey = handler.decrypt(wrappedKey);
        theUser.setAccessKey(new SecretKeySpec(accessKey, AbstractSecurityEntity.ACCESS_KEY_ALGORITHM));

        byte[] rewrapped = handler.encrypt(accessKey);
        theUser.setEncodedAccessKey(rewrapped);

        try(PreparedStatement ps = BOMFactory.getCurrentConntection().prepareStatement(UPDATE_WRAPPED_ACCESS_KEY_SQL)) {
            ps.setBytes(1, rewrapped);
            ps.setString(2, theUser.getId());
            ps.executeUpdate();
        }

        Arrays.fill(accessKey, (byte) 0);
    }

    /**
     * How the accounts of this installation store their login credential,
     * counted by the format the stored blob is actually in.
     *
     * <p>Every credential is looked at, because the format lives inside the blob
     * and no column says what it is; what is read is a version byte from a few
     * dozen bytes per account. The question is asked from an administrator's
     * page, not from a request path.</p>
     */

    public final AbstractCredentialFormatCounts getCredentialFormatCounts()
            throws SQLException {
        int unsaltedMd5 = 0;
        int saltedMd5 = 0;
        int pbkdf2 = 0;
        int behindOnCost = 0;
        int unrecognised = 0;

        try (PreparedStatement ps = BOMFactory.getCurrentConntection()
                                        .prepareStatement(GET_ALL_STORED_CREDENTIALS_SQL);
             ResultSet rs = ps.executeQuery()) {
            while (rs.next()) {
                byte[] storedCredential = rs.getBytes(2);
                CredentialFormat format = PasswordHasher.classify(storedCredential);

                switch (format) {
                    case UNSALTED_MD5:
                        unsaltedMd5++;
                        break;
                    case SALTED_MD5:
                        saltedMd5++;
                        break;
                    case PBKDF2:
                        pbkdf2++;
                        if (PasswordHasher.isUpgradeRequired(storedCredential)) {
                            behindOnCost++;
                        }
                        break;
                    case UNRECOGNISED:
                    default:
                        unrecognised++;
                        break;
                }
            }
        }

        return ImmutableCredentialFormatCounts.builder()
                .unsaltedMd5(unsaltedMd5)
                .saltedMd5(saltedMd5)
                .pbkdf2(pbkdf2)
                .behindOnCost(behindOnCost)
                .unrecognised(unrecognised)
                .build();
    }

    /**
     * Requires every account whose credential is hashed so cheaply that the
     * password behind it has to be assumed known to choose a new one the next
     * time it logs in.
     *
     * <p>Re-hashing is not enough for those accounts, and it is worth being
     * clear why: a superseded credential is replaced by a strong hash of
     * <em>the same password</em> on the next successful login, which protects
     * nothing if the old hash could already be read. The password has to change
     * with the format.</p>
     *
     * <p>An account that never logs in is marked and then waits, which is the
     * design rather than a limitation: EPS has no way to hand someone a new
     * password who will not prove the old one, and a marked account that is
     * disabled, external or unused does not need one either.</p>
     *
     * @param administrator The administrator applying the requirement, for the audit log.
     * @return The number of accounts asked for a new password.
     */

    public final int requireNewPasswordForSupersededCredentials(final User administrator)
            throws SQLException, GeneralSecurityException, UnsupportedEncodingException {
        List<String> userIds = new ArrayList<>();
        try (PreparedStatement ps = BOMFactory.getCurrentConntection()
                                        .prepareStatement(GET_ALL_STORED_CREDENTIALS_SQL);
             ResultSet rs = ps.executeQuery()) {
            while (rs.next()) {
                if (PasswordHasher.classify(rs.getBytes(2)).isPasswordConsideredKnown()) {
                    userIds.add(rs.getString(1));
                }
            }
        }

        if (userIds.isEmpty()) {
            return 0;
        }

        try (PreparedStatement ps = BOMFactory.getCurrentConntection()
                                        .prepareStatement(REQUIRE_NEW_PASSWORD_SQL)) {
            for (String userId : userIds) {
                ps.setLong(1, User.PASSWORD_LAST_CHANGED_FORCE);
                ps.setString(2, userId);
                ps.addBatch();
            }
            ps.executeBatch();
        }

        TamperproofEventLogDAO.getInstance().create(TamperproofEventLog.LOG_LEVEL_USER_MANIPULATION,
                administrator,
                "The " + userIds.size() + " accounts whose login credential was hashed with MD5"
                        + " were required to choose a new password at their next login. ",
                false);

        return userIds.size();
    }


    public void updateLoginPassword(final User user, final String newPassword)
            throws SQLException, GeneralSecurityException {
        user.setLoginPassword(newPassword);

        UserPasswordEncryptionHandler upe = new UserPasswordEncryptionHandler(newPassword);
        byte[] encryptedKey = KeyUtils.encryptKey(user.getAccessKey(), upe);

        try(PreparedStatement ps = BOMFactory.getCurrentConntection().prepareStatement(UPDATE_LOGIN_PASSWORD_SQL)) {
            int idx = 1;
            ps.setBytes(idx++, user.getPassword());

            Calendar now = Calendar.getInstance();
            ps.setLong(idx++, now.getTimeInMillis());
            ps.setBytes(idx++, encryptedKey);
            ps.setString(idx, user.getId());
            ps.executeUpdate();
        }
    }


    public List<User> getGroupMembers(Group group)
            throws SQLException {
        return getMultiple(GROUP_MEMBER_LIST_SQL, group.getId());
    }

    //------------------------

    private static final class InstanceHolder {
    	static final UserDAO INSTANCE = new UserDAO();
    }

    public static UserDAO getInstance() {
		return InstanceHolder.INSTANCE;
    }
}
