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
import com.enterprisepasswordsafe.engine.users.CredentialFormat;
import com.enterprisepasswordsafe.engine.users.PasswordHasher;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.util.ArrayList;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Tests for seeing, and then doing something about, the login credentials an
 * installation is still holding in a superseded hash format.
 *
 * <p>The migration introduced in #433 replaces a superseded credential when the
 * account next logs in — which is complete for the accounts that log in and does
 * nothing at all for the ones that don't. Counting what is stored is what turns
 * "they will be migrated" into a number an administrator can act on, and asking
 * those accounts for a new password is the action that re-hashing cannot
 * substitute: a new hash of a password someone else may already have worked out
 * is not a secret regained.</p>
 */
public class StoredCredentialFormatsTests extends EmbeddedDatabaseTestBase {

    private static final String PASSWORD = "a password worth protecting";

    /** Version byte of the unsalted single-round MD5 format. */
    private static final byte UNSALTED_MD5_VERSION = 1;

    /** Version byte of the salted single-round MD5 format. */
    private static final byte SALTED_MD5_VERSION = 2;

    /** The audit entry asking for new passwords is written by this text alone. */
    private static final String AUDIT_PATTERN = "%credential was hashed with MD5%";

    /** The accounts this test creates, removed afterwards. */
    private final List<String> createdUserIds = new ArrayList<>();

    @AfterEach
    void removeCreatedUsers()
            throws Exception {
        try (PreparedStatement ps = BOMFactory.getCurrentConntection().prepareStatement(
                "DELETE FROM application_users WHERE user_id = ?")) {
            for (String userId : createdUserIds) {
                ps.setString(1, userId);
                ps.addBatch();
            }
            ps.executeBatch();
        }
        createdUserIds.clear();
    }

    //------------------------
    // Counting what is stored.
    //------------------------

    @Test
    public void aFreshInstallationHoldsNothingSuperseded()
            throws Exception {
        AbstractCredentialFormatCounts counts = UserDAO.getInstance().getCredentialFormatCounts();

        assertTrue(counts.getPbkdf2() > 0,
                "The accounts an installation starts with are themselves counted,"
                        + " so the zeros below are not a scan that found nothing");
        assertEquals(0, counts.requiringNewPassword(),
                "Every account of a new installation is written in the current format");
        assertEquals(0, counts.getUnrecognised(),
                "and none of them is something the hasher cannot read");
    }

    /**
     * The counts are of what is in the database, so an account left in an MD5
     * format has to show there whether or not anybody logs into it.
     */
    @Test
    public void credentialsAreCountedByTheFormatTheyAreStoredIn()
            throws Exception {
        int before = UserDAO.getInstance().getCredentialFormatCounts().requiringNewPassword();

        storeCredential(createUser("countunsalteduser"), unsaltedMd5Credential(PASSWORD));
        storeCredential(createUser("countsalteduser"), saltedMd5Credential(PASSWORD));

        AbstractCredentialFormatCounts counts = UserDAO.getInstance().getCredentialFormatCounts();

        assertEquals(before + 2, counts.requiringNewPassword());
        assertEquals(before + 2, counts.superseded(),
                "Both MD5 formats are superseded, whatever else an account needs");
    }

    /**
     * A credential in the current format but written with fewer iterations than
     * are used now is worth re-deriving, and is not the same problem as a
     * password that may already be known: it fixes itself at the next login and
     * needs nobody's attention.
     */
    @Test
    public void aCredentialBehindOnCostIsSupersededWithoutAskingForANewPassword()
            throws Exception {
        storeCredential(createUser("behindoncostuser"), pbkdf2Credential(PASSWORD, 1000));

        AbstractCredentialFormatCounts counts = UserDAO.getInstance().getCredentialFormatCounts();

        assertEquals(1, counts.getBehindOnCost());
        assertEquals(0, counts.requiringNewPassword(),
                "A password is not made known by the cost of its hash being too low");
        assertEquals(1, counts.superseded());
    }

    @Test
    public void aStoredValueThatIsNotACredentialIsCountedAsUnrecognised()
            throws Exception {
        storeCredential(createUser("unrecogniseduser"), new byte[]{9, 1, 2, 3});

        AbstractCredentialFormatCounts counts = UserDAO.getInstance().getCredentialFormatCounts();

        assertEquals(1, counts.getUnrecognised());
        assertEquals(0, counts.requiringNewPassword(),
                "A row that authenticates nothing has no password to protect");
    }

    //------------------------
    // Asking for a new password where the old one may be known.
    //------------------------

    /**
     * Re-hashing carries the same password into a better format. Where the old
     * hash could already have been read that achieves nothing on its own, so the
     * account has to be told to choose a new password — and this is the only
     * thing that does it, since these are by definition the accounts whose
     * owners may never log in again.
     */
    @Test
    public void accountsWhoseHashCouldAlreadyBeReadAreAskedForANewPassword()
            throws Exception {
        String unsaltedUserId = createUser("askunsalteduser");
        String saltedUserId = createUser("asksalteduser");
        storeCredential(unsaltedUserId, unsaltedMd5Credential(PASSWORD));
        storeCredential(saltedUserId, saltedMd5Credential(PASSWORD));

        int asked = UserDAO.getInstance().requireNewPasswordForSupersededCredentials(getAdminUser());

        assertEquals(2, asked);
        assertEquals(User.PASSWORD_LAST_CHANGED_FORCE, passwordLastChanged(unsaltedUserId),
                "The account has to choose a new password when it next logs in");
        assertEquals(User.PASSWORD_LAST_CHANGED_FORCE, passwordLastChanged(saltedUserId));
    }

    @Test
    public void anAccountWithACurrentCredentialIsLeftAlone()
            throws Exception {
        String userId = createUser("leavemealoneuser");
        long lastChangedBefore = passwordLastChanged(userId);
        storeCredential(userId, pbkdf2Credential(PASSWORD, 600000));

        UserDAO.getInstance().requireNewPasswordForSupersededCredentials(getAdminUser());

        assertEquals(lastChangedBefore, passwordLastChanged(userId),
                "Nothing an administrator owes an account written in the current format");
    }

    /**
     * Being behind on the iteration count is not a reason to interrupt somebody
     * logging in: the migration they need happens silently, and an administrator
     * clicking "apply upgrades" should not be conscripting accounts that are
     * already safe into a password change.
     */
    @Test
    public void anAccountBehindOnCostIsNotAskedForANewPassword()
            throws Exception {
        String userId = createUser("behindnotaskeduser");
        long lastChangedBefore = passwordLastChanged(userId);
        storeCredential(userId, pbkdf2Credential(PASSWORD, 1000));

        UserDAO.getInstance().requireNewPasswordForSupersededCredentials(getAdminUser());

        assertEquals(lastChangedBefore, passwordLastChanged(userId));
    }

    /**
     * The action is worth an audit trail: an administrator asking every
     * remaining account for a new password is exactly the kind of thing the
     * event log exists to record, and the count is what tells the story.
     */
    @Test
    public void askingForNewPasswordsIsAudited()
            throws Exception {
        String userId = createUser("auditaskeduser");
        storeCredential(userId, saltedMd5Credential(PASSWORD));
        int eventsBefore = eventsLike(AUDIT_PATTERN).size();

        UserDAO.getInstance().requireNewPasswordForSupersededCredentials(getAdminUser());

        List<String> events = eventsLike(AUDIT_PATTERN);
        assertEquals(eventsBefore + 1, events.size(), "Exactly one audit entry expected");
        assertTrue(events.get(events.size() - 1).contains("1 accounts"),
                "The audit entry should say how many accounts were asked: " + events.get(events.size() - 1));
    }

    @Test
    public void nothingIsAuditedWhenThereIsNothingToAsk()
            throws Exception {
        assertEquals(0, UserDAO.getInstance().getCredentialFormatCounts().requiringNewPassword(),
                "Fixture: nothing superseded to begin with");

        int eventsBefore = eventsLike(AUDIT_PATTERN).size();

        assertEquals(0, UserDAO.getInstance().requireNewPasswordForSupersededCredentials(getAdminUser()));
        assertEquals(eventsBefore, eventsLike(AUDIT_PATTERN).size(),
                "An action that did nothing should not be reported as one");
    }

    //------------------------
    // The formats themselves.
    //------------------------

    /**
     * Which formats count as "the password may already be known" is a policy
     * decision, and it is the same one the counts, the upgrade prompt and the
     * forced change all use — so it is stated once, here.
     */
    @Test
    public void onlyTheMd5FormatsTreatThePasswordAsKnown() {
        assertTrue(CredentialFormat.UNSALTED_MD5.isPasswordConsideredKnown());
        assertTrue(CredentialFormat.SALTED_MD5.isPasswordConsideredKnown());
        assertFalse(CredentialFormat.PBKDF2.isPasswordConsideredKnown(),
                "A PBKDF2 credential, however cheap, has not been read");
        assertFalse(CredentialFormat.UNRECOGNISED.isPasswordConsideredKnown(),
                "A row that is not a credential has no password to have lost");
    }

    @Test
    public void aStoredCredentialIsRecognisedByTheSameShapeTestThatVerifiesIt()
            throws Exception {
        assertEquals(CredentialFormat.UNSALTED_MD5, PasswordHasher.classify(unsaltedMd5Credential(PASSWORD)));
        assertEquals(CredentialFormat.SALTED_MD5, PasswordHasher.classify(saltedMd5Credential(PASSWORD)));
        assertEquals(CredentialFormat.PBKDF2, PasswordHasher.classify(pbkdf2Credential(PASSWORD, 1000)));
        assertEquals(CredentialFormat.UNRECOGNISED, PasswordHasher.classify(new byte[0]));
        assertEquals(CredentialFormat.UNRECOGNISED, PasswordHasher.classify(null));
    }

    //------------------------
    // Fixtures and helpers.
    //------------------------

    /** Creates a user, tracked so it can be removed, and returns its id. */
    private String createUser(final String userName)
            throws Exception {
        User user = UserDAO.getInstance().createUser(getAdminUser(),
                userName, userName, PASSWORD, userName + "@example.com");
        createdUserIds.add(user.getId());
        return user.getId();
    }

    private static void storeCredential(final String userId, final byte[] credential)
            throws Exception {
        try (PreparedStatement ps = BOMFactory.getCurrentConntection().prepareStatement(
                "UPDATE application_users SET user_pass_b = ? WHERE user_id = ?")) {
            ps.setBytes(1, credential);
            ps.setString(2, userId);
            ps.executeUpdate();
        }
    }

    private static long passwordLastChanged(final String userId)
            throws Exception {
        try (PreparedStatement ps = BOMFactory.getCurrentConntection().prepareStatement(
                "SELECT pwd_last_changed_l FROM application_users WHERE user_id = ?")) {
            ps.setString(1, userId);
            try (ResultSet rs = ps.executeQuery()) {
                assertTrue(rs.next(), "The user row should still be present");
                return rs.getLong(1);
            }
        }
    }

    private static List<String> eventsLike(final String pattern)
            throws Exception {
        List<String> events = new ArrayList<>();
        try (PreparedStatement ps = BOMFactory.getCurrentConntection().prepareStatement(
                "SELECT event FROM event_log WHERE event LIKE ?")) {
            ps.setString(1, pattern);
            try (ResultSet rs = ps.executeQuery()) {
                while (rs.next()) {
                    events.add(rs.getString(1));
                }
            }
        }
        return events;
    }

    /** Version 1: a single MD5 of the password, with nothing to stop a table. */
    private static byte[] unsaltedMd5Credential(final String password)
            throws Exception {
        byte[] digest = MessageDigest.getInstance("MD5")
                .digest(password.getBytes(StandardCharsets.UTF_8));
        byte[] blob = new byte[1 + digest.length];
        blob[0] = UNSALTED_MD5_VERSION;
        System.arraycopy(digest, 0, blob, 1, digest.length);
        return blob;
    }

    /** Version 2: one round of MD5 over the password and a short salt. */
    private static byte[] saltedMd5Credential(final String password)
            throws Exception {
        byte[] salt = {0x01, 0x02, 0x03, 0x04};
        byte[] passwordBytes = password.getBytes(StandardCharsets.UTF_8);
        byte[] toHash = new byte[passwordBytes.length + salt.length];
        System.arraycopy(passwordBytes, 0, toHash, 0, passwordBytes.length);
        System.arraycopy(salt, 0, toHash, passwordBytes.length, salt.length);
        byte[] digest = MessageDigest.getInstance("MD5").digest(toHash);

        byte[] blob = new byte[2 + salt.length + digest.length];
        blob[0] = SALTED_MD5_VERSION;
        blob[1] = (byte) salt.length;
        System.arraycopy(salt, 0, blob, 2, salt.length);
        System.arraycopy(digest, 0, blob, 2 + salt.length, digest.length);
        return blob;
    }

    /** Version 3, written with the iteration count the caller names. */
    private static byte[] pbkdf2Credential(final String password, final int iterations)
            throws Exception {
        byte[] salt = new byte[16];
        for (int i = 0; i < salt.length; i++) {
            salt[i] = (byte) i;
        }

        PBEKeySpec keySpec = new PBEKeySpec(password.toCharArray(), salt, iterations, 32 * 8);
        byte[] hash;
        try {
            hash = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256")
                    .generateSecret(keySpec).getEncoded();
        } finally {
            keySpec.clearPassword();
        }

        return ByteBuffer.allocate(2 + salt.length + Integer.BYTES + hash.length)
                .put((byte) 3)
                .put((byte) salt.length)
                .put(salt)
                .putInt(iterations)
                .put(hash)
                .array();
    }
}
