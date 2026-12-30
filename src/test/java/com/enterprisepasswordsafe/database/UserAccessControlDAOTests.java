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

import com.enterprisepasswordsafe.engine.accesscontrol.UserAccessControl;
import com.enterprisepasswordsafe.engine.tests.utils.PasswordTestUtils;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.Test;
import org.mockito.Mockito;

import javax.crypto.BadPaddingException;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.Key;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Random;

/**
 * Test cases for the UserAccessControlDAO.
 */
public class UserAccessControlDAOTests extends EmbeddedDatabaseTestBase {

    private static final String COUNT_UAC_SQL =
            "SELECT COUNT(*) FROM user_access_control WHERE user_id = ? AND item_id = ?";

    private static final String COUNT_UAC_FOR_ITEM_SQL =
            "SELECT COUNT(*) FROM user_access_control WHERE item_id = ?";

    private static final String GET_UAC_KEY_ROWS_SQL =
            "SELECT item_id, mkey, rkey FROM user_access_control WHERE user_id = ? ORDER BY item_id";

    private static final String UPDATE_MKEY_SQL =
            "UPDATE user_access_control SET mkey = ? WHERE user_id = ? AND item_id = ?";

    @Test
    public void testUpdateReplacesExistingRowInPlace()
            throws GeneralSecurityException, IOException, SQLException {
        String runId = Long.toString(System.nanoTime());
        User adminUser = getAdminUser();

        String passwordId = PasswordTestUtils.createPassword(runId, adminUser);
        String otherPasswordId = PasswordTestUtils.createPassword(runId + "x", adminUser);
        Password otherPassword = PasswordDAO.getInstance().getById(adminUser, otherPasswordId);

        UserAccessControlDAO uacDAO = UserAccessControlDAO.getInstance();

        // storeNewPassword() created a user_access_control row for the
        // admin user; replace the keys held by it via update().
        UserAccessControl updatedUac = new UserAccessControl(
                adminUser.getId(), passwordId,
                otherPassword.getModifyKey(), otherPassword.getReadKey());
        uacDAO.update(adminUser, updatedUac);

        // The update must have modified the existing row rather than
        // adding a second one.
        Assertions.assertEquals(1, countUacRows(adminUser.getId(), passwordId));

        UserAccessControl retrieved = uacDAO.get(adminUser, passwordId);
        Assertions.assertNotNull(retrieved);
        Assertions.assertTrue(keysEqual(otherPassword.getReadKey(), retrieved.getReadKey()),
                "Read key should have been replaced by the update");
        Assertions.assertTrue(keysEqual(otherPassword.getModifyKey(), retrieved.getModifyKey()),
                "Modify key should have been replaced by the update");
    }

    @Test
    public void testUpdateInsertsRowWhenNoneExists()
            throws GeneralSecurityException, IOException, SQLException {
        String runId = Long.toString(System.nanoTime());
        User adminUser = getAdminUser();

        String passwordId = PasswordTestUtils.createPassword(runId, adminUser);
        Password password = PasswordDAO.getInstance().getById(adminUser, passwordId);

        UserAccessControlDAO uacDAO = UserAccessControlDAO.getInstance();

        // Remove the row created when the password was stored so that no
        // user_access_control row exists for this user/item pair.
        UserAccessControl existing = uacDAO.get(adminUser, passwordId);
        Assertions.assertNotNull(existing);
        uacDAO.delete(existing);
        Assertions.assertEquals(0, countUacRows(adminUser.getId(), passwordId));

        UserAccessControl uac = new UserAccessControl(
                adminUser.getId(), passwordId,
                password.getModifyKey(), password.getReadKey());
        uacDAO.update(adminUser, uac);

        Assertions.assertEquals(1, countUacRows(adminUser.getId(), passwordId));

        UserAccessControl retrieved = uacDAO.get(adminUser, passwordId);
        Assertions.assertNotNull(retrieved);
        Assertions.assertTrue(keysEqual(password.getReadKey(), retrieved.getReadKey()));
    }

    private int countUacRows(final String userId, final String itemId)
            throws SQLException {
        try(PreparedStatement ps = BOMFactory.getCurrentConntection().prepareStatement(COUNT_UAC_SQL)) {
            ps.setString(1, userId);
            ps.setString(2, itemId);
            try(ResultSet rs = ps.executeQuery()) {
                Assertions.assertTrue(rs.next());
                return rs.getInt(1);
            }
        }
    }

    private boolean keysEqual(final Key expected, final Key actual) {
        return expected != null && actual != null
                && Arrays.equals(expected.getEncoded(), actual.getEncoded());
    }

    @Test
    public void testDeleteAllForItemRemovesTheControlOfEveryUserForTheItem()
            throws GeneralSecurityException, IOException, SQLException {
        String runId = newRunId();
        User adminUser = getAdminUser();

        String passwordId = PasswordTestUtils.createPassword(runId, adminUser);
        String keptPasswordId = PasswordTestUtils.createPassword(runId + "keep", adminUser);
        Password password = PasswordDAO.getInstance().getById(adminUser, passwordId);

        UserAccessControlDAO uacDAO = UserAccessControlDAO.getInstance();

        // Give a second user an access control for the same item: the
        // delete is keyed on the controlled object alone, so that row
        // must be removed as well.
        String otherUserId = "other" + runId;
        KeyPair otherKeys = generateKeyPair();
        uacDAO.write(new UserAccessControl(otherUserId, passwordId,
                otherKeys.getPrivate(), otherKeys.getPublic()),
                adminUser.getKeyEncrypter());

        Assertions.assertEquals(1, countUacRows(adminUser.getId(), passwordId));
        Assertions.assertEquals(1, countUacRows(otherUserId, passwordId));
        Assertions.assertEquals(2, countUacRowsForItem(passwordId));
        Assertions.assertEquals(1, countUacRows(adminUser.getId(), keptPasswordId));

        uacDAO.deleteAllForItem(password);

        Assertions.assertEquals(0, countUacRowsForItem(passwordId),
                "deleteAllForItem should remove the access control rows of every user for the item");
        Assertions.assertEquals(1, countUacRows(adminUser.getId(), keptPasswordId),
                "Access controls for other items must be left alone");
    }

    @Test
    public void testUpdateEncryptionOnKeysWithNullUserIsNoOp()
            throws GeneralSecurityException, SQLException {
        RecordingEncrypter encrypter = new RecordingEncrypter();

        // Must not throw and must not touch the encrypter at all.
        UserAccessControlDAO.getInstance().updateEncryptionOnKeys(null, encrypter);

        Assertions.assertTrue(encrypter.getCalls().isEmpty(),
                "A null user must not cause any key encryption");
    }

    @Test
    public void testUpdateEncryptionOnKeysReEncryptsReadAndModifyKeys()
            throws GeneralSecurityException, SQLException {
        String runId = newRunId();
        User isolatedUser = createIsolatedUser(runId);
        String userId = isolatedUser.getId();
        String itemId = "reenc" + runId;

        UserAccessControlDAO uacDAO = UserAccessControlDAO.getInstance();

        KeyPair keyPair = generateKeyPair();
        uacDAO.write(new UserAccessControl(userId, itemId,
                keyPair.getPrivate(), keyPair.getPublic()), isolatedUser.getKeyEncrypter());

        // The stored keys must decrypt, with the user's access key, to
        // the key pair just written.
        byte[][] stored = snapshotUacKeys(userId).get(itemId);
        Assertions.assertNotNull(stored);
        Assertions.assertArrayEquals(keyPair.getPrivate().getEncoded(),
                isolatedUser.getKeyDecrypter().decrypt(stored[0]));
        Assertions.assertArrayEquals(keyPair.getPublic().getEncoded(),
                isolatedUser.getKeyDecrypter().decrypt(stored[1]));

        RecordingEncrypter encrypter = new RecordingEncrypter();
        uacDAO.updateEncryptionOnKeys(isolatedUser, encrypter);

        // The row is updated in place - not duplicated - with both keys
        // replaced by the recording encrypter's output for the same
        // plaintexts.
        Assertions.assertEquals(1, countUacRows(userId, itemId),
                "The re-encryption should update the row rather than add another");
        byte[][] reEncrypted = snapshotUacKeys(userId).get(itemId);
        Assertions.assertNotNull(reEncrypted);
        assertKeyBytesEquals(RecordingEncrypter.transform(keyPair.getPrivate().getEncoded()),
                reEncrypted[0], "The modify key should be re-encrypted with the new encrypter");
        assertKeyBytesEquals(RecordingEncrypter.transform(keyPair.getPublic().getEncoded()),
                reEncrypted[1], "The read key should be re-encrypted with the new encrypter");

        uacDAO.delete(new UserAccessControl(userId, itemId, null, null));
    }

    @Test
    public void testUpdateEncryptionOnKeysSkipsBadPaddingRowsAndUpdatesValidRows()
            throws GeneralSecurityException, SQLException {
        String runId = newRunId();
        User isolatedUser = createIsolatedUser(runId);
        String userId = isolatedUser.getId();
        String validItemId = "valid" + runId;
        String corruptedItemId = "corrupt" + runId;

        UserAccessControlDAO uacDAO = UserAccessControlDAO.getInstance();

        KeyPair validKeys = generateKeyPair();
        uacDAO.write(new UserAccessControl(userId, validItemId,
                validKeys.getPrivate(), validKeys.getPublic()), isolatedUser.getKeyEncrypter());

        KeyPair corruptedKeys = generateKeyPair();
        uacDAO.write(new UserAccessControl(userId, corruptedItemId,
                corruptedKeys.getPrivate(), corruptedKeys.getPublic()), isolatedUser.getKeyEncrypter());

        // Replace the modify key of the second row with ciphertext which
        // fails the padding check when decrypted with the user's access
        // key.
        byte[][] stored = snapshotUacKeys(userId).get(corruptedItemId);
        Assertions.assertNotNull(stored);
        byte[] corruptedModifyKey = buildBadPaddingCiphertext(isolatedUser, stored[0]);
        byte[] originalReadKeyCipher = stored[1];
        try (PreparedStatement ps = BOMFactory.getCurrentConntection().prepareStatement(UPDATE_MKEY_SQL)) {
            ps.setBytes(1, corruptedModifyKey);
            ps.setString(2, userId);
            ps.setString(3, corruptedItemId);
            Assertions.assertEquals(1, ps.executeUpdate());
        }

        RecordingEncrypter encrypter = new RecordingEncrypter();
        uacDAO.updateEncryptionOnKeys(isolatedUser, encrypter);

        Map<String, byte[][]> after = snapshotUacKeys(userId);

        // The valid row was re-encrypted with the new encrypter.
        assertKeyBytesEquals(RecordingEncrypter.transform(validKeys.getPrivate().getEncoded()),
                after.get(validItemId)[0], "The valid row's modify key should be re-encrypted");
        assertKeyBytesEquals(RecordingEncrypter.transform(validKeys.getPublic().getEncoded()),
                after.get(validItemId)[1], "The valid row's read key should be re-encrypted");

        // The row with the bad padding was skipped: both of its columns
        // keep their original ciphertexts.
        assertKeyBytesEquals(corruptedModifyKey, after.get(corruptedItemId)[0],
                "The row with the undecryptable key must be left untouched");
        assertKeyBytesEquals(originalReadKeyCipher, after.get(corruptedItemId)[1],
                "The skipped row's read key must be left untouched too");

        uacDAO.delete(new UserAccessControl(userId, validItemId, null, null));
        uacDAO.delete(new UserAccessControl(userId, corruptedItemId, null, null));
    }

    @Test
    public void testUpdateEncryptionOnKeysWithNoAccessControlRowsIsSafe()
            throws GeneralSecurityException, SQLException {
        User userWithNoAccessControls = Mockito.mock(User.class);
        Mockito.when(userWithNoAccessControls.getId())
                .thenReturn("nouac" + newRunId());

        RecordingEncrypter encrypter = new RecordingEncrypter();

        // Must complete without error and leave the encrypter alone.
        UserAccessControlDAO.getInstance().updateEncryptionOnKeys(userWithNoAccessControls, encrypter);

        Assertions.assertTrue(encrypter.getCalls().isEmpty(),
                "A user with no access controls must not cause any key encryption");
    }

    //------------------------

    private Map<String, byte[][]> snapshotUacKeys(final String userId) throws SQLException {
        Map<String, byte[][]> snapshot = new LinkedHashMap<>();
        try (PreparedStatement ps = BOMFactory.getCurrentConntection().prepareStatement(GET_UAC_KEY_ROWS_SQL)) {
            ps.setString(1, userId);
            try (ResultSet rs = ps.executeQuery()) {
                while (rs.next()) {
                    snapshot.put(rs.getString(1),
                            new byte[][] { cloneBytes(rs.getBytes(2)), cloneBytes(rs.getBytes(3)) });
                }
            }
        }
        return snapshot;
    }

    private static byte[] cloneBytes(final byte[] bytes) {
        return bytes == null ? null : bytes.clone();
    }

    private int countUacRowsForItem(final String itemId) throws SQLException {
        try (PreparedStatement ps = BOMFactory.getCurrentConntection().prepareStatement(COUNT_UAC_FOR_ITEM_SQL)) {
            ps.setString(1, itemId);
            try (ResultSet rs = ps.executeQuery()) {
                Assertions.assertTrue(rs.next());
                return rs.getInt(1);
            }
        }
    }

    private static KeyPair generateKeyPair() throws GeneralSecurityException {
        KeyPairGenerator keyPairGenerator = KeyPairGenerator.getInstance("RSA");
        keyPairGenerator.initialize(2048);
        return keyPairGenerator.generateKeyPair();
    }

    /**
     * Create a mocked user backed by a freshly generated AES access key,
     * so a test can exercise the key encrypter/decrypter paths against
     * rows it controls without touching the admin user's rows.
     */
    private User createIsolatedUser(final String runId) throws GeneralSecurityException {
        KeyGenerator keyGenerator = KeyGenerator.getInstance("AES");
        keyGenerator.init(128);
        SecretKey accessKey = keyGenerator.generateKey();

        User user = Mockito.mock(User.class);
        Mockito.when(user.getId()).thenReturn("isolated" + runId);
        Mockito.when(user.getKeyEncrypter()).thenReturn(new AccessKeyEncryptionHandler(accessKey));
        Mockito.when(user.getKeyDecrypter()).thenReturn(new AccessKeyEncryptionHandler(accessKey));
        return user;
    }

    /**
     * Build a short unique run identifier. The ID columns of the access
     * control table are VARCHAR(20), so this caps the timestamp part at
     * 12 characters, leaving room for an 8 character prefix.
     */
    private static String newRunId() {
        String stamp = Long.toString(System.nanoTime());
        return stamp.length() <= 12 ? stamp : stamp.substring(stamp.length() - 12);
    }

    /**
     * Build a ciphertext which fails the padding check when decrypted
     * with the given user's access key, by scrambling the final block of
     * a valid ciphertext until decryption throws BadPaddingException.
     */
    private byte[] buildBadPaddingCiphertext(final User user, final byte[] validCipher)
            throws GeneralSecurityException {
        Random random = new Random(20261230L);
        for (int attempt = 0; attempt < 128; attempt++) {
            byte[] candidate = validCipher.clone();
            for (int i = candidate.length - 16; i < candidate.length; i++) {
                candidate[i] = (byte) random.nextInt(256);
            }
            try {
                user.getKeyDecrypter().decrypt(candidate);
            } catch (BadPaddingException expected) {
                return candidate;
            } catch (GeneralSecurityException ignored) {
                // A different failure mode; try another candidate.
            }
        }
        return Assertions.fail("Unable to build a ciphertext that fails the padding check");
    }

    private void assertKeyBytesEquals(final byte[] expected, final byte[] actual, final String message) {
        Assertions.assertTrue(
                expected == null ? actual == null : Arrays.equals(expected, actual),
                message);
    }

    /**
     * An {@link Encrypter} which records every plaintext passed to it and
     * produces a deterministic, recognisable ciphertext.
     */
    private static final class RecordingEncrypter implements Encrypter {

        private static final byte[] MARKER = "EPS255".getBytes(StandardCharsets.US_ASCII);

        private final List<byte[]> calls = new ArrayList<>();

        static byte[] transform(final byte[] data) {
            byte[] result = new byte[MARKER.length + data.length];
            System.arraycopy(MARKER, 0, result, 0, MARKER.length);
            System.arraycopy(data, 0, result, MARKER.length, data.length);
            return result;
        }

        @Override
        public byte[] encrypt(final byte[] data) throws GeneralSecurityException {
            calls.add(data == null ? null : data.clone());
            return data == null ? null : transform(data);
        }

        List<byte[]> getCalls() {
            return calls;
        }
    }
}