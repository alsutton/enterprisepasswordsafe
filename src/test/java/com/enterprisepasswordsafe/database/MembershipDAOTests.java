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

import com.enterprisepasswordsafe.engine.utils.KeyUtils;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.Test;
import org.mockito.Mockito;

import javax.crypto.SecretKey;
import java.io.UnsupportedEncodingException;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Test cases for the {@link MembershipDAO}.
 */
public class MembershipDAOTests extends EmbeddedDatabaseTestBase {

    private static final String GET_ALL_MEMBERSHIP_ROWS_SQL =
            "SELECT group_id, akey FROM membership WHERE user_id = ? ORDER BY group_id";

    @Test
    public void testUpdateEncryptionOnKeysWithNullUserIsNoOp()
            throws GeneralSecurityException, SQLException {
        RecordingEncrypter encrypter = new RecordingEncrypter();

        // Must not throw and must not touch the encrypter at all.
        MembershipDAO.getInstance().updateEncryptionOnKeys(null, encrypter);

        Assertions.assertTrue(encrypter.getCalls().isEmpty(),
                "A null user must not cause any key encryption");
    }

    @Test
    public void testUpdateEncryptionOnKeysReEncryptsEveryMembership()
            throws GeneralSecurityException, SQLException, UnsupportedEncodingException {
        String runId = Long.toString(System.nanoTime());
        User adminUser = getAdminUser();

        Group groupOne = GroupDAO.getInstance().create(adminUser, "enc1_" + runId);
        Group groupTwo = GroupDAO.getInstance().create(adminUser, "enc2_" + runId);

        // Fetch the groups with their access keys decrypted BEFORE the
        // re-encryption so the expected plaintext group keys are known.
        Group decryptedOne = GroupDAO.getInstance().getByIdDecrypted(groupOne.getId(), adminUser);
        Group decryptedTwo = GroupDAO.getInstance().getByIdDecrypted(groupTwo.getId(), adminUser);
        Assertions.assertNotNull(decryptedOne);
        Assertions.assertNotNull(decryptedTwo);

        // Snapshot every membership row of the user: the plaintext each
        // stored key decrypts to with the user's current access key.
        Map<String, byte[]> expectedPlaintexts = new LinkedHashMap<>();
        try (PreparedStatement ps = BOMFactory.getCurrentConntection().prepareStatement(GET_ALL_MEMBERSHIP_ROWS_SQL)) {
            ps.setString(1, adminUser.getId());
            try (ResultSet rs = ps.executeQuery()) {
                while (rs.next()) {
                    String groupId = rs.getString(1);
                    byte[] cipher = rs.getBytes(2);
                    Assertions.assertNotNull(cipher,
                            "Membership of group " + groupId + " should hold an encrypted key");
                    SecretKey plainKey = KeyUtils.decryptSecretKey(cipher, adminUser.getKeyDecrypter());
                    expectedPlaintexts.put(groupId, plainKey.getEncoded());
                }
            }
        }

        // The two freshly created test groups must be part of the
        // snapshot, encrypted with the group's own access key.
        Assertions.assertTrue(expectedPlaintexts.containsKey(groupOne.getId()),
                "Creating a group should make the creator a member of it");
        Assertions.assertTrue(expectedPlaintexts.containsKey(groupTwo.getId()),
                "Creating a group should make the creator a member of it");
        Assertions.assertArrayEquals(decryptedOne.getAccessKey().getEncoded(),
                expectedPlaintexts.get(groupOne.getId()),
                "The membership key of the first test group should be the group access key");
        Assertions.assertArrayEquals(decryptedTwo.getAccessKey().getEncoded(),
                expectedPlaintexts.get(groupTwo.getId()),
                "The membership key of the second test group should be the group access key");

        RecordingEncrypter encrypter = new RecordingEncrypter();
        MembershipDAO.getInstance().updateEncryptionOnKeys(adminUser, encrypter);

        // Every membership was encrypted exactly once with the new
        // encrypter.
        Assertions.assertEquals(expectedPlaintexts.size(), encrypter.getCalls().size(),
                "The encrypter should be called once per membership");

        // The rows themselves are unchanged (the same set of groups) but
        // every stored key is now the new encrypter's output for the
        // plaintext recovered before the update.
        try (PreparedStatement ps = BOMFactory.getCurrentConntection().prepareStatement(GET_ALL_MEMBERSHIP_ROWS_SQL)) {
            ps.setString(1, adminUser.getId());
            try (ResultSet rs = ps.executeQuery()) {
                Set<String> seen = new HashSet<>();
                while (rs.next()) {
                    String groupId = rs.getString(1);
                    seen.add(groupId);
                    Assertions.assertTrue(expectedPlaintexts.containsKey(groupId),
                            "Unexpected membership for group " + groupId);
                    Assertions.assertArrayEquals(
                            RecordingEncrypter.transform(expectedPlaintexts.get(groupId)),
                            rs.getBytes(2),
                            "Membership row for group " + groupId + " should be encrypted with the new encrypter");
                }
                Assertions.assertEquals(expectedPlaintexts.keySet(), seen,
                        "The re-encryption should not add or remove membership rows");
            }
        }
    }

    @Test
    public void testUpdateEncryptionOnKeysWithNoMembershipsIsSafe()
            throws GeneralSecurityException, SQLException {
        User userWithNoMemberships = Mockito.mock(User.class);
        Mockito.when(userWithNoMemberships.getId())
                .thenReturn("nomem_" + Long.toString(System.nanoTime()));

        RecordingEncrypter encrypter = new RecordingEncrypter();

        // Must complete without error and leave the encrypter alone.
        MembershipDAO.getInstance().updateEncryptionOnKeys(userWithNoMemberships, encrypter);

        Assertions.assertTrue(encrypter.getCalls().isEmpty(),
                "A user with no memberships must not cause any key encryption");
    }

    @Test
    public void testDeleteWithUserAndGroupRemovesOnlyThatMembership()
            throws GeneralSecurityException, SQLException, UnsupportedEncodingException {
        String runId = Long.toString(System.nanoTime());
        User adminUser = getAdminUser();

        Group groupOne = GroupDAO.getInstance().create(adminUser, "del1_" + runId);
        Group groupTwo = GroupDAO.getInstance().create(adminUser, "del2_" + runId);

        MembershipDAO dao = MembershipDAO.getInstance();
        Assertions.assertTrue(dao.isMemberOf(adminUser.getId(), groupOne.getId()));
        Assertions.assertTrue(dao.isMemberOf(adminUser.getId(), groupTwo.getId()));

        dao.delete(adminUser, groupOne);

        Assertions.assertFalse(dao.isMemberOf(adminUser.getId(), groupOne.getId()),
                "The membership of the deleted group should be gone");
        Assertions.assertTrue(dao.isMemberOf(adminUser.getId(), groupTwo.getId()),
                "Other memberships should be untouched");

        // The overload taking a plain user ID behaves identically.
        dao.delete(adminUser.getId(), groupTwo);

        Assertions.assertFalse(dao.isMemberOf(adminUser.getId(), groupOne.getId()),
                "The first membership should still be gone");
        Assertions.assertFalse(dao.isMemberOf(adminUser.getId(), groupTwo.getId()),
                "The second membership should be gone");
    }

    @Test
    public void testDeleteWithUserAndGroupIdRemovesOnlyThatMembership()
            throws GeneralSecurityException, SQLException, UnsupportedEncodingException {
        String runId = Long.toString(System.nanoTime());
        User adminUser = getAdminUser();

        Group groupOne = GroupDAO.getInstance().create(adminUser, "del3_" + runId);
        Group groupTwo = GroupDAO.getInstance().create(adminUser, "del4_" + runId);

        MembershipDAO dao = MembershipDAO.getInstance();
        Assertions.assertTrue(dao.isMemberOf(adminUser.getId(), groupOne.getId()));
        Assertions.assertTrue(dao.isMemberOf(adminUser.getId(), groupTwo.getId()));

        dao.delete(adminUser, groupOne.getId());

        Assertions.assertFalse(dao.isMemberOf(adminUser.getId(), groupOne.getId()),
                "The membership of the deleted group should be gone");
        Assertions.assertTrue(dao.isMemberOf(adminUser.getId(), groupTwo.getId()),
                "Other memberships should be untouched");

        // The overload taking a plain user ID behaves identically.
        dao.delete(adminUser.getId(), groupTwo.getId());

        Assertions.assertFalse(dao.isMemberOf(adminUser.getId(), groupOne.getId()),
                "The first membership should still be gone");
        Assertions.assertFalse(dao.isMemberOf(adminUser.getId(), groupTwo.getId()),
                "The second membership should be gone");
    }

    /**
     * An {@link Encrypter} which records every plaintext passed to it and
     * produces a deterministic, recognisable ciphertext.
     */
    private static final class RecordingEncrypter implements Encrypter {

        private static final byte[] MARKER = "EPS237".getBytes(StandardCharsets.US_ASCII);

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