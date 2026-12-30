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
import com.enterprisepasswordsafe.engine.accesscontrol.UserAccessControl;
import com.enterprisepasswordsafe.engine.tests.utils.PasswordTestUtils;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.Test;
import org.mockito.MockedConstruction;
import org.mockito.Mockito;

import java.io.IOException;
import java.io.UnsupportedEncodingException;
import java.security.GeneralSecurityException;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.UUID;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.when;

/**
 * Test cases for {@link HistoricalPasswordDAO}: writing and reading back
 * password history entries, and the error paths around decryption.
 */
public class HistoricalPasswordDAOTests extends EmbeddedDatabaseTestBase {

    private static final HistoricalPasswordDAO DAO = HistoricalPasswordDAO.getInstance();

    @Test
    public void testGetByIdForTimeReturnsNullForNullId() throws SQLException {
        // The DAO must short-circuit before touching the database.
        AccessControl unused = Mockito.mock(AccessControl.class);
        Assertions.assertNull(DAO.getByIdForTime(unused, null, System.currentTimeMillis()));
    }

    @Test
    public void testGetByIdForTimeReturnsNullWhenNoHistoryRowsExist()
            throws SQLException, GeneralSecurityException, IOException {
        User adminUser = getAdminUser();
        String runId = UUID.randomUUID().toString();
        String passwordId = PasswordTestUtils.createPassword(runId, adminUser);

        // Passwords created by the test utility do not store history, so
        // password_history holds no rows for this password. The MAX() lookup
        // resolves to NULL (read back as a non-existent timepoint) and the
        // entry query must come up empty, yielding null.
        Assertions.assertNull(DAO.getByIdForTime(
                Mockito.mock(AccessControl.class), passwordId, System.currentTimeMillis()));
    }

    @Test
    public void testGetByIdForTimeReturnsNullWhenNoHistoryRowAtOrBeforeTime()
            throws SQLException, GeneralSecurityException, IOException {
        User adminUser = getAdminUser();
        String runId = UUID.randomUUID().toString();
        Password newPassword = new Password("u" + runId, "p" + runId, "l" + runId, "n" + runId);
        UserAccessControl uac = PasswordDAO.getInstance().storeNewPassword(newPassword, adminUser);

        long beforeEntry = System.currentTimeMillis();
        DAO.writeHistoryEntry(newPassword, uac);

        // Querying at a time before the entry was written leaves no row
        // matching the dt_l <= ? filter, so the DAO must return null rather
        // than surfacing the (newer) entry.
        Assertions.assertNull(DAO.getByIdForTime(uac, newPassword.getId(), beforeEntry - 1));
    }

    @Test
    public void testGetByIdForTimeReturnsDecryptedPassword()
            throws SQLException, GeneralSecurityException, IOException {
        User adminUser = getAdminUser();
        String runId = UUID.randomUUID().toString();
        Password newPassword = new Password("u" + runId, "p" + runId, "l" + runId, "n" + runId);
        UserAccessControl uac = PasswordDAO.getInstance().storeNewPassword(newPassword, adminUser);

        long beforeEntry = System.currentTimeMillis();
        DAO.writeHistoryEntry(newPassword, uac);
        long afterEntry = System.currentTimeMillis();

        HistoricalPassword historical =
                DAO.getByIdForTime(uac, newPassword.getId(), afterEntry);

        Assertions.assertNotNull(historical);
        Assertions.assertEquals(newPassword.getId(), historical.getId());
        Assertions.assertEquals("u" + runId, historical.getUsername());
        Assertions.assertEquals("p" + runId, historical.getPassword());
        Assertions.assertEquals("l" + runId, historical.getLocation());
        Assertions.assertEquals("n" + runId, historical.getNotes());
        Assertions.assertTrue(historical.getTimestamp() >= beforeEntry,
                "The history timestamp should be the one written by writeHistoryEntry");
        Assertions.assertTrue(historical.getTimestamp() <= afterEntry,
                "The history timestamp should be the one written by writeHistoryEntry");
        Assertions.assertTrue(historical.isLoggable(),
                "Accesses to historical passwords must be auditable");
    }

    @Test
    public void testGetByIdForTimeReturnsNullWhenDecryptedPasswordHasNullLocation()
            throws SQLException, GeneralSecurityException, IOException {
        User adminUser = getAdminUser();
        String runId = UUID.randomUUID().toString();
        Password newPassword = new Password("u" + runId, "p" + runId, "l" + runId, "n" + runId);
        UserAccessControl uac = PasswordDAO.getInstance().storeNewPassword(newPassword, adminUser);
        DAO.writeHistoryEntry(newPassword, uac);

        // PasswordBase.setLocation() coerces a missing _location property to
        // the empty string, so real decrypted data can never produce a null
        // location. The guard is exercised by intercepting the construction
        // of the HistoricalPassword so its location stays null, pinning the
        // DAO's contract that such an entry is reported as absent.
        try (MockedConstruction<HistoricalPassword> constructed =
                     Mockito.mockConstruction(HistoricalPassword.class)) {
            HistoricalPassword result =
                    DAO.getByIdForTime(uac, newPassword.getId(), System.currentTimeMillis());

            Assertions.assertNull(result);
            Assertions.assertEquals(1, constructed.constructed().size(),
                    "The DAO should have constructed the historical password");
        }
    }

    @Test
    public void testWriteNullEntryStoresPasswordIdAndCurrentTimestamp()
            throws SQLException, GeneralSecurityException, IOException {
        User adminUser = getAdminUser();
        String runId = UUID.randomUUID().toString();
        Password newPassword = new Password("u" + runId, "p" + runId, "l" + runId, "n" + runId);
        PasswordDAO.getInstance().storeNewPassword(newPassword, adminUser);

        long before = System.currentTimeMillis();
        DAO.writeNullEntry(newPassword);
        long after = System.currentTimeMillis();

        try (PreparedStatement ps = BOMFactory.getCurrentConntection().prepareStatement(
                "SELECT dt_l, password_data FROM password_history WHERE password_id = ?")) {
            ps.setString(1, newPassword.getId());
            try (ResultSet rs = ps.executeQuery()) {
                Assertions.assertTrue(rs.next(), "A history row should have been written");
                long storedTimestamp = rs.getLong(1);
                Assertions.assertTrue(storedTimestamp >= before,
                        "The stored timestamp should not predate the call");
                Assertions.assertTrue(storedTimestamp <= after,
                        "The stored timestamp should not postdate the call");
                Assertions.assertNull(rs.getBytes(2),
                        "A null entry must not carry password data");
                Assertions.assertFalse(rs.next(), "Exactly one history row should exist");
            }
        }
    }

    @Test
    public void testGetByIdForTimeWrapsGeneralSecurityExceptionInSqlException()
            throws SQLException, GeneralSecurityException, IOException {
        User adminUser = getAdminUser();
        String runId = UUID.randomUUID().toString();
        Password newPassword = new Password("u" + runId, "p" + runId, "l" + runId, "n" + runId);
        UserAccessControl uac = PasswordDAO.getInstance().storeNewPassword(newPassword, adminUser);
        DAO.writeHistoryEntry(newPassword, uac);

        // A stored entry that fails to decrypt (e.g. because the access key
        // no longer matches) must surface as a SQLException carrying the
        // original crypto failure as its cause.
        GeneralSecurityException failure =
                new GeneralSecurityException("Simulated decryption failure");
        AccessControl failingAccessControl = Mockito.mock(AccessControl.class);
        when(failingAccessControl.decrypt(any(byte[].class))).thenThrow(failure);

        SQLException thrown = Assertions.assertThrows(SQLException.class,
                () -> DAO.getByIdForTime(failingAccessControl,
                        newPassword.getId(), System.currentTimeMillis()));

        Assertions.assertEquals("Problem accessing password", thrown.getMessage());
        Assertions.assertSame(failure, thrown.getCause());
    }

    @Test
    public void testGetByIdForTimeWrapsIOExceptionInSqlException()
            throws SQLException, GeneralSecurityException, IOException {
        User adminUser = getAdminUser();
        String runId = UUID.randomUUID().toString();
        Password newPassword = new Password("u" + runId, "p" + runId, "l" + runId, "n" + runId);
        UserAccessControl uac = PasswordDAO.getInstance().storeNewPassword(newPassword, adminUser);
        DAO.writeHistoryEntry(newPassword, uac);

        // The decoding side of the DAO has a separate wrapping branch for
        // IOException; it must likewise preserve the message and cause.
        UnsupportedEncodingException failure =
                new UnsupportedEncodingException("Simulated decoding failure");
        AccessControl failingAccessControl = Mockito.mock(AccessControl.class);
        when(failingAccessControl.decrypt(any(byte[].class))).thenThrow(failure);

        SQLException thrown = Assertions.assertThrows(SQLException.class,
                () -> DAO.getByIdForTime(failingAccessControl,
                        newPassword.getId(), System.currentTimeMillis()));

        Assertions.assertEquals("Problem decoding password", thrown.getMessage());
        Assertions.assertSame(failure, thrown.getCause());
    }

    @Test
    public void testWriteHistoryEntryWrapsEncryptionFailureInSqlException()
            throws SQLException, GeneralSecurityException, IOException {
        String runId = UUID.randomUUID().toString();
        Password newPassword = new Password("u" + runId, "p" + runId, "l" + runId, "n" + runId);

        // The encryption failure happens before any database access, so the
        // password does not need to be stored first.
        UnsupportedEncodingException failure =
                new UnsupportedEncodingException("Simulated encryption failure");
        AccessControl failingAccessControl = Mockito.mock(AccessControl.class);
        when(failingAccessControl.encrypt(any(String.class))).thenThrow(failure);

        SQLException thrown = Assertions.assertThrows(SQLException.class,
                () -> DAO.writeHistoryEntry(newPassword, failingAccessControl));

        Assertions.assertEquals("Unable to store password history properties", thrown.getMessage());
        Assertions.assertSame(failure, thrown.getCause());
    }
}