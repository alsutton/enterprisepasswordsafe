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
import com.enterprisepasswordsafe.engine.passwords.AuditingLevel;
import com.enterprisepasswordsafe.engine.tests.utils.PasswordTestUtils;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.io.StringWriter;
import java.security.GeneralSecurityException;
import java.sql.PreparedStatement;
import java.sql.SQLException;
import java.util.Properties;

/**
 * Test cases pinning that the column-backed password settings - restricted
 * access (and its approvers/blockers), history recording, restriction
 * assignment and audit level - survive a store/load round trip through the
 * DAO, and that the deprecated blob properties are only applied when the
 * encrypted blob actually carries them.
 *
 * <p>
 * The {@code passwords} table columns are the source of truth for these
 * settings: {@code PasswordUtils.encrypt} has never written the
 * {@code _audit}/{@code _historyrecording}/{@code _restriction}/{@code _ra}
 * blob properties, and the columns were added in SCHEMA_201112 without a
 * blob-to-column migration. Loading a password must therefore not clobber
 * the column values with the (always absent) blob properties - and saving
 * a loaded password must not erase them from the row.
 * </p>
 */
public class PasswordSettingsRoundTripTests extends EmbeddedDatabaseTestBase {

    @Test
    public void testColumnBackedSettingsSurviveARoundTrip()
            throws GeneralSecurityException, IOException, SQLException {
        String runId = Long.toString(System.currentTimeMillis());
        User adminUser = getAdminUser();
        String passwordId = PasswordTestUtils.createPassword(runId, adminUser);

        PasswordDAO passwordDAO = PasswordDAO.getInstance();
        Password password = passwordDAO.getById(adminUser, passwordId);
        Assertions.assertNotNull(password);

        password.setRaEnabled(true);
        password.setRaApprovers(2);
        password.setRaBlockers(1);
        password.setHistoryStored(true);
        password.setRestrictionId("r" + runId);
        password.setAuditLevel(AuditingLevel.EMAIL_ONLY);

        passwordDAO.update(password, adminUser);

        Password reloaded = passwordDAO.getById(adminUser, passwordId);
        Assertions.assertNotNull(reloaded);
        Assertions.assertTrue(reloaded.isRaEnabled());
        Assertions.assertEquals(2, reloaded.getRaApprovers());
        Assertions.assertEquals(1, reloaded.getRaBlockers());
        Assertions.assertTrue(reloaded.isHistoryStored());
        Assertions.assertEquals("r" + runId, reloaded.getRestrictionId());
        Assertions.assertEquals(AuditingLevel.EMAIL_ONLY, reloaded.getAuditLevel());
    }

    @Test
    public void testLegacyNullAuditedColumnFallsBackToFull()
            throws GeneralSecurityException, IOException, SQLException {
        String runId = Long.toString(System.currentTimeMillis());
        User adminUser = getAdminUser();
        String passwordId = PasswordTestUtils.createPassword(runId, adminUser);

        // Rows written before the audited column existed carry NULL; they
        // must load with the historical FULL default (not null, which would
        // break the next save).
        try(PreparedStatement ps = BOMFactory.getCurrentConntection()
                .prepareStatement("UPDATE passwords SET audited = NULL WHERE password_id = ?")) {
            ps.setString(1, passwordId);
            ps.executeUpdate();
        }

        Password reloaded = PasswordDAO.getInstance().getById(adminUser, passwordId);
        Assertions.assertNotNull(reloaded);
        Assertions.assertEquals(AuditingLevel.FULL, reloaded.getAuditLevel());
    }

    @Test
    public void testSystemAuditLevelOverridesThePerPasswordSetting()
            throws GeneralSecurityException, IOException, SQLException {
        String runId = Long.toString(System.currentTimeMillis());
        User adminUser = getAdminUser();
        String passwordId = PasswordTestUtils.createPassword(runId, adminUser);

        PasswordDAO passwordDAO = PasswordDAO.getInstance();
        Password password = passwordDAO.getById(adminUser, passwordId);
        password.setAuditLevel(AuditingLevel.EMAIL_ONLY);
        passwordDAO.update(password, adminUser);

        // A system-wide audit level other than "creator chooses" still wins
        // over the per-password setting.
        ConfigurationDAO configDAO = ConfigurationDAO.getInstance();
        configDAO.set(ConfigurationOption.PASSWORD_AUDIT_LEVEL,
                AuditingLevel.LOG_ONLY.toString());
        try {
            Password reloaded = passwordDAO.getById(adminUser, passwordId);
            Assertions.assertNotNull(reloaded);
            Assertions.assertEquals(AuditingLevel.LOG_ONLY, reloaded.getAuditLevel());
        } finally {
            configDAO.set(ConfigurationOption.PASSWORD_AUDIT_LEVEL,
                    AuditingLevel.CREATOR_CHOOSE.toString());
        }
    }

    @Test
    public void testLegacyBlobPropertiesAreStillApplied()
            throws GeneralSecurityException, IOException, SQLException {
        String runId = Long.toString(System.currentTimeMillis());
        User adminUser = getAdminUser();
        String passwordId = PasswordTestUtils.createPassword(runId, adminUser);

        PasswordDAO passwordDAO = PasswordDAO.getInstance();
        Password password = passwordDAO.getById(adminUser, passwordId);

        // Deliberately distinct column values: a legacy blob that carries
        // the deprecated properties must win over them.
        password.setAuditLevel(AuditingLevel.NONE);
        password.setHistoryStored(false);
        password.setRestrictionId("column-restriction");
        password.setRaEnabled(true);
        password.setRaApprovers(9);
        password.setRaBlockers(9);
        passwordDAO.update(password, adminUser);

        AccessControl accessControl =
                AccessControlDAO.getInstance().getAccessControl(adminUser, password);
        Properties legacyProps = new Properties();
        legacyProps.setProperty("_enabled", Boolean.toString(password.isEnabled()));
        legacyProps.setProperty("_username", password.getUsername());
        legacyProps.setProperty("_location", password.getLocation());
        legacyProps.setProperty("_password", password.getPassword());
        legacyProps.setProperty("_notes", password.getNotes());
        legacyProps.setProperty("_audit", AuditingLevel.LOG_ONLY.toString());
        legacyProps.setProperty("_historyrecording", "Y");
        legacyProps.setProperty("_restriction", "blob-restriction");
        legacyProps.setProperty("_ra", "Y");
        legacyProps.setProperty("_ra_a", "3");
        legacyProps.setProperty("_ra_b", "1");
        try (StringWriter sw = new StringWriter()) {
            legacyProps.store(sw, null);
            try(PreparedStatement ps = BOMFactory.getCurrentConntection()
                    .prepareStatement("UPDATE passwords SET password_data = ? WHERE password_id = ?")) {
                ps.setBytes(1, accessControl.encrypt(sw.toString()));
                ps.setString(2, passwordId);
                ps.executeUpdate();
            }
        }

        Password reloaded = passwordDAO.getById(adminUser, passwordId);
        Assertions.assertNotNull(reloaded);
        Assertions.assertEquals(AuditingLevel.LOG_ONLY, reloaded.getAuditLevel());
        Assertions.assertTrue(reloaded.isHistoryStored());
        Assertions.assertEquals("blob-restriction", reloaded.getRestrictionId());
        Assertions.assertTrue(reloaded.isRaEnabled());
        Assertions.assertEquals(3, reloaded.getRaApprovers());
        Assertions.assertEquals(1, reloaded.getRaBlockers());
    }
}