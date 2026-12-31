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

import com.enterprisepasswordsafe.engine.tests.utils.PasswordTestUtils;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.io.UnsupportedEncodingException;
import java.security.GeneralSecurityException;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.Map;
import java.util.TreeMap;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Test cases for {@link IntegrationModuleConfigurationDAO}, which stores the
 * per-script configuration parameters (the intmodules_conf table) that drive
 * integration-module scripts: module-wide defaults, stored against the
 * ALL_PASSWORDS_MARKER password ID, and overrides for an individual password.
 */
public class IntegrationModuleConfigurationDAOTests extends EmbeddedDatabaseTestBase {

    /**
     * The marker IntegrationModuleConfigurationDAO stores module-default
     * configuration against when no password ID is supplied. The constant
     * itself is private, so its value is pinned here.
     */
    private static final String ALL_PASSWORDS_MARKER = "*";

    private static final String SELECT_CONFIGURATION_SQL =
            "SELECT password_id, parameter_name, parameter_value "
            + "FROM intmodules_conf WHERE script_id = ? ";

    @Test
    public void testStoreWithNullPasswordIdUsesAllPasswordsMarkerAndChoosesInsertThenUpdate()
            throws SQLException, UnsupportedEncodingException {
        IntegrationModuleScript script = createScript();
        IntegrationModuleConfigurationDAO dao = IntegrationModuleConfigurationDAO.getInstance();

        // The first store for this script/parameter must take the INSERT
        // branch, and a null password ID must be stored as the
        // all-passwords marker.
        dao.store(script, null, "propertyName", "firstValue");
        Map<String,String> rows = readConfigurationRows(script.getId());
        Assertions.assertEquals(1, rows.size());
        Assertions.assertEquals("firstValue", rows.get(ALL_PASSWORDS_MARKER + "/propertyName"));

        // Storing the same script/parameter again must take the UPDATE
        // branch: still a single row, holding the new value.
        dao.store(script, null, "propertyName", "secondValue");
        rows = readConfigurationRows(script.getId());
        Assertions.assertEquals(1, rows.size());
        Assertions.assertEquals("secondValue", rows.get(ALL_PASSWORDS_MARKER + "/propertyName"));

        // A different parameter name is a new row (the INSERT branch again).
        dao.store(script, null, "otherProperty", "value");
        rows = readConfigurationRows(script.getId());
        Assertions.assertEquals(2, rows.size());
        Assertions.assertEquals("secondValue", rows.get(ALL_PASSWORDS_MARKER + "/propertyName"));
        Assertions.assertEquals("value", rows.get(ALL_PASSWORDS_MARKER + "/otherProperty"));
    }

    @Test
    public void testStoreWithPasswordIdKeepsPasswordSpecificValueSeparateFromDefaults()
            throws SQLException, UnsupportedEncodingException, GeneralSecurityException, IOException {
        IntegrationModuleScript script = createScript();
        String passwordId = createPassword();
        IntegrationModuleConfigurationDAO dao = IntegrationModuleConfigurationDAO.getInstance();

        dao.store(script, passwordId, "propertyName", "passwordValue");
        dao.store(script, null, "propertyName", "defaultValue");

        Map<String,String> rows = readConfigurationRows(script.getId());
        Assertions.assertEquals(2, rows.size());
        Assertions.assertEquals("passwordValue", rows.get(passwordId + "/propertyName"));
        Assertions.assertEquals("defaultValue", rows.get(ALL_PASSWORDS_MARKER + "/propertyName"));

        // Updating the password-specific value must take the UPDATE branch
        // and must not touch the module default.
        dao.store(script, passwordId, "propertyName", "updatedPasswordValue");
        rows = readConfigurationRows(script.getId());
        Assertions.assertEquals(2, rows.size());
        Assertions.assertEquals("updatedPasswordValue", rows.get(passwordId + "/propertyName"));
        Assertions.assertEquals("defaultValue", rows.get(ALL_PASSWORDS_MARKER + "/propertyName"));
    }

    @Test
    public void testDeleteAllForModuleDeletesConfigurationsForEveryScriptInModule()
            throws SQLException, UnsupportedEncodingException, GeneralSecurityException, IOException {
        String moduleId = uniqueId();
        IntegrationModuleScript scriptOne = createScript(moduleId);
        IntegrationModuleScript scriptTwo = createScript(moduleId);
        String passwordId = createPassword();
        IntegrationModuleConfigurationDAO dao = IntegrationModuleConfigurationDAO.getInstance();

        dao.store(scriptOne, null, "defaultProperty", "defaultValue");
        dao.store(scriptOne, passwordId, "property", "onePasswordValue");
        dao.store(scriptTwo, passwordId,
                   IntegrationModuleConfigurationDAO.MODULE_CONFIGURED_PARAMETER, "true");

        dao.deleteAllForModule(moduleId);

        // Every configuration row for every script in the module is gone...
        Assertions.assertTrue(readConfigurationRows(scriptOne.getId()).isEmpty());
        Assertions.assertTrue(readConfigurationRows(scriptTwo.getId()).isEmpty());
        // ...and the module's scripts themselves are deleted too.
        Assertions.assertTrue(IntegrationModuleScriptDAO.getInstance().getIDsForModule(moduleId).isEmpty());
        Assertions.assertNull(IntegrationModuleScriptDAO.getInstance().getById(scriptOne.getId()));
    }

    @Test
    public void testDeleteAllForModuleHandlesModuleWithoutScriptsAndLeavesOtherModulesAlone()
            throws SQLException, UnsupportedEncodingException, GeneralSecurityException, IOException {
        String moduleId = uniqueId();
        IntegrationModuleScript untouchedScript = createScript(uniqueId());
        String passwordId = createPassword();
        IntegrationModuleConfigurationDAO dao = IntegrationModuleConfigurationDAO.getInstance();
        dao.store(untouchedScript, passwordId, "property", "value");

        // Deleting a module that has no scripts must be a no-op, not an error.
        dao.deleteAllForModule(uniqueId());

        // ...and other modules' scripts and configurations are untouched.
        Assertions.assertEquals("value",
                                readConfigurationRows(untouchedScript.getId()).get(passwordId + "/property"));
        Assertions.assertNotNull(IntegrationModuleScriptDAO.getInstance().getById(untouchedScript.getId()));
    }

    @Test
    public void testDeleteAllForScriptRemovesOnlyThatScriptsConfiguration()
            throws SQLException, UnsupportedEncodingException {
        String moduleId = uniqueId();
        IntegrationModuleScript scriptOne = createScript(moduleId);
        IntegrationModuleScript scriptTwo = createScript(moduleId);
        IntegrationModuleConfigurationDAO dao = IntegrationModuleConfigurationDAO.getInstance();
        dao.store(scriptOne, null, "property", "oneValue");
        dao.store(scriptTwo, null, "property", "twoValue");

        dao.deleteAllForScript(scriptOne.getId());

        Assertions.assertTrue(readConfigurationRows(scriptOne.getId()).isEmpty());
        Assertions.assertEquals("twoValue",
                                readConfigurationRows(scriptTwo.getId()).get(ALL_PASSWORDS_MARKER + "/property"));
    }

    @Test
    public void testDeletePropertyHandlesAllPasswordsMarker()
            throws SQLException, UnsupportedEncodingException, GeneralSecurityException, IOException {
        IntegrationModuleScript script = createScript();
        String passwordId = createPassword();
        IntegrationModuleConfigurationDAO dao = IntegrationModuleConfigurationDAO.getInstance();
        dao.store(script, null, "property", "defaultValue");
        dao.store(script, passwordId, "property", "passwordValue");

        // Deleting with a null password ID must delete the module default
        // (the all-passwords marker row), not the password-specific one.
        dao.deleteProperty(script, null, "property");

        Map<String,String> rows = readConfigurationRows(script.getId());
        Assertions.assertEquals(1, rows.size());
        Assertions.assertEquals("passwordValue", rows.get(passwordId + "/property"));
    }

    @Test
    public void testDeletePropertyRemovesPasswordSpecificProperty()
            throws SQLException, UnsupportedEncodingException, GeneralSecurityException, IOException {
        IntegrationModuleScript script = createScript();
        String passwordId = createPassword();
        IntegrationModuleConfigurationDAO dao = IntegrationModuleConfigurationDAO.getInstance();
        dao.store(script, null, "property", "defaultValue");
        dao.store(script, passwordId, "property", "passwordValue");
        dao.store(script, passwordId, "otherProperty", "passwordValue");

        dao.deleteProperty(script, passwordId, "property");

        Map<String,String> rows = readConfigurationRows(script.getId());
        Assertions.assertEquals(2, rows.size());
        Assertions.assertEquals("defaultValue", rows.get(ALL_PASSWORDS_MARKER + "/property"));
        Assertions.assertEquals("passwordValue", rows.get(passwordId + "/otherProperty"));

        // Deleting a property that was never stored is a harmless no-op.
        dao.deleteProperty(script, passwordId, "neverStoredProperty");
        Assertions.assertEquals(2, readConfigurationRows(script.getId()).size());
    }

    @Test
    public void testScriptIsInUseReflectsWhetherModuleIsActiveParameterIsSet()
            throws SQLException, UnsupportedEncodingException, GeneralSecurityException, IOException {
        IntegrationModuleScript script = createScript();
        String passwordId = createPassword();
        IntegrationModuleConfigurationDAO dao = IntegrationModuleConfigurationDAO.getInstance();

        // A script with no configuration is not in use.
        Assertions.assertFalse(dao.scriptIsInUse(script.getId()));

        // Configuration that is not the _ACTIVE parameter does not count.
        dao.store(script, passwordId, "someOtherProperty", "value");
        Assertions.assertFalse(dao.scriptIsInUse(script.getId()));

        dao.store(script, passwordId,
                  IntegrationModuleConfigurationDAO.MODULE_CONFIGURED_PARAMETER, "true");
        Assertions.assertTrue(dao.scriptIsInUse(script.getId()));

        dao.deleteProperty(script, passwordId,
                           IntegrationModuleConfigurationDAO.MODULE_CONFIGURED_PARAMETER);
        Assertions.assertFalse(dao.scriptIsInUse(script.getId()));

        // The all-passwords marker counts as in use too - the in-use check
        // does not filter on the password ID.
        dao.store(script, null, IntegrationModuleConfigurationDAO.MODULE_CONFIGURED_PARAMETER, "true");
        Assertions.assertTrue(dao.scriptIsInUse(script.getId()));
    }

    //------------------------

    /**
     * Regression coverage for issue #368: {@code getProperties(script,
     * null)} dereferenced the null password before running any SQL, so an
     * NPE fired regardless of stored configuration and integration scripts
     * could never resolve their properties.
     */

    @Test
    public void testGetPropertiesWithNullPasswordReturnsDefaults()
            throws Exception {
        IntegrationModuleScript script = createScript();
        IntegrationModuleConfigurationDAO imcDAO = IntegrationModuleConfigurationDAO.getInstance();

        imcDAO.store(script, null, "prop1", "default1");
        imcDAO.store(script, null, "common", "fromDefaults");

        // Before the fix this threw a NullPointerException.
        Map<String, String> properties = imcDAO.getProperties(script, null);

        Assertions.assertEquals("default1", properties.get("prop1"));
        Assertions.assertEquals("fromDefaults", properties.get("common"));
        Assertions.assertFalse(properties.containsKey("passwordOnly"));
    }

    @Test
    public void testGetPropertiesWithNullPasswordAndNoStoredConfigurationDoesNotThrow()
            throws Exception {
        IntegrationModuleScript script = createScript();

        // The NPE fired before any SQL ran, so it happened even with no
        // stored configuration at all.
        Map<String, String> properties =
                IntegrationModuleConfigurationDAO.getInstance().getProperties(script, null);

        Assertions.assertTrue(properties.isEmpty());
    }

    @Test
    public void testGetPropertiesMergesPasswordSpecificOverridesOverDefaults()
            throws Exception {
        User adminUser = getAdminUser();
        IntegrationModuleScript script = createScript();
        IntegrationModuleConfigurationDAO imcDAO = IntegrationModuleConfigurationDAO.getInstance();

        imcDAO.store(script, null, "prop1", "default1");
        imcDAO.store(script, null, "common", "fromDefaults");

        String passwordId = createPassword();
        Password password = PasswordDAO.getInstance().getById(adminUser, passwordId);

        imcDAO.store(script, passwordId, "passwordOnly", "specific");
        imcDAO.store(script, passwordId, "common", "fromPassword");

        Map<String, String> properties = imcDAO.getProperties(script, password);

        // Defaults are visible...
        Assertions.assertEquals("default1", properties.get("prop1"));
        // ...password-specific settings override them...
        Assertions.assertEquals("fromPassword", properties.get("common"));
        // ...and password-specific-only settings are added.
        Assertions.assertEquals("specific", properties.get("passwordOnly"));
    }

    private IntegrationModuleScript createScript()
            throws SQLException, UnsupportedEncodingException {
        return createScript(uniqueId());
    }

    private IntegrationModuleScript createScript(final String moduleId)
            throws SQLException, UnsupportedEncodingException {
        IntegrationModuleScript script =
                new IntegrationModuleScript(moduleId, "script-" + moduleId, "echo script");
        IntegrationModuleScriptDAO.getInstance().store(script);
        return script;
    }

    private String createPassword()
            throws SQLException, GeneralSecurityException, IOException {
        return PasswordTestUtils.createPassword(uniqueId(), getAdminUser());
    }

    /**
     * ID columns are VARCHAR(20), so IDs must stay short: time plus an
     * in-process counter, in hex.
     */

    private static final AtomicLong ID_SEQUENCE = new AtomicLong();

    private static String uniqueId() {
        return Long.toHexString(System.currentTimeMillis())
                + Long.toHexString(ID_SEQUENCE.getAndIncrement());
    }

    /**
     * Read the raw intmodules_conf rows for a script, keyed by
     * "passwordId/parameterName" so marker and password-specific rows can be
     * told apart.
     */

    private static Map<String,String> readConfigurationRows(final String scriptId)
            throws SQLException {
        Map<String,String> rows = new TreeMap<>();
        try (PreparedStatement ps = BOMFactory.getCurrentConntection().prepareStatement(SELECT_CONFIGURATION_SQL)) {
            ps.setString(1, scriptId);
            try (ResultSet rs = ps.executeQuery()) {
                while (rs.next()) {
                    rows.put(rs.getString(1) + "/" + rs.getString(2), rs.getString(3));
                }
            }
        }
        return rows;
    }
}