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

import com.enterprisepasswordsafe.engine.integration.PasswordChanger;
import com.enterprisepasswordsafe.engine.integration.PasswordChangerProperty;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.io.UnsupportedEncodingException;
import java.lang.reflect.InvocationTargetException;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Map;

/**
 * Tests for {@link IntegrationModuleDAO}.
 *
 * <p>The DAO reflects over the configured {@link PasswordChanger}
 * implementation, so the tests supply small changers as (public, statically
 * nested) classes of this test and address them by their binary name — exactly
 * how {@code InstallIntegrationModuleStage2} stores {@code theClass.getName()}
 * in the {@code intmodules} table.</p>
 */
public class IntegrationModuleDAOTests extends EmbeddedDatabaseTestBase {

    /**
     * Every {@link PasswordChanger} lifecycle method the test changers called,
     * in order. Static because the DAO creates changer instances reflectively,
     * so the only way to observe them is through shared test state.
     */
    private static final List<String> CALL_LOG =
            Collections.synchronizedList(new ArrayList<>());

    /**
     * The module id the changers under test should look for in the database
     * while running, so the tests can pin <em>when</em> the DAO writes or
     * deletes the module row relative to the changer callback.
     */
    private static volatile String moduleBeingTouched;

    /**
     * Whether the module row was still present when the changer ran.
     */
    private static volatile boolean moduleVisibleWhenChangerRan;

    /**
     * Whether the connection handed to the changer was open.
     */
    private static volatile boolean connectionUsableWhenChangerRan;

    private static final String DELETE_CONFIGURATION_SQL = "DELETE FROM intmodules_conf";
    private static final String DELETE_SCRIPTS_SQL = "DELETE FROM intmodules_scripts";
    private static final String DELETE_MODULES_SQL = "DELETE FROM intmodules";

    private static final String COUNT_CONFIGURATION_FOR_SCRIPT_SQL =
            "SELECT script_id FROM intmodules_conf WHERE script_id = ?";

    @BeforeEach
    public void resetStateAndClearIntegrationTables()
            throws SQLException {
        // Each test seeds its own modules, scripts and configuration; wiping
        // the three integration tables keeps the assertions below exact
        // (notably "no modules are installed") rather than relative.
        runResultlessSQL(DELETE_CONFIGURATION_SQL);
        runResultlessSQL(DELETE_SCRIPTS_SQL);
        runResultlessSQL(DELETE_MODULES_SQL);

        CALL_LOG.clear();
        moduleBeingTouched = null;
        moduleVisibleWhenChangerRan = false;
        connectionUsableWhenChangerRan = false;
        RecordingChanger.failUninstall = false;
    }

    //---------------- install()

    @Test
    public void testInstallRunsTheChangerBeforeInsertingTheModule()
            throws Exception {
        IntegrationModuleDAO dao = IntegrationModuleDAO.getInstance();
        IntegrationModule module =
                new IntegrationModule("Alpha module", RecordingChanger.class.getName());
        moduleBeingTouched = module.getId();

        dao.install(module);

        // The installer gets a live database connection, and it runs *before*
        // the module row exists: the DAO relies on the installer being able to
        // veto the installation, which is only possible while nothing has been
        // stored yet.
        Assertions.assertEquals(List.of("install"), CALL_LOG);
        Assertions.assertTrue(connectionUsableWhenChangerRan,
                "The changer must be handed an open database connection.");
        Assertions.assertFalse(moduleVisibleWhenChangerRan,
                "The module row must not exist yet when PasswordChanger.install() runs.");

        // ... and only then is the module stored, with the details the servlet
        // collected from the uploaded class.
        IntegrationModule stored = dao.getById(module.getId());
        Assertions.assertNotNull(stored, "install() must store the module.");
        Assertions.assertEquals(module.getId(), stored.getId());
        Assertions.assertEquals("Alpha module", stored.getName());
        Assertions.assertEquals(RecordingChanger.class.getName(), stored.getClassName());
    }

    @Test
    public void testInstallIsAbortedWhenTheChangerRejectsIt()
            throws Exception {
        IntegrationModuleDAO dao = IntegrationModuleDAO.getInstance();
        IntegrationModule module =
                new IntegrationModule("Broken module", FailingInstallChanger.class.getName());

        // The installer's exception must be propagated to the caller (the UI
        // turns it into an error message) and must stop the insert: a failed
        // installation must not leave a half-installed module behind.
        IllegalStateException thrown = Assertions.assertThrows(IllegalStateException.class,
                () -> dao.install(module));
        Assertions.assertEquals("Install refused by the module", thrown.getMessage());

        Assertions.assertEquals(List.of("install"), CALL_LOG);
        Assertions.assertNull(dao.getById(module.getId()),
                "A module whose installer failed must not be stored.");
        Assertions.assertTrue(dao.getAll().isEmpty());
    }

    @Test
    public void testInstallFailsWhenTheClassCannotBeUsedAsAChanger()
            throws Exception {
        IntegrationModuleDAO dao = IntegrationModuleDAO.getInstance();

        // Unknown class: the DAO resolves the class name itself, so a typo or
        // a deleted class surfaces as a ClassNotFoundException rather than a
        // stored module that can never be used.
        IntegrationModule unknownClass =
                new IntegrationModule("Unknown", "com.enterprisepasswordsafe.database.NotPresent");
        Assertions.assertThrows(ClassNotFoundException.class, () -> dao.install(unknownClass));

        // Right class, wrong type: the DAO casts blindly, so a class which is
        // not a PasswordChanger fails with a ClassCastException.
        IntegrationModule notAChanger =
                new IntegrationModule("Not a changer", NotAChanger.class.getName());
        Assertions.assertThrows(ClassCastException.class, () -> dao.install(notAChanger));

        Assertions.assertTrue(CALL_LOG.isEmpty(), "No changer callback may run.");
        Assertions.assertTrue(dao.getAll().isEmpty(),
                "Neither module may be stored when installation failed.");
    }

    //---------------- uninstall()

    @Test
    public void testUninstallRunsTheChangerThenRemovesTheModuleScriptsAndConfiguration()
            throws Exception {
        IntegrationModuleDAO dao = IntegrationModuleDAO.getInstance();
        IntegrationModule module = installModule("Gamma module");
        IntegrationModuleScript script = storeScript(module, "Change password");
        IntegrationModuleConfigurationDAO.getInstance().store(script, null,
                IntegrationModuleConfigurationDAO.MODULE_CONFIGURED_PARAMETER, "true");

        Assertions.assertTrue(dao.isInUse(module), "Fixture: the module should be in use.");
        Assertions.assertEquals(1, countConfigurationRowsForScript(script.getId()));

        CALL_LOG.clear();
        moduleBeingTouched = module.getId();

        dao.uninstall(module);

        // The uninstaller runs first, while the module, its scripts and its
        // configuration are all still in place, so it can veto the removal or
        // clean up remote state.
        Assertions.assertEquals(List.of("uninstall"), CALL_LOG);
        Assertions.assertTrue(connectionUsableWhenChangerRan);
        Assertions.assertTrue(moduleVisibleWhenChangerRan,
                "PasswordChanger.uninstall() must run before the module row is deleted.");

        // Then everything belonging to the module goes away.
        Assertions.assertNull(dao.getById(module.getId()),
                "uninstall() must delete the module row.");
        Assertions.assertTrue(IntegrationModuleScriptDAO.getInstance().getIDsForModule(module.getId())
                        .isEmpty(),
                "uninstall() must delete the module's scripts.");
        Assertions.assertNull(IntegrationModuleScriptDAO.getInstance().getById(script.getId()));
        Assertions.assertEquals(0, countConfigurationRowsForScript(script.getId()),
                "uninstall() must delete the module's configuration.");
        Assertions.assertFalse(dao.isInUse(module));
    }

    @Test
    public void testUninstallIsAbortedWhenTheChangerRejectsIt()
            throws Exception {
        IntegrationModuleDAO dao = IntegrationModuleDAO.getInstance();
        IntegrationModule module = installModule("Delta module");
        IntegrationModuleScript script = storeScript(module, "Change password");
        IntegrationModuleConfigurationDAO.getInstance().store(script, null,
                IntegrationModuleConfigurationDAO.MODULE_CONFIGURED_PARAMETER, "true");

        RecordingChanger.failUninstall = true;
        CALL_LOG.clear();

        IllegalStateException thrown = Assertions.assertThrows(IllegalStateException.class,
                () -> dao.uninstall(module));
        Assertions.assertEquals("Uninstall refused by the module", thrown.getMessage());

        // Nothing is removed when the uninstaller refuses: the module, its
        // scripts and its configuration all survive.
        Assertions.assertEquals(List.of("uninstall"), CALL_LOG);
        Assertions.assertNotNull(dao.getById(module.getId()),
                "A refused uninstall must leave the module installed.");
        Assertions.assertEquals(1, countConfigurationRowsForScript(script.getId()),
                "A refused uninstall must leave the configuration alone.");
        Assertions.assertTrue(dao.isInUse(module));
    }

    //---------------- reflection helpers

    @Test
    public void testGetPasswordChangerInstanceAndPropertiesForAValidModule()
            throws Exception {
        IntegrationModuleDAO dao = IntegrationModuleDAO.getInstance();
        IntegrationModule module =
                new IntegrationModule("Epsilon module", RecordingChanger.class.getName());

        PasswordChanger changer = dao.getPasswordChangerInstance(module);
        Assertions.assertInstanceOf(RecordingChanger.class, changer);

        CALL_LOG.clear();
        List<PasswordChangerProperty> properties = dao.getPasswordChangerProperties(module);

        // The properties are what the script editor renders, so the changer's
        // own declaration must be passed through untouched.
        Assertions.assertEquals(List.of("getProperties"), CALL_LOG);
        Assertions.assertEquals(1, properties.size());
        PasswordChangerProperty property = properties.get(0);
        Assertions.assertEquals(PasswordChanger.USERNAME_PROPERTY, property.getInternalName());
        Assertions.assertEquals("Username", property.getDisplayName());
        Assertions.assertEquals("The account to change the password on", property.getDescription());
        Assertions.assertEquals("root", property.getDefaultValue());
    }

    @Test
    public void testChangerReflectionReportsUnusableImplementations()
            throws Exception {
        IntegrationModuleDAO dao = IntegrationModuleDAO.getInstance();

        Assertions.assertThrows(ClassNotFoundException.class,
                () -> dao.getPasswordChangerInstance(
                        new IntegrationModule("Unknown", "com.enterprisepasswordsafe.database.NotPresent")),
                "An unknown class name must be reported to the caller.");
        Assertions.assertThrows(ClassNotFoundException.class,
                () -> dao.getPasswordChangerProperties(
                        new IntegrationModule("Unknown", "com.enterprisepasswordsafe.database.NotPresent")));

        Assertions.assertThrows(ClassCastException.class,
                () -> dao.getPasswordChangerInstance(new IntegrationModule("Wrong type", NotAChanger.class.getName())),
                "A class which is not a PasswordChanger must fail the cast.");
        Assertions.assertThrows(ClassCastException.class,
                () -> dao.getPasswordChangerProperties(new IntegrationModule("Wrong type", NotAChanger.class.getName())));

        // The DAO requires a no-argument constructor; without one the failure
        // is a NoSuchMethodException from getDeclaredConstructor().
        Assertions.assertThrows(NoSuchMethodException.class,
                () -> dao.getPasswordChangerInstance(
                        new IntegrationModule("No default constructor", NoDefaultConstructorChanger.class.getName())));

        // A constructor which throws is wrapped in an InvocationTargetException,
        // keeping the changer's own cause intact.
        InvocationTargetException thrown = Assertions.assertThrows(InvocationTargetException.class,
                () -> dao.getPasswordChangerProperties(
                        new IntegrationModule("Exploding constructor", ThrowingConstructorChanger.class.getName())));
        Assertions.assertInstanceOf(IllegalArgumentException.class, thrown.getCause());
        Assertions.assertEquals("The changer could not be constructed", thrown.getCause().getMessage());
    }

    //---------------- getById() / getAll()

    @Test
    public void testGetByIdReturnsNullForAMissingModule()
            throws SQLException {
        Assertions.assertNull(IntegrationModuleDAO.getInstance().getById("no-such-module"));
    }

    @Test
    public void testGetAllIsEmptyWhenNoModulesAreInstalled()
            throws SQLException {
        Assertions.assertTrue(IntegrationModuleDAO.getInstance().getAll().isEmpty());
    }

    @Test
    public void testGetAllReturnsEveryModuleOrderedByName()
            throws Exception {
        IntegrationModuleDAO dao = IntegrationModuleDAO.getInstance();

        // Insertion order deliberately differs from alphabetical order so the
        // test pins the ORDER BY name the query uses.
        installModule("Charlie");
        installModule("Alpha");
        installModule("Bravo");

        List<IntegrationModule> modules = dao.getAll();
        Assertions.assertEquals(3, modules.size());
        Assertions.assertEquals(List.of("Alpha", "Bravo", "Charlie"),
                modules.stream().map(IntegrationModule::getName).toList());
        for (IntegrationModule module : modules) {
            Assertions.assertEquals(RecordingChanger.class.getName(), module.getClassName());
        }
    }

    //---------------- isInUse()

    @Test
    public void testIsInUseIsFalseForAModuleWithoutScripts()
            throws Exception {
        IntegrationModule module = installModule("No scripts module");
        Assertions.assertFalse(IntegrationModuleDAO.getInstance().isInUse(module));
    }

    @Test
    public void testIsInUseIsFalseForAModuleWhoseScriptIsNotActivated()
            throws Exception {
        IntegrationModuleDAO dao = IntegrationModuleDAO.getInstance();
        IntegrationModule module = installModule("Inactive script module");
        IntegrationModuleScript script = storeScript(module, "Not active");

        // A configured property which is not the "_ACTIVE" marker must not
        // count as the module being in use.
        IntegrationModuleConfigurationDAO.getInstance().store(script, null, "some_other_property", "yes");

        Assertions.assertFalse(dao.isInUse(module));
    }

    @Test
    public void testIsInUseIsTrueOnlyForTheModuleOwningTheActiveScript()
            throws Exception {
        IntegrationModuleDAO dao = IntegrationModuleDAO.getInstance();
        IntegrationModule usedModule = installModule("Used module");
        IntegrationModule unusedModule = installModule("Unused module");

        IntegrationModuleScript usedScript = storeScript(usedModule, "Used script");
        storeScript(unusedModule, "Unused script");
        IntegrationModuleConfigurationDAO.getInstance().store(usedScript, null,
                IntegrationModuleConfigurationDAO.MODULE_CONFIGURED_PARAMETER, "true");

        Assertions.assertTrue(dao.isInUse(usedModule),
                "A module with an activated script is in use.");
        Assertions.assertFalse(dao.isInUse(unusedModule),
                "Another module's active script must not mark this module as in use.");
    }

    //---------------- misc

    @Test
    public void testGetInstanceReturnsTheSameDao() {
        Assertions.assertSame(IntegrationModuleDAO.getInstance(), IntegrationModuleDAO.getInstance());
    }

    //---------------- fixtures

    /**
     * Install a module whose changer is {@link RecordingChanger}.
     */
    private IntegrationModule installModule(final String name)
            throws Exception {
        IntegrationModule module = new IntegrationModule(name, RecordingChanger.class.getName());
        IntegrationModuleDAO.getInstance().install(module);
        return module;
    }

    /**
     * Store a script belonging to the supplied module.
     */
    private IntegrationModuleScript storeScript(final IntegrationModule module, final String name)
            throws SQLException, UnsupportedEncodingException {
        IntegrationModuleScript script =
                new IntegrationModuleScript(module.getId(), name, "change-password --user %username%");
        IntegrationModuleScriptDAO.getInstance().store(script);
        return script;
    }

    private static int countConfigurationRowsForScript(final String scriptId)
            throws SQLException {
        int count = 0;
        try (PreparedStatement ps = BOMFactory.getCurrentConntection()
                .prepareStatement(COUNT_CONFIGURATION_FOR_SCRIPT_SQL)) {
            ps.setString(1, scriptId);
            try (ResultSet rs = ps.executeQuery()) {
                while (rs.next()) {
                    count++;
                }
            }
        }
        return count;
    }

    private static void runResultlessSQL(final String sql)
            throws SQLException {
        try (PreparedStatement ps = BOMFactory.getCurrentConntection().prepareStatement(sql)) {
            ps.execute();
        }
    }

    //---------------- test changers

    /**
     * Records the fact that the DAO called back into the changer, and whether
     * the module row was already in the database at that point.
     */
    public static class RecordingChanger extends AbstractTestPasswordChanger {

        /**
         * Set by a test to make the uninstaller refuse the removal.
         */
        static volatile boolean failUninstall;

        @Override
        public void install(final Connection conn) {
            record("install", conn);
        }

        @Override
        public void uninstall(final Connection conn) {
            record("uninstall", conn);
            if (failUninstall) {
                throw new IllegalStateException("Uninstall refused by the module");
            }
        }

        @Override
        public List<PasswordChangerProperty> getProperties() {
            CALL_LOG.add("getProperties");
            return List.of(new PasswordChangerProperty(
                    PasswordChanger.USERNAME_PROPERTY,
                    "Username",
                    "The account to change the password on",
                    "root"));
        }

        private static void record(final String method, final Connection conn) {
            CALL_LOG.add(method);
            connectionUsableWhenChangerRan = isUsable(conn);
            moduleVisibleWhenChangerRan = moduleIsStored(conn, moduleBeingTouched);
        }
    }

    /**
     * A changer whose installer refuses the installation.
     */
    public static class FailingInstallChanger extends AbstractTestPasswordChanger {

        @Override
        public void install(final Connection conn) {
            CALL_LOG.add("install");
            throw new IllegalStateException("Install refused by the module");
        }

        @Override
        public void uninstall(final Connection conn) {
            CALL_LOG.add("uninstall");
        }

        @Override
        public List<PasswordChangerProperty> getProperties() {
            return List.of();
        }
    }

    /**
     * Implements none of the {@link PasswordChanger} contract.
     */
    public static class NotAChanger {
        // NOSONAR - deliberately not a PasswordChanger.
    }

    /**
     * Has no no-argument constructor, which the DAO requires.
     */
    public static class NoDefaultConstructorChanger {

        public NoDefaultConstructorChanger(final String unused) {
            // NOSONAR - deliberately no default constructor.
        }
    }

    /**
     * Its constructor fails, which reflection reports as an
     * {@link InvocationTargetException}.
     */
    public static class ThrowingConstructorChanger {

        public ThrowingConstructorChanger() {
            throw new IllegalArgumentException("The changer could not be constructed");
        }
    }

    /**
     * Base class supplying the password-change methods the DAO never calls.
     */
    public static abstract class AbstractTestPasswordChanger implements PasswordChanger {

        @Override
        public void changePassword(final Connection conn,
                                   final Map<String, String> pluginProperties,
                                   final Map<String, String> passwordProperties,
                                   final String script) {
            CALL_LOG.add("changePassword");
        }

        @Override
        public void rollbackChange(final Connection conn,
                                   final Map<String, String> pluginProperties,
                                   final Map<String, String> passwordProperties,
                                   final String script) {
            CALL_LOG.add("rollbackChange");
        }
    }

    //---------------- helpers

    /**
     * Whether the connection handed to a changer can still be used.
     */
    private static boolean isUsable(final Connection conn) {
        if (conn == null) {
            return false;
        }

        try {
            return !conn.isClosed();
        } catch (SQLException sqle) {
            return false;
        }
    }

    /**
     * Whether the given module id is currently stored in the database, using
     * the connection the DAO handed to the changer.
     */
    private static boolean moduleIsStored(final Connection conn, final String moduleId) {
        if (conn == null || moduleId == null) {
            return false;
        }

        try (PreparedStatement ps = conn.prepareStatement("SELECT module_id FROM intmodules WHERE module_id = ?")) {
            ps.setString(1, moduleId);
            ps.setMaxRows(1);
            try (ResultSet rs = ps.executeQuery()) {
                return rs.next();
            }
        } catch (SQLException sqle) {
            throw new IllegalStateException(sqle);
        }
    }
}