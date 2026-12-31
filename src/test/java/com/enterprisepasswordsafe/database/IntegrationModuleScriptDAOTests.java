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

import com.enterprisepasswordsafe.database.derived.IntegrationModuleScriptSummary;
import com.enterprisepasswordsafe.engine.integration.PasswordChanger;
import com.enterprisepasswordsafe.engine.integration.PasswordChangerProperty;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.Test;
import org.mockito.Mockito;

import java.io.UnsupportedEncodingException;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.stream.Collectors;

/**
 * Test cases for the IntegrationModuleScriptDAO.
 */
public class IntegrationModuleScriptDAOTests extends EmbeddedDatabaseTestBase {

    private static final AtomicInteger RUN_COUNTER = new AtomicInteger();

    private final IntegrationModuleScriptDAO dao = IntegrationModuleScriptDAO.getInstance();

    private final IntegrationModuleConfigurationDAO configurationDAO =
            IntegrationModuleConfigurationDAO.getInstance();

    /**
     * Generates an identifier unique within this test run so tests do not
     * interfere with each other (the embedded database is shared by all test
     * methods of this class).
     */

    private String uniqueRunId() {
        // Base-36 keeps this short: id-like columns are VARCHAR(20).
        return Long.toString(System.currentTimeMillis(), Character.MAX_RADIX)
                + "-" + RUN_COUNTER.incrementAndGet();
    }

    /**
     * No-op password changer used purely as a fixture vehicle: installing a
     * module through IntegrationModuleDAO requires a loadable
     * PasswordChanger class, but the scripts tests do not care what the
     * module actually does.
     */

    public static final class NoOpPasswordChanger implements PasswordChanger {

        @Override
        public void rollbackChange(final Connection conn,
                                   final Map<String, String> pluginProperties,
                                   final Map<String, String> passwordProperties,
                                   final String script) {
            // No-op.
        }

        @Override
        public void changePassword(final Connection conn,
                                   final Map<String, String> pluginProperties,
                                   final Map<String, String> passwordProperties,
                                   final String script) {
            // No-op.
        }

        @Override
        public List<PasswordChangerProperty> getProperties() {
            return Collections.emptyList();
        }

        @Override
        public void install(final Connection conn) {
            // No-op.
        }

        @Override
        public void uninstall(final Connection conn) {
            // No-op.
        }
    }

    /**
     * Installs an integration module row via the IntegrationModuleDAO so the
     * scripts under test have a module to belong to.
     */

    /**
     * Regression coverage for issue #375: storing a script with a null body
     * shifted the bound parameters (the script id went into the BLOB slot,
     * leaving the script_id placeholder unset), so Derby rejected the store
     * with SQLState XCL12. The DAO now binds an explicit NULL, and the
     * ResultSet constructor guards the blob decode.
     */

    @Test
    public void testStoreScriptWithNullBody()
            throws Exception {
        String runId = uniqueRunId();
        IntegrationModule module = installModule("nullbody-module-" + runId);

        IntegrationModuleScript script = storeScript(module, "nullbody-" + runId, null);

        IntegrationModuleScript retrieved = dao.getById(script.getId());
        Assertions.assertNotNull(retrieved);
        Assertions.assertNull(retrieved.getScript(),
                "A script stored with a null body reads back as null");
    }

    @Test
    public void testUpdateScriptToNullBody()
            throws Exception {
        String runId = uniqueRunId();
        IntegrationModule module = installModule("nullupd-module-" + runId);
        IntegrationModuleScript script =
                storeScript(module, "nullupd-" + runId, "echo first");

        script.setScript(null);
        dao.update(script);

        IntegrationModuleScript retrieved = dao.getById(script.getId());
        Assertions.assertNotNull(retrieved);
        Assertions.assertNull(retrieved.getScript(),
                "Updating a script to a null body clears the stored script");
    }

    private IntegrationModule installModule(final String name) throws Exception {
        IntegrationModule module =
                new IntegrationModule(name, NoOpPasswordChanger.class.getName());
        IntegrationModuleDAO.getInstance().install(module);
        return module;
    }

    private IntegrationModuleScript storeScript(final IntegrationModule module,
                                                final String name,
                                                final String script)
            throws SQLException, UnsupportedEncodingException {
        IntegrationModuleScript newScript = new IntegrationModuleScript(module.getId(), name, script);
        dao.store(newScript);
        return newScript;
    }

    private List<String> scriptIdsInSummaryOrder(final Set<IntegrationModuleScriptSummary> summaries,
                                                 final List<String> wantedIds) {
        List<IntegrationModuleScriptSummary> wanted = summaries.stream()
                .filter(summary -> wantedIds.contains(summary.getScriptId()))
                .collect(Collectors.toList());
        List<String> ids = new ArrayList<>();
        for (IntegrationModuleScriptSummary summary : wanted) {
            ids.add(summary.getScriptId());
        }
        return ids;
    }

    // -----------------------------------------------------------------------
    // storeWork(): store vs update SQL selection and UTF-8 script bytes.
    // -----------------------------------------------------------------------

    @Test
    public void testStoreAndRetrieveRoundTripsUtf8Script()
            throws Exception {
        String runId = uniqueRunId();
        IntegrationModule module = installModule("utf8-module-" + runId);
        String scriptText = "echo 'héllo wörld' # café — テスト 🐘";

        IntegrationModuleScript script = storeScript(module, "utf8-script-" + runId, scriptText);

        IntegrationModuleScript retrieved = dao.getById(script.getId());
        Assertions.assertNotNull(retrieved);
        Assertions.assertEquals(script.getId(), retrieved.getId());
        Assertions.assertEquals(module.getId(), retrieved.getModuleId());
        Assertions.assertEquals("utf8-script-" + runId, retrieved.getName());
        // The script body must survive the trip through the BLOB column as
        // UTF-8 encoded bytes and come back byte-identical.
        Assertions.assertEquals(scriptText, retrieved.getScript());
    }

    @Test
    public void testUpdateReplacesStoredScriptInPlace()
            throws Exception {
        String runId = uniqueRunId();
        IntegrationModule module = installModule("update-module-" + runId);
        IntegrationModuleScript script =
                storeScript(module, "update-script-" + runId, "original script body");

        script.setName("update-script-renamed-" + runId);
        script.setScript("updated script body — mélyre");
        dao.update(script);

        // update() must issue an UPDATE, not a second INSERT: the module
        // still has exactly one script and it is the same row.
        List<IntegrationModuleScript> scripts = dao.getAll(module.getId());
        Assertions.assertEquals(1, scripts.size());
        Assertions.assertEquals(script.getId(), scripts.get(0).getId());

        IntegrationModuleScript retrieved = dao.getById(script.getId());
        Assertions.assertNotNull(retrieved);
        Assertions.assertEquals(script.getId(), retrieved.getId());
        Assertions.assertEquals(module.getId(), retrieved.getModuleId());
        Assertions.assertEquals("update-script-renamed-" + runId, retrieved.getName());
        Assertions.assertEquals("updated script body — mélyre", retrieved.getScript());
    }

    // -----------------------------------------------------------------------
    // delete(): configuration must go before the script itself.
    // -----------------------------------------------------------------------

    @Test
    public void testDeleteRemovesScriptAndItsConfiguration()
            throws Exception {
        String runId = uniqueRunId();
        IntegrationModule module = installModule("delete-module-" + runId);
        IntegrationModuleScript script =
                storeScript(module, "delete-script-" + runId, "delete me");

        String passwordId = "pw" + runId;
        configurationDAO.store(script, passwordId,
                IntegrationModuleConfigurationDAO.MODULE_CONFIGURED_PARAMETER, "true");
        configurationDAO.store(script, null, "some_default_property", "some value");
        Assertions.assertTrue(configurationDAO.scriptIsInUse(script.getId()));
        Assertions.assertEquals(2, countConfigurationRowsForScript(script.getId()));

        dao.delete(script);

        // The script itself is gone...
        Assertions.assertNull(dao.getById(script.getId()));
        Assertions.assertTrue(dao.getIDsForModule(module.getId()).isEmpty());
        // ...and so is every trace of its configuration, whatever the
        // password (or "*" default marker) it was stored against.
        Assertions.assertFalse(configurationDAO.scriptIsInUse(script.getId()));
        Assertions.assertEquals(0, countConfigurationRowsForScript(script.getId()));
    }

    // -----------------------------------------------------------------------
    // getScriptSummaries(): inactive defaults, active overrides, sorting.
    // -----------------------------------------------------------------------

    @Test
    public void testGetScriptSummariesDefaultsInactiveAndAppliesActiveOverrides()
            throws Exception {
        String runId = uniqueRunId();
        IntegrationModule moduleA = installModule("summaries-module-a-" + runId);
        IntegrationModule moduleB = installModule("summaries-module-b-" + runId);

        IntegrationModuleScript zetaScript =
                storeScript(moduleB, "zeta-script-" + runId, "z");
        IntegrationModuleScript alphaScript =
                storeScript(moduleA, "alpha-script-" + runId, "a");
        IntegrationModuleScript midScript =
                storeScript(moduleA, "mid-script-" + runId, "m");
        List<String> wantedIds = List.of(alphaScript.getId(), midScript.getId(), zetaScript.getId());

        String passwordId = "pw" + runId;
        String otherPasswordId = "ow" + runId;

        // With no configuration rows at all, every script shows up as an
        // inactive default, mapped to its module, sorted by name.
        Set<IntegrationModuleScriptSummary> summaries = dao.getScriptSummaries(passwordId);
        Assertions.assertEquals(wantedIds, scriptIdsInSummaryOrder(summaries, wantedIds));
        for (IntegrationModuleScriptSummary summary : summaries) {
            if (wantedIds.contains(summary.getScriptId())) {
                Assertions.assertFalse(summary.isActive(),
                        "Script " + summary.getName() + " should default to inactive");
                if (summary.getScriptId().equals(alphaScript.getId())
                        || summary.getScriptId().equals(midScript.getId())) {
                    Assertions.assertEquals(moduleA.getId(), summary.getModuleId());
                    Assertions.assertEquals("summaries-module-a-" + runId, summary.getModuleName());
                } else {
                    Assertions.assertEquals(moduleB.getId(), summary.getModuleId());
                    Assertions.assertEquals("summaries-module-b-" + runId, summary.getModuleName());
                }
            }
        }

        // Activate the middle script for one password only.
        configurationDAO.store(midScript, passwordId,
                IntegrationModuleConfigurationDAO.MODULE_CONFIGURED_PARAMETER, "true");

        summaries = dao.getScriptSummaries(passwordId);
        Assertions.assertEquals(wantedIds, scriptIdsInSummaryOrder(summaries, wantedIds));
        for (IntegrationModuleScriptSummary summary : summaries) {
            if (!wantedIds.contains(summary.getScriptId())) {
                continue;
            }
            if (summary.getScriptId().equals(midScript.getId())) {
                Assertions.assertTrue(summary.isActive(),
                        "Configured script should be reported active");
            } else {
                Assertions.assertFalse(summary.isActive(),
                        "Unconfigured script should stay inactive");
            }
        }

        // A different password sees no active overrides.
        summaries = dao.getScriptSummaries(otherPasswordId);
        for (IntegrationModuleScriptSummary summary : summaries) {
            if (wantedIds.contains(summary.getScriptId())) {
                Assertions.assertFalse(summary.isActive(),
                        "Active override must not leak to other passwords");
            }
        }
    }

    @Test
    public void testGetScriptSummariesSortsByScriptIdWhenNamesTie()
            throws Exception {
        String runId = uniqueRunId();
        IntegrationModule module = installModule("tied-module-" + runId);
        IntegrationModuleScript first =
                storeScript(module, "tied-name-" + runId, "first");
        IntegrationModuleScript second =
                storeScript(module, "tied-name-" + runId, "second");

        List<String> wantedIds = List.of(first.getId(), second.getId());
        Set<IntegrationModuleScriptSummary> summaries =
                dao.getScriptSummaries("pw" + runId);

        List<String> expected = wantedIds.stream().sorted().collect(Collectors.toList());
        Assertions.assertEquals(expected, scriptIdsInSummaryOrder(summaries, wantedIds));
    }

    // -----------------------------------------------------------------------
    // Lookup methods: row mapping and empty results.
    // -----------------------------------------------------------------------

    @Test
    public void testGetByIdReturnsNullForUnknownScript()
            throws Exception {
        Assertions.assertNull(dao.getById("script-id-that-does-not-exist"));
    }

    @Test
    public void testGetAllAndIDsForModuleMapRowsAndReturnEmptyResults()
            throws Exception {
        String runId = uniqueRunId();
        IntegrationModule populatedModule = installModule("populated-module-" + runId);
        IntegrationModule emptyModule = installModule("empty-module-" + runId);

        IntegrationModuleScript first =
                storeScript(populatedModule, "first-script-" + runId, "body one");
        IntegrationModuleScript second =
                storeScript(populatedModule, "second-script-" + runId, "body two");

        List<IntegrationModuleScript> scripts = dao.getAll(populatedModule.getId());
        Assertions.assertEquals(2, scripts.size());
        List<String> ids = new ArrayList<>();
        for (IntegrationModuleScript script : scripts) {
            ids.add(script.getId());
            Assertions.assertEquals(populatedModule.getId(), script.getModuleId());
            Assertions.assertEquals(script.getScript(),
                    first.getId().equals(script.getId()) ? "body one" : "body two");
        }
        Assertions.assertTrue(ids.contains(first.getId()));
        Assertions.assertTrue(ids.contains(second.getId()));

        List<String> moduleScriptIds = dao.getIDsForModule(populatedModule.getId());
        Assertions.assertEquals(2, moduleScriptIds.size());
        Assertions.assertTrue(moduleScriptIds.contains(first.getId()));
        Assertions.assertTrue(moduleScriptIds.contains(second.getId()));

        // A module with no scripts, and a module that does not exist, both
        // yield empty results rather than nulls or errors.
        Assertions.assertTrue(dao.getAll(emptyModule.getId()).isEmpty());
        Assertions.assertTrue(dao.getIDsForModule(emptyModule.getId()).isEmpty());
        Assertions.assertTrue(dao.getAll("module-id-that-does-not-exist").isEmpty());
        Assertions.assertTrue(
                dao.getIDsForModule("module-id-that-does-not-exist").isEmpty());
    }

    @Test
    public void testGetScriptsForPasswordAndHasScriptsUseActiveConfiguration()
            throws Exception {
        String runId = uniqueRunId();
        IntegrationModule module = installModule("scripts-module-" + runId);
        IntegrationModuleScript activeScript =
                storeScript(module, "active-script-" + runId, "active body");
        IntegrationModuleScript otherPasswordScript =
                storeScript(module, "other-password-script-" + runId, "other body");
        IntegrationModuleScript defaultScript =
                storeScript(module, "default-script-" + runId, "default body");

        String passwordId = "pw" + runId;

        // Nothing configured yet.
        Assertions.assertTrue(dao.getScriptsForPassword(passwordId).isEmpty());
        Assertions.assertFalse(hasScriptsFor(passwordId));

        configurationDAO.store(activeScript, passwordId,
                IntegrationModuleConfigurationDAO.MODULE_CONFIGURED_PARAMETER, "true");
        // Configured for a different password...
        configurationDAO.store(otherPasswordScript, "ow" + runId,
                IntegrationModuleConfigurationDAO.MODULE_CONFIGURED_PARAMETER, "true");
        // ...and stored as a module-wide default ("*"), which must not leak
        // into per-password lookups.
        configurationDAO.store(defaultScript, null,
                IntegrationModuleConfigurationDAO.MODULE_CONFIGURED_PARAMETER, "true");

        List<IntegrationModuleScript> scripts = dao.getScriptsForPassword(passwordId);
        Assertions.assertEquals(1, scripts.size());
        IntegrationModuleScript retrieved = scripts.get(0);
        Assertions.assertEquals(activeScript.getId(), retrieved.getId());
        Assertions.assertEquals(module.getId(), retrieved.getModuleId());
        Assertions.assertEquals("active-script-" + runId, retrieved.getName());
        Assertions.assertEquals("active body", retrieved.getScript());

        Assertions.assertTrue(hasScriptsFor(passwordId));
        // The other password sees its own script instead.
        Assertions.assertEquals(1,
                dao.getScriptsForPassword("ow" + runId).size());
        Assertions.assertTrue(hasScriptsFor("ow" + runId));
        // A password with no configuration has no scripts.
        Assertions.assertFalse(hasScriptsFor("nw" + runId));
    }

    @Test
    public void testDeleteAllForModuleRemovesOnlyThatModulesScripts()
            throws Exception {
        String runId = uniqueRunId();
        IntegrationModule doomedModule = installModule("doomed-module-" + runId);
        IntegrationModule survivingModule = installModule("surviving-module-" + runId);

        storeScript(doomedModule, "doomed-script-1-" + runId, "one");
        storeScript(doomedModule, "doomed-script-2-" + runId, "two");
        storeScript(survivingModule, "surviving-script-" + runId, "three");

        dao.deleteAllForModule(doomedModule.getId());

        Assertions.assertTrue(dao.getAll(doomedModule.getId()).isEmpty());
        Assertions.assertTrue(dao.getIDsForModule(doomedModule.getId()).isEmpty());
        Assertions.assertEquals(1, dao.getAll(survivingModule.getId()).size());
    }

    /**
     * Counts the intmodules_conf rows stored against a script, whatever
     * password they belong to.
     */

    private int countConfigurationRowsForScript(final String scriptId) throws SQLException {
        try(PreparedStatement ps = BOMFactory.getCurrentConntection().
                prepareStatement("SELECT COUNT(*) FROM intmodules_conf WHERE script_id = ? ")) {
            ps.setString(1, scriptId);
            try(ResultSet rs = ps.executeQuery()) {
                Assertions.assertTrue(rs.next());
                return rs.getInt(1);
            }
        }
    }

    /**
     * Mocks a PasswordBase carrying just the given id, for hasScripts()
     * which only needs the id.
     */

    private boolean hasScriptsFor(final String passwordId) throws SQLException {
        PasswordBase password = Mockito.mock(PasswordBase.class);
        Mockito.when(password.getId()).thenReturn(passwordId);
        return dao.hasScripts(password);
    }
}