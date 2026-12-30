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

package com.enterprisepasswordsafe.ui.web.servlets;

import com.enterprisepasswordsafe.database.BOMFactory;
import com.enterprisepasswordsafe.database.IntegrationModule;
import com.enterprisepasswordsafe.database.IntegrationModuleConfigurationDAO;
import com.enterprisepasswordsafe.database.IntegrationModuleDAO;
import com.enterprisepasswordsafe.database.IntegrationModuleScript;
import com.enterprisepasswordsafe.database.IntegrationModuleScriptDAO;
import com.enterprisepasswordsafe.engine.configuration.TestJDBCConfiguration;

import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.Mock;
import org.mockito.MockedStatic;
import org.mockito.junit.jupiter.MockitoExtension;

import javax.servlet.RequestDispatcher;
import javax.servlet.ServletException;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import javax.servlet.http.HttpSession;

import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.ArgumentMatchers.isNull;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.mockStatic;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

/**
 * Tests for {@link StoreIMScript}: the admin form handler that stores an
 * integration-module script and its module-wide (mc_) configuration
 * parameters.
 *
 * <p>
 * The orchestration tests mock the three DAO singletons (via
 * {@link MockedStatic}) so the create/update branches, the error wrapping
 * and the success forward can be pinned exactly. One end-to-end test runs
 * the servlet against the real embedded Derby database so the mc_
 * configuration values are verified as actually persisted rows, including
 * the all-passwords marker the configuration DAO applies to null
 * password IDs.
 * </p>
 *
 * <p>
 * Characterisations of actual (if imperfect) behaviour, pinned so that any
 * change is a deliberate one:
 * <ul>
 * <li>An unknown (or missing) session module is dereferenced without a null
 * check, so a raw {@link NullPointerException} escapes doPost() instead of
 * the controlled error the issue suggested; in production ErrorCatcherFilter
 * turns it into an error page. No script or configuration is written.</li>
 * <li>The same unknown-module NPE only occurs when a <em>new</em> script
 * must be created: when the script ID resolves to an existing script the
 * module is never touched, so the update succeeds even though the module
 * lookup returned null.</li>
 * <li>An unknown script ID is not an error at all: it is treated exactly
 * like a missing one, so a brand-new script is created under the session
 * module.</li>
 * <li>A configuration DAO failure aborts the request <em>after</em> the
 * script row has already been stored, so a failed store leaves the script
 * behind (with no success message or forward); in production
 * DatabaseCleanupFilter rolls the transaction back because the request
 * chain threw.</li>
 * <li>The known {@code IntegrationModuleConfigurationDAO.getProperties(
 * script, null)} NPE (see PRs #311/#346) is <em>not</em> reachable from
 * this servlet: it only ever calls {@code store(script, null, ...)}, which
 * replaces the null password ID with the all-passwords marker before any
 * database access.</li>
 * </ul>
 */
@ExtendWith(MockitoExtension.class)
public class StoreIMScriptTests {

    private static final String FORWARD_PATH = "/admin/IntegrationModuleScripts";
    private static final String SUCCESSFUL_MESSAGE =
            "The script was successfully stored.";
    private static final String ERROR_MESSAGE =
            "The script could not be stored at the current time.";

    @Mock
    HttpServletRequest request;
    @Mock
    HttpServletResponse response;
    @Mock
    HttpSession session;
    @Mock
    RequestDispatcher dispatcher;

    @Mock
    IntegrationModuleDAO moduleDAO;
    @Mock
    IntegrationModuleScriptDAO scriptDAO;
    @Mock
    IntegrationModuleConfigurationDAO configDAO;

    private final StoreIMScript servlet = new StoreIMScript();

    /**
     * Boots the embedded Derby database for the persistence test below.
     */
    @BeforeAll
    public static void initialiseDatabase() throws Exception {
        TestJDBCConfiguration.forceTestingConfiguration();
    }

    //------------------------
    // Helpers.
    //------------------------

    /**
     * Wires the DAO singletons to the class-level mocks and runs
     * doPost(). All static mocks are closed by the try-with-resources.
     */
    private void doPost() throws Exception {
        try (MockedStatic<IntegrationModuleDAO> modules = mockStatic(IntegrationModuleDAO.class);
                MockedStatic<IntegrationModuleScriptDAO> scripts = mockStatic(IntegrationModuleScriptDAO.class);
                MockedStatic<IntegrationModuleConfigurationDAO> configs =
                        mockStatic(IntegrationModuleConfigurationDAO.class)) {
            modules.when(IntegrationModuleDAO::getInstance).thenReturn(moduleDAO);
            scripts.when(IntegrationModuleScriptDAO::getInstance).thenReturn(scriptDAO);
            configs.when(IntegrationModuleConfigurationDAO::getInstance).thenReturn(configDAO);

            servlet.doPost(request, response);
        }
    }

    /**
     * Stubs the session so the servlet finds the given module ID.
     */
    private void stubSessionModule(final String moduleId) {
        when(request.getSession()).thenReturn(session);
        when(session.getAttribute(IntegrationModuleScripts.INTEGRATION_MODULE_ID))
                .thenReturn(moduleId);
    }

    //------------------------
    // Create path: no (or unknown) script ID.
    //------------------------

    @Test
    public void missingScriptIdCreatesNewScriptWithSessionModuleAndStoresMcParameters()
            throws Exception {
        IntegrationModule module =
                new IntegrationModule("Test module", "com.example.TestModule");
        String moduleId = module.getId();
        stubSessionModule(moduleId);
        when(moduleDAO.getById(moduleId)).thenReturn(module);
        // Explicitly stub the (absent) script ID: under strict stubbing an
        // unstubbed getParameter("scriptid") call would clash with the
        // other getParameter stubs below.
        when(request.getParameter("scriptid")).thenReturn(null);
        when(request.getParameter("name")).thenReturn("My script");
        when(request.getParameter("script")).thenReturn("print('hello');");
        when(request.getParameterNames()).thenReturn(
                Collections.enumeration(List.of("name", "script", "mc_host", "mc_port")));
        when(request.getParameter("mc_host")).thenReturn("example.com");
        when(request.getParameter("mc_port")).thenReturn("443");
        when(request.getSession(true)).thenReturn(session);
        when(request.getRequestDispatcher(FORWARD_PATH)).thenReturn(dispatcher);

        // No script ID was supplied, so every script lookup returns null
        // (the mock default): the servlet must create a new script and
        // store it.
        doPost();

        ArgumentCaptor<IntegrationModuleScript> stored =
                ArgumentCaptor.forClass(IntegrationModuleScript.class);
        verify(scriptDAO).store(stored.capture());
        verify(scriptDAO, never()).update(any(IntegrationModuleScript.class));

        IntegrationModuleScript script = stored.getValue();
        assertEquals(moduleId, script.getModuleId(),
                "The new script must belong to the session's module.");
        assertEquals("My script", script.getName());
        assertEquals("print('hello');", script.getScript());
        assertNotNull(script.getId());

        // Each mc_ parameter is stored against the script with a null
        // password ID (the module-wide defaults).
        verify(configDAO).store(script, null, "host", "example.com");
        verify(configDAO).store(script, null, "port", "443");
        verify(configDAO, times(2)).store(any(IntegrationModuleScript.class),
                any(), anyString(), any());

        verify(session).setAttribute(BaseServlet.MESSAGE_ATTRIBUTE, SUCCESSFUL_MESSAGE);
        verify(request).getRequestDispatcher(FORWARD_PATH);
        verify(dispatcher).forward(request, response);
    }

    //------------------------
    // Update path: known script ID.
    //------------------------

    @Test
    public void existingScriptIdUpdatesNameAndBodyWithoutCreatingADuplicate()
            throws Exception {
        IntegrationModule module =
                new IntegrationModule("Test module", "com.example.TestModule");
        String moduleId = module.getId();
        IntegrationModuleScript existing =
                new IntegrationModuleScript(moduleId, "Old name", "old script body");
        stubSessionModule(moduleId);
        when(moduleDAO.getById(moduleId)).thenReturn(module);
        when(scriptDAO.getById(existing.getId())).thenReturn(existing);
        when(request.getParameter("scriptid")).thenReturn(existing.getId());
        when(request.getParameter("name")).thenReturn("New name");
        when(request.getParameter("script")).thenReturn("new script body");
        when(request.getParameterNames()).thenReturn(
                Collections.enumeration(List.of("scriptid", "name", "script", "mc_interval")));
        when(request.getParameter("mc_interval")).thenReturn("60");
        when(request.getSession(true)).thenReturn(session);
        when(request.getRequestDispatcher(FORWARD_PATH)).thenReturn(dispatcher);

        doPost();

        // The existing script is mutated in place and updated: no second
        // script is created.
        verify(scriptDAO, never()).store(any(IntegrationModuleScript.class));
        ArgumentCaptor<IntegrationModuleScript> updated =
                ArgumentCaptor.forClass(IntegrationModuleScript.class);
        verify(scriptDAO).update(updated.capture());
        assertSame(existing, updated.getValue());
        assertEquals(existing.getId(), updated.getValue().getId());
        assertEquals("New name", existing.getName());
        assertEquals("new script body", existing.getScript());
        assertEquals(moduleId, existing.getModuleId(),
                "The update must not detach the script from its module.");

        verify(configDAO).store(existing, null, "interval", "60");

        verify(session).setAttribute(BaseServlet.MESSAGE_ATTRIBUTE, SUCCESSFUL_MESSAGE);
        verify(dispatcher).forward(request, response);
    }

    //------------------------
    // Error paths.
    //------------------------

    @Test
    public void unknownSessionModuleLeaksNullPointerExceptionWithoutAnyWrites()
            throws Exception {
        // CHARACTERISATION: the issue expected a controlled error for a
        // missing/unknown session module, but the servlet dereferences the
        // looked-up module without a null check, so a raw NPE escapes
        // doPost() (ErrorCatcherFilter renders it as an error page in
        // production). A missing session attribute follows the same path:
        // the module lookup returns null either way. What is guaranteed is
        // that nothing is written and nothing is forwarded.
        stubSessionModule("no-such-module");
        // moduleDAO.getById(...) returns null (the mock default).

        assertThrows(NullPointerException.class, this::doPost);

        verify(scriptDAO, never()).store(any(IntegrationModuleScript.class));
        verify(scriptDAO, never()).update(any(IntegrationModuleScript.class));
        verifyNoInteractions(configDAO);
        verify(request, never()).getRequestDispatcher(anyString());
    }

    @Test
    public void unknownModuleIsIgnoredWhenTheScriptAlreadyExists()
            throws Exception {
        // CHARACTERISATION: the unknown-module NPE above only occurs when
        // a new script must be created. When the script ID resolves to an
        // existing script the module is never dereferenced, so the update
        // succeeds even though the module lookup returned null.
        IntegrationModuleScript existing =
                new IntegrationModuleScript("orphan-module", "Old name", "old body");
        stubSessionModule("no-such-module");
        when(scriptDAO.getById(existing.getId())).thenReturn(existing);
        when(request.getParameter("scriptid")).thenReturn(existing.getId());
        when(request.getParameter("name")).thenReturn("New name");
        when(request.getParameter("script")).thenReturn("new body");
        when(request.getParameterNames()).thenReturn(Collections.emptyEnumeration());
        when(request.getSession(true)).thenReturn(session);
        when(request.getRequestDispatcher(FORWARD_PATH)).thenReturn(dispatcher);

        doPost();

        verify(scriptDAO).update(existing);
        verify(scriptDAO, never()).store(any(IntegrationModuleScript.class));
        verify(session).setAttribute(BaseServlet.MESSAGE_ATTRIBUTE, SUCCESSFUL_MESSAGE);
        verify(dispatcher).forward(request, response);
    }

    @Test
    public void invalidScriptIdIsTreatedAsMissingAndCreatesANewScript()
            throws Exception {
        // CHARACTERISATION: the issue suggested an invalid script ID
        // should produce a controlled error, but the servlet treats an
        // unknown script ID exactly like a missing one: the lookup returns
        // null and a brand-new script is created under the session module.
        IntegrationModule module =
                new IntegrationModule("Test module", "com.example.TestModule");
        String moduleId = module.getId();
        stubSessionModule(moduleId);
        when(moduleDAO.getById(moduleId)).thenReturn(module);
        when(request.getParameter("scriptid")).thenReturn("not-a-real-script-id");
        when(request.getParameter("name")).thenReturn("Recreated script");
        when(request.getParameter("script")).thenReturn("print('new');");
        when(request.getParameterNames()).thenReturn(
                Collections.enumeration(List.of("scriptid", "name", "script")));
        when(request.getSession(true)).thenReturn(session);
        when(request.getRequestDispatcher(FORWARD_PATH)).thenReturn(dispatcher);

        // The lookup of the bogus ID returns null (the mock default), so
        // the create branch runs.
        doPost();

        ArgumentCaptor<IntegrationModuleScript> stored =
                ArgumentCaptor.forClass(IntegrationModuleScript.class);
        verify(scriptDAO).store(stored.capture());
        verify(scriptDAO, never()).update(any(IntegrationModuleScript.class));
        assertEquals(moduleId, stored.getValue().getModuleId());
        assertEquals("Recreated script", stored.getValue().getName());
        assertNotEquals("not-a-real-script-id", stored.getValue().getId(),
                "A freshly generated ID must replace the bogus one.");
    }

    @Test
    public void moduleDaoSQLExceptionBecomesServletExceptionWithoutSuccessForward()
            throws Exception {
        stubSessionModule("module-1");
        SQLException failure = new SQLException("the module table went away");
        when(moduleDAO.getById("module-1")).thenThrow(failure);

        ServletException thrown =
                assertThrows(ServletException.class, this::doPost);

        assertEquals(ERROR_MESSAGE, thrown.getMessage());
        assertSame(failure, thrown.getCause());
        verifyNoInteractions(scriptDAO);
        verifyNoInteractions(configDAO);
        verify(request, never()).getRequestDispatcher(anyString());
    }

    @Test
    public void scriptDaoSQLExceptionBecomesServletExceptionWithoutSuccessForward()
            throws Exception {
        IntegrationModule module =
                new IntegrationModule("Test module", "com.example.TestModule");
        stubSessionModule(module.getId());
        when(moduleDAO.getById(module.getId())).thenReturn(module);
        when(request.getParameter("scriptid")).thenReturn("script-1");
        SQLException failure = new SQLException("the scripts table went away");
        when(scriptDAO.getById("script-1")).thenThrow(failure);

        ServletException thrown =
                assertThrows(ServletException.class, this::doPost);

        assertEquals(ERROR_MESSAGE, thrown.getMessage());
        assertSame(failure, thrown.getCause());
        verify(scriptDAO, never()).store(any(IntegrationModuleScript.class));
        verify(scriptDAO, never()).update(any(IntegrationModuleScript.class));
        verifyNoInteractions(configDAO);
        verify(request, never()).getRequestDispatcher(anyString());
    }

    @Test
    public void configurationDaoSQLExceptionBecomesServletExceptionWithoutSuccessForward()
            throws Exception {
        IntegrationModule module =
                new IntegrationModule("Test module", "com.example.TestModule");
        stubSessionModule(module.getId());
        when(moduleDAO.getById(module.getId())).thenReturn(module);
        when(request.getParameter("scriptid")).thenReturn(null);
        when(request.getParameter("name")).thenReturn("My script");
        when(request.getParameter("script")).thenReturn("print('hello');");
        when(request.getParameterNames()).thenReturn(
                Collections.enumeration(List.of("name", "script", "mc_host")));
        when(request.getParameter("mc_host")).thenReturn("example.com");
        SQLException failure = new SQLException("the configuration table went away");
        doThrow(failure).when(configDAO)
                .store(any(IntegrationModuleScript.class), any(), anyString(), any());

        ServletException thrown =
                assertThrows(ServletException.class, this::doPost);

        assertEquals(ERROR_MESSAGE, thrown.getMessage());
        assertSame(failure, thrown.getCause());

        // CHARACTERISATION: the script row is stored before the
        // configuration loop runs, so a configuration failure leaves the
        // script behind (with no success message and no forward). In
        // production DatabaseCleanupFilter rolls the transaction back
        // because the request chain threw, so the partial write is not
        // committed.
        verify(scriptDAO).store(any(IntegrationModuleScript.class));
        verify(session, never()).setAttribute(anyString(), any());
        verify(request, never()).getRequestDispatcher(anyString());
    }

    //------------------------
    // Success-path details.
    //------------------------

    @Test
    public void nonMcParametersAreIgnoredAndSuccessSetsMessageAndForwards()
            throws Exception {
        IntegrationModule module =
                new IntegrationModule("Test module", "com.example.TestModule");
        String moduleId = module.getId();
        stubSessionModule(moduleId);
        when(moduleDAO.getById(moduleId)).thenReturn(module);
        when(request.getParameter("scriptid")).thenReturn(null);
        when(request.getParameter("name")).thenReturn("My script");
        when(request.getParameter("script")).thenReturn("print('hello');");
        // "mchannel" starts with "mc" but not "mc_" and must be ignored;
        // "module" and "debug" are ordinary form fields.
        when(request.getParameterNames()).thenReturn(Collections.enumeration(
                List.of("name", "script", "mc_host", "mchannel", "module", "debug")));
        when(request.getParameter("mc_host")).thenReturn("example.com");
        when(request.getSession(true)).thenReturn(session);
        // Pin the forward target with the literal production path rather
        // than the test constant.
        when(request.getRequestDispatcher("/admin/IntegrationModuleScripts"))
                .thenReturn(dispatcher);

        doPost();

        // Only the mc_ parameter reaches the configuration DAO.
        verify(configDAO, times(1)).store(any(IntegrationModuleScript.class),
                any(), anyString(), any());
        verify(configDAO).store(any(IntegrationModuleScript.class), isNull(),
                eq("host"), eq("example.com"));

        verify(session).setAttribute(BaseServlet.MESSAGE_ATTRIBUTE, SUCCESSFUL_MESSAGE);
        verify(request).getRequestDispatcher("/admin/IntegrationModuleScripts");
        verify(dispatcher).forward(request, response);
    }

    @Test
    public void getServletInfoReturnsTheDescription() {
        assertEquals("Store a script in the local database.", servlet.getServletInfo());
    }

    //------------------------
    // End-to-end persistence against the embedded database.
    //------------------------

    @Test
    public void storedScriptAndMcConfigurationArePersistedInTheDatabase()
            throws Exception {
        // The intmodules.module_id column is VARCHAR(20).
        String moduleId = "storeimdbmodule";
        insertModuleRow(moduleId);
        try {
            stubSessionModule(moduleId);
            when(request.getParameter("scriptid")).thenReturn(null);
            when(request.getParameter("name")).thenReturn("Persisted script");
            when(request.getParameter("script")).thenReturn("print('persisted');");
            when(request.getParameterNames()).thenReturn(Collections.enumeration(
                    List.of("name", "script", "mc_host", "mc_port", "debug")));
            when(request.getParameter("mc_host")).thenReturn("persistence.example");
            when(request.getParameter("mc_port")).thenReturn("8443");
            when(request.getSession(true)).thenReturn(session);
            when(request.getRequestDispatcher(FORWARD_PATH)).thenReturn(dispatcher);

            // No static mocks here: the real DAO singletons run against
            // the embedded Derby database.
            servlet.doPost(request, response);

            List<IntegrationModuleScript> scripts =
                    IntegrationModuleScriptDAO.getInstance().getAll(moduleId);
            assertEquals(1, scripts.size(), "Exactly one script should be stored.");
            IntegrationModuleScript stored = scripts.get(0);
            assertEquals("Persisted script", stored.getName());
            assertEquals("print('persisted');", stored.getScript());
            assertEquals(moduleId, stored.getModuleId());
            assertNotNull(stored.getId());

            // The mc_ parameters are persisted as module-wide defaults:
            // read straight from intmodules_conf because the known
            // getProperties(script, null) NPE (PRs #311/#346) makes the
            // DAO reader unusable for null passwords. The non-mc_ "debug"
            // parameter must not have been stored.
            Map<String, String> configuration =
                    readConfigurationForScript(stored.getId());
            Set<String> passwordIds =
                    readConfigurationPasswordIdsForScript(stored.getId());
            assertEquals(Map.of("host", "persistence.example", "port", "8443"),
                    configuration);
            assertEquals(Set.of("*"), passwordIds,
                    "Module-wide defaults are stored under the all-passwords marker.");

            verify(session).setAttribute(BaseServlet.MESSAGE_ATTRIBUTE, SUCCESSFUL_MESSAGE);
            verify(dispatcher).forward(request, response);
        } finally {
            deleteIntegrationRows(moduleId);
        }
    }

    //------------------------
    // Embedded database helpers (the persistence test only).
    //------------------------

    private static void insertModuleRow(final String moduleId) throws SQLException {
        try (PreparedStatement ps = BOMFactory.getCurrentConntection()
                .prepareStatement("INSERT INTO intmodules( module_id, name, className )"
                        + " VALUES ( ?, ?, ? )")) {
            ps.setString(1, moduleId);
            ps.setString(2, "DB test module");
            ps.setString(3, "com.example.TestModule");
            ps.executeUpdate();
        }
    }

    private static Map<String, String> readConfigurationForScript(final String scriptId)
            throws SQLException {
        Map<String, String> configuration = new TreeMap<>();
        try (PreparedStatement ps = BOMFactory.getCurrentConntection().prepareStatement(
                "SELECT parameter_name, parameter_value FROM intmodules_conf"
                        + " WHERE script_id = ? ")) {
            ps.setString(1, scriptId);
            try (ResultSet rs = ps.executeQuery()) {
                while (rs.next()) {
                    configuration.put(rs.getString(1), rs.getString(2));
                }
            }
        }
        return configuration;
    }

    private static Set<String> readConfigurationPasswordIdsForScript(final String scriptId)
            throws SQLException {
        Set<String> passwordIds = new HashSet<>();
        try (PreparedStatement ps = BOMFactory.getCurrentConntection().prepareStatement(
                "SELECT password_id FROM intmodules_conf WHERE script_id = ? ")) {
            ps.setString(1, scriptId);
            try (ResultSet rs = ps.executeQuery()) {
                while (rs.next()) {
                    passwordIds.add(rs.getString(1));
                }
            }
        }
        return passwordIds;
    }

    private static void deleteIntegrationRows(final String moduleId) throws SQLException {
        runResultlessSQL("DELETE FROM intmodules_conf WHERE script_id IN"
                + " (SELECT script_id FROM intmodules_scripts WHERE module_id = ?)", moduleId);
        runResultlessSQL("DELETE FROM intmodules_scripts WHERE module_id = ?", moduleId);
        runResultlessSQL("DELETE FROM intmodules WHERE module_id = ?", moduleId);
    }

    private static void runResultlessSQL(final String sql, final String... parameters)
            throws SQLException {
        try (PreparedStatement ps = BOMFactory.getCurrentConntection().prepareStatement(sql)) {
            for (int i = 0; i < parameters.length; i++) {
                ps.setString(i + 1, parameters[i]);
            }
            ps.execute();
        }
    }
}