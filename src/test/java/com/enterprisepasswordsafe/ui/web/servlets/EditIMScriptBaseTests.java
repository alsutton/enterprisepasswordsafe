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

import com.enterprisepasswordsafe.database.IntegrationModule;
import com.enterprisepasswordsafe.database.IntegrationModuleConfigurationDAO;
import com.enterprisepasswordsafe.database.IntegrationModuleDAO;
import com.enterprisepasswordsafe.database.IntegrationModuleScript;
import com.enterprisepasswordsafe.database.IntegrationModuleScriptDAO;
import com.enterprisepasswordsafe.engine.configuration.TestJDBCConfiguration;
import com.enterprisepasswordsafe.engine.integration.PasswordChanger;
import com.enterprisepasswordsafe.engine.integration.PasswordChangerProperty;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.mockito.MockedStatic;

import javax.servlet.http.HttpServletRequest;
import java.sql.Connection;
import java.sql.SQLException;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.stream.Collectors;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.mockStatic;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * Tests for {@link EditIMScriptBase}: the request attributes populated by
 * {@code handleRequest}, the {@code mc_<internalName>} request parameter
 * override / stored-configuration / property-default / empty-string fallback
 * chain, the display-name ordering of the resulting
 * {@link EditIMScriptBase.ScriptProperties}, and the propagation of
 * configuration-DAO and password-changer reflection failures.
 *
 * <p><strong>KNOWN PRODUCTION BUG (documented in PRs #311/#346):</strong>
 * {@link EditIMScriptBase#getCurrentPropertySettings} passes a
 * {@code null} password to
 * {@link IntegrationModuleConfigurationDAO#getProperties}. That method
 * unconditionally calls {@code addPasswordSpecificProperties(script,
 * password, properties)}, which dereferences {@code password.getId()} — so
 * {@code getProperties(script, null)} always throws a
 * {@link NullPointerException}, before any SQL runs, regardless of stored
 * configuration. The real end-to-end behaviour is therefore characterised by
 * the two embedded-database tests below, while the mock-based tests stub the
 * configuration DAO so that {@code EditIMScriptBase}'s own logic (the parts
 * this class actually owns) can be exercised. The production code is
 * deliberately NOT fixed here; see the PR body for issue #292.</p>
 */
public class EditIMScriptBaseTests {

    /**
     * The servlet under test. {@code EditIMScriptBase} is abstract but has no
     * abstract methods, and {@code handleRequest} is protected and declared in
     * this package, so a trivial subclass is enough.
     */
    private static final class TestEditIMScriptBase extends EditIMScriptBase {
        private static final long serialVersionUID = 1L;
    }

    private final TestEditIMScriptBase servlet = new TestEditIMScriptBase();

    /**
     * No-op password changer used purely as a fixture vehicle for the
     * embedded-database tests: installing an integration module through
     * {@link IntegrationModuleDAO#install} requires a loadable
     * {@link PasswordChanger} class, but the characterisation tests do not
     * care what the module actually does.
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
            return Collections.singletonList(
                    new PasswordChangerProperty("username", "Username", "The username", "svc-account"));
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

    private static final AtomicInteger RUN_COUNTER = new AtomicInteger();

    @BeforeAll
    public static void initialiseDatabase() throws Exception {
        TestJDBCConfiguration.forceTestingConfiguration();
    }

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
     * Installs a module whose implementation is {@link NoOpPasswordChanger}.
     */
    private IntegrationModule installModule(final String name) throws Exception {
        IntegrationModule module =
                new IntegrationModule(name, NoOpPasswordChanger.class.getName());
        IntegrationModuleDAO.getInstance().install(module);
        return module;
    }

    // -----------------------------------------------------------------------
    // Characterisation of the real (buggy) end-to-end behaviour against the
    // embedded database. See the class javadoc: getProperties(script, null)
    // always NPEs because the null password is dereferenced.
    // -----------------------------------------------------------------------

    @Test
    public void realDaosThrowNpeFromGetCurrentPropertySettingsEvenWithStoredConfiguration()
            throws Exception {
        String runId = uniqueRunId();
        IntegrationModule module = installModule("npe-module-" + runId);
        IntegrationModuleScript script =
                new IntegrationModuleScript(module.getId(), "npe-script-" + runId, "echo hello");
        IntegrationModuleScriptDAO.getInstance().store(script);

        // Store configuration through the DAO so there IS stored data for the
        // script — the NPE must happen regardless, proving the failure is the
        // unconditional null-password dereference and not "missing data".
        IntegrationModuleConfigurationDAO.getInstance().store(script, null, "username", "stored-user");

        HttpServletRequest request = mock(HttpServletRequest.class);

        // PRODUCTION BUG (see class javadoc / PRs #311 and #346):
        // EditIMScriptBase.getCurrentPropertySettings passes a null password
        // to IntegrationModuleConfigurationDAO.getProperties(script, null),
        // which calls addPasswordSpecificProperties(script, null, properties);
        // that method dereferences password.getId() before any SQL runs, so a
        // NullPointerException is thrown unconditionally. This test
        // characterises that actual behaviour; the production code is not
        // fixed here.
        NullPointerException npe = assertThrows(NullPointerException.class,
                () -> servlet.getCurrentPropertySettings(request, module, script));

        // Pin the NPE to the known culprit frame so the characterisation
        // breaks loudly if the bug is (silently) moved or fixed.
        boolean thrownFromAddPasswordSpecificProperties =
                Arrays.stream(npe.getStackTrace()).anyMatch(frame ->
                        IntegrationModuleConfigurationDAO.class.getName().equals(frame.getClassName())
                                && "addPasswordSpecificProperties".equals(frame.getMethodName()));
        assertTrue(thrownFromAddPasswordSpecificProperties,
                "Expected the NPE from IntegrationModuleConfigurationDAO.addPasswordSpecificProperties, "
                        + "stack was: " + Arrays.toString(npe.getStackTrace()));
    }

    @Test
    public void realDaosPopulateModuleAndScriptobjButNotPropertiesBeforeThrowingNpe()
            throws Exception {
        String runId = uniqueRunId();
        IntegrationModule module = installModule("npe-handle-module-" + runId);
        IntegrationModuleScript script =
                new IntegrationModuleScript(module.getId(), "npe-handle-script-" + runId, "echo hello");
        IntegrationModuleScriptDAO.getInstance().store(script);

        HttpServletRequest request = mock(HttpServletRequest.class);

        // The same production bug propagates out of handleRequest. Note the
        // ordering inside handleRequest: "module" and "scriptobj" are set as
        // request attributes first, and "properties" is only set from the
        // return value of getCurrentPropertySettings — so when the NPE fires
        // the first two attributes are populated but "properties" never is.
        NullPointerException npe = assertThrows(NullPointerException.class,
                () -> servlet.handleRequest(request, script));
        assertNotNull(npe);

        // handleRequest loads the module through the DAO by the script's
        // module id, so the captured attribute is a freshly loaded instance
        // rather than the one installed above — compare by id.
        ArgumentCaptor<Object> moduleCaptor = ArgumentCaptor.forClass(Object.class);
        verify(request).setAttribute(eq("module"), moduleCaptor.capture());
        assertEquals(module.getId(), ((IntegrationModule) moduleCaptor.getValue()).getId());
        verify(request).setAttribute("scriptobj", script);
        verify(request, never()).setAttribute(eq("properties"), any());
    }

    // -----------------------------------------------------------------------
    // handleRequest happy path (configuration DAO stubbed — see the class
    // javadoc for why the real DAO cannot be used).
    // -----------------------------------------------------------------------

    @Test
    public void handleRequestLoadsModuleAndSetsModuleScriptobjAndPropertiesAttributes()
            throws Exception {
        IntegrationModule module =
                new IntegrationModule("attr-module", NoOpPasswordChanger.class.getName());
        IntegrationModuleScript script =
                new IntegrationModuleScript(module.getId(), "attr-script", "echo hello");
        HttpServletRequest request = mock(HttpServletRequest.class);

        IntegrationModuleDAO moduleDao = mock(IntegrationModuleDAO.class);
        IntegrationModuleConfigurationDAO configurationDao =
                mock(IntegrationModuleConfigurationDAO.class);
        PasswordChanger changer = mock(PasswordChanger.class);
        when(changer.getProperties()).thenReturn(Collections.singletonList(
                new PasswordChangerProperty("username", "Username", "The username", "default-user")));
        when(moduleDao.getById(script.getModuleId())).thenReturn(module);
        when(configurationDao.getProperties(script, null))
                .thenReturn(Collections.singletonMap("username", "stored-user"));
        when(moduleDao.getPasswordChangerInstance(module)).thenReturn(changer);

        try (MockedStatic<IntegrationModuleDAO> moduleStatics = mockStatic(IntegrationModuleDAO.class);
             MockedStatic<IntegrationModuleConfigurationDAO> configurationStatics =
                     mockStatic(IntegrationModuleConfigurationDAO.class)) {
            moduleStatics.when(IntegrationModuleDAO::getInstance).thenReturn(moduleDao);
            configurationStatics.when(IntegrationModuleConfigurationDAO::getInstance)
                    .thenReturn(configurationDao);

            servlet.handleRequest(request, script);
        }

        // The module is looked up by the script's module id and exposed as
        // the "module" attribute.
        verify(moduleDao).getById(script.getModuleId());
        verify(request).setAttribute("module", module);
        verify(request).setAttribute("scriptobj", script);

        ArgumentCaptor<Object> propertiesCaptor = ArgumentCaptor.forClass(Object.class);
        verify(request).setAttribute(eq("properties"), propertiesCaptor.capture());
        @SuppressWarnings("unchecked")
        Set<EditIMScriptBase.ScriptProperties> properties =
                (Set<EditIMScriptBase.ScriptProperties>) propertiesCaptor.getValue();
        assertEquals(1, properties.size());
        EditIMScriptBase.ScriptProperties property = properties.iterator().next();
        assertEquals("Username", property.getDisplayName());
        assertEquals("username", property.getInternalName());
        assertEquals("stored-user", property.getCurrentValue());
    }

    // -----------------------------------------------------------------------
    // The mc_<internalName> request parameter override and the
    // stored-value -> default -> empty-string fallback chain.
    // -----------------------------------------------------------------------

    @Test
    public void nonEmptyMcRequestParameterOverridesStoredConfiguration() throws Exception {
        IntegrationModule module =
                new IntegrationModule("override-module", NoOpPasswordChanger.class.getName());
        IntegrationModuleScript script =
                new IntegrationModuleScript(module.getId(), "override-script", "echo hello");
        HttpServletRequest request = mock(HttpServletRequest.class);
        when(request.getParameter("mc_username")).thenReturn("from-request");

        Map<String, String> stored = Collections.singletonMap("username", "from-database");
        assertEquals("from-request",
                singleSetting(settingsWithStubs(module, script, request, stored,
                        new PasswordChangerProperty("username", "Username", "The username", "from-default")))
                        .getCurrentValue());
    }

    @Test
    public void blankMcRequestParameterFallsBackToStoredConfiguration() throws Exception {
        IntegrationModule module =
                new IntegrationModule("blank-module", NoOpPasswordChanger.class.getName());
        IntegrationModuleScript script =
                new IntegrationModuleScript(module.getId(), "blank-script", "echo hello");
        HttpServletRequest request = mock(HttpServletRequest.class);
        // An empty (but present) parameter must be treated like a missing one.
        when(request.getParameter("mc_username")).thenReturn("");

        Map<String, String> stored = Collections.singletonMap("username", "from-database");
        assertEquals("from-database",
                singleSetting(settingsWithStubs(module, script, request, stored,
                        new PasswordChangerProperty("username", "Username", "The username", "from-default")))
                        .getCurrentValue());
    }

    @Test
    public void missingMcRequestParameterFallsBackToStoredConfiguration() throws Exception {
        IntegrationModule module =
                new IntegrationModule("missing-module", NoOpPasswordChanger.class.getName());
        IntegrationModuleScript script =
                new IntegrationModuleScript(module.getId(), "missing-script", "echo hello");
        HttpServletRequest request = mock(HttpServletRequest.class);
        // No stubbing for getParameter: an absent parameter yields null.

        Map<String, String> stored = Collections.singletonMap("username", "from-database");
        assertEquals("from-database",
                singleSetting(settingsWithStubs(module, script, request, stored,
                        new PasswordChangerProperty("username", "Username", "The username", "from-default")))
                        .getCurrentValue());
    }

    @Test
    public void missingOrEmptyStoredConfigurationFallsBackToPropertyDefault() throws Exception {
        IntegrationModule module =
                new IntegrationModule("default-module", NoOpPasswordChanger.class.getName());
        IntegrationModuleScript script =
                new IntegrationModuleScript(module.getId(), "default-script", "echo hello");
        HttpServletRequest request = mock(HttpServletRequest.class);

        // "absent" has no stored entry at all; "empty" is stored as an empty
        // string — both must fall through to the property default.
        Map<String, String> stored = Collections.singletonMap("empty", "");
        PasswordChangerProperty absentProperty =
                new PasswordChangerProperty("absent", "Absent", "No stored value", "default-absent");
        PasswordChangerProperty emptyProperty =
                new PasswordChangerProperty("empty", "Empty", "Stored as empty string", "default-empty");

        Set<EditIMScriptBase.ScriptProperties> settings =
                settingsWithStubs(module, script, request, stored, absentProperty, emptyProperty);

        Map<String, String> valuesByInternalName = valuesByInternalName(settings);
        assertEquals("default-absent", valuesByInternalName.get("absent"));
        assertEquals("default-empty", valuesByInternalName.get("empty"));
    }

    @Test
    public void missingStoredValueAndMissingDefaultFallBackToEmptyString() throws Exception {
        IntegrationModule module =
                new IntegrationModule("empty-module", NoOpPasswordChanger.class.getName());
        IntegrationModuleScript script =
                new IntegrationModuleScript(module.getId(), "empty-script", "echo hello");
        HttpServletRequest request = mock(HttpServletRequest.class);

        // Nothing stored and no default: the last link of the chain is the
        // empty string.
        PasswordChangerProperty property =
                new PasswordChangerProperty("name", "Name", "No stored value, no default", null);

        assertEquals("",
                singleSetting(settingsWithStubs(module, script, request, Collections.emptyMap(), property))
                        .getCurrentValue());
    }

    @Test
    public void resultingPropertiesCarryExpectedValuesAndAreSortedByDisplayName() throws Exception {
        IntegrationModule module =
                new IntegrationModule("sorted-module", NoOpPasswordChanger.class.getName());
        IntegrationModuleScript script =
                new IntegrationModuleScript(module.getId(), "sorted-script", "echo hello");
        HttpServletRequest request = mock(HttpServletRequest.class);
        when(request.getParameter("mc_mango")).thenReturn("override-mango");

        // Deliberately declare the changer properties out of display-name
        // order, and mix every fallback branch:
        // - Zebra: stored value wins.
        // - Apple: stored value is an empty string, so the default wins.
        // - Mango: request parameter overrides everything.
        Map<String, String> stored = new HashMap<>();
        stored.put("zebra", "stored-zebra");
        stored.put("apple", "");
        PasswordChangerProperty zebra =
                new PasswordChangerProperty("zebra", "Zebra", "Z", "default-zebra");
        PasswordChangerProperty apple =
                new PasswordChangerProperty("apple", "Apple", "A", "default-apple");
        PasswordChangerProperty mango =
                new PasswordChangerProperty("mango", "Mango", "M", "default-mango");

        Set<EditIMScriptBase.ScriptProperties> settings =
                settingsWithStubs(module, script, request, stored, zebra, apple, mango);

        // ScriptProperties are held in a TreeSet ordered by display name, so
        // iteration must be Apple, Mango, Zebra regardless of declaration
        // order, and each must carry the expected current value.
        List<EditIMScriptBase.ScriptProperties> ordered =
                settings.stream().collect(Collectors.toList());
        assertEquals(Arrays.asList("Apple", "Mango", "Zebra"),
                ordered.stream()
                        .map(EditIMScriptBase.ScriptProperties::getDisplayName)
                        .collect(Collectors.toList()));
        Map<String, String> valuesByInternalName = valuesByInternalName(settings);
        assertEquals("default-apple", valuesByInternalName.get("apple"));
        assertEquals("override-mango", valuesByInternalName.get("mango"));
        assertEquals("stored-zebra", valuesByInternalName.get("zebra"));
    }

    @Test
    public void propertiesWithEqualDisplayNamesAreRetainedInInternalNameOrder()
            throws Exception {
        IntegrationModule module =
                new IntegrationModule("duplicate-module", NoOpPasswordChanger.class.getName());
        IntegrationModuleScript script =
                new IntegrationModuleScript(module.getId(), "duplicate-script", "echo hello");
        HttpServletRequest request = mock(HttpServletRequest.class);

        // Distinct properties sharing a display name must both be retained.
        // The internal name provides a deterministic order within that display
        // name group.
        PasswordChangerProperty first =
                new PasswordChangerProperty("first", "Same", "First", "value-first");
        PasswordChangerProperty second =
                new PasswordChangerProperty("second", "Same", "Second", "value-second");

        Set<EditIMScriptBase.ScriptProperties> settings =
                settingsWithStubs(module, script, request, Collections.emptyMap(), first, second);

        assertEquals(2, settings.size());
        List<EditIMScriptBase.ScriptProperties> ordered =
                settings.stream().collect(Collectors.toList());
        assertEquals(Arrays.asList("first", "second"), ordered.stream()
                .map(EditIMScriptBase.ScriptProperties::getInternalName)
                .collect(Collectors.toList()));
        assertEquals("value-first", ordered.get(0).getCurrentValue());
        assertEquals("value-second", ordered.get(1).getCurrentValue());
    }

    // -----------------------------------------------------------------------
    // Failure propagation (issue proposal 4): configuration DAO and
    // password-changer reflection failures must propagate as declared, and
    // handleRequest must not end up with a successfully populated "properties"
    // attribute.
    // -----------------------------------------------------------------------

    @Test
    public void configurationDaoSqlFailurePropagatesWithoutSettingPropertiesAttribute()
            throws Exception {
        IntegrationModule module =
                new IntegrationModule("sqlfail-module", NoOpPasswordChanger.class.getName());
        IntegrationModuleScript script =
                new IntegrationModuleScript(module.getId(), "sqlfail-script", "echo hello");
        HttpServletRequest request = mock(HttpServletRequest.class);

        IntegrationModuleDAO moduleDao = mock(IntegrationModuleDAO.class);
        IntegrationModuleConfigurationDAO configurationDao =
                mock(IntegrationModuleConfigurationDAO.class);
        when(moduleDao.getById(script.getModuleId())).thenReturn(module);
        when(configurationDao.getProperties(script, null))
                .thenThrow(new SQLException("database unavailable"));

        // getCurrentPropertySettings must propagate the SQLException as
        // declared rather than swallowing it.
        try (MockedStatic<IntegrationModuleConfigurationDAO> configurationStatics =
                     mockStatic(IntegrationModuleConfigurationDAO.class)) {
            configurationStatics.when(IntegrationModuleConfigurationDAO::getInstance)
                    .thenReturn(configurationDao);
            assertThrows(SQLException.class,
                    () -> servlet.getCurrentPropertySettings(request, module, script));
        }

        // handleRequest sets "module" and "scriptobj" before computing
        // "properties", so those are populated, but the failed lookup must
        // leave the "properties" attribute unset.
        try (MockedStatic<IntegrationModuleDAO> moduleStatics = mockStatic(IntegrationModuleDAO.class);
             MockedStatic<IntegrationModuleConfigurationDAO> configurationStatics =
                     mockStatic(IntegrationModuleConfigurationDAO.class)) {
            moduleStatics.when(IntegrationModuleDAO::getInstance).thenReturn(moduleDao);
            configurationStatics.when(IntegrationModuleConfigurationDAO::getInstance)
                    .thenReturn(configurationDao);

            assertThrows(SQLException.class, () -> servlet.handleRequest(request, script));

            verify(request).setAttribute("module", module);
            verify(request).setAttribute("scriptobj", script);
            verify(request, never()).setAttribute(eq("properties"), any());
        }
    }

    @Test
    public void passwordChangerClassNotFoundPropagatesWithoutSettingPropertiesAttribute()
            throws Exception {
        IntegrationModule module =
                new IntegrationModule("cnf-module", "com.example.does.not.Exist");
        IntegrationModuleScript script =
                new IntegrationModuleScript(module.getId(), "cnf-script", "echo hello");
        HttpServletRequest request = mock(HttpServletRequest.class);

        IntegrationModuleDAO moduleDao = mock(IntegrationModuleDAO.class);
        IntegrationModuleConfigurationDAO configurationDao =
                mock(IntegrationModuleConfigurationDAO.class);
        // The configuration lookup succeeds; the reflection step then fails.
        when(configurationDao.getProperties(script, null)).thenReturn(Collections.emptyMap());
        when(moduleDao.getPasswordChangerInstance(module))
                .thenThrow(new ClassNotFoundException("com.example.does.not.Exist"));
        when(moduleDao.getById(script.getModuleId())).thenReturn(module);

        try (MockedStatic<IntegrationModuleDAO> moduleStatics = mockStatic(IntegrationModuleDAO.class);
             MockedStatic<IntegrationModuleConfigurationDAO> configurationStatics =
                     mockStatic(IntegrationModuleConfigurationDAO.class)) {
            moduleStatics.when(IntegrationModuleDAO::getInstance).thenReturn(moduleDao);
            configurationStatics.when(IntegrationModuleConfigurationDAO::getInstance)
                    .thenReturn(configurationDao);

            // The declared ClassNotFoundException must propagate rather than
            // be swallowed.
            assertThrows(ClassNotFoundException.class,
                    () -> servlet.getCurrentPropertySettings(request, module, script));

            // handleRequest sets "module" and "scriptobj" before computing
            // "properties", so those are populated, but the failed reflection
            // must leave the "properties" attribute unset.
            assertThrows(ClassNotFoundException.class,
                    () -> servlet.handleRequest(request, script));

            verify(request).setAttribute("module", module);
            verify(request).setAttribute("scriptobj", script);
            verify(request, never()).setAttribute(eq("properties"), any());
        }
    }

    @Test
    public void passwordChangerInstantiationExceptionPropagatesWithoutSettingPropertiesAttribute()
            throws Exception {
        IntegrationModule module =
                new IntegrationModule("instantiationfail-module", "com.example.BrokenChanger");
        IntegrationModuleScript script =
                new IntegrationModuleScript(module.getId(), "instantiationfail-script", "echo hello");
        HttpServletRequest request = mock(HttpServletRequest.class);

        IntegrationModuleDAO moduleDao = mock(IntegrationModuleDAO.class);
        IntegrationModuleConfigurationDAO configurationDao =
                mock(IntegrationModuleConfigurationDAO.class);
        when(configurationDao.getProperties(script, null)).thenReturn(Collections.emptyMap());
        when(moduleDao.getPasswordChangerInstance(module))
                .thenThrow(new InstantiationException("changer has no accessible constructor"));
        when(moduleDao.getById(script.getModuleId())).thenReturn(module);

        try (MockedStatic<IntegrationModuleDAO> moduleStatics = mockStatic(IntegrationModuleDAO.class);
             MockedStatic<IntegrationModuleConfigurationDAO> configurationStatics =
                     mockStatic(IntegrationModuleConfigurationDAO.class)) {
            moduleStatics.when(IntegrationModuleDAO::getInstance).thenReturn(moduleDao);
            configurationStatics.when(IntegrationModuleConfigurationDAO::getInstance)
                    .thenReturn(configurationDao);

            // The declared InstantiationException must propagate rather than
            // be swallowed.
            assertThrows(InstantiationException.class,
                    () -> servlet.getCurrentPropertySettings(request, module, script));

            // The failed reflection must leave the "properties" attribute unset.
            assertThrows(InstantiationException.class,
                    () -> servlet.handleRequest(request, script));

            verify(request, never()).setAttribute(eq("properties"), any());
        }
    }

    // -----------------------------------------------------------------------
    // Helpers.
    // -----------------------------------------------------------------------

    /**
     * Runs {@link EditIMScriptBase#getCurrentPropertySettings} against stubbed
     * DAO singletons. The configuration DAO is stubbed because the real
     * {@code getProperties(script, null)} always NPEs (production bug — see
     * the class javadoc); stubbing isolates the servlet's own merging logic.
     */
    private Set<EditIMScriptBase.ScriptProperties> settingsWithStubs(
            final IntegrationModule module,
            final IntegrationModuleScript script,
            final HttpServletRequest request,
            final Map<String, String> storedConfiguration,
            final PasswordChangerProperty... changerProperties)
            throws Exception {
        IntegrationModuleDAO moduleDao = mock(IntegrationModuleDAO.class);
        IntegrationModuleConfigurationDAO configurationDao =
                mock(IntegrationModuleConfigurationDAO.class);
        PasswordChanger changer = mock(PasswordChanger.class);
        when(changer.getProperties()).thenReturn(Arrays.asList(changerProperties));
        when(configurationDao.getProperties(script, null)).thenReturn(storedConfiguration);
        when(moduleDao.getPasswordChangerInstance(module)).thenReturn(changer);

        try (MockedStatic<IntegrationModuleDAO> moduleStatics = mockStatic(IntegrationModuleDAO.class);
             MockedStatic<IntegrationModuleConfigurationDAO> configurationStatics =
                     mockStatic(IntegrationModuleConfigurationDAO.class)) {
            moduleStatics.when(IntegrationModuleDAO::getInstance).thenReturn(moduleDao);
            configurationStatics.when(IntegrationModuleConfigurationDAO::getInstance)
                    .thenReturn(configurationDao);

            return servlet.getCurrentPropertySettings(request, module, script);
        }
    }

    private Map<String, String> valuesByInternalName(
            final Set<EditIMScriptBase.ScriptProperties> settings) {
        Map<String, String> valuesByInternalName = new HashMap<>();
        for (EditIMScriptBase.ScriptProperties property : settings) {
            valuesByInternalName.put(property.getInternalName(), property.getCurrentValue());
        }
        return valuesByInternalName;
    }

    /**
     * Returns the only entry of a single-property settings set.
     */
    private EditIMScriptBase.ScriptProperties singleSetting(
            final Set<EditIMScriptBase.ScriptProperties> settings) {
        assertEquals(1, settings.size(), "Expected exactly one property, got: " + settings);
        return settings.iterator().next();
    }
}