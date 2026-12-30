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

package com.enterprisepasswordsafe.database.actions.password;

import com.enterprisepasswordsafe.database.AccessControlDAO;
import com.enterprisepasswordsafe.database.ConfigurationDAO;
import com.enterprisepasswordsafe.database.ConfigurationOption;
import com.enterprisepasswordsafe.database.HierarchyNode;
import com.enterprisepasswordsafe.database.HierarchyNodeDAO;
import com.enterprisepasswordsafe.database.Password;
import com.enterprisepasswordsafe.database.User;
import com.enterprisepasswordsafe.engine.accesscontrol.AccessControl;
import org.junit.jupiter.api.Disabled;
import org.junit.jupiter.api.Test;
import org.mockito.MockedStatic;

import java.lang.reflect.Field;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.mockStatic;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.verifyNoMoreInteractions;
import static org.mockito.Mockito.when;

/**
 * Tests for {@link ExpiringAccessiblePasswordsAction}: the constructor's
 * handling of the {@code EPASSWARN} ({@link ConfigurationOption#DAYS_BEFORE_EXPIRY_TO_WARN})
 * warning configuration, and the {@code process()} filtering of the
 * expiring/expired passwords a user can access.
 *
 * <p>
 * The action reaches the database through DAO singletons
 * ({@link ConfigurationDAO}, {@link HierarchyNodeDAO},
 * {@link AccessControlDAO}), so the DAO layer is statically mocked and the
 * control flow is pinned without an embedded database — the same strategy
 * {@code AbstractTableTests} uses. {@link Password} entities are mocked as
 * well, so classification can be driven by exact expiry offsets relative to
 * the action's own captured clock.
 * </p>
 */
public class ExpiringAccessiblePasswordsActionTests {

    private static final long DAY_MILLIS = 24L * 60 * 60 * 1000;
    private static final long SEVEN_DAYS_MILLIS = 7 * DAY_MILLIS;

    /**
     * The action captures its clock with two {@link java.util.Calendar}
     * instances a few milliseconds apart, so window assertions allow for
     * that drift while still distinguishing whole-day periods.
     */
    private static final long CLOCK_TOLERANCE_MILLIS = 60 * 1000;

    // ------------------------------------------------------------------
    // Constructor: warning-period configuration handling
    // ------------------------------------------------------------------

    @Test
    public void testConstructorWithNullWarningConfigurationUsesTheDefaultSevenDayPeriod()
            throws Exception {
        ExpiringAccessiblePasswordsAction action =
                newActionWithWarningConfiguration(null);

        assertWarningWindowIsDays(action, 7);
    }

    @Test
    public void testConstructorWithEmptyWarningConfigurationUsesTheDefaultSevenDayPeriod()
            throws Exception {
        ExpiringAccessiblePasswordsAction action =
                newActionWithWarningConfiguration("");

        assertWarningWindowIsDays(action, 7);
    }

    @Test
    public void testConstructorWithConfiguredWarningPeriodUsesTheConfiguredValue()
            throws Exception {
        // 3 days — distinct from the 7-day default, so using the default
        // would fail the assertion below.
        ExpiringAccessiblePasswordsAction action =
                newActionWithWarningConfiguration("3");

        assertWarningWindowIsDays(action, 3);
    }

    @Test
    public void testConstructorWithNonNumericWarningConfigurationDeletesTheInvalidConfiguration()
            throws Exception {
        User user = mock(User.class);
        HierarchyNodeDAO hierarchyNodeDAO = mock(HierarchyNodeDAO.class);
        ConfigurationDAO configurationDAO = mock(ConfigurationDAO.class);

        try (MockedStatic<ConfigurationDAO> configuration = mockStatic(ConfigurationDAO.class);
                MockedStatic<HierarchyNodeDAO> hierarchyNodes = mockStatic(HierarchyNodeDAO.class)) {

            stubWarningPeriod(configuration, "not-a-number");
            configuration.when(ConfigurationDAO::getInstance).thenReturn(configurationDAO);
            hierarchyNodes.when(HierarchyNodeDAO::getInstance).thenReturn(hierarchyNodeDAO);
            when(hierarchyNodeDAO.getPersonalNodeForUser(user)).thenReturn(null);

            new ExpiringAccessiblePasswordsAction(user);

            verify(configurationDAO).delete(ConfigurationOption.DAYS_BEFORE_EXPIRY_TO_WARN);
        }
    }

    @Disabled("Production bug (issue #258): when EPASSWARN holds a non-numeric value, "
            + "ExpiringAccessiblePasswordsAction deletes the invalid key but leaves the "
            + "warning threshold at 'now', so nothing is ever classified as expiring for "
            + "that instance. PasswordDAO.hasExpiringPasswords() applies the safe fallback "
            + "(the default 7-day period) in the same situation; this action should too. "
            + "Re-enable once the production code falls back to "
            + "DEFAULT_PASSWORD_EXPIRY_WARNING_DAYS in its NumberFormatException handler.")
    @Test
    public void testConstructorWithNonNumericWarningConfigurationFallsBackToTheDefaultWarningPeriod()
            throws Exception {
        ExpiringAccessiblePasswordsAction action =
                newActionWithWarningConfiguration("not-a-number");

        assertWarningWindowIsDays(action, 7);
    }

    // ------------------------------------------------------------------
    // process(): early returns
    // ------------------------------------------------------------------

    @Test
    public void testProcessWithNullPasswordDoesNothing() throws Exception {
        User user = mock(User.class);
        HierarchyNodeDAO hierarchyNodeDAO = mock(HierarchyNodeDAO.class);
        AccessControlDAO accessControlDAO = mock(AccessControlDAO.class);

        try (MockedStatic<ConfigurationDAO> configuration = mockStatic(ConfigurationDAO.class);
                MockedStatic<HierarchyNodeDAO> hierarchyNodes = mockStatic(HierarchyNodeDAO.class);
                MockedStatic<AccessControlDAO> accessControls = mockStatic(AccessControlDAO.class)) {

            stubWarningPeriod(configuration, "7");
            stubDaoSingletons(hierarchyNodes, accessControls, hierarchyNodeDAO, accessControlDAO);
            when(hierarchyNodeDAO.getPersonalNodeForUser(user)).thenReturn(null);

            ExpiringAccessiblePasswordsAction action = new ExpiringAccessiblePasswordsAction(user);
            action.process(null, null);

            verifyNoInteractions(accessControlDAO);
            verify(hierarchyNodeDAO, never()).getByName(anyString());
            assertTrue(action.getExpired().isEmpty());
            assertTrue(action.getExpiring().isEmpty());
        }
    }

    @Test
    public void testProcessWithNonExpiringPasswordDoesNothing() throws Exception {
        User user = mock(User.class);
        HierarchyNodeDAO hierarchyNodeDAO = mock(HierarchyNodeDAO.class);
        AccessControlDAO accessControlDAO = mock(AccessControlDAO.class);
        Password password = mock(Password.class);
        when(password.expires()).thenReturn(false);

        try (MockedStatic<ConfigurationDAO> configuration = mockStatic(ConfigurationDAO.class);
                MockedStatic<HierarchyNodeDAO> hierarchyNodes = mockStatic(HierarchyNodeDAO.class);
                MockedStatic<AccessControlDAO> accessControls = mockStatic(AccessControlDAO.class)) {

            stubWarningPeriod(configuration, "7");
            stubDaoSingletons(hierarchyNodes, accessControls, hierarchyNodeDAO, accessControlDAO);
            when(hierarchyNodeDAO.getPersonalNodeForUser(user)).thenReturn(null);

            ExpiringAccessiblePasswordsAction action = new ExpiringAccessiblePasswordsAction(user);
            action.process(null, password);

            // Only the expiry check may happen: no id lookup, no access
            // control resolution, no decryption.
            verify(password).expires();
            verifyNoMoreInteractions(password);
            verifyNoInteractions(accessControlDAO);
            verify(hierarchyNodeDAO, never()).getByName(anyString());
            assertTrue(action.getExpired().isEmpty());
            assertTrue(action.getExpiring().isEmpty());
        }
    }

    @Test
    public void testProcessWithoutReadAccessControlDoesNothing() throws Exception {
        User user = mock(User.class);
        HierarchyNodeDAO hierarchyNodeDAO = mock(HierarchyNodeDAO.class);
        AccessControlDAO accessControlDAO = mock(AccessControlDAO.class);
        Password password = expiringPassword("password-no-access");
        when(accessControlDAO.getReadAccessControl(user, "password-no-access")).thenReturn(null);

        try (MockedStatic<ConfigurationDAO> configuration = mockStatic(ConfigurationDAO.class);
                MockedStatic<HierarchyNodeDAO> hierarchyNodes = mockStatic(HierarchyNodeDAO.class);
                MockedStatic<AccessControlDAO> accessControls = mockStatic(AccessControlDAO.class)) {

            stubWarningPeriod(configuration, "7");
            stubDaoSingletons(hierarchyNodes, accessControls, hierarchyNodeDAO, accessControlDAO);
            when(hierarchyNodeDAO.getPersonalNodeForUser(user)).thenReturn(null);

            ExpiringAccessiblePasswordsAction action = new ExpiringAccessiblePasswordsAction(user);
            action.process(null, password);

            // The access-control lookup happens, but with no access control
            // the password is skipped before the hierarchy walk or
            // decryption.
            verify(password).expires();
            verify(password).getId();
            verifyNoMoreInteractions(password);
            verify(hierarchyNodeDAO, never()).getByName(anyString());
            assertTrue(action.getExpired().isEmpty());
            assertTrue(action.getExpiring().isEmpty());
        }
    }

    // ------------------------------------------------------------------
    // process(): ancestor traversal
    // ------------------------------------------------------------------

    @Test
    public void testProcessClassifiesPasswordWhenTheAncestryWalkReachesTheRootNode()
            throws Exception {
        User user = mock(User.class);
        HierarchyNodeDAO hierarchyNodeDAO = mock(HierarchyNodeDAO.class);
        AccessControlDAO accessControlDAO = mock(AccessControlDAO.class);
        AccessControl accessControl = mock(AccessControl.class);
        Password password = expiringPassword("password-shared");
        when(accessControlDAO.getReadAccessControl(user, "password-shared")).thenReturn(accessControl);
        // A day in the past: would be classified as expired if processed.
        when(password.getExpiry()).thenReturn(System.currentTimeMillis() - DAY_MILLIS);

        try (MockedStatic<ConfigurationDAO> configuration = mockStatic(ConfigurationDAO.class);
                MockedStatic<HierarchyNodeDAO> hierarchyNodes = mockStatic(HierarchyNodeDAO.class);
                MockedStatic<AccessControlDAO> accessControls = mockStatic(AccessControlDAO.class)) {

            stubWarningPeriod(configuration, "7");
            stubDaoSingletons(hierarchyNodes, accessControls, hierarchyNodeDAO, accessControlDAO);
            HierarchyNode folderNode = nodeWithId("folder-node");
            when(hierarchyNodeDAO.getPersonalNodeForUser(user)).thenReturn(null);
            when(hierarchyNodeDAO.getByName("password-shared")).thenReturn(folderNode);
            when(hierarchyNodeDAO.getParentIdById("folder-node")).thenReturn("container-node");
            when(hierarchyNodeDAO.getParentIdById("container-node"))
                    .thenReturn(HierarchyNode.ROOT_NODE_ID);

            ExpiringAccessiblePasswordsAction action = new ExpiringAccessiblePasswordsAction(user);
            action.process(null, password);

            // The walk climbs both levels until it reaches the root node,
            // then the password is decrypted and classified.
            verify(hierarchyNodeDAO, times(2)).getParentIdById(anyString());
            verify(password).decrypt(accessControl);
            assertEquals(1, action.getExpired().size());
            assertTrue(action.getExpired().contains(password));
            assertTrue(action.getExpiring().isEmpty());
        }
    }

    @Test
    public void testProcessStopsTheAncestryWalkAtThePersonalNodeAndStillClassifiesThePassword()
            throws Exception {
        User user = mock(User.class);
        HierarchyNodeDAO hierarchyNodeDAO = mock(HierarchyNodeDAO.class);
        AccessControlDAO accessControlDAO = mock(AccessControlDAO.class);
        AccessControl accessControl = mock(AccessControl.class);
        Password password = expiringPassword("password-personal");
        when(accessControlDAO.getReadAccessControl(user, "password-personal")).thenReturn(accessControl);
        // A day in the future, well inside the 7-day warning window.
        when(password.getExpiry()).thenReturn(System.currentTimeMillis() + DAY_MILLIS);

        try (MockedStatic<ConfigurationDAO> configuration = mockStatic(ConfigurationDAO.class);
                MockedStatic<HierarchyNodeDAO> hierarchyNodes = mockStatic(HierarchyNodeDAO.class);
                MockedStatic<AccessControlDAO> accessControls = mockStatic(AccessControlDAO.class)) {

            stubWarningPeriod(configuration, "7");
            stubDaoSingletons(hierarchyNodes, accessControls, hierarchyNodeDAO, accessControlDAO);
            HierarchyNode personalNode = nodeWithId("personal-node");
            HierarchyNode personalChild = nodeWithId("personal-child");
            when(hierarchyNodeDAO.getPersonalNodeForUser(user)).thenReturn(personalNode);
            when(hierarchyNodeDAO.getByName("password-personal")).thenReturn(personalChild);
            when(hierarchyNodeDAO.getParentIdById("personal-child")).thenReturn("personal-node");

            ExpiringAccessiblePasswordsAction action = new ExpiringAccessiblePasswordsAction(user);
            action.process(null, password);

            // The walk stops as soon as it reaches the user's personal node
            // (exactly one parent lookup, no further climbing). Note the
            // password is still decrypted and classified: despite the stale
            // "check that the password is not a personal password" comment,
            // only a broken chain (a null ultimate parent) causes a skip, so
            // personal passwords do appear in the expiring/expired reports.
            verify(hierarchyNodeDAO, times(1)).getParentIdById(anyString());
            verify(password).decrypt(accessControl);
            assertEquals(1, action.getExpiring().size());
            assertTrue(action.getExpiring().contains(password));
            assertTrue(action.getExpired().isEmpty());
        }
    }

    @Test
    public void testProcessSkipsPasswordsWhoseParentChainIsBroken() throws Exception {
        User user = mock(User.class);
        HierarchyNodeDAO hierarchyNodeDAO = mock(HierarchyNodeDAO.class);
        AccessControlDAO accessControlDAO = mock(AccessControlDAO.class);
        AccessControl accessControl = mock(AccessControl.class);
        Password password = expiringPassword("password-orphan");
        when(accessControlDAO.getReadAccessControl(user, "password-orphan")).thenReturn(accessControl);
        // A day in the past: would be classified as expired if processed.
        when(password.getExpiry()).thenReturn(System.currentTimeMillis() - DAY_MILLIS);

        try (MockedStatic<ConfigurationDAO> configuration = mockStatic(ConfigurationDAO.class);
                MockedStatic<HierarchyNodeDAO> hierarchyNodes = mockStatic(HierarchyNodeDAO.class);
                MockedStatic<AccessControlDAO> accessControls = mockStatic(AccessControlDAO.class)) {

            stubWarningPeriod(configuration, "7");
            stubDaoSingletons(hierarchyNodes, accessControls, hierarchyNodeDAO, accessControlDAO);
            HierarchyNode orphanNode = nodeWithId("orphan-node");
            when(hierarchyNodeDAO.getPersonalNodeForUser(user)).thenReturn(null);
            when(hierarchyNodeDAO.getByName("password-orphan")).thenReturn(orphanNode);
            // Broken hierarchy: the parent lookup finds nothing.
            when(hierarchyNodeDAO.getParentIdById("orphan-node")).thenReturn(null);

            ExpiringAccessiblePasswordsAction action = new ExpiringAccessiblePasswordsAction(user);
            action.process(null, password);

            // A null ultimate parent means the password is skipped entirely:
            // no decryption, no classification.
            verify(hierarchyNodeDAO, times(1)).getParentIdById(anyString());
            verify(password, never()).decrypt(any());
            verify(password, never()).getExpiry();
            assertTrue(action.getExpired().isEmpty());
            assertTrue(action.getExpiring().isEmpty());
        }
    }

    // ------------------------------------------------------------------
    // process(): strict expiry boundaries
    // ------------------------------------------------------------------

    @Test
    public void testProcessClassifiesWithStrictExpiryBoundariesAndDecryptsOnce()
            throws Exception {
        User user = mock(User.class);
        HierarchyNodeDAO hierarchyNodeDAO = mock(HierarchyNodeDAO.class);
        AccessControlDAO accessControlDAO = mock(AccessControlDAO.class);
        AccessControl accessControl = mock(AccessControl.class);

        try (MockedStatic<ConfigurationDAO> configuration = mockStatic(ConfigurationDAO.class);
                MockedStatic<HierarchyNodeDAO> hierarchyNodes = mockStatic(HierarchyNodeDAO.class);
                MockedStatic<AccessControlDAO> accessControls = mockStatic(AccessControlDAO.class)) {

            stubWarningPeriod(configuration, "7");
            stubDaoSingletons(hierarchyNodes, accessControls, hierarchyNodeDAO, accessControlDAO);
            when(hierarchyNodeDAO.getPersonalNodeForUser(user)).thenReturn(null);

            ExpiringAccessiblePasswordsAction action = new ExpiringAccessiblePasswordsAction(user);
            long now = readMillisField(action, "now");
            long expiryWarning = readMillisField(action, "expiryWarning");
            long warningWindow = expiryWarning - now;
            assertTrue(warningWindow >= SEVEN_DAYS_MILLIS
                            && warningWindow <= SEVEN_DAYS_MILLIS + CLOCK_TOLERANCE_MILLIS,
                    "the configured 7-day warning window was not honoured: " + warningWindow + "ms");

            // Expiry strictly before the action's clock is expired...
            Password expiredBeforeNow = boundaryPassword("pw-before-now", now - 1);
            // ...expiry exactly at the clock is not expired, but is within
            // the warning window, so it is expiring...
            Password expiringAtNow = boundaryPassword("pw-at-now", now);
            // ...the last millisecond before the warning threshold is
            // expiring...
            Password expiringBeforeWarning = boundaryPassword("pw-before-warning",
                    expiryWarning - 1);
            // ...while expiry exactly at (or after) the warning threshold is
            // excluded from both sets.
            Password expiringAtWarning = boundaryPassword("pw-at-warning", expiryWarning);
            Password expiringAfterWarning = boundaryPassword("pw-after-warning",
                    expiryWarning + 1);

            for (Password password : new Password[] { expiredBeforeNow, expiringAtNow,
                    expiringBeforeWarning, expiringAtWarning, expiringAfterWarning }) {
                String id = password.getId();
                HierarchyNode node = nodeWithId("node-" + id);
                when(accessControlDAO.getReadAccessControl(user, id)).thenReturn(accessControl);
                when(hierarchyNodeDAO.getByName(id)).thenReturn(node);
                when(hierarchyNodeDAO.getParentIdById("node-" + id))
                        .thenReturn(HierarchyNode.ROOT_NODE_ID);

                action.process(null, password);
            }

            assertEquals(1, action.getExpired().size());
            assertTrue(action.getExpired().contains(expiredBeforeNow));

            assertEquals(2, action.getExpiring().size());
            assertTrue(action.getExpiring().contains(expiringAtNow));
            assertTrue(action.getExpiring().contains(expiringBeforeWarning));

            for (Password password : new Password[] { expiringAtWarning, expiringAfterWarning }) {
                assertFalse(action.getExpired().contains(password),
                        "expiry at/after the warning threshold must not be reported as expired");
                assertFalse(action.getExpiring().contains(password),
                        "expiry at/after the warning threshold must not be reported as expiring");
            }

            // Every processed password is decrypted exactly once, including
            // those that end up in neither set.
            verify(expiredBeforeNow, times(1)).decrypt(accessControl);
            verify(expiringAtNow, times(1)).decrypt(accessControl);
            verify(expiringBeforeWarning, times(1)).decrypt(accessControl);
            verify(expiringAtWarning, times(1)).decrypt(accessControl);
            verify(expiringAfterWarning, times(1)).decrypt(accessControl);
        }
    }

    // ------------------------------------------------------------------
    // Helpers
    // ------------------------------------------------------------------

    /**
     * Constructs the action with the given {@code EPASSWARN} configuration
     * value and no personal node, keeping the DAO static mocks open only for
     * the duration of construction.
     */
    private ExpiringAccessiblePasswordsAction newActionWithWarningConfiguration(
            final String warningPeriod) throws Exception {
        User user = mock(User.class);
        HierarchyNodeDAO hierarchyNodeDAO = mock(HierarchyNodeDAO.class);
        ConfigurationDAO configurationDAO = mock(ConfigurationDAO.class);

        try (MockedStatic<ConfigurationDAO> configuration = mockStatic(ConfigurationDAO.class);
                MockedStatic<HierarchyNodeDAO> hierarchyNodes = mockStatic(HierarchyNodeDAO.class)) {

            stubWarningPeriod(configuration, warningPeriod);
            configuration.when(ConfigurationDAO::getInstance).thenReturn(configurationDAO);
            hierarchyNodes.when(HierarchyNodeDAO::getInstance).thenReturn(hierarchyNodeDAO);
            when(hierarchyNodeDAO.getPersonalNodeForUser(user)).thenReturn(null);

            return new ExpiringAccessiblePasswordsAction(user);
        }
    }

    private static void stubWarningPeriod(final MockedStatic<ConfigurationDAO> configuration,
            final String warningPeriod) {
        configuration
                .when(() -> ConfigurationDAO.getValue(ConfigurationOption.DAYS_BEFORE_EXPIRY_TO_WARN))
                .thenReturn(warningPeriod);
    }

    private static void stubDaoSingletons(final MockedStatic<HierarchyNodeDAO> hierarchyNodes,
            final MockedStatic<AccessControlDAO> accessControls,
            final HierarchyNodeDAO hierarchyNodeDAO,
            final AccessControlDAO accessControlDAO) {
        hierarchyNodes.when(HierarchyNodeDAO::getInstance).thenReturn(hierarchyNodeDAO);
        accessControls.when(AccessControlDAO::getInstance).thenReturn(accessControlDAO);
    }

    private static Password expiringPassword(final String id) {
        Password password = mock(Password.class);
        when(password.getId()).thenReturn(id);
        when(password.expires()).thenReturn(true);
        return password;
    }

    private static Password boundaryPassword(final String id, final long expiry) {
        Password password = expiringPassword(id);
        when(password.getExpiry()).thenReturn(expiry);
        return password;
    }

    private static HierarchyNode nodeWithId(final String nodeId) {
        HierarchyNode node = mock(HierarchyNode.class);
        when(node.getNodeId()).thenReturn(nodeId);
        return node;
    }

    /**
     * Asserts that the action's expiry-warning threshold sits the given
     * number of days after its captured "now" (allowing for the millisecond
     * drift between the two {@link java.util.Calendar} captures).
     */
    private static void assertWarningWindowIsDays(final ExpiringAccessiblePasswordsAction action,
            final int days) throws NoSuchFieldException, IllegalAccessException {
        long now = readMillisField(action, "now");
        long expiryWarning = readMillisField(action, "expiryWarning");
        long window = expiryWarning - now;
        long expected = days * DAY_MILLIS;
        assertTrue(window >= expected,
                "warning window " + window + "ms is shorter than " + days + " day(s)");
        assertTrue(window <= expected + CLOCK_TOLERANCE_MILLIS,
                "warning window " + window + "ms exceeds " + days + " day(s) beyond clock drift");
    }

    /**
     * Reads one of the action's private final millisecond timestamps
     * ({@code now} or {@code expiryWarning}).
     */
    private static long readMillisField(final ExpiringAccessiblePasswordsAction action,
            final String fieldName) throws NoSuchFieldException, IllegalAccessException {
        Field field = ExpiringAccessiblePasswordsAction.class.getDeclaredField(fieldName);
        field.setAccessible(true);
        return field.getLong(action);
    }
}