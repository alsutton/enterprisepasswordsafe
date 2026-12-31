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

import com.enterprisepasswordsafe.database.actions.PasswordAction;
import com.enterprisepasswordsafe.engine.accesscontrol.AccessControl;
import com.enterprisepasswordsafe.engine.accesscontrol.PasswordPermission;
import com.enterprisepasswordsafe.engine.accesscontrol.UserAccessControl;
import com.enterprisepasswordsafe.engine.tests.utils.PasswordTestUtils;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/**
 * Test cases for the {@link PasswordProcessor}, which hands every password
 * a user can reach to a {@link PasswordAction} — the mechanism behind the
 * all-passwords CSV export and the expiry check.
 *
 * <p>The processor runs two queries per invocation (one through the user
 * access control store, one through the group access control store via
 * group memberships) and picks a disabled-inclusive pair of statements for
 * administrators, an active-only pair for everyone else. The tests pin
 * down: the administrator/regular-user split, de-duplication of passwords
 * reachable through both stores (and through duplicate rows within one
 * query), skipping of rows whose access control cannot be resolved, and
 * that each password delivered to the action carries its decrypted
 * contents.
 */
public class PasswordProcessorTests extends EmbeddedDatabaseTestBase {

    @Test
    public void testAdministratorsProcessDisabledPasswordsWhileRegularUsersProcessOnlyActiveOnes()
            throws Exception {
        String runId = Long.toString(System.nanoTime());
        User adminUser = getAdminUser();
        Group adminGroup = GroupDAO.getInstance().getAdminGroup(adminUser);

        String activePasswordId = PasswordTestUtils.createPassword(runId + "-active", adminUser);
        String disabledPasswordId = PasswordTestUtils.createPassword(runId + "-disabled", adminUser);

        // Grant a non-administrator explicit access to both passwords while
        // they are still active — PasswordDAO.getById only returns active
        // passwords, so the access controls have to be set up before the
        // password is disabled.
        User regularUser = createNonAdminUser(runId, adminGroup);
        UserAccessControlDAO.getInstance().create(regularUser,
                PasswordDAO.getInstance().getById(adminUser, activePasswordId),
                PasswordPermission.MODIFY);
        UserAccessControlDAO.getInstance().create(regularUser,
                PasswordDAO.getInstance().getById(adminUser, disabledPasswordId),
                PasswordPermission.MODIFY);

        disablePassword(adminUser, disabledPasswordId);

        // Administrators use the disabled-inclusive statements, so both the
        // active and the disabled password are handed to the action.
        RecordingPasswordAction adminAction = new RecordingPasswordAction();
        new PasswordProcessor().processAllPasswords(adminUser, adminAction);
        Assertions.assertTrue(adminAction.getProcessedIds().contains(activePasswordId),
                "The administrator should have been given the active password");
        Assertions.assertTrue(adminAction.getProcessedIds().contains(disabledPasswordId),
                "The administrator's disabled-inclusive query should also pick up the disabled password");

        // The non-administrator is given the active-only statements, so the
        // disabled password is never acted on and only the active one is
        // delivered.
        RecordingPasswordAction userAction = new RecordingPasswordAction();
        new PasswordProcessor().processAllPasswords(regularUser, userAction);
        Assertions.assertEquals(List.of(activePasswordId), userAction.getProcessedIds(),
                "Only the active password should have been processed for a non-administrator");
    }

    @Test
    public void testPasswordReachableThroughUserAndGroupAccessIsProcessedOnce()
            throws Exception {
        String runId = Long.toString(System.nanoTime());
        User adminUser = getAdminUser();
        Group adminGroup = GroupDAO.getInstance().getAdminGroup(adminUser);

        String passwordId = PasswordTestUtils.createPassword(runId, adminUser);
        Password password = PasswordDAO.getInstance().getById(adminUser, passwordId);

        User regularUser = createNonAdminUser(runId, adminGroup);

        // Direct user access...
        UserAccessControlDAO.getInstance().create(regularUser, password, PasswordPermission.MODIFY);

        // ...and group access through a group the user belongs to. The group
        // query returns the same password id again; it must be recognised as
        // already processed rather than acted on a second time.
        Group testGroup = createGroupWithDecryptedKey(adminUser, runId);
        MembershipDAO.getInstance().create(regularUser, testGroup);
        GroupAccessControlDAO.getInstance().create(testGroup, password, PasswordPermission.MODIFY);

        RecordingPasswordAction action = new RecordingPasswordAction();
        new PasswordProcessor().processAllPasswords(regularUser, action);

        Assertions.assertEquals(1, action.countOf(passwordId),
                "The password should have been processed exactly once despite being reachable through both access control stores");
        Assertions.assertEquals("u" + runId, action.find(passwordId).getUsername(),
                "The processed password should carry its decrypted contents");
    }

    @Test
    public void testAlreadyProcessedIdsAndNullAccessControlsAreSkipped()
            throws Exception {
        String runId = Long.toString(System.nanoTime());
        User adminUser = getAdminUser();
        Group adminGroup = GroupDAO.getInstance().getAdminGroup(adminUser);

        // A password reachable through two groups the user belongs to: the
        // group query returns it twice within a single run, and the second
        // row must be skipped as already processed.
        String sharedPasswordId = PasswordTestUtils.createPassword(runId + "-shared", adminUser);
        Password sharedPassword = PasswordDAO.getInstance().getById(adminUser, sharedPasswordId);
        User regularUser = createNonAdminUser(runId, adminGroup);
        Group firstGroup = createGroupWithDecryptedKey(adminUser, runId + "-g1");
        Group secondGroup = createGroupWithDecryptedKey(adminUser, runId + "-g2");
        MembershipDAO.getInstance().create(regularUser, firstGroup);
        MembershipDAO.getInstance().create(regularUser, secondGroup);
        GroupAccessControlDAO.getInstance().create(firstGroup, sharedPassword, PasswordPermission.MODIFY);
        GroupAccessControlDAO.getInstance().create(secondGroup, sharedPassword, PasswordPermission.MODIFY);

        // A password whose only access control row carries no read key: the
        // processor's join statements do not filter on the keys, so the row
        // is returned, but access control resolution finds nothing and the
        // password must be skipped rather than handed to the action.
        String nullAccessPasswordId = PasswordTestUtils.createPassword(runId + "-nullac", adminUser);
        UserAccessControlDAO.getInstance().update(regularUser,
                new UserAccessControl(regularUser.getId(), nullAccessPasswordId, null, null));

        // A password with a valid access control: delivered to the action.
        String validPasswordId = PasswordTestUtils.createPassword(runId + "-valid", adminUser);
        UserAccessControlDAO.getInstance().create(regularUser,
                PasswordDAO.getInstance().getById(adminUser, validPasswordId),
                PasswordPermission.MODIFY);

        RecordingPasswordAction action = new RecordingPasswordAction();
        new PasswordProcessor().processAllPasswords(regularUser, action);

        Assertions.assertEquals(1, action.countOf(sharedPasswordId),
                "The password returned by two group rows should have been processed once");
        Assertions.assertEquals(0, action.countOf(nullAccessPasswordId),
                "The password whose access control cannot be resolved should have been skipped");
        Assertions.assertEquals(1, action.countOf(validPasswordId),
                "The valid password should have been processed");
        Assertions.assertEquals("u" + runId + "-valid", action.find(validPasswordId).getUsername(),
                "The processed password should carry its decrypted contents");
    }

    /**
     * Regression coverage for issue #372: passwords rebuilt from the
     * encrypted blob default to {@link Password#TYPE_SYSTEM} because the
     * blob does not carry the type, so the all-passwords CSV export's
     * {@code TYPE_PERSONAL} skip never fired and personal passwords leaked
     * into the admin export. The processor must restore the type from the
     * {@code ptype} column.
     */

    @Test
    public void testProcessAllPasswordsRebuildsTheStoredPasswordType()
            throws Exception {
        User adminUser = getAdminUser();
        String runId = Long.toString(System.nanoTime());

        String systemPasswordId = PasswordTestUtils.createPassword(runId, adminUser);

        Password personalPassword = new Password(
                "pu" + runId, "pp" + runId, "pl" + runId, "pn" + runId);
        personalPassword.setPasswordType(Password.TYPE_PERSONAL);
        PasswordDAO.getInstance().storeNewPassword(personalPassword, adminUser);

        Map<String, Integer> typesById = new HashMap<>();
        new PasswordProcessor().processAllPasswords(adminUser,
                (node, password) -> typesById.put(password.getId(), password.getPasswordType()));

        Assertions.assertEquals(Integer.valueOf(Password.TYPE_SYSTEM),
                typesById.get(systemPasswordId),
                "System passwords must be rebuilt as TYPE_SYSTEM");
        Assertions.assertEquals(Integer.valueOf(Password.TYPE_PERSONAL),
                typesById.get(personalPassword.getId()),
                "Personal passwords must be rebuilt as TYPE_PERSONAL so that "
                + "consumers such as the all-passwords CSV export can skip them");
    }

    //------------------------

    /**
     * Creates a user with no group memberships — not an administrator — and
     * persists it so its access key can encrypt access control keys.
     */

    private User createNonAdminUser(final String runId, final Group adminGroup)
            throws Exception {
        User user = new User("nonadmin" + runId, "password",
                "Non Admin " + runId, "nonadmin" + runId + "@example.com");
        UserDAO.getInstance().write(user, adminGroup, "password");
        return user;
    }

    /**
     * Creates a group and returns it with its access key decrypted, so keys
     * can be encrypted for (and later decrypted through) memberships of it.
     */

    private Group createGroupWithDecryptedKey(final User adminUser, final String runId)
            throws Exception {
        Group newGroup = GroupDAO.getInstance().create(adminUser, "g" + runId);
        return GroupDAO.getInstance().getByIdDecrypted(newGroup.getId(), adminUser);
    }

    /**
     * Disables a password through the unfiltered DAO, the same route the
     * DisablePassword servlet takes, so the passwords row ends up with
     * enabled = 'N'.
     */

    private void disablePassword(final User adminUser, final String passwordId)
            throws Exception {
        AccessControl ac = AccessControlDAO.getInstance().getAccessControl(adminUser, passwordId);
        Password password = UnfilteredPasswordDAO.getInstance().getById(passwordId, ac);
        password.setEnabled(false);
        UnfilteredPasswordDAO.getInstance().update(password, ac);
    }

    /**
     * A {@link PasswordAction} that records every password it is given.
     */

    private static final class RecordingPasswordAction implements PasswordAction {

        private final List<Password> processed = new ArrayList<>();

        @Override
        public void process(final HierarchyNode theLocation, final Password password) {
            processed.add(password);
        }

        List<Password> getProcessed() {
            return processed;
        }

        List<String> getProcessedIds() {
            List<String> ids = new ArrayList<>();
            for (Password password : processed) {
                ids.add(password.getId());
            }
            return ids;
        }

        long countOf(final String passwordId) {
            long count = 0;
            for (Password password : processed) {
                if (password.getId().equals(passwordId)) {
                    count++;
                }
            }
            return count;
        }

        Password find(final String passwordId) {
            for (Password password : processed) {
                if (password.getId().equals(passwordId)) {
                    return password;
                }
            }
            return null;
        }
    }
}