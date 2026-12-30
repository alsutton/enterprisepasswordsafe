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

import com.enterprisepasswordsafe.engine.accesscontrol.GroupAccessControl;
import com.enterprisepasswordsafe.engine.accesscontrol.PasswordPermission;
import com.enterprisepasswordsafe.engine.tests.utils.PasswordTestUtils;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.io.UnsupportedEncodingException;
import java.security.GeneralSecurityException;
import java.security.Key;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Test cases for the GroupAccessControlDAO.
 */
public class GroupAccessControlDAOTests extends EmbeddedDatabaseTestBase {

    private static final String COUNT_GAC_SQL =
            "SELECT COUNT(*) FROM group_access_control WHERE group_id = ? AND item_id = ?";

    private static final String DELETE_GAC_SQL =
            "DELETE FROM group_access_control WHERE group_id = ? AND item_id = ?";

    @Test
    public void testUpdateReplacesExistingRowInPlace()
            throws GeneralSecurityException, IOException, SQLException {
        String runId = Long.toString(System.nanoTime());
        User adminUser = getAdminUser();

        String passwordId = PasswordTestUtils.createPassword(runId, adminUser);
        String otherPasswordId = PasswordTestUtils.createPassword(runId + "x", adminUser);
        Password password = PasswordDAO.getInstance().getById(adminUser, passwordId);
        Password otherPassword = PasswordDAO.getInstance().getById(adminUser, otherPasswordId);

        GroupAccessControlDAO gacDAO = GroupAccessControlDAO.getInstance();
        Group testGroup = createTestGroup(adminUser, runId);

        // Create a read-only access control for the test group.
        gacDAO.create(testGroup, password, PasswordPermission.READ);
        Assertions.assertEquals(1, countGacRows(testGroup.getId(), passwordId));

        // Replace the keys held by the access control with those of a
        // different password via update().
        GroupAccessControl updatedGac = new GroupAccessControl(
                testGroup.getId(), passwordId,
                otherPassword.getModifyKey(), otherPassword.getReadKey());
        gacDAO.update(testGroup, updatedGac);

        // The update must have modified the existing row rather than
        // adding a second one.
        Assertions.assertEquals(1, countGacRows(testGroup.getId(), passwordId));

        GroupAccessControl retrieved = gacDAO.get(testGroup, passwordId);
        Assertions.assertNotNull(retrieved);
        Assertions.assertTrue(keysEqual(otherPassword.getReadKey(), retrieved.getReadKey()),
                "Read key should have been replaced by the update");
        Assertions.assertTrue(keysEqual(otherPassword.getModifyKey(), retrieved.getModifyKey()),
                "Modify key should have been replaced by the update");
    }

    @Test
    public void testUpdateInsertsRowWhenNoneExists()
            throws GeneralSecurityException, IOException, SQLException {
        String runId = Long.toString(System.nanoTime());
        User adminUser = getAdminUser();

        String passwordId = PasswordTestUtils.createPassword(runId, adminUser);
        Password password = PasswordDAO.getInstance().getById(adminUser, passwordId);

        GroupAccessControlDAO gacDAO = GroupAccessControlDAO.getInstance();
        Group testGroup = createTestGroup(adminUser, runId);

        // No access control row exists yet for this group/item pair.
        Assertions.assertEquals(0, countGacRows(testGroup.getId(), passwordId));

        GroupAccessControl gac = new GroupAccessControl(
                testGroup.getId(), passwordId,
                password.getModifyKey(), password.getReadKey());
        gacDAO.update(testGroup, gac);

        Assertions.assertEquals(1, countGacRows(testGroup.getId(), passwordId));

        GroupAccessControl retrieved = gacDAO.get(testGroup, passwordId);
        Assertions.assertNotNull(retrieved);
        Assertions.assertTrue(keysEqual(password.getReadKey(), retrieved.getReadKey()));
    }

    @Test
    public void testDeleteRemovesOnlyTheMatchingGroupAndItemRow()
            throws GeneralSecurityException, IOException, SQLException {
        String runId = Long.toString(System.nanoTime());
        User adminUser = getAdminUser();

        String itemId = PasswordTestUtils.createPassword(runId, adminUser);
        Password password = PasswordDAO.getInstance().getById(adminUser, itemId);
        String otherItemId = PasswordTestUtils.createPassword(runId + "o", adminUser);
        Password otherPassword = PasswordDAO.getInstance().getById(adminUser, otherItemId);

        Group firstGroup = createTestGroup(adminUser, runId + "a");
        Group secondGroup = createTestGroup(adminUser, runId + "b");
        GroupAccessControlDAO gacDAO = GroupAccessControlDAO.getInstance();
        gacDAO.create(firstGroup, password, PasswordPermission.MODIFY);
        gacDAO.create(secondGroup, password, PasswordPermission.READ);
        gacDAO.create(firstGroup, otherPassword, PasswordPermission.MODIFY);

        // delete() must bind both the group and the item: only the exact
        // pair carried by the control is removed.
        GroupAccessControl gacToDelete = new GroupAccessControl(
                firstGroup.getId(), itemId, password.getModifyKey(), password.getReadKey());
        gacDAO.delete(gacToDelete);

        Assertions.assertEquals(0, countGacRows(firstGroup.getId(), itemId));
        Assertions.assertEquals(1, countGacRows(secondGroup.getId(), itemId),
                "Another group's control for the same item must survive");
        Assertions.assertEquals(1, countGacRows(firstGroup.getId(), otherItemId),
                "The same group's control for another item must survive");
        Assertions.assertEquals(1, countGacRows(Group.ADMIN_GROUP_ID, itemId),
                "The admin group's control must survive");
    }

    @Test
    public void testDeleteAllForItemRemovesEveryNonAdminGroupControl()
            throws GeneralSecurityException, IOException, SQLException {
        String runId = Long.toString(System.nanoTime());
        User adminUser = getAdminUser();

        String itemId = PasswordTestUtils.createPassword(runId, adminUser);
        Password password = PasswordDAO.getInstance().getById(adminUser, itemId);
        String otherItemId = PasswordTestUtils.createPassword(runId + "o", adminUser);
        Password otherPassword = PasswordDAO.getInstance().getById(adminUser, otherItemId);

        Group firstGroup = createTestGroup(adminUser, runId + "a");
        Group secondGroup = createTestGroup(adminUser, runId + "b");
        GroupAccessControlDAO gacDAO = GroupAccessControlDAO.getInstance();
        gacDAO.create(firstGroup, password, PasswordPermission.MODIFY);
        gacDAO.create(secondGroup, password, PasswordPermission.READ);
        gacDAO.create(firstGroup, otherPassword, PasswordPermission.MODIFY);

        // deleteAllForItem() must bind the controlled-object ID: every
        // control for the item goes, except the admin group's, which the
        // delete statement deliberately preserves.
        gacDAO.deleteAllForItem(password);

        Assertions.assertEquals(0, countGacRows(firstGroup.getId(), itemId));
        Assertions.assertEquals(0, countGacRows(secondGroup.getId(), itemId));
        Assertions.assertEquals(1, countGacRows(Group.ADMIN_GROUP_ID, itemId),
                "The admin group's control must be preserved");
        Assertions.assertEquals(1, countGacRows(firstGroup.getId(), otherItemId),
                "Controls for other items must survive");
    }

    @Test
    public void testGetAndGetGacEvenIfDisabledResolveFullAndReadOnlyControls()
            throws GeneralSecurityException, IOException, SQLException {
        String runId = Long.toString(System.nanoTime());
        User adminUser = getAdminUser();
        GroupAccessControlDAO gacDAO = GroupAccessControlDAO.getInstance();

        // An item whose only group route is a full-access control (both
        // keys stored).
        String fullAccessItemId = PasswordTestUtils.createPassword(runId + "f", adminUser);
        Password fullAccessPassword = PasswordDAO.getInstance().getById(adminUser, fullAccessItemId);
        Group fullAccessGroup = createTestGroup(adminUser, runId + "a");
        gacDAO.create(fullAccessGroup, fullAccessPassword, PasswordPermission.MODIFY);
        // Remove the admin group's own control so the test group is the
        // only route through which the admin can reach the item.
        deleteAdminGroupGacForItem(fullAccessItemId);

        // An item whose only group route is a read-only control — the
        // modify key is null, i.e. modification is disabled for the rule.
        String readOnlyItemId = PasswordTestUtils.createPassword(runId + "r", adminUser);
        Password readOnlyPassword = PasswordDAO.getInstance().getById(adminUser, readOnlyItemId);
        Group readOnlyGroup = createTestGroup(adminUser, runId + "b");
        gacDAO.create(readOnlyGroup, readOnlyPassword, PasswordPermission.READ);
        deleteAdminGroupGacForItem(readOnlyItemId);

        GroupAccessControl fullViaGet = gacDAO.get(adminUser, fullAccessItemId);
        Assertions.assertNotNull(fullViaGet);
        Assertions.assertEquals(fullAccessGroup.getId(), fullViaGet.getAccessorId());
        Assertions.assertNotNull(fullViaGet.getModifyKey());
        Assertions.assertNotNull(fullViaGet.getReadKey());

        GroupAccessControl fullViaEvenIfDisabled =
                gacDAO.getGacEvenIfDisabled(adminUser, fullAccessItemId);
        Assertions.assertNotNull(fullViaEvenIfDisabled);
        Assertions.assertEquals(fullAccessGroup.getId(), fullViaEvenIfDisabled.getAccessorId());
        Assertions.assertNotNull(fullViaEvenIfDisabled.getModifyKey());
        Assertions.assertNotNull(fullViaEvenIfDisabled.getReadKey());

        // Read-only controls resolve through the fallback query of both
        // paths, carrying no modify key.
        GroupAccessControl readViaGet = gacDAO.get(adminUser, readOnlyItemId);
        Assertions.assertNotNull(readViaGet);
        Assertions.assertEquals(readOnlyGroup.getId(), readViaGet.getAccessorId());
        Assertions.assertNull(readViaGet.getModifyKey(),
                "A read-only control carries no modify key");
        Assertions.assertNotNull(readViaGet.getReadKey());

        GroupAccessControl readViaEvenIfDisabled =
                gacDAO.getGacEvenIfDisabled(adminUser, readOnlyItemId);
        Assertions.assertNotNull(readViaEvenIfDisabled);
        Assertions.assertEquals(readOnlyGroup.getId(), readViaEvenIfDisabled.getAccessorId());
        Assertions.assertNull(readViaEvenIfDisabled.getModifyKey());
        Assertions.assertNotNull(readViaEvenIfDisabled.getReadKey());
    }

    @Test
    public void testGetPrefersTheLowestGroupIdAmongFullAccessControls()
            throws GeneralSecurityException, IOException, SQLException {
        String runId = Long.toString(System.nanoTime());
        User adminUser = getAdminUser();
        GroupAccessControlDAO gacDAO = GroupAccessControlDAO.getInstance();

        String itemId = PasswordTestUtils.createPassword(runId, adminUser);
        Password password = PasswordDAO.getInstance().getById(adminUser, itemId);
        Group firstGroup = createTestGroup(adminUser, runId + "a");
        Group secondGroup = createTestGroup(adminUser, runId + "b");
        gacDAO.create(firstGroup, password, PasswordPermission.MODIFY);
        gacDAO.create(secondGroup, password, PasswordPermission.MODIFY);
        deleteAdminGroupGacForItem(itemId);

        String expectedGroupId = firstGroup.getId().compareTo(secondGroup.getId()) <= 0
                ? firstGroup.getId() : secondGroup.getId();

        // The single-item full-access query orders by group id and takes
        // the first row (maxRows 1), so the control held by the lowest
        // group id wins deterministically.
        GroupAccessControl resolved = gacDAO.get(adminUser, itemId);
        Assertions.assertNotNull(resolved);
        Assertions.assertEquals(expectedGroupId, resolved.getAccessorId());

        // The "even if disabled" variant carries no ordering, so any of
        // the candidate groups' controls may be returned.
        GroupAccessControl resolvedEvenIfDisabled =
                gacDAO.getGacEvenIfDisabled(adminUser, itemId);
        Assertions.assertNotNull(resolvedEvenIfDisabled);
        Assertions.assertTrue(
                firstGroup.getId().equals(resolvedEvenIfDisabled.getAccessorId())
                        || secondGroup.getId().equals(resolvedEvenIfDisabled.getAccessorId()),
                "One of the two full-access groups' controls must be returned");
    }

    @Test
    public void testDisabledGroupControlsAreStillResolvedByBothGetPaths()
            throws GeneralSecurityException, IOException, SQLException {
        String runId = Long.toString(System.nanoTime());
        User adminUser = getAdminUser();
        GroupAccessControlDAO gacDAO = GroupAccessControlDAO.getInstance();

        String itemId = PasswordTestUtils.createPassword(runId, adminUser);
        Password password = PasswordDAO.getInstance().getById(adminUser, itemId);
        Group testGroup = createTestGroup(adminUser, runId);
        gacDAO.create(testGroup, password, PasswordPermission.MODIFY);
        deleteAdminGroupGacForItem(itemId);

        // Disable the group in the database.
        Group storedGroup = UnfilteredGroupDAO.getInstance().getById(testGroup.getId());
        storedGroup.setStatus(Group.STATUS_DISABLED);
        UnfilteredGroupDAO.getInstance().update(storedGroup);

        // Neither get() nor getGacEvenIfDisabled() consults the group's
        // status column — the "EvenIfDisabled" naming is historical — so a
        // disabled group's controls resolve through both paths exactly as
        // an enabled group's would. This test pins that behaviour.
        GroupAccessControl viaGet = gacDAO.get(adminUser, itemId);
        Assertions.assertNotNull(viaGet);
        Assertions.assertEquals(testGroup.getId(), viaGet.getAccessorId());

        GroupAccessControl viaEvenIfDisabled = gacDAO.getGacEvenIfDisabled(adminUser, itemId);
        Assertions.assertNotNull(viaEvenIfDisabled);
        Assertions.assertEquals(testGroup.getId(), viaEvenIfDisabled.getAccessorId());
    }

    @Test
    public void testNullArgumentsAndMissingControlsReturnNull()
            throws GeneralSecurityException, IOException, SQLException {
        String runId = Long.toString(System.nanoTime());
        User adminUser = getAdminUser();
        GroupAccessControlDAO gacDAO = GroupAccessControlDAO.getInstance();

        String itemId = PasswordTestUtils.createPassword(runId, adminUser);
        Password password = PasswordDAO.getInstance().getById(adminUser, itemId);
        Group testGroup = createTestGroup(adminUser, runId);
        gacDAO.create(testGroup, password, PasswordPermission.MODIFY);

        // Null arguments are rejected by every group-taking overload.
        Assertions.assertNull(gacDAO.get(adminUser, (Group) null, itemId));
        Assertions.assertNull(gacDAO.get(adminUser, (Group) null, password));
        Assertions.assertNull(gacDAO.get(adminUser, testGroup, (AccessControledObject) null));
        Assertions.assertNull(gacDAO.get((Group) null, password));
        Assertions.assertNull(gacDAO.get((Group) null, itemId));
        Assertions.assertNull(gacDAO.get(adminUser, (String) null));
        Assertions.assertNull(gacDAO.getGacEvenIfDisabled(adminUser, (String) null));

        // Items with no group access control at all resolve to null
        // through both the single-item and the "even if disabled" paths.
        String missingItemId = "missing-" + runId;
        Assertions.assertNull(gacDAO.get(adminUser, missingItemId));
        Assertions.assertNull(gacDAO.getGacEvenIfDisabled(adminUser, missingItemId));
        Assertions.assertNull(gacDAO.get(testGroup, missingItemId));

        // A group whose access key has not been fetched yet has its key
        // refreshed from the membership before the lookup runs.
        Group groupWithoutKey = new Group(testGroup.getId(), testGroup.getGroupName());
        Assertions.assertNull(groupWithoutKey.getAccessKey());
        GroupAccessControl resolved = gacDAO.get(adminUser, groupWithoutKey, itemId);
        Assertions.assertNotNull(resolved);
        Assertions.assertEquals(testGroup.getId(), resolved.getAccessorId());
    }

    @Test
    public void testGetForItemsReturnsOnlyItemsTheUserHasGroupAccessTo()
            throws GeneralSecurityException, IOException, SQLException {
        String runId = Long.toString(System.nanoTime());
        User adminUser = getAdminUser();
        GroupAccessControlDAO gacDAO = GroupAccessControlDAO.getInstance();

        // Item reachable through a full-access control.
        String fullAccessItemId = PasswordTestUtils.createPassword(runId + "f", adminUser);
        Password fullAccessPassword = PasswordDAO.getInstance().getById(adminUser, fullAccessItemId);
        Group fullAccessGroup = createTestGroup(adminUser, runId + "a");
        gacDAO.create(fullAccessGroup, fullAccessPassword, PasswordPermission.MODIFY);
        deleteAdminGroupGacForItem(fullAccessItemId);

        // Item reachable only through a read-only control.
        String readOnlyItemId = PasswordTestUtils.createPassword(runId + "r", adminUser);
        Password readOnlyPassword = PasswordDAO.getInstance().getById(adminUser, readOnlyItemId);
        Group readOnlyGroup = createTestGroup(adminUser, runId + "b");
        gacDAO.create(readOnlyGroup, readOnlyPassword, PasswordPermission.READ);
        deleteAdminGroupGacForItem(readOnlyItemId);

        // Item with no group access control at all.
        String missingItemId = "missing-" + runId;

        // Item whose control belongs to a group the user is no longer a
        // member of: the membership join must rule it out.
        String removedMembershipItemId = PasswordTestUtils.createPassword(runId + "m", adminUser);
        Password removedMembershipPassword =
                PasswordDAO.getInstance().getById(adminUser, removedMembershipItemId);
        Group otherGroup = createTestGroup(adminUser, runId + "c");
        gacDAO.create(otherGroup, removedMembershipPassword, PasswordPermission.MODIFY);
        deleteAdminGroupGacForItem(removedMembershipItemId);
        MembershipDAO.getInstance().delete(adminUser, otherGroup);

        Map<String, GroupAccessControl> accessControls = gacDAO.getForItems(adminUser,
                List.of(fullAccessItemId, readOnlyItemId, missingItemId, removedMembershipItemId));

        // Only the items the user has a group route to are present.
        Assertions.assertEquals(Set.of(fullAccessItemId, readOnlyItemId),
                accessControls.keySet());

        GroupAccessControl fullAccessControl = accessControls.get(fullAccessItemId);
        Assertions.assertEquals(fullAccessGroup.getId(), fullAccessControl.getAccessorId());
        Assertions.assertNotNull(fullAccessControl.getModifyKey());
        Assertions.assertNotNull(fullAccessControl.getReadKey());

        GroupAccessControl readOnlyControl = accessControls.get(readOnlyItemId);
        Assertions.assertEquals(readOnlyGroup.getId(), readOnlyControl.getAccessorId());
        Assertions.assertNull(readOnlyControl.getModifyKey());
        Assertions.assertNotNull(readOnlyControl.getReadKey());

        // Null or empty input yields an empty map rather than failing.
        Assertions.assertTrue(gacDAO.getForItems(adminUser, null).isEmpty());
        Assertions.assertTrue(gacDAO.getForItems(null, List.of(fullAccessItemId)).isEmpty());
        Assertions.assertTrue(gacDAO.getForItems(adminUser, List.of()).isEmpty());
    }

    //------------------------

    private void deleteAdminGroupGacForItem(final String itemId)
            throws SQLException {
        deleteGacRow(Group.ADMIN_GROUP_ID, itemId);
    }

    private void deleteGacRow(final String groupId, final String itemId)
            throws SQLException {
        try(PreparedStatement ps = BOMFactory.getCurrentConntection().prepareStatement(DELETE_GAC_SQL)) {
            ps.setString(1, groupId);
            ps.setString(2, itemId);
            ps.executeUpdate();
        }
    }

    private Group createTestGroup(final User adminUser, final String runId)
            throws GeneralSecurityException, SQLException, UnsupportedEncodingException {
        Group newGroup = GroupDAO.getInstance().create(adminUser, "g" + runId);
        // Fetch the group with its access key decrypted so that keys can be
        // encrypted/decrypted through it.
        return GroupDAO.getInstance().getByIdDecrypted(newGroup.getId(), adminUser);
    }

    private int countGacRows(final String groupId, final String itemId)
            throws SQLException {
        try(PreparedStatement ps = BOMFactory.getCurrentConntection().prepareStatement(COUNT_GAC_SQL)) {
            ps.setString(1, groupId);
            ps.setString(2, itemId);
            try(ResultSet rs = ps.executeQuery()) {
                Assertions.assertTrue(rs.next());
                return rs.getInt(1);
            }
        }
    }

    private boolean keysEqual(final Key expected, final Key actual) {
        return expected != null && actual != null
                && Arrays.equals(expected.getEncoded(), actual.getEncoded());
    }
}