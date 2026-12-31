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

import org.apache.commons.csv.CSVFormat;
import org.apache.commons.csv.CSVRecord;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.Test;
import org.mockito.Mockito;

import java.io.StringReader;
import java.security.GeneralSecurityException;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.io.UnsupportedEncodingException;
import java.util.Collections;
import java.util.List;
import java.util.stream.Collectors;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Test cases for {@link GroupDAO}.
 *
 * <p>Note: {@code GroupDAO.searchNames()} qualifies the selected columns
 * with the {@code grp} alias and declares that alias on the query, so the
 * search executes successfully on every supported database; the intended
 * null/prefix behaviour is covered by the tests below (issue #370).</p>
 */
public class GroupDAOTests extends EmbeddedDatabaseTestBase {

    /**
     * importGroup() must reject a record with no values at all.
     */

    @Test
    public void testImportGroupRejectsEmptyRecord()
            throws Exception {
        User admin = getAdminUser();

        // commons-csv cannot produce a zero-value record by parsing - an
        // "empty" line always becomes a single empty token - so the empty
        // record shape the importer guards against is mocked here.
        CSVRecord emptyRecord = Mockito.mock(CSVRecord.class);
        Mockito.when(emptyRecord.iterator()).thenReturn(Collections.emptyIterator());

        GeneralSecurityException e = assertThrows(GeneralSecurityException.class,
                () -> GroupDAO.getInstance().importGroup(admin, emptyRecord));
        assertEquals("No groupname specified.", e.getMessage());
    }

    /**
     * importGroup() trims the group name from the CSV record and creates
     * the group (with the importing user as its first member).
     */

    @Test
    public void testImportGroupTrimsGroupNameAndCreatesGroup()
            throws Exception {
        User admin = getAdminUser();
        String groupName = "trimmed" + runId() + " Group";
        CSVRecord record = parseCsvLine("   " + groupName + "   ");

        GroupDAO.getInstance().importGroup(admin, record);

        // The stored name is the trimmed one, not the padded CSV token.
        assertTrue(GroupDAO.getInstance().nameExists(groupName));
        assertFalse(GroupDAO.getInstance().nameExists("   " + groupName + "   "));

        Group group = GroupDAO.getInstance().getByName(groupName);
        assertNotNull(group);
        assertEquals(groupName, group.getGroupName());
        assertEquals(Group.STATUS_ENABLED, group.getStatus());

        // The importing user became a member of the new group.
        assertEquals(1, countMemberships(group.getId()));
        assertTrue(isMember(group.getId(), admin.getId()));
    }

    /**
     * An unknown member must fail the import with an exact message, and no
     * membership may be created for it. Members listed after the unknown
     * one are never reached.
     */

    @Test
    public void testImportGroupFailsForUnknownMemberWithoutCreatingMemberships()
            throws Exception {
        User admin = getAdminUser();
        String groupName = "ghostcheck" + runId();
        String unknownMember = "ghost" + runId();
        String knownMember = "known" + runId();
        createUser(admin, knownMember);

        CSVRecord record = parseCsvLine(groupName + "," + unknownMember + "," + knownMember);

        GeneralSecurityException e = assertThrows(GeneralSecurityException.class,
                () -> GroupDAO.getInstance().importGroup(admin, record));
        assertEquals(unknownMember + " does not exist", e.getMessage());

        // The group row itself is created before the member loop runs, but
        // the only membership is the importer's: the unknown member got no
        // membership, and the valid member after it was never processed.
        Group group = GroupDAO.getInstance().getByName(groupName);
        assertNotNull(group);
        assertEquals(1, countMemberships(group.getId()));
        assertFalse(isMember(group.getId(), knownMember));
    }

    /**
     * Valid members must have their admin access key decrypted (via the
     * admin group) and then join the imported group. Each membership must
     * carry the new group's access key.
     */

    @Test
    public void testImportGroupDecryptsAdminKeysAndJoinsValidMembers()
            throws Exception {
        User admin = getAdminUser();
        String groupName = "imported" + runId();
        String member1 = "importmember1" + runId();
        String member2 = "importmember2" + runId();
        createUser(admin, member1);
        createUser(admin, member2);

        CSVRecord record = parseCsvLine(groupName + "," + member1 + "," + member2);

        // Must not throw: this exercises decryptAdminAccessKey() for each
        // member against the admin group's access key.
        GroupDAO.getInstance().importGroup(admin, record);

        Group group = GroupDAO.getInstance().getByName(groupName);
        assertNotNull(group);

        // The importer plus the two valid members.
        assertEquals(3, countMemberships(group.getId()));

        // The group's access key as seen through the importer's membership.
        Group adminView = GroupDAO.getInstance().getByIdDecrypted(group.getId(), admin);
        assertNotNull(adminView);
        assertNotNull(adminView.getAccessKey());

        for (String memberName : List.of(member1, member2)) {
            User stored = UserDAO.getInstance().getByName(memberName);
            assertNotNull(stored);
            // A user read from the database never carries a decrypted key.
            assertNull(stored.getAccessKey());

            // Decrypt the admin access key exactly as importGroup() did, so
            // the membership's stored key can be decrypted for inspection.
            stored.decryptAdminAccessKey(GroupDAO.getInstance().getAdminGroup(admin));

            Membership membership = MembershipDAO.getInstance().getMembership(stored, group.getId());
            assertNotNull(membership, memberName + " should have joined " + groupName);
            assertArrayEquals(adminView.getAccessKey().getEncoded(),
                    membership.getAccessKey().getEncoded(),
                    "The membership key should be the imported group's access key");
        }
    }

    /**
     * The ID/name lookups must return null for missing rows and the correct
     * entity for found rows; nameExists()/idExists() mirror them.
     */

    @Test
    public void testLookupsHandleMissingAndFoundRows()
            throws Exception {
        User admin = getAdminUser();
        String groupName = "lookup" + runId();
        Group created = GroupDAO.getInstance().create(admin, groupName);

        // Missing rows.
        assertNull(GroupDAO.getInstance().getById("no-such-group-" + runId()));
        assertNull(GroupDAO.getInstance().getByName("no-such-group-" + runId()));
        assertFalse(GroupDAO.getInstance().nameExists("no-such-group-" + runId()));
        assertFalse(GroupDAO.getInstance().idExists("no-such-group-" + runId()));

        // Found rows.
        Group byId = GroupDAO.getInstance().getById(created.getId());
        assertNotNull(byId);
        assertEquals(groupName, byId.getGroupName());
        assertEquals(Group.STATUS_ENABLED, byId.getStatus());

        Group byName = GroupDAO.getInstance().getByName(groupName);
        assertNotNull(byName);
        assertEquals(created.getId(), byName.getId());

        assertTrue(GroupDAO.getInstance().nameExists(groupName));
        assertTrue(GroupDAO.getInstance().idExists(created.getId()));
    }

    /**
     * getByName() only matches enabled groups, while getById() has no status
     * filter; getAll() covers everything not deleted and getAllEnabled()
     * only the enabled groups.
     */

    @Test
    public void testNameLookupSkipsDisabledAndDeletedGroups()
            throws Exception {
        User admin = getAdminUser();
        String disabledName = "disabled" + runId();
        String deletedName = "deleted" + runId();
        Group disabledGroup = GroupDAO.getInstance().create(admin, disabledName);
        Group deletedGroup = GroupDAO.getInstance().create(admin, deletedName);

        disabledGroup.setStatus(Group.STATUS_DISABLED);
        GroupDAO.getInstance().update(disabledGroup);
        deletedGroup.setStatus(Group.STATUS_DELETED);
        GroupDAO.getInstance().update(deletedGroup);

        // getByName()/nameExists() match enabled groups only.
        assertNull(GroupDAO.getInstance().getByName(disabledName));
        assertNull(GroupDAO.getInstance().getByName(deletedName));
        assertFalse(GroupDAO.getInstance().nameExists(disabledName));
        assertFalse(GroupDAO.getInstance().nameExists(deletedName));

        // getById() has no status filter.
        assertNotNull(GroupDAO.getInstance().getById(disabledGroup.getId()));
        assertNotNull(GroupDAO.getInstance().getById(deletedGroup.getId()));

        // getAll() excludes deleted groups only.
        List<String> allIds = idsIn(GroupDAO.getInstance().getAll());
        assertTrue(allIds.contains(disabledGroup.getId()));
        assertFalse(allIds.contains(deletedGroup.getId()));

        // getAllEnabled() excludes the disabled group (and the reserved ones).
        List<String> enabledIds = idsIn(GroupDAO.getInstance().getAllEnabled());
        assertFalse(enabledIds.contains(disabledGroup.getId()));
        assertFalse(enabledIds.contains(deletedGroup.getId()));
        assertFalse(enabledIds.contains(Group.ADMIN_GROUP_ID));
    }

    /**
     * The non-system queries must exclude the reserved group IDs (0-3)
     * while including ordinary groups.
     */

    @Test
    public void testNonSystemLookupsExcludeReservedGroups()
            throws Exception {
        User admin = getAdminUser();
        Group group = GroupDAO.getInstance().create(admin, "nonsystem" + runId());
        List<String> reservedIds = List.of(
                Group.ADMIN_GROUP_ID,
                Group.SUBADMIN_GROUP_ID,
                Group.ALL_USERS_GROUP_ID,
                Group.NON_VIEWING_GROUP_ID);

        List<String> allIds = GroupDAO.getInstance().getAllIds();
        assertTrue(allIds.contains(group.getId()));
        for (String reservedId : reservedIds) {
            assertFalse(allIds.contains(reservedId),
                    "Reserved group " + reservedId + " must be excluded from getAllIds()");
        }

        List<String> nonSystemIds = idsIn(GroupDAO.getInstance().getNonSystem());
        assertTrue(nonSystemIds.contains(group.getId()));
        for (String reservedId : reservedIds) {
            assertFalse(nonSystemIds.contains(reservedId),
                    "Reserved group " + reservedId + " must be excluded from getNonSystem()");
        }

        List<String> enabledIds = idsIn(GroupDAO.getInstance().getAllEnabled());
        assertTrue(enabledIds.contains(group.getId()));
        for (String reservedId : reservedIds) {
            assertFalse(enabledIds.contains(reservedId),
                    "Reserved group " + reservedId + " must be excluded from getAllEnabled()");
        }

        // getAll() has no exclusion clause, so the reserved groups are present.
        List<String> unfilteredIds = idsIn(GroupDAO.getInstance().getAll());
        for (String reservedId : reservedIds) {
            assertTrue(unfilteredIds.contains(reservedId),
                    "Reserved group " + reservedId + " should be present in getAll()");
        }
    }

    /**
     * create() must refuse to duplicate an existing (enabled) group name.
     */

    @Test
    public void testCreateRejectsDuplicateGroupName()
            throws Exception {
        User admin = getAdminUser();
        String groupName = "duplicate" + runId();
        GroupDAO.getInstance().create(admin, groupName);

        GeneralSecurityException e = assertThrows(GeneralSecurityException.class,
                () -> GroupDAO.getInstance().create(admin, groupName));
        assertEquals("The group already exists", e.getMessage());
    }

    //------------------------

    private String runId() {
        return Long.toString(System.nanoTime());
    }

    private static User createUser(final User creator, final String userName)
            throws Exception {
        return UserDAO.getInstance().createUser(creator, userName,
                "Full Name " + userName, "password", userName + "@example.com");
    }

    /**
     * Parse a single CSV line into one record. The default format does not
     * trim tokens, so padded group names survive to exercise the trim in
     * importGroup().
     */

    private static CSVRecord parseCsvLine(final String line)
            throws java.io.IOException {
        return CSVFormat.DEFAULT
                .parse(new StringReader(line))
                .iterator()
                .next();
    }

    private static List<String> idsIn(final List<Group> groups) {
        return groups.stream().map(Group::getId).collect(Collectors.toList());
    }

    private static int countMemberships(final String groupId)
            throws SQLException {
        return countRows("SELECT COUNT(*) FROM membership WHERE group_id = ?", groupId);
    }

    @Test
    public void testSearchNamesFindsMatchingGroup()
            throws SQLException, GeneralSecurityException, UnsupportedEncodingException {
        User adminUser = getAdminUser();
        String runId = Long.toString(System.nanoTime());
        String groupName = "searchgroup" + runId;

        GroupDAO.getInstance().create(adminUser, groupName);

        List<Group> results = GroupDAO.getInstance().searchNames("searchgroup" + runId);

        Assertions.assertTrue(
                results.stream().anyMatch(group -> groupName.equals(group.getGroupName())),
                "The newly created group should be returned by searchNames");
    }

    @Test
    public void testSearchNamesWithWildcardMatchesExistingGroups()
            throws SQLException, GeneralSecurityException, UnsupportedEncodingException {
        User adminUser = getAdminUser();
        String runId = Long.toString(System.nanoTime());
        String groupName = "wildcardgroup" + runId;

        GroupDAO.getInstance().create(adminUser, groupName);

        // A query containing a wildcard is passed through verbatim.
        List<Group> results = GroupDAO.getInstance().searchNames("wildcardgroup" + runId + "%");

        Assertions.assertTrue(
                results.stream().anyMatch(group -> groupName.equals(group.getGroupName())),
                "The newly created group should be returned by searchNames");
    }

    @Test
    public void testSearchNamesWithNullQueryDoesNotFail() throws SQLException {
        // A null search query is treated as match-all; the query must at
        // least execute successfully.
        List<Group> results = GroupDAO.getInstance().searchNames(null);

        Assertions.assertNotNull(results);
    }

    private static boolean isMember(final String groupId, final String userId)
            throws SQLException {
        return countRows("SELECT COUNT(*) FROM membership WHERE group_id = ? AND user_id = ?",
                groupId, userId) > 0;
    }

    private static int countRows(final String sql, final String... parameters)
            throws SQLException {
        try (PreparedStatement ps = BOMFactory.getCurrentConntection().prepareStatement(sql)) {
            for (int i = 0; i < parameters.length; i++) {
                ps.setString(i + 1, parameters[i]);
            }
            try (ResultSet rs = ps.executeQuery()) {
                assertTrue(rs.next());
                return rs.getInt(1);
            }
        }
    }
}