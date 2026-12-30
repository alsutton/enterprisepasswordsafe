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

import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.Test;

import java.net.UnknownHostException;
import java.security.GeneralSecurityException;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.List;
import java.util.Map;

/**
 * Test cases for {@link UserIPZoneRestrictionDAO}: creating, storing,
 * updating and deleting the per-user/per-zone allow/deny rules, looking
 * them up by zone and user, finding the rules applicable to an IP address
 * (with IPv4/IPv6 handling and address-conversion failures propagated),
 * and building the zone-to-rule map used by the UI.
 */
public class UserIPZoneRestrictionDAOTests extends EmbeddedDatabaseTestBase {

    private final UserIPZoneRestrictionDAO dao = UserIPZoneRestrictionDAO.getInstance();

    @Test
    public void testCreateStoresZoneUserAndRule()
            throws Exception {
        String runId = Long.toString(System.nanoTime());
        User user = createUser(runId + "-user");
        IPZone zone = createZone(runId + "-zone4", 4, "192.168.1.1", "192.168.1.255");

        dao.create(zone.getId(), user.getId(), UserIPZoneRestriction.ALLOW_INT);

        Assertions.assertEquals(1, countRows(zone.getId(), user.getId()));
        UserIPZoneRestriction stored = dao.getByZoneAndUser(user.getId(), zone.getId());
        Assertions.assertNotNull(stored);
        Assertions.assertEquals(zone.getId(), stored.getZoneId());
        Assertions.assertEquals(user.getId(), stored.getUserId());
        Assertions.assertEquals(UserIPZoneRestriction.ALLOW_INT, stored.getRule());
    }

    @Test
    public void testStorePersistsRestriction()
            throws Exception {
        String runId = Long.toString(System.nanoTime());
        User user = createUser(runId + "-user");
        IPZone zone = createZone(runId + "-zone4", 4, "10.0.0.1", "10.0.0.255");

        UserIPZoneRestriction ipzr =
                new UserIPZoneRestriction(zone.getId(), user.getId(), UserIPZoneRestriction.DENY_INT);
        dao.store(ipzr);

        Assertions.assertEquals(1, countRows(zone.getId(), user.getId()));
        Assertions.assertEquals(UserIPZoneRestriction.DENY_INT,
                intColumn("SELECT setting FROM user_ip_zones WHERE ip_zone_id = ? AND user_id = ?",
                        zone.getId(), user.getId()));
    }

    @Test
    public void testUpdateChangesRuleInPlaceAndLeavesOtherRowsAlone()
            throws Exception {
        String runId = Long.toString(System.nanoTime());
        User userA = createUser(runId + "-userA");
        User userB = createUser(runId + "-userB");
        IPZone zone = createZone(runId + "-zone4", 4, "172.16.0.1", "172.16.0.255");

        UserIPZoneRestriction forA =
                new UserIPZoneRestriction(zone.getId(), userA.getId(), UserIPZoneRestriction.ALLOW_INT);
        UserIPZoneRestriction forB =
                new UserIPZoneRestriction(zone.getId(), userB.getId(), UserIPZoneRestriction.ALLOW_INT);
        dao.store(forA);
        dao.store(forB);

        forA.setRule(UserIPZoneRestriction.DENY_INT);
        dao.update(forA);

        // The update must have changed only user A's row: it stays a
        // single row (no duplicate inserted) and user B keeps ALLOW.
        Assertions.assertEquals(2, countAllRowsForZone(zone.getId()));
        Assertions.assertEquals(UserIPZoneRestriction.DENY_INT,
                dao.getByZoneAndUser(userA.getId(), zone.getId()).getRule());
        Assertions.assertEquals(UserIPZoneRestriction.ALLOW_INT,
                dao.getByZoneAndUser(userB.getId(), zone.getId()).getRule());
    }

    @Test
    public void testDeleteRemovesOnlyMatchingRow()
            throws Exception {
        String runId = Long.toString(System.nanoTime());
        User userA = createUser(runId + "-userA");
        User userB = createUser(runId + "-userB");
        IPZone zone1 = createZone(runId + "-zone1", 4, "192.168.0.1", "192.168.0.255");
        IPZone zone2 = createZone(runId + "-zone2", 4, "192.168.2.1", "192.168.2.255");

        UserIPZoneRestriction toDelete =
                new UserIPZoneRestriction(zone1.getId(), userA.getId(), UserIPZoneRestriction.ALLOW_INT);
        dao.store(toDelete);
        dao.store(new UserIPZoneRestriction(zone1.getId(), userB.getId(), UserIPZoneRestriction.ALLOW_INT));
        dao.store(new UserIPZoneRestriction(zone2.getId(), userA.getId(), UserIPZoneRestriction.DENY_INT));

        dao.delete(toDelete);

        // Only the (zone1, userA) row goes: the same user in another zone
        // and another user in the same zone must survive.
        Assertions.assertNull(dao.getByZoneAndUser(userA.getId(), zone1.getId()));
        Assertions.assertNotNull(dao.getByZoneAndUser(userB.getId(), zone1.getId()));
        Assertions.assertNotNull(dao.getByZoneAndUser(userA.getId(), zone2.getId()));
    }

    @Test
    public void testGetByZoneAndUserUsesCorrectParameterOrder()
            throws Exception {
        String runId = Long.toString(System.nanoTime());
        User userA = createUser(runId + "-userA");
        User userB = createUser(runId + "-userB");
        IPZone zone = createZone(runId + "-zone", 4, "192.168.5.1", "192.168.5.255");

        dao.create(zone.getId(), userA.getId(), UserIPZoneRestriction.ALLOW_INT);
        dao.create(zone.getId(), userB.getId(), UserIPZoneRestriction.DENY_INT);

        // The lookup takes (userId, zoneId) but the SQL binds zone first;
        // swapping the bindings would find nothing (IDs are all generated
        // identifiers, so a swapped pair never matches). Each user must
        // get their own rule back.
        UserIPZoneRestriction forA = dao.getByZoneAndUser(userA.getId(), zone.getId());
        Assertions.assertNotNull(forA);
        Assertions.assertEquals(zone.getId(), forA.getZoneId());
        Assertions.assertEquals(userA.getId(), forA.getUserId());
        Assertions.assertEquals(UserIPZoneRestriction.ALLOW_INT, forA.getRule());

        UserIPZoneRestriction forB = dao.getByZoneAndUser(userB.getId(), zone.getId());
        Assertions.assertNotNull(forB);
        Assertions.assertEquals(userB.getId(), forB.getUserId());
        Assertions.assertEquals(UserIPZoneRestriction.DENY_INT, forB.getRule());
    }

    @Test
    public void testGetByZoneAndUserReturnsNullWhenRowMissing()
            throws Exception {
        String runId = Long.toString(System.nanoTime());
        User user = createUser(runId + "-user");
        IPZone zone1 = createZone(runId + "-zone1", 4, "192.168.6.1", "192.168.6.255");
        IPZone zone2 = createZone(runId + "-zone2", 4, "192.168.7.1", "192.168.7.255");

        dao.create(zone1.getId(), user.getId(), UserIPZoneRestriction.ALLOW_INT);

        // The zone exists but has no rule for this user.
        Assertions.assertNull(dao.getByZoneAndUser(user.getId(), zone2.getId()));
        // The user exists but has no rule for this zone.
        Assertions.assertNull(dao.getByZoneAndUser("nosuchuser", zone1.getId()));
    }

    @Test
    public void testGetApplicableDistinguishesIpv4FromIpv6()
            throws Exception {
        String runId = Long.toString(System.nanoTime());
        User user = createUser(runId + "-user");
        IPZone zone4 = createZone(runId + "-zone4", 4, "192.168.1.1", "192.168.1.255");
        IPZone zone6 = createZone(runId + "-zone6", 6, "2001:db8::", "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff");

        dao.create(zone4.getId(), user.getId(), UserIPZoneRestriction.ALLOW_INT);
        dao.create(zone6.getId(), user.getId(), UserIPZoneRestriction.DENY_INT);

        // An IPv4 address inside the v4 zone must match only that zone
        // (the query filters on ip_version, so the v6 zone cannot leak in).
        List<UserIPZoneRestriction> v4Matches = dao.getApplicable(user.getId(), "192.168.1.50");
        Assertions.assertEquals(1, v4Matches.size());
        Assertions.assertEquals(zone4.getId(), v4Matches.get(0).getZoneId());
        Assertions.assertEquals(UserIPZoneRestriction.ALLOW_INT, v4Matches.get(0).getRule());

        // An IPv6 address inside the v6 zone must match only that zone.
        List<UserIPZoneRestriction> v6Matches = dao.getApplicable(user.getId(), "2001:db8::1");
        Assertions.assertEquals(1, v6Matches.size());
        Assertions.assertEquals(zone6.getId(), v6Matches.get(0).getZoneId());
        Assertions.assertEquals(UserIPZoneRestriction.DENY_INT, v6Matches.get(0).getRule());
    }

    @Test
    public void testGetApplicableReturnsEmptyListWhenIpMatchesNoZone()
            throws Exception {
        String runId = Long.toString(System.nanoTime());
        User user = createUser(runId + "-user");
        IPZone zone = createZone(runId + "-zone4", 4, "192.168.1.1", "192.168.1.255");
        dao.create(zone.getId(), user.getId(), UserIPZoneRestriction.ALLOW_INT);

        // Below the zone's start address.
        Assertions.assertTrue(dao.getApplicable(user.getId(), "10.0.0.1").isEmpty());
        // Above the zone's end address.
        Assertions.assertTrue(dao.getApplicable(user.getId(), "192.168.2.1").isEmpty());
        // A user with no rules at all never matches, even inside a zone.
        User other = createUser(runId + "-other");
        Assertions.assertTrue(dao.getApplicable(other.getId(), "192.168.1.50").isEmpty());
    }

    @Test
    public void testGetApplicablePropagatesIpv4ConversionFailure()
            throws Exception {
        String runId = Long.toString(System.nanoTime());
        User user = createUser(runId + "-user");

        // No '.' and no ':' means the IPv4 path, which rejects anything
        // that is not four dot-separated sections.
        GeneralSecurityException shortAddress = Assertions.assertThrows(
                GeneralSecurityException.class,
                () -> dao.getApplicable(user.getId(), "192.168.1"));
        Assertions.assertEquals(
                "Your JVM does not represent IPv4 Addresses correctly (192.168.1)",
                shortAddress.getMessage());

        GeneralSecurityException notAnAddress = Assertions.assertThrows(
                GeneralSecurityException.class,
                () -> dao.getApplicable(user.getId(), "not-an-ip"));
        Assertions.assertEquals(
                "Your JVM does not represent IPv4 Addresses correctly (not-an-ip)",
                notAnAddress.getMessage());
    }

    @Test
    public void testGetApplicablePropagatesIpv6ResolutionFailure()
            throws Exception {
        String runId = Long.toString(System.nanoTime());
        User user = createUser(runId + "-user");

        // A ':' (and no '.') sends the address down the IPv6 path, where
        // an unparseable literal fails at InetAddress resolution.
        Assertions.assertThrows(UnknownHostException.class,
                () -> dao.getApplicable(user.getId(), "2001:db8:::1"));
    }

    @Test
    public void testGetRulesForUserBuildsZoneToRuleMap()
            throws Exception {
        String runId = Long.toString(System.nanoTime());
        User user = createUser(runId + "-user");
        IPZone allowZone = createZone(runId + "-allow", 4, "192.168.10.1", "192.168.10.255");
        IPZone denyZone = createZone(runId + "-deny", 4, "192.168.11.1", "192.168.11.255");
        IPZone oddZone = createZone(runId + "-odd", 4, "192.168.12.1", "192.168.12.255");
        IPZone nullZone = createZone(runId + "-null", 4, "192.168.13.1", "192.168.13.255");

        dao.create(allowZone.getId(), user.getId(), UserIPZoneRestriction.ALLOW_INT);
        dao.create(denyZone.getId(), user.getId(), UserIPZoneRestriction.DENY_INT);
        // A rule value that is neither ALLOW nor DENY must not appear in
        // the map, and neither must a NULL setting.
        dao.create(oddZone.getId(), user.getId(), 7);
        insertNullSetting(nullZone.getId(), user.getId());

        Map<String, String> rules = dao.getRulesForUser(user.getId());

        Assertions.assertEquals(2, rules.size());
        Assertions.assertEquals(UserIPZoneRestriction.ALLOW_STRING, rules.get(allowZone.getId()));
        Assertions.assertEquals(UserIPZoneRestriction.DENY_STRING, rules.get(denyZone.getId()));
        Assertions.assertFalse(rules.containsKey(oddZone.getId()));
        Assertions.assertFalse(rules.containsKey(nullZone.getId()));

        // A user with no restrictions gets an empty map, not null.
        User other = createUser(runId + "-other");
        Assertions.assertTrue(dao.getRulesForUser(other.getId()).isEmpty());
    }

    //------------------------

    private User createUser(final String userName)
            throws Exception {
        User user = new User(userName, "password", "Test User", userName + "@example.com");
        Group adminGroup = new Group(Group.ADMIN_GROUP_ID, "Password Safe Administrators", true);
        UserDAO.getInstance().write(user, adminGroup, "password");
        return user;
    }

    private IPZone createZone(final String name, final int ipVersion,
                              final String startIp, final String endIp)
            throws Exception {
        String start = (ipVersion == 6)
                ? IPZone.convertIP6ToDBString(startIp)
                : IPZone.convertIP4ToDBString(startIp);
        String end = (ipVersion == 6)
                ? IPZone.convertIP6ToDBString(endIp)
                : IPZone.convertIP4ToDBString(endIp);
        IPZone zone = new IPZone(name, ipVersion, start, end);
        IPZoneDAO.getInstance().store(zone);
        return zone;
    }

    private void insertNullSetting(final String zoneId, final String userId)
            throws SQLException {
        try (PreparedStatement ps = BOMFactory.getCurrentConntection().prepareStatement(
                "INSERT INTO user_ip_zones(ip_zone_id, user_id, setting) VALUES (?, ?, NULL)")) {
            ps.setString(1, zoneId);
            ps.setString(2, userId);
            ps.executeUpdate();
        }
    }

    private int countRows(final String zoneId, final String userId)
            throws SQLException {
        return intColumn(
                "SELECT COUNT(*) FROM user_ip_zones WHERE ip_zone_id = ? AND user_id = ?",
                zoneId, userId);
    }

    private int countAllRowsForZone(final String zoneId)
            throws SQLException {
        return intColumn(
                "SELECT COUNT(*) FROM user_ip_zones WHERE ip_zone_id = ?",
                zoneId);
    }

    private int intColumn(final String sql, final String... params)
            throws SQLException {
        try (PreparedStatement ps = BOMFactory.getCurrentConntection().prepareStatement(sql)) {
            for (int i = 0; i < params.length; i++) {
                ps.setString(i + 1, params[i]);
            }
            try (ResultSet rs = ps.executeQuery()) {
                Assertions.assertTrue(rs.next(), "No row for query: " + sql);
                return rs.getInt(1);
            }
        }
    }
}