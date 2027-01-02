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

package com.enterprisepasswordsafe.engine.users;

import com.enterprisepasswordsafe.database.BOMFactory;
import com.enterprisepasswordsafe.database.ConfigurationDAO;
import com.enterprisepasswordsafe.database.ConfigurationOption;
import com.enterprisepasswordsafe.database.IPZone;
import com.enterprisepasswordsafe.database.IPZoneDAO;
import com.enterprisepasswordsafe.database.User;
import com.enterprisepasswordsafe.database.UserDAO;
import com.enterprisepasswordsafe.database.UserIPZoneRestriction;
import com.enterprisepasswordsafe.database.UserIPZoneRestrictionDAO;
import com.enterprisepasswordsafe.engine.configuration.TestJDBCConfiguration;
import com.enterprisepasswordsafe.testing.CountedDatabaseCalls;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import java.security.GeneralSecurityException;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.ArrayList;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Tests for the IP-zone login rule, independent of which login path asks the
 * question: what each combination of per-user rule and installation default
 * decides, and what a refusal leaves behind in the audit log.
 *
 * <p>The rule is exercised against the real embedded database because the
 * interesting part is the zone matching in
 * {@code UserIPZoneRestrictionDAO.getApplicable} — the address has to fall
 * inside, or outside, a stored range for the rule to apply at all.</p>
 */
public class LoginRestrictionsTests {

    /** Inside {@link #TEST_ZONE_RANGE}: 192.168.1.1-192.168.1.255. */
    private static final String ADDRESS_IN_ZONE = "192.168.1.10";
    private static final String ADDRESS_OUTSIDE_ZONE = "192.168.2.10";
    private static final String TEST_ZONE_RANGE_FIRST_IP = "192168001001";
    private static final String TEST_ZONE_RANGE_LAST_IP = "192168001255";

    private static User adminUser;

    @BeforeAll
    public static void initialiseDatabase() throws Exception {
        TestJDBCConfiguration.forceTestingConfiguration();

        adminUser = UserDAO.getInstance().getByName("admin");
        adminUser.decryptAccessKey("admin");
    }

    @AfterEach
    void removeDefaultLoginAccess() throws Exception {
        ConfigurationDAO.getInstance().delete(ConfigurationOption.DEFAULT_LOGIN_ACCESS);
    }

    @Test
    public void aUserWithNoRuleMayLogInFromAnywhere() throws Exception {
        User user = createUser("norestrictionuser");

        assertTrue(LoginRestrictions.isAllowed(user, ADDRESS_IN_ZONE));
        assertTrue(LoginRestrictions.isAllowed(user, ADDRESS_OUTSIDE_ZONE));
    }

    @Test
    public void aDenyingRuleRefusesOnlyTheAddressesItCovers() throws Exception {
        User user = createUser("zonedenyuser");
        restrictUserToZone(user, "zone-deny", UserIPZoneRestriction.DENY_INT);

        assertFalse(LoginRestrictions.isAllowed(user, ADDRESS_IN_ZONE),
                "The address the denying rule covers must be refused");
        assertTrue(LoginRestrictions.isAllowed(user, ADDRESS_OUTSIDE_ZONE),
                "A rule cannot speak for an address outside its zone");
    }

    @Test
    public void anAllowingRulePermitsTheAddressItCovers() throws Exception {
        User user = createUser("zoneallowuser");
        restrictUserToZone(user, "zone-allow", UserIPZoneRestriction.ALLOW_INT);

        assertTrue(LoginRestrictions.isAllowed(user, ADDRESS_IN_ZONE));
    }

    @Test
    public void aDenyingRuleWinsOverAnAllowingRuleOnTheSameAddress() throws Exception {
        User user = createUser("zonemixeduser");
        restrictUserToZone(user, "zone-mixed-allow", UserIPZoneRestriction.ALLOW_INT);
        restrictUserToZone(user, "zone-mixed-deny", UserIPZoneRestriction.DENY_INT);

        assertFalse(LoginRestrictions.isAllowed(user, ADDRESS_IN_ZONE),
                "An explicit deny must not be cancelled by a broader allow");
    }

    @Test
    public void theDefaultDecidesForUsersWithNoRuleCoveringTheAddress() throws Exception {
        User user = createUser("zonedefaultuser");
        ConfigurationDAO.getInstance().set(ConfigurationOption.DEFAULT_LOGIN_ACCESS,
                UserIPZoneRestriction.DENY_STRING);

        assertFalse(LoginRestrictions.isAllowed(user, ADDRESS_IN_ZONE),
                "A default of deny applies where no rule does");
        assertFalse(LoginRestrictions.isAllowed(user, ADDRESS_OUTSIDE_ZONE),
                "and applies wherever no rule does");
    }

    @Test
    public void anAllowingRuleOverridesADenyingDefault() throws Exception {
        User user = createUser("zoneoverrideuser");
        restrictUserToZone(user, "zone-override", UserIPZoneRestriction.ALLOW_INT);
        ConfigurationDAO.getInstance().set(ConfigurationOption.DEFAULT_LOGIN_ACCESS,
                UserIPZoneRestriction.DENY_STRING);

        assertTrue(LoginRestrictions.isAllowed(user, ADDRESS_IN_ZONE),
                "An explicit allow is not overridden by the default");
    }

    /**
     * A missing address is not a match for anything, so the default decides
     * rather than the absence of a match becoming permission. Without a
     * default configured the behaviour is the permissive one, which is what
     * an installation with no zone rules expects.
     */
    @Test
    public void aMissingAddressIsJudgedByTheDefaultRatherThanAllowed() throws Exception {
        User user = createUser("noaddressuser");

        assertTrue(LoginRestrictions.isAllowed(user, null));
        assertTrue(LoginRestrictions.isAllowed(user, "  "));

        ConfigurationDAO.getInstance().set(ConfigurationOption.DEFAULT_LOGIN_ACCESS,
                UserIPZoneRestriction.DENY_STRING);

        assertFalse(LoginRestrictions.isAllowed(user, null),
                "An unknown address must not bypass a default of deny");
    }

    @Test
    public void anUnknownUserIsNotAllowedThroughToARule() throws Exception {
        ConfigurationDAO.getInstance().set(ConfigurationOption.DEFAULT_LOGIN_ACCESS,
                UserIPZoneRestriction.DENY_STRING);

        assertTrue(LoginRestrictions.isAllowed(null, ADDRESS_IN_ZONE),
                "There is no rule to apply to nobody; authentication still refuses");
    }

    /**
     * The event log has to record correct credentials arriving from a refused
     * address — that is the event an audit of vault access most needs — and
     * must name the address the rule actually matched on, not the reverse-DNS
     * name of the client.
     */
    @Test
    public void aRefusalIsWrittenToTheEventLogWithTheMatchedAddress() throws Exception {
        User user = createUser("zoneaudituser");
        restrictUserToZone(user, "zone-audit", UserIPZoneRestriction.DENY_INT);

        assertFalse(LoginRestrictions.isAllowed(user, ADDRESS_IN_ZONE));

        List<String> events = auditEventsLike("%zoneaudituser from the restricted address " + ADDRESS_IN_ZONE + "%");
        assertEquals(1, events.size(), "Exactly one audit entry expected for the refusal");
        assertTrue(events.get(0).contains("zoneaudituser"),
                "The refused user must be named: " + events.get(0));
    }

    @Test
    public void aPermittedLoginWritesNoRefusalEvent() throws Exception {
        User user = createUser("zonecleanuser");

        assertTrue(LoginRestrictions.isAllowed(user, ADDRESS_IN_ZONE));

        assertEquals(0, auditEventsLike("%zonecleanuser from the restricted address%").size(),
                "A permitted login must not be audited as a refusal");
    }

    /**
     * What asking the rule costs the authentication that asks it, counted rather
     * than assumed (issue #442): one indexed lookup for the user's rules, and
     * nothing for the installation default once it is known.
     *
     * <p>The counts are pinned for the second evaluation because the first of
     * anything has to read what it is answering with. The point of the test is
     * that a login does not grow a second and third round trip for the same
     * answer — the installation default used to be a database read every time,
     * because only a row that existed was remembered.</p>
     */
    @Test
    public void theRuleIsDecidedByASingleQueryPerAuthentication()
            throws Exception {
        User userWithNoRule = createUser("zonenoruleuser");
        User userWithARule = createUser("zonecounteduser");
        restrictUserToZone(userWithARule, "zonecountedzone", UserIPZoneRestriction.ALLOW_INT);

        assertTrue(LoginRestrictions.isAllowed(userWithNoRule, ADDRESS_OUTSIDE_ZONE));
        assertTrue(LoginRestrictions.isAllowed(userWithARule, ADDRESS_IN_ZONE));

        int withoutARule = CountedDatabaseCalls.statementsPreparedDuring(
                () -> LoginRestrictions.isAllowed(userWithNoRule, ADDRESS_OUTSIDE_ZONE));
        int withAMatchingRule = CountedDatabaseCalls.statementsPreparedDuring(
                () -> LoginRestrictions.isAllowed(userWithARule, ADDRESS_IN_ZONE));

        assertEquals(1, withoutARule,
                "A user with no rule is one lookup, not a lookup plus a read of the "
                        + "installation default: the raw API asks on every request");
        assertEquals(1, withAMatchingRule,
                "A user whose own rule decides should not read the default at all");
    }

    //------------------------
    // Fixtures and helpers.
    //------------------------

    private static User createUser(final String userName)
            throws SQLException, GeneralSecurityException, java.io.UnsupportedEncodingException {
        return UserDAO.getInstance().createUser(adminUser,
                userName, userName + " Full", "password-for-" + userName,
                userName + "@example.com");
    }

    private static void restrictUserToZone(final User user, final String zoneName, final int rule)
            throws Exception {
        IPZone zone = new IPZone(zoneName, 4, TEST_ZONE_RANGE_FIRST_IP, TEST_ZONE_RANGE_LAST_IP);
        IPZoneDAO.getInstance().store(zone);
        UserIPZoneRestrictionDAO.getInstance().create(zone.getId(), user.getId(), rule);
    }

    private static List<String> auditEventsLike(final String pattern) throws SQLException {
        List<String> events = new ArrayList<>();
        try (PreparedStatement ps = BOMFactory.getCurrentConntection().prepareStatement(
                "SELECT event FROM event_log WHERE event LIKE ? ORDER BY dt_l")) {
            ps.setString(1, pattern);
            try (ResultSet rs = ps.executeQuery()) {
                while (rs.next()) {
                    events.add(rs.getString(1));
                }
            }
        }
        return events;
    }
}
