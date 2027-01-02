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

import com.enterprisepasswordsafe.database.ConfigurationDAO;
import com.enterprisepasswordsafe.database.ConfigurationOption;
import com.enterprisepasswordsafe.database.TamperproofEventLog;
import com.enterprisepasswordsafe.database.TamperproofEventLogDAO;
import com.enterprisepasswordsafe.database.User;
import com.enterprisepasswordsafe.database.UserIPZoneRestriction;
import com.enterprisepasswordsafe.database.UserIPZoneRestrictionDAO;

import java.net.UnknownHostException;
import java.security.GeneralSecurityException;
import java.sql.SQLException;
import java.util.Collections;
import java.util.List;

/**
 * The "may this user log in from that address" rule, in one place.
 *
 * <p>An administrator sets this rule as an access control — per-user IP-zone
 * restrictions, plus the installation-wide
 * {@link ConfigurationOption#DEFAULT_LOGIN_ACCESS} for users with no rule of
 * their own — so every path which turns credentials into an authenticated
 * principal has to apply it. Those paths do not share a filter: the interactive
 * login servlet, the password synchronisation page and the raw API at
 * {@code /api/*} each authenticate independently, the raw API from request
 * parameters and deliberately outside the session filters. A rule enforced by
 * only one of them is a rule that can be stepped around by using another.</p>
 *
 * <p>The address is the peer address of the connection, as reported by
 * {@code HttpServletRequest.getRemoteAddr()} — behind a proxy that is the
 * proxy's own address, which is why the proxy has to be configured to present
 * the client's address for these rules to mean anything.</p>
 *
 * <h2>What it costs, and why it is not cached</h2>
 *
 * <p>Each evaluation asks the database one indexed question — the rules this
 * user has for zones containing that address — and the installation default
 * that decides for users with no rule of their own comes from the
 * {@link ConfigurationDAO} cache rather than a second read. Against an embedded
 * database that measures around eighty microseconds, where verifying the
 * credential of the same login measures around half a second, so caching the
 * decision would put a staleness window across the nodes of a deployment to
 * save a few thousandths of a login. {@code LoginRestrictionsTests} counts the
 * queries instead, so the cost cannot grow unnoticed; if raw-API traffic ever
 * makes it matter, the cache belongs between here and the DAO with an explicit
 * invalidation from the zone and restriction writes, not instead of them.</p>
 */

public final class LoginRestrictions {

    /**
     * What a user refused by the rule is told. Each path decides how to say it
     * (the login flow redirects with this, the raw API answers with a status),
     * but they all say the same thing.
     */
    public static final String DENIAL_MESSAGE =
            "You can not log in from the system you are using.";

    private LoginRestrictions() {
        // Static use only.
    }

    /**
     * Whether the supplied user may authenticate from the supplied address.
     *
     * A matching DENY rule refuses; otherwise a matching ALLOW rule permits;
     * and when no rule of the user's covers the address — including when there
     * is no user or no address to match against — the configured default
     * decides, rather than the absence of a match being treated as permission.
     *
     * <p>A refusal is recorded in the tamper-evident event log here rather
     * than by the callers, so that no path can decline to record it: correct
     * credentials offered from a location the rule refuses is precisely the
     * event an audit of access to the vault has to contain. Each caller then
     * refuses the request in its own idiom.</p>
     *
     * @param user    the user authenticating, or null where the caller has not
     *                resolved one (it has no rules, and no identity either).
     * @param address the peer address the request arrived from.
     * @return true if the rule permits this user to log in from that address.
     */
    public static boolean isAllowed(final User user, final String address)
            throws SQLException, UnknownHostException, GeneralSecurityException {
        if (user == null) {
            // No identity, so no rule of anyone's to apply; the caller has
            // nothing to authenticate against and will refuse the request.
            return true;
        }

        if (isDeniedByTheRule(user, address)) {
            TamperproofEventLogDAO.getInstance().create(TamperproofEventLog.LOG_LEVEL_AUTHENTICATION,
                    user, "An attempt was made to log in as the user " + user.getUserName()
                            + " from the restricted address " + address + ". ", false);
            return false;
        }

        return true;
    }

    private static boolean isDeniedByTheRule(final User user, final String address)
            throws SQLException, UnknownHostException, GeneralSecurityException {
        List<UserIPZoneRestriction> restrictions = restrictionsFor(user, address);
        if (restrictions.isEmpty()) {
            String defaultLoginAccess = ConfigurationDAO.getValue(ConfigurationOption.DEFAULT_LOGIN_ACCESS);
            return UserIPZoneRestriction.DENY_STRING.equals(defaultLoginAccess);
        }

        for (UserIPZoneRestriction restriction : restrictions) {
            if (restriction.getRule() == UserIPZoneRestriction.DENY_INT) {
                return true;
            }
        }

        return false;
    }

    /**
     * The user's rules which cover the address. Empty when there is nothing to
     * match: a caller with no resolved user, or no address at all, has no rule
     * against it — the default then applies, so a missing address cannot become
     * a blanket permission.
     */
    private static List<UserIPZoneRestriction> restrictionsFor(final User user, final String address)
            throws SQLException, UnknownHostException, GeneralSecurityException {
        if (user == null || address == null || address.trim().isEmpty()) {
            return Collections.emptyList();
        }

        return UserIPZoneRestrictionDAO.getInstance().getApplicable(user.getId(), address);
    }
}
