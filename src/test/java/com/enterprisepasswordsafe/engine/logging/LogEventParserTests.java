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

package com.enterprisepasswordsafe.engine.logging;

import com.enterprisepasswordsafe.database.BOMFactory;
import com.enterprisepasswordsafe.database.TamperproofEventLog;
import com.enterprisepasswordsafe.database.User;
import com.enterprisepasswordsafe.engine.configuration.TestJDBCConfiguration;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.mockito.Mockito;

import java.sql.PreparedStatement;
import java.sql.SQLException;
import java.sql.Statement;
import java.text.SimpleDateFormat;
import java.util.Date;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.when;

/**
 * Test cases for {@link LogEventParser}: token resolution against the
 * real DAOs (embedded Derby), the per-parser resolution cache, the
 * fallback strings for unknown/missing tokens, and the
 * {@link SimpleDateFormat}-compatible date formatting of
 * {@link LogEventParser#getFullMessage}.
 */
public class LogEventParserTests {

    @BeforeAll
    public static void initialise()
            throws Exception {
        TestJDBCConfiguration.forceTestingConfiguration();
    }

    @Test
    public void testResolvesUserGroupAndNodeTokens()
            throws Exception {
        seedUser("parser_u1", "Parser User One");
        seedGroup("parser_g1", "Parser Group One");
        seedNode("parser_n1", "Parser Node One");

        LogEventParser parser = new LogEventParser();
        String parsed = parser.getParsedMessage(
                "User {user:parser_u1} updated group {group:parser_g1} on node {node:parser_n1}");

        assertEquals("User Parser User One updated group Parser Group One on node Parser Node One", parsed);
    }

    @Test
    public void testTokenResolutionsAreCachedPerParser()
            throws Exception {
        seedUser("parser_u2", "Cached Parser User");

        LogEventParser parser = new LogEventParser();
        assertEquals("Cached Parser User", parser.getParsedMessage("{user:parser_u2}"));

        // Remove the user: a fresh parser must fall back to the raw id...
        try (Statement stmt = BOMFactory.getCurrentConntection().createStatement()) {
            stmt.executeUpdate("DELETE FROM application_users WHERE user_id = 'parser_u2'");
        }
        assertEquals("user with the id parser_u2",
                new LogEventParser().getParsedMessage("{user:parser_u2}"));

        // ...but the original parser must keep serving the resolution it
        // cached during the batch, rather than hitting the DAO again.
        assertEquals("Cached Parser User", parser.getParsedMessage("{user:parser_u2}"));
    }

    @Test
    public void testUnknownTokensFallBack()
            throws Exception {
        LogEventParser parser = new LogEventParser();

        assertEquals("user with the id ghost", parser.getParsedMessage("{user:ghost}"));
        assertEquals("group with the id ghost", parser.getParsedMessage("{group:ghost}"));
        assertEquals("node with the id ghost", parser.getParsedMessage("{node:ghost}"));
        assertEquals("<< UNKNOWN >>", parser.getParsedMessage("{widget:1}"));
        // Token contents without a colon are appended verbatim (without
        // the braces), matching the legacy behaviour.
        assertEquals("plain", parser.getParsedMessage("{plain}"));
        assertEquals("", parser.getParsedMessage("{}"));
        assertNull(parser.getParsedMessage(null));
    }

    @Test
    public void testUnclosedTokenIsKeptVerbatim()
            throws Exception {
        LogEventParser parser = new LogEventParser();

        // A '{' without a matching '}' is not a token; the old
        // tokenizer-based scan silently dropped it.
        assertEquals("abc{def", parser.getParsedMessage("abc{def"));
    }

    @Test
    public void testFullMessageDateFormatMatchesLegacyFormat()
            throws Exception {
        User user = Mockito.mock(User.class);
        when(user.getId()).thenReturn("parser_log_user");

        TamperproofEventLog entry = new TamperproofEventLog(user, null, "Test event", false);

        String full = new LogEventParser().getFullMessage(entry, null);

        // The Date line must match the legacy SimpleDateFormat output
        // for the same instant, byte for byte.
        String expectedDate = new SimpleDateFormat("dd MMM yyyy '-' HH:mm:ss")
                .format(new Date(entry.getDateTime()));
        assertTrue(full.startsWith("Date : " + expectedDate + "\n"),
                "full=[" + full + "] expectedDate=[" + expectedDate + "]");
        // Unknown user ids fall back to the raw id.
        assertTrue(full.contains("User : with the ID parser_log_user"), full);
        assertTrue(full.endsWith("Test event"), full);
    }

    private static void seedUser(final String userId, final String userName)
            throws SQLException {
        try (PreparedStatement ps = BOMFactory.getCurrentConntection().prepareStatement(
                "INSERT INTO application_users (user_id, user_name, full_name) VALUES (?, ?, ?)")) {
            ps.setString(1, userId);
            ps.setString(2, userName);
            ps.setString(3, userName);
            ps.executeUpdate();
        }
    }

    private static void seedGroup(final String groupId, final String groupName)
            throws SQLException {
        try (PreparedStatement ps = BOMFactory.getCurrentConntection().prepareStatement(
                "INSERT INTO groups (group_id, group_name) VALUES (?, ?)")) {
            ps.setString(1, groupId);
            ps.setString(2, groupName);
            ps.executeUpdate();
        }
    }

    private static void seedNode(final String nodeId, final String nodeName)
            throws SQLException {
        try (PreparedStatement ps = BOMFactory.getCurrentConntection().prepareStatement(
                "INSERT INTO hierarchy (node_id, name, parent_id, type) VALUES (?, ?, '0', 0)")) {
            ps.setString(1, nodeId);
            ps.setString(2, nodeName);
            ps.executeUpdate();
        }
    }
}