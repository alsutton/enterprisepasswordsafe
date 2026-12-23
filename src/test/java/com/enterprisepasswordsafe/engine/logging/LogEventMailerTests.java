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

import javax.mail.internet.MimeMessage;
import java.sql.PreparedStatement;
import java.sql.SQLException;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.mockito.Mockito.when;

/**
 * Test cases for {@link LogEventMailer}.
 */
public class LogEventMailerTests {

    @BeforeAll
    public static void initialise()
            throws Exception {
        TestJDBCConfiguration.forceTestingConfiguration();
    }

    @Test
    public void testSendEmailSkipsGracefullyWhenSmtpNotConfigured()
            throws Exception {
        User user = Mockito.mock(User.class);
        when(user.getId()).thenReturn("mailer_log_user");
        TamperproofEventLog entry = new TamperproofEventLog(user, null, "Test event", false);

        // No smtp.enabled or smtp.enabled.<level> properties are
        // configured in the test database: sending must be skipped
        // gracefully rather than throwing a NullPointerException from
        // the unguarded charAt(0) on the null global property.
        assertDoesNotThrow(() -> new LogEventMailer().sendEmail("INFO", entry, null));
    }

    @Test
    public void testConstructMessageParsesEventOnce()
            throws Exception {
        seedConfiguration("smtphost", "localhost");
        seedConfiguration("smtpfrom", "eps@example.com");
        seedConfiguration("smtpto", "admin@example.com");

        User user = Mockito.mock(User.class);
        when(user.getId()).thenReturn("mailer_log_user");
        TamperproofEventLog entry = new TamperproofEventLog(user, null, "Test event", false);

        LogEventParser parser = Mockito.mock(LogEventParser.class);
        when(parser.getParsedMessage("Test event")).thenReturn("Parsed Test event");
        when(parser.getFullMessage(entry, null, "Parsed Test event")).thenReturn("Full parsed message");

        MimeMessage message = new LogEventMailer(parser).constructMessage(entry, null);

        assertEquals("Parsed Test event", message.getSubject());
        // MimeMessage has setText but no getText; the body comes back
        // as the raw content object.
        assertEquals("Full parsed message", message.getContent());
        // The event must be parsed exactly once per message and the
        // parsed form reused for the body, not parsed twice.
        Mockito.verify(parser, Mockito.times(1)).getParsedMessage("Test event");
        Mockito.verify(parser).getFullMessage(entry, null, "Parsed Test event");
    }

    private static void seedConfiguration(final String name, final String value)
            throws SQLException {
        try (PreparedStatement ps = BOMFactory.getCurrentConntection().prepareStatement(
                "INSERT INTO configuration (property_name, property_value) VALUES (?, ?)")) {
            ps.setString(1, name);
            ps.setString(2, value);
            ps.executeUpdate();
        }
    }
}