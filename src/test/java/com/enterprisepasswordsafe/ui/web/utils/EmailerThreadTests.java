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

package com.enterprisepasswordsafe.ui.web.utils;

import com.enterprisepasswordsafe.database.ConfigurationDAO;
import com.enterprisepasswordsafe.database.ConfigurationOption;
import com.enterprisepasswordsafe.engine.configuration.TestJDBCConfiguration;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.mockito.MockedConstruction;
import org.mockito.MockedStatic;

import javax.mail.Address;
import javax.mail.SendFailedException;
import javax.mail.Session;
import javax.mail.Transport;
import javax.mail.internet.AddressException;
import javax.mail.internet.InternetAddress;
import javax.mail.internet.MimeMessage;
import java.sql.SQLException;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import java.util.logging.Handler;
import java.util.logging.Level;
import java.util.logging.LogRecord;
import java.util.logging.Logger;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.mockConstruction;
import static org.mockito.Mockito.mockStatic;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.when;

/**
 * Test cases for {@link EmailerThread}.
 *
 * <p>{@code javax.mail.Transport.send} is mocked statically throughout, so no
 * test opens a network connection; the MimeMessage handed to it is a real
 * object built against an offline Session, so its contents can be inspected
 * directly.</p>
 *
 * <p>The class-level {@code DoNotCall} suppression covers the direct
 * {@link Thread#run()} calls below: Error Prone normally warns about them,
 * but Mockito's static mocks are thread-local, so {@code start()} would run
 * the mail-sending logic on a thread where {@code Transport} is not mocked.</p>
 */
@SuppressWarnings("DoNotCall")
public class EmailerThreadTests {

    private static final String SMTP_HOST = "mail.example.com";
    private static final String SMTP_SENDER = "sender@example.com";

    private ConfigurationDAO configurationDao;

    @BeforeAll
    public static void initialise()
            throws Exception {
        TestJDBCConfiguration.forceTestingConfiguration();
    }

    @BeforeEach
    public void clearSmtpConfiguration()
            throws SQLException {
        configurationDao = ConfigurationDAO.getInstance();
        // The embedded database is shared by every test method of this class:
        // start each test from a configuration table with none of the three
        // SMTP parameters set. Deleting through the DAO also clears the DAO's
        // value cache for them, so no test sees a previous test's value.
        configurationDao.delete(ConfigurationOption.SMTP_ENABLED);
        configurationDao.delete(ConfigurationOption.SMTP_HOST);
        configurationDao.delete(ConfigurationOption.SMTP_FROM);
    }

    @Test
    public void constructorReadsSmtpConfigurationAndUsesItWhenRunSends()
            throws Exception {
        configurationDao.set(ConfigurationOption.SMTP_ENABLED, "Y");
        configurationDao.set(ConfigurationOption.SMTP_HOST, SMTP_HOST);
        configurationDao.set(ConfigurationOption.SMTP_FROM, SMTP_SENDER);

        Set<String> recipients = new LinkedHashSet<>();
        recipients.add("user@example.com");

        // Construction must succeed with a valid configuration.
        EmailerThread thread = assertDoesNotThrow(
                () -> new EmailerThread(recipients, "Subject", "Body"));

        // Capture the Session built inside run() to prove the configured
        // host is the one the message would be sent through.
        Session[] capturedSession = new Session[1];
        try (MockedStatic<Transport> transport = mockStatic(Transport.class);
             MockedConstruction<MimeMessage> constructed = mockConstruction(
                     MimeMessage.class,
                     (mock, context) -> capturedSession[0] = (Session) context.arguments().get(0))) {

            thread.run();

            transport.verify(() -> Transport.send(any(MimeMessage.class)), times(1));
        }

        assertEquals(SMTP_HOST, capturedSession[0].getProperty("mail.smtp.host"));
    }

    @Test
    public void runDoesNothingWhenSmtpIsDisabled()
            throws Exception {
        // The constructor always parses SMTP_FROM, so it must be valid even
        // when SMTP is disabled.
        configurationDao.set(ConfigurationOption.SMTP_FROM, SMTP_SENDER);

        Set<String> recipients = new LinkedHashSet<>();
        recipients.add("user@example.com");

        try (MockedStatic<Transport> transport = mockStatic(Transport.class)) {
            // SMTP_ENABLED unset (null): disabled.
            new EmailerThread(recipients, "Subject", "Body").run();

            // SMTP_ENABLED explicitly "N": also disabled.
            configurationDao.set(ConfigurationOption.SMTP_ENABLED, "N");
            new EmailerThread(recipients, "Subject", "Body").run();

            transport.verify(() -> Transport.send(any(MimeMessage.class)), never());
        }
    }

    @Test
    public void runSkipsNullAndEmptyRecipients()
            throws Exception {
        enableSmtp();

        // LinkedHashSet permits null and "" while keeping a deterministic
        // iteration order; run() stores the set reference as-is.
        Set<String> recipients = new LinkedHashSet<>();
        recipients.add(null);
        recipients.add("");
        recipients.add("user@example.com");

        ArgumentCaptor<MimeMessage> captor = ArgumentCaptor.forClass(MimeMessage.class);
        try (MockedStatic<Transport> transport = mockStatic(Transport.class)) {
            new EmailerThread(recipients, "Subject", "Body").run();

            // Only the valid address produces a send.
            transport.verify(() -> Transport.send(captor.capture()), times(1));
        }

        Address[] to = captor.getValue().getAllRecipients();
        assertEquals(1, to.length);
        assertEquals("user@example.com", ((InternetAddress) to[0]).getAddress());
    }

    @Test
    public void runSendsTheConfiguredMessageToEveryRecipient()
            throws Exception {
        enableSmtp();

        Set<String> recipients = new LinkedHashSet<>(List.of("first@example.com", "second@example.com"));

        ArgumentCaptor<MimeMessage> captor = ArgumentCaptor.forClass(MimeMessage.class);
        try (MockedStatic<Transport> transport = mockStatic(Transport.class)) {
            new EmailerThread(recipients, "Test subject", "Test body").run();

            transport.verify(() -> Transport.send(captor.capture()), times(2));
        }

        List<MimeMessage> sent = captor.getAllValues();
        Set<String> addressedRecipients = new HashSet<>();
        for (MimeMessage message : sent) {
            // Every message carries the configured sender, subject and body.
            assertEquals(SMTP_SENDER, ((InternetAddress) message.getFrom()[0]).getAddress());
            assertEquals("Test subject", message.getSubject());
            assertEquals("Test body", message.getContent());

            Address[] to = message.getAllRecipients();
            assertEquals(1, to.length);
            addressedRecipients.add(((InternetAddress) to[0]).getAddress());
        }

        // Each configured address received exactly one message.
        assertEquals(Set.of("first@example.com", "second@example.com"), addressedRecipients);
    }

    @Test
    public void runLogsFailureAndContinuesWithRemainingRecipients()
            throws Exception {
        enableSmtp();

        // LinkedHashSet keeps the failing recipient first.
        Set<String> recipients = new LinkedHashSet<>();
        recipients.add("bad@example.com");
        recipients.add("good@example.com");

        Logger logger = Logger.getLogger(EmailerThread.class.getName());
        List<LogRecord> loggedRecords = new ArrayList<>();
        Handler recordingHandler = new Handler() {
            @Override
            public void publish(final LogRecord record) {
                loggedRecords.add(record);
            }

            @Override
            public void flush() {
            }

            @Override
            public void close() {
            }
        };
        logger.addHandler(recordingHandler);

        try (MockedStatic<Transport> transport = mockStatic(Transport.class)) {
            transport.when(() -> Transport.send(any(MimeMessage.class))).thenAnswer(invocation -> {
                MimeMessage message = invocation.getArgument(0);
                Address[] to = message.getAllRecipients();
                if (to.length == 1 && "bad@example.com".equals(((InternetAddress) to[0]).getAddress())) {
                    throw new SendFailedException("Simulated SMTP failure");
                }
                return null;
            });

            new EmailerThread(recipients, "Subject", "Body").run();

            // The failure on the first recipient must not stop the loop:
            // both recipients are attempted.
            transport.verify(() -> Transport.send(any(MimeMessage.class)), times(2));
        } finally {
            logger.removeHandler(recordingHandler);
        }

        // A warning naming the failing address was logged with the cause.
        assertTrue(loggedRecords.stream().anyMatch(record ->
                        record.getLevel() == Level.WARNING
                                && record.getMessage().contains("Error Emailing bad@example.com")
                                && record.getThrown() instanceof SendFailedException),
                "Expected a WARNING log for the failed recipient");
    }

    @Test
    public void constructorPropagatesConfigurationErrors()
            throws Exception {
        // A configuration SQLException must not be swallowed.
        SQLException failure = new SQLException("Configuration unavailable");
        ConfigurationDAO brokenConfiguration = mock(ConfigurationDAO.class);
        when(brokenConfiguration.get(ConfigurationOption.SMTP_ENABLED)).thenThrow(failure);

        try (MockedStatic<ConfigurationDAO> configuration = mockStatic(ConfigurationDAO.class)) {
            configuration.when(ConfigurationDAO::getInstance).thenReturn(brokenConfiguration);

            SQLException thrown = assertThrows(SQLException.class,
                    () -> new EmailerThread(
                            new LinkedHashSet<>(List.of("user@example.com")), "Subject", "Body"));
            assertSame(failure, thrown);
        }

        // A malformed SMTP_FROM must not be swallowed either: the constructor
        // parses the sender eagerly with InternetAddress, which rejects
        // "abc@" (missing domain).
        configurationDao.set(ConfigurationOption.SMTP_FROM, "abc@");
        assertThrows(AddressException.class,
                () -> new EmailerThread(
                        new LinkedHashSet<>(List.of("user@example.com")), "Subject", "Body"));
    }

    /**
     * Configures a working SMTP setup: enabled, with a host and a valid
     * sender (the constructor always parses the sender).
     */
    private void enableSmtp()
            throws SQLException {
        configurationDao.set(ConfigurationOption.SMTP_ENABLED, "Y");
        configurationDao.set(ConfigurationOption.SMTP_HOST, SMTP_HOST);
        configurationDao.set(ConfigurationOption.SMTP_FROM, SMTP_SENDER);
    }
}