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

import com.enterprisepasswordsafe.database.AccessRole;
import com.enterprisepasswordsafe.database.BOMFactory;
import com.enterprisepasswordsafe.database.ConfigurationDAO;
import com.enterprisepasswordsafe.database.Password;
import com.enterprisepasswordsafe.database.RestrictedAccessRequest;
import com.enterprisepasswordsafe.database.User;
import com.enterprisepasswordsafe.engine.configuration.TestJDBCConfiguration;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.mockito.MockedConstruction;
import org.mockito.MockedStatic;
import org.mockito.Mockito;

import javax.mail.Address;
import javax.mail.Message;
import javax.mail.MessagingException;
import javax.mail.Transport;
import javax.mail.internet.AddressException;
import javax.mail.internet.InternetAddress;
import javax.mail.internet.MimeMessage;
import java.lang.reflect.Field;
import java.sql.PreparedStatement;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.logging.Handler;
import java.util.logging.Level;
import java.util.logging.LogRecord;
import java.util.logging.Logger;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.mockConstruction;
import static org.mockito.Mockito.mockStatic;

/**
 * Test cases for {@link ApprovalRequestMailer}.
 *
 * <p>The mailer builds its message in the constructor (reading the SMTP host
 * from the configuration table) and sends via the static
 * {@link Transport#send(Message)} API, so the tests boot the embedded test
 * database, control the {@code smtphost} configuration value, and capture the
 * message with a static mock of {@link Transport} rather than talking to a
 * real SMTP server.</p>
 */
public class ApprovalRequestMailerTests {

    /** The configuration table property name behind ConfigurationOption.SMTP_HOST. */
    private static final String SMTP_HOST_PROPERTY = "smtphost";

    /** An SMTP host value used by the tests; no connection is ever made to it. */
    private static final String SMTP_HOST = "smtp.example.com";

    /** The sender the mailer falls back to when the requester has no email. */
    private static final String DEFAULT_SENDER = "eps@enterprise-password-safe.com";

    @BeforeAll
    public static void initialise()
            throws Exception {
        TestJDBCConfiguration.forceTestingConfiguration();
    }

    @AfterEach
    public void cleanup()
            throws Exception {
        // The constructor registers every mailer instance in a static list;
        // empty it so instances created by one test cannot affect another.
        getActiveMailers().clear();
    }

    @Test
    public void constructorUsesDefaultSenderWhenRequesterEmailIsNull()
            throws Exception {
        setSmtpHost(SMTP_HOST);

        User requester = mockUser("requester", "Requester User", null);

        ApprovalRequestMailer mailer = new ApprovalRequestMailer(
                approvers(new AccessRole.ApproverSummary("approver-1", "approver@example.com")),
                requester,
                mockPassword("payroll@dbserver"),
                mockRequest("REQ-1", "I need access"),
                "https://eps.example.com/approve/REQ-1");

        List<MimeMessage> sent = sendAndCapture(mailer, "approver@example.com");

        assertEquals(1, sent.size());
        Address[] from = sent.get(0).getFrom();
        assertEquals(1, from.length);
        // With no email on the requesting user, the message must be sent
        // from the built-in fallback address rather than a null/empty From.
        assertEquals(DEFAULT_SENDER, ((InternetAddress) from[0]).getAddress());
    }

    @Test
    public void constructorUsesDefaultSenderWhenRequesterEmailIsBlank()
            throws Exception {
        setSmtpHost(SMTP_HOST);

        for (String email : new String[]{"", "   "}) {
            User requester = mockUser("requester", "Requester User", email);

            ApprovalRequestMailer mailer = new ApprovalRequestMailer(
                    approvers(new AccessRole.ApproverSummary("approver-1", "approver@example.com")),
                    requester,
                    mockPassword("payroll@dbserver"),
                    mockRequest("REQ-1", "I need access"),
                    "https://eps.example.com/approve/REQ-1");

            List<MimeMessage> sent = sendAndCapture(mailer, "approver@example.com");

            assertEquals(1, sent.size());
            Address[] from = sent.get(0).getFrom();
            assertEquals(1, from.length);
            assertEquals(DEFAULT_SENDER, ((InternetAddress) from[0]).getAddress(),
                    "A blank requester email must use the built-in fallback address");
        }
    }

    @Test
    public void constructorBuildsRequestDetailsAndSubject()
            throws Exception {
        setSmtpHost(SMTP_HOST);

        String requestId = "REQ-42";
        String reason = "I need to update the payroll database";
        String approvalURL = "https://eps.example.com/approve/REQ-42";

        User requester = mockUser("jdoe", "John Doe", "jdoe@example.com");
        RestrictedAccessRequest request = mockRequest(requestId, reason);

        ApprovalRequestMailer mailer = new ApprovalRequestMailer(
                approvers(new AccessRole.ApproverSummary("approver-1", "approver@example.com")),
                requester,
                mockPassword("payroll@dbserver"),
                request,
                approvalURL);

        List<MimeMessage> sent = sendAndCapture(mailer, "approver@example.com");

        assertEquals(1, sent.size());
        MimeMessage message = sent.get(0);
        assertEquals("EPS Access Request : " + requestId, message.getSubject());
        assertEquals(
                "jdoe (John Doe) has requested access to payroll@dbserver for the following reason;\n\n"
                        + reason
                        + "\n\nPlease visit the URL below to approve or deny this request;\n\n"
                        + approvalURL,
                message.getContent());

        // The same request data, but with a requester that has no full
        // name: the " (username)" parenthetical must be omitted entirely
        // rather than rendered as empty brackets.
        Mockito.when(requester.getFullName()).thenReturn(null);

        ApprovalRequestMailer mailerWithoutFullName = new ApprovalRequestMailer(
                approvers(new AccessRole.ApproverSummary("approver-1", "approver@example.com")),
                requester,
                mockPassword("payroll@dbserver"),
                request,
                approvalURL);

        List<MimeMessage> sentWithoutFullName = sendAndCapture(mailerWithoutFullName, "approver@example.com");

        assertEquals(1, sentWithoutFullName.size());
        assertEquals(
                "jdoe has requested access to payroll@dbserver for the following reason;\n\n"
                        + reason
                        + "\n\nPlease visit the URL below to approve or deny this request;\n\n"
                        + approvalURL,
                sentWithoutFullName.get(0).getContent());
    }

    @Test
    public void sendEmailReturnsForNullRecipient()
            throws Exception {
        setSmtpHost(SMTP_HOST);

        ApprovalRequestMailer mailer = newMailerWithDefaultRequester();

        try (MockedStatic<Transport> transport = mockStatic(Transport.class);
             MockedConstruction<MimeMessage> messages = mockConstruction(MimeMessage.class)) {
            // A null recipient must be ignored quietly - no message is
            // constructed and nothing is handed to the transport.
            assertDoesNotThrow(() -> mailer.sendEmail(null));

            assertTrue(messages.constructed().isEmpty(),
                    "No message should be created for a null recipient");
            transport.verify(() -> Transport.send(Mockito.any(Message.class)), Mockito.never());
        }
    }

    @Test
    public void sendEmailRejectsMissingSmtpServer()
            throws Exception {
        // No smtphost configured in the test database.
        setSmtpHost(null);

        ApprovalRequestMailer mailer = newMailerWithDefaultRequester();

        try (MockedStatic<Transport> transport = mockStatic(Transport.class);
             MockedConstruction<MimeMessage> messages = mockConstruction(MimeMessage.class)) {
            MessagingException exception = assertThrows(MessagingException.class,
                    () -> mailer.sendEmail("approver@example.com"));

            assertEquals("An SMTP Server has not been specified", exception.getMessage());
            assertTrue(messages.constructed().isEmpty(),
                    "No message should be created when the SMTP server is missing");
            transport.verify(() -> Transport.send(Mockito.any(Message.class)), Mockito.never());
        }
    }

    @Test
    public void sendEmailSplitsSemicolonSeparatedRecipients()
            throws Exception {
        setSmtpHost(SMTP_HOST);

        String requestId = "REQ-7";
        String reason = "Please review the quarter-end figures";
        String approvalURL = "https://eps.example.com/approve/REQ-7";

        User requester = mockUser("jdoe", "John Doe", "sender@example.com");

        ApprovalRequestMailer mailer = new ApprovalRequestMailer(
                approvers(new AccessRole.ApproverSummary("approver-1", "alice@example.com")),
                requester,
                mockPassword("reports@dbserver"),
                mockRequest(requestId, reason),
                approvalURL);

        List<MimeMessage> sent = sendAndCapture(mailer,
                "alice@example.com;bob@example.com;carol@example.com");

        assertEquals(1, sent.size());
        MimeMessage message = sent.get(0);

        // All three semicolon-separated addresses become TO recipients, in
        // the order they were supplied.
        Address[] recipients = message.getRecipients(Message.RecipientType.TO);
        assertEquals(3, recipients.length);
        assertEquals("alice@example.com", ((InternetAddress) recipients[0]).getAddress());
        assertEquals("bob@example.com", ((InternetAddress) recipients[1]).getAddress());
        assertEquals("carol@example.com", ((InternetAddress) recipients[2]).getAddress());

        // Splitting the recipients must not disturb the sender, subject or
        // body built by the constructor.
        assertEquals("sender@example.com", ((InternetAddress) message.getFrom()[0]).getAddress());
        assertEquals("EPS Access Request : " + requestId, message.getSubject());
        assertEquals(
                "jdoe (John Doe) has requested access to reports@dbserver for the following reason;\n\n"
                        + reason
                        + "\n\nPlease visit the URL below to approve or deny this request;\n\n"
                        + approvalURL,
                message.getContent());
    }

    @Test
    @SuppressWarnings("DoNotCall") // run() is called directly (not via start()) deliberately: it keeps the mail send on the test thread, making the test deterministic and fast.
    public void runContinuesAfterRecipientFailureAndCleansUp()
            throws Exception {
        setSmtpHost(SMTP_HOST);

        // A LinkedHashSet fixes the iteration order: the first recipient has
        // an address that InternetAddress refuses to parse, so only that
        // send fails.
        Set<AccessRole.ApproverSummary> approvers = new LinkedHashSet<>();
        approvers.add(new AccessRole.ApproverSummary("approver-1", "invalid address"));
        approvers.add(new AccessRole.ApproverSummary("approver-2", "bob@example.com"));

        ApprovalRequestMailer mailer = new ApprovalRequestMailer(
                approvers,
                mockUser("jdoe", "John Doe", "sender@example.com"),
                mockPassword("reports@dbserver"),
                mockRequest("REQ-9", "Reason"),
                "https://eps.example.com/approve/REQ-9");

        assertTrue(getActiveMailers().contains(mailer),
                "The constructor must register the mailer as active");

        List<MimeMessage> sent = new ArrayList<>();
        List<LogRecord> logged = new ArrayList<>();

        Logger logger = Logger.getLogger(ApprovalRequestMailer.class.getName());
        Level originalLevel = logger.getLevel();
        Handler captureHandler = new Handler() {
            @Override
            public void publish(final LogRecord record) {
                logged.add(record);
            }

            @Override
            public void flush() {
                // Nothing to flush.
            }

            @Override
            public void close() {
                // Nothing to close.
            }
        };

        try (MockedStatic<Transport> transport = mockStatic(Transport.class)) {
            transport.when(() -> Transport.send(Mockito.any(Message.class)))
                     .thenAnswer(invocation -> {
                         sent.add((MimeMessage) invocation.getArgument(0));
                         return null;
                     });

            logger.addHandler(captureHandler);
            logger.setLevel(Level.ALL);
            try {
                mailer.run();
            } finally {
                logger.removeHandler(captureHandler);
                logger.setLevel(originalLevel);
            }
        }

        // The failed recipient must not abort the loop: the second recipient
        // still receives exactly one message.
        assertEquals(1, sent.size());
        Address[] recipients = sent.get(0).getRecipients(Message.RecipientType.TO);
        assertEquals(1, recipients.length);
        assertEquals("bob@example.com", ((InternetAddress) recipients[0]).getAddress());

        // The failure is logged at SEVERE level with the offending address,
        // not silently swallowed.
        assertEquals(1, logged.size());
        LogRecord record = logged.get(0);
        assertEquals(Level.SEVERE, record.getLevel());
        assertTrue(record.getMessage().contains("invalid address"),
                "The log message must name the recipient that failed, but was: " + record.getMessage());
        assertTrue(record.getThrown() instanceof AddressException,
                "The logged throwable should be the AddressException from the bad recipient");

        // run() must deregister the mailer once it has finished.
        assertFalse(getActiveMailers().contains(mailer),
                "run() must remove the mailer from the active mailers list");
    }

    @Test
    @SuppressWarnings("DoNotCall") // run() is called directly to simulate an exceptional thread exit.
    public void runCleansUpWhenRecipientFailureIsAnError()
            throws Exception {
        setSmtpHost(SMTP_HOST);

        ApprovalRequestMailer mailer = new ApprovalRequestMailer(
                approvers(new AccessRole.ApproverSummary("approver-1", "approver@example.com")),
                mockUser("jdoe", "John Doe", "sender@example.com"),
                mockPassword("reports@dbserver"),
                mockRequest("REQ-9", "Reason"),
                "https://eps.example.com/approve/REQ-9") {
            @Override
            public void sendEmail(final String recipient) {
                throw new AssertionError("Simulated exceptional exit");
            }
        };

        assertTrue(getActiveMailers().contains(mailer),
                "The constructor must register the mailer as active");

        AssertionError error = assertThrows(AssertionError.class, mailer::run);
        assertEquals("Simulated exceptional exit", error.getMessage());
        assertFalse(getActiveMailers().contains(mailer),
                "run() must remove the mailer even when an Error escapes the recipient loop");
    }

    //------------------------

    /**
     * Builds a mailer for a standard requester/request and returns it. The
     * SMTP host must already have been seeded via {@link #setSmtpHost}.
     */
    private static ApprovalRequestMailer newMailerWithDefaultRequester()
            throws Exception {
        return new ApprovalRequestMailer(
                approvers(new AccessRole.ApproverSummary("approver-1", "approver@example.com")),
                mockUser("jdoe", "John Doe", "sender@example.com"),
                mockPassword("reports@dbserver"),
                mockRequest("REQ-1", "I need access"),
                "https://eps.example.com/approve/REQ-1");
    }

    /**
     * Sends via the mailer with {@link Transport} statically mocked, and
     * returns every message handed to {@code Transport.send}.
     */
    private static List<MimeMessage> sendAndCapture(final ApprovalRequestMailer mailer,
                                                    final String recipient)
            throws Exception {
        List<MimeMessage> sent = new ArrayList<>();

        try (MockedStatic<Transport> transport = mockStatic(Transport.class)) {
            transport.when(() -> Transport.send(Mockito.any(Message.class)))
                     .thenAnswer(invocation -> {
                         sent.add((MimeMessage) invocation.getArgument(0));
                         return null;
                     });

            mailer.sendEmail(recipient);
        }

        return sent;
    }

    private static User mockUser(final String userName, final String fullName, final String email) {
        User user = Mockito.mock(User.class);
        Mockito.when(user.getUserName()).thenReturn(userName);
        Mockito.when(user.getFullName()).thenReturn(fullName);
        Mockito.when(user.getEmail()).thenReturn(email);
        return user;
    }

    private static Password mockPassword(final String description) {
        Password password = Mockito.mock(Password.class);
        // The mailer embeds password.toString() in the message body; the
        // real implementation renders it as username@location.
        Mockito.when(password.toString()).thenReturn(description);
        return password;
    }

    private static RestrictedAccessRequest mockRequest(final String requestId, final String reason) {
        RestrictedAccessRequest request = Mockito.mock(RestrictedAccessRequest.class);
        Mockito.when(request.getRequestId()).thenReturn(requestId);
        Mockito.when(request.getReason()).thenReturn(reason);
        return request;
    }

    private static Set<AccessRole.ApproverSummary> approvers(final AccessRole.ApproverSummary... summaries) {
        return new LinkedHashSet<>(Arrays.asList(summaries));
    }

    /**
     * Sets (or, with {@code null}, clears) the smtphost configuration value
     * in the embedded test database, dropping any cached copy so that the
     * next read sees the new value.
     */
    private static void setSmtpHost(final String host)
            throws Exception {
        try (PreparedStatement ps = BOMFactory.getCurrentConntection().prepareStatement(
                "DELETE FROM configuration WHERE property_name = ?")) {
            ps.setString(1, SMTP_HOST_PROPERTY);
            ps.executeUpdate();
        }

        if (host != null) {
            try (PreparedStatement ps = BOMFactory.getCurrentConntection().prepareStatement(
                    "INSERT INTO configuration (property_name, property_value) VALUES (?, ?)")) {
                ps.setString(1, SMTP_HOST_PROPERTY);
                ps.setString(2, host);
                ps.executeUpdate();
            }
        }

        // ConfigurationDAO caches values for 30 seconds; drop any cached
        // entry so the mailer constructor reads the value just written.
        Field cacheField = ConfigurationDAO.class.getDeclaredField("cache");
        cacheField.setAccessible(true);
        @SuppressWarnings("unchecked")
        Map<String, ?> cache = (Map<String, ?>) cacheField.get(null);
        synchronized (cache) {
            cache.remove(SMTP_HOST_PROPERTY);
        }
    }

    /**
     * Access to the private static list of mailers currently working, used
     * to assert registration/deregistration and to reset state between tests.
     */
    @SuppressWarnings("unchecked")
    private static List<ApprovalRequestMailer> getActiveMailers()
            throws Exception {
        Field field = ApprovalRequestMailer.class.getDeclaredField("activeMailers");
        field.setAccessible(true);
        return (List<ApprovalRequestMailer>) field.get(null);
    }
}