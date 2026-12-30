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
import com.enterprisepasswordsafe.database.Group;
import com.enterprisepasswordsafe.database.User;
import com.enterprisepasswordsafe.database.UserDAO;
import com.enterprisepasswordsafe.engine.utils.PasswordGenerator;
import org.apache.commons.csv.CSVRecord;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.Mock;
import org.mockito.MockedStatic;
import org.mockito.junit.jupiter.MockitoExtension;

import javax.mail.Address;
import javax.mail.Message;
import javax.mail.MessagingException;
import javax.mail.Transport;
import javax.mail.internet.MimeMessage;
import java.security.GeneralSecurityException;
import java.util.Arrays;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.mockStatic;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

/**
 * Tests for {@link UserImporter}: CSV row parsing (username, full name,
 * email, user type and the optional password column), the required-field
 * and user-type validation errors, the generated-password and
 * privilege-transition handling performed after user creation, and the
 * optional credentials email sent via SMTP.
 */
@ExtendWith(MockitoExtension.class)
public class UserImporterTests {

    private static final String TEST_USERNAME = "testuser";
    private static final String TEST_FULL_NAME = "Test User";
    private static final String TEST_EMAIL = "testuser@example.com";
    private static final String TEST_PASSWORD = "password123";
    private static final String GENERATED_PASSWORD = "generated1";

    private static final String SMTP_HOST = "smtp.example.com";
    private static final String SMTP_FROM = "sender@example.com";

    @Mock
    UserDAO mockUserDAO;
    @Mock
    UserPriviledgeTransitioner mockUserPriviledgeTransitioner;
    @Mock
    PasswordGenerator mockPasswordGenerator;
    @Mock
    Group mockAdminGroup;
    @Mock
    User mockImportingUser;

    private UserImporter instanceUnderTest;

    @BeforeEach
    public void setUp() {
        instanceUnderTest = new UserImporter(mockUserDAO, mockUserPriviledgeTransitioner);
    }

    /**
     * Builds a CSV record that iterates over exactly the given values,
     * which is all {@link UserImporter#importData} consumes from it.
     */
    private static CSVRecord csvRecord(final String... values) {
        CSVRecord record = mock(CSVRecord.class);
        when(record.iterator()).thenReturn(Arrays.asList(values).iterator());
        return record;
    }

    @Test
    public void importData_emptyRecordIsNoOp() throws Exception {
        instanceUnderTest.importData(mockImportingUser, mockAdminGroup, mockPasswordGenerator,
                csvRecord());

        verifyNoInteractions(mockUserDAO, mockPasswordGenerator, mockUserPriviledgeTransitioner);
    }

    @Test
    public void importData_missingFullNameIsRejected() {
        GeneralSecurityException thrown = assertThrows(GeneralSecurityException.class,
                () -> instanceUnderTest.importData(mockImportingUser, mockAdminGroup,
                        mockPasswordGenerator, csvRecord(TEST_USERNAME)));

        assertEquals("The user " + TEST_USERNAME + " does not have a full name specified.",
                thrown.getMessage());
        verifyNoInteractions(mockUserDAO, mockPasswordGenerator, mockUserPriviledgeTransitioner);
    }

    @Test
    public void importData_missingEmailIsRejected() {
        // The username is trimmed when it is quoted into the error message.
        GeneralSecurityException thrown = assertThrows(GeneralSecurityException.class,
                () -> instanceUnderTest.importData(mockImportingUser, mockAdminGroup,
                        mockPasswordGenerator, csvRecord("  " + TEST_USERNAME + "  ", TEST_FULL_NAME)));

        assertEquals("The user " + TEST_USERNAME + " does not have an email address specified.",
                thrown.getMessage());
        verifyNoInteractions(mockUserDAO, mockPasswordGenerator, mockUserPriviledgeTransitioner);
    }

    @Test
    public void importData_blankFullNameAndEmailAreTrimmedButAccepted() throws Exception {
        User createdUser = mock(User.class);
        when(mockUserDAO.createUser(mockImportingUser, TEST_USERNAME, "", TEST_PASSWORD, ""))
                .thenReturn(createdUser);

        instanceUnderTest.importData(mockImportingUser, mockAdminGroup, mockPasswordGenerator,
                csvRecord("  " + TEST_USERNAME + "  ", "   ", "   ", "N", TEST_PASSWORD));

        // Blank values are currently trimmed rather than rejected, so the
        // user is created with empty full name and email.
        verify(mockUserDAO).createUser(mockImportingUser, TEST_USERNAME, "", TEST_PASSWORD, "");
        verify(mockUserDAO, never()).update(any(User.class));
        verifyNoInteractions(mockUserPriviledgeTransitioner);
    }

    @Test
    public void importData_absentUserTypeDefaultsToNormal() throws Exception {
        User createdUser = mock(User.class);
        when(mockUserDAO.createUser(any(), any(), any(), any(), any())).thenReturn(createdUser);
        when(mockPasswordGenerator.getRandomPassword()).thenReturn(GENERATED_PASSWORD);

        // Only three columns: no user type and no password columns at all.
        instanceUnderTest.importData(mockImportingUser, mockAdminGroup, mockPasswordGenerator,
                csvRecord(TEST_USERNAME, TEST_FULL_NAME, TEST_EMAIL));

        verify(mockUserDAO).createUser(mockImportingUser, TEST_USERNAME, TEST_FULL_NAME,
                GENERATED_PASSWORD, TEST_EMAIL);
        verifyNoInteractions(mockUserPriviledgeTransitioner);
    }

    @Test
    public void importData_blankUserTypeDefaultsToNormal() throws Exception {
        User createdUser = mock(User.class);
        when(mockUserDAO.createUser(mockImportingUser, TEST_USERNAME, TEST_FULL_NAME,
                TEST_PASSWORD, TEST_EMAIL)).thenReturn(createdUser);

        instanceUnderTest.importData(mockImportingUser, mockAdminGroup, mockPasswordGenerator,
                csvRecord(TEST_USERNAME, TEST_FULL_NAME, TEST_EMAIL, "   ", TEST_PASSWORD));

        verify(mockUserDAO).createUser(mockImportingUser, TEST_USERNAME, TEST_FULL_NAME,
                TEST_PASSWORD, TEST_EMAIL);
        verifyNoInteractions(mockUserPriviledgeTransitioner);
    }

    @Test
    public void importData_NUserTypeKeepsTheUserNormal() throws Exception {
        User createdUser = mock(User.class);
        when(mockUserDAO.createUser(mockImportingUser, TEST_USERNAME, TEST_FULL_NAME,
                TEST_PASSWORD, TEST_EMAIL)).thenReturn(createdUser);

        instanceUnderTest.importData(mockImportingUser, mockAdminGroup, mockPasswordGenerator,
                csvRecord(TEST_USERNAME, TEST_FULL_NAME, TEST_EMAIL, "N", TEST_PASSWORD));

        verify(mockUserDAO).createUser(mockImportingUser, TEST_USERNAME, TEST_FULL_NAME,
                TEST_PASSWORD, TEST_EMAIL);
        verifyNoInteractions(mockUserPriviledgeTransitioner);
    }

    @Test
    public void importData_PUserTypeBecomesSubadmin() throws Exception {
        User createdUser = mock(User.class);
        when(mockUserDAO.createUser(mockImportingUser, TEST_USERNAME, TEST_FULL_NAME,
                TEST_PASSWORD, TEST_EMAIL)).thenReturn(createdUser);

        instanceUnderTest.importData(mockImportingUser, mockAdminGroup, mockPasswordGenerator,
                csvRecord(TEST_USERNAME, TEST_FULL_NAME, TEST_EMAIL, "P", TEST_PASSWORD));

        verify(mockUserPriviledgeTransitioner)
                .makeSubadmin(mockImportingUser, mockAdminGroup, createdUser);
        verify(mockUserPriviledgeTransitioner, never()).makeAdmin(any(), any(), any());
    }

    @Test
    public void importData_EUserTypeBecomesAdmin() throws Exception {
        User createdUser = mock(User.class);
        when(mockUserDAO.createUser(mockImportingUser, TEST_USERNAME, TEST_FULL_NAME,
                TEST_PASSWORD, TEST_EMAIL)).thenReturn(createdUser);

        instanceUnderTest.importData(mockImportingUser, mockAdminGroup, mockPasswordGenerator,
                csvRecord(TEST_USERNAME, TEST_FULL_NAME, TEST_EMAIL, "E", TEST_PASSWORD));

        verify(mockUserPriviledgeTransitioner)
                .makeAdmin(mockImportingUser, mockAdminGroup, createdUser);
        verify(mockUserPriviledgeTransitioner, never()).makeSubadmin(any(), any(), any());
    }

    @Test
    public void importData_unknownUserTypeIsRejected() {
        // Only the first character is inspected and only upper case E, P
        // and N are recognised, so unknown and lower case values fail.
        for (String userType : List.of("X", "subadmin", "n", "e", "p")) {
            GeneralSecurityException thrown = assertThrows(GeneralSecurityException.class,
                    () -> instanceUnderTest.importData(mockImportingUser, mockAdminGroup,
                            mockPasswordGenerator,
                            csvRecord(TEST_USERNAME, TEST_FULL_NAME, TEST_EMAIL, userType,
                                    TEST_PASSWORD)),
                    "Expected user type '" + userType + "' to be rejected.");
            assertEquals("User type unknown - " + userType, thrown.getMessage());
        }

        verifyNoInteractions(mockUserDAO, mockPasswordGenerator, mockUserPriviledgeTransitioner);
    }

    @Test
    public void importData_omittedPasswordIsGeneratedAndForcesChangeAtNextLogin()
            throws Exception {
        User createdUser = mock(User.class);
        when(mockUserDAO.createUser(mockImportingUser, TEST_USERNAME, TEST_FULL_NAME,
                GENERATED_PASSWORD, TEST_EMAIL)).thenReturn(createdUser);
        when(mockPasswordGenerator.getRandomPassword()).thenReturn(GENERATED_PASSWORD);

        // Four columns: the password column is missing entirely.
        instanceUnderTest.importData(mockImportingUser, mockAdminGroup, mockPasswordGenerator,
                csvRecord(TEST_USERNAME, TEST_FULL_NAME, TEST_EMAIL, "N"));

        verify(mockPasswordGenerator).getRandomPassword();
        verify(mockUserDAO).createUser(mockImportingUser, TEST_USERNAME, TEST_FULL_NAME,
                GENERATED_PASSWORD, TEST_EMAIL);
        verify(createdUser).forcePasswordChangeAtNextLogin();
        verify(mockUserDAO).update(createdUser);
    }

    @Test
    public void importData_explicitPasswordIsUsedWithoutForcingChange() throws Exception {
        User createdUser = mock(User.class);
        when(mockUserDAO.createUser(mockImportingUser, TEST_USERNAME, TEST_FULL_NAME,
                TEST_PASSWORD, TEST_EMAIL)).thenReturn(createdUser);

        instanceUnderTest.importData(mockImportingUser, mockAdminGroup, mockPasswordGenerator,
                csvRecord(TEST_USERNAME, TEST_FULL_NAME, TEST_EMAIL, "N", "  " + TEST_PASSWORD + "  "));

        // The explicit (trimmed) password is used and no update is needed.
        verify(mockUserDAO).createUser(mockImportingUser, TEST_USERNAME, TEST_FULL_NAME,
                TEST_PASSWORD, TEST_EMAIL);
        verifyNoInteractions(mockPasswordGenerator);
        verify(createdUser, never()).forcePasswordChangeAtNextLogin();
        verify(mockUserDAO, never()).update(any(User.class));
    }

    @Test
    public void importData_nullEmailAddressSkipsEmail() throws Exception {
        User createdUser = mock(User.class);
        // No email stubbed: the created user has no email address.
        when(mockUserDAO.createUser(any(), any(), any(), any(), any())).thenReturn(createdUser);
        when(mockPasswordGenerator.getRandomPassword()).thenReturn(GENERATED_PASSWORD);

        try (MockedStatic<Transport> transport = mockStatic(Transport.class);
                MockedStatic<ConfigurationDAO> configuration = mockStatic(ConfigurationDAO.class)) {
            instanceUnderTest.importData(mockImportingUser, mockAdminGroup, mockPasswordGenerator,
                    csvRecord(TEST_USERNAME, TEST_FULL_NAME, ""));

            // Without an email address neither the configuration nor mail
            // is touched at all.
            transport.verifyNoInteractions();
            configuration.verifyNoInteractions();
        }
    }

    @Test
    public void importData_emptyEmailAddressSkipsEmail() throws Exception {
        User createdUser = mock(User.class);
        when(createdUser.getEmail()).thenReturn("");
        when(mockUserDAO.createUser(any(), any(), any(), any(), any())).thenReturn(createdUser);
        when(mockPasswordGenerator.getRandomPassword()).thenReturn(GENERATED_PASSWORD);

        try (MockedStatic<Transport> transport = mockStatic(Transport.class);
                MockedStatic<ConfigurationDAO> configuration = mockStatic(ConfigurationDAO.class)) {
            instanceUnderTest.importData(mockImportingUser, mockAdminGroup, mockPasswordGenerator,
                    csvRecord(TEST_USERNAME, TEST_FULL_NAME, ""));

            transport.verifyNoInteractions();
            configuration.verifyNoInteractions();
        }
    }

    @Test
    public void importData_missingSmtpHostSkipsEmail() throws Exception {
        User createdUser = mock(User.class);
        when(createdUser.getEmail()).thenReturn(TEST_EMAIL);
        when(mockUserDAO.createUser(any(), any(), any(), any(), any())).thenReturn(createdUser);
        when(mockPasswordGenerator.getRandomPassword()).thenReturn(GENERATED_PASSWORD);

        try (MockedStatic<Transport> transport = mockStatic(Transport.class);
                MockedStatic<ConfigurationDAO> configuration = mockStatic(ConfigurationDAO.class)) {
            configuration.when(() -> ConfigurationDAO.getValue(ConfigurationOption.SMTP_HOST))
                    .thenReturn(null);

            instanceUnderTest.importData(mockImportingUser, mockAdminGroup, mockPasswordGenerator,
                    csvRecord(TEST_USERNAME, TEST_FULL_NAME, TEST_EMAIL));

            transport.verifyNoInteractions();
            configuration.verify(() -> ConfigurationDAO.getValue(ConfigurationOption.SMTP_FROM),
                    never());
        }
    }

    @Test
    public void importData_emptySmtpHostSkipsEmail() throws Exception {
        User createdUser = mock(User.class);
        when(createdUser.getEmail()).thenReturn(TEST_EMAIL);
        when(mockUserDAO.createUser(any(), any(), any(), any(), any())).thenReturn(createdUser);
        when(mockPasswordGenerator.getRandomPassword()).thenReturn(GENERATED_PASSWORD);

        try (MockedStatic<Transport> transport = mockStatic(Transport.class);
                MockedStatic<ConfigurationDAO> configuration = mockStatic(ConfigurationDAO.class)) {
            configuration.when(() -> ConfigurationDAO.getValue(ConfigurationOption.SMTP_HOST))
                    .thenReturn("");

            instanceUnderTest.importData(mockImportingUser, mockAdminGroup, mockPasswordGenerator,
                    csvRecord(TEST_USERNAME, TEST_FULL_NAME, TEST_EMAIL));

            transport.verifyNoInteractions();
            configuration.verify(() -> ConfigurationDAO.getValue(ConfigurationOption.SMTP_FROM),
                    never());
        }
    }

    @Test
    public void importData_sendsConfiguredCredentialsEmail() throws Exception {
        User createdUser = mock(User.class);
        when(createdUser.getEmail()).thenReturn(TEST_EMAIL);
        when(createdUser.getFullName()).thenReturn(TEST_FULL_NAME);
        when(createdUser.getUserName()).thenReturn(TEST_USERNAME);
        when(mockUserDAO.createUser(any(), any(), any(), any(), any())).thenReturn(createdUser);
        when(mockPasswordGenerator.getRandomPassword()).thenReturn(GENERATED_PASSWORD);

        try (MockedStatic<Transport> transport = mockStatic(Transport.class);
                MockedStatic<ConfigurationDAO> configuration = mockStatic(ConfigurationDAO.class)) {
            configuration.when(() -> ConfigurationDAO.getValue(ConfigurationOption.SMTP_HOST))
                    .thenReturn(SMTP_HOST);
            configuration.when(() -> ConfigurationDAO.getValue(ConfigurationOption.SMTP_FROM))
                    .thenReturn(SMTP_FROM);

            instanceUnderTest.importData(mockImportingUser, mockAdminGroup, mockPasswordGenerator,
                    csvRecord(TEST_USERNAME, TEST_FULL_NAME, TEST_EMAIL));

            ArgumentCaptor<Message> sent = ArgumentCaptor.forClass(Message.class);
            transport.verify(() -> Transport.send(sent.capture()));

            MimeMessage message = (MimeMessage) sent.getValue();
            assertEquals(1, message.getFrom().length);
            assertEquals(SMTP_FROM, message.getFrom()[0].toString());

            Address[] recipients = message.getRecipients(Message.RecipientType.TO);
            assertEquals(1, recipients.length);
            assertEquals(TEST_EMAIL, recipients[0].toString());

            assertEquals("Enterprise Password Safe Account", message.getSubject());

            String body = (String) message.getContent();
            assertTrue(body.contains("Dear " + TEST_FULL_NAME), body);
            assertTrue(body.contains("Username : " + TEST_USERNAME), body);
            assertTrue(body.contains("Password : " + GENERATED_PASSWORD), body);
        }
    }

    @Test
    public void importData_messagingExceptionFromTransportPropagates() throws Exception {
        User createdUser = mock(User.class);
        when(createdUser.getEmail()).thenReturn(TEST_EMAIL);
        when(mockUserDAO.createUser(any(), any(), any(), any(), any())).thenReturn(createdUser);
        when(mockPasswordGenerator.getRandomPassword()).thenReturn(GENERATED_PASSWORD);

        try (MockedStatic<Transport> transport = mockStatic(Transport.class);
                MockedStatic<ConfigurationDAO> configuration = mockStatic(ConfigurationDAO.class)) {
            configuration.when(() -> ConfigurationDAO.getValue(ConfigurationOption.SMTP_HOST))
                    .thenReturn(SMTP_HOST);
            configuration.when(() -> ConfigurationDAO.getValue(ConfigurationOption.SMTP_FROM))
                    .thenReturn(SMTP_FROM);
            transport.when(() -> Transport.send(any(Message.class)))
                    .thenThrow(new MessagingException("SMTP server unavailable"));

            MessagingException thrown = assertThrows(MessagingException.class,
                    () -> instanceUnderTest.importData(mockImportingUser, mockAdminGroup,
                            mockPasswordGenerator,
                            csvRecord(TEST_USERNAME, TEST_FULL_NAME, TEST_EMAIL)));
            assertEquals("SMTP server unavailable", thrown.getMessage());
        }
    }
}