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

package com.enterprisepasswordsafe.ui.web.servlets;

import com.enterprisepasswordsafe.database.User;
import com.enterprisepasswordsafe.database.UserDAO;
import com.enterprisepasswordsafe.engine.configuration.TestJDBCConfiguration;
import com.enterprisepasswordsafe.ui.web.utils.SecurityUtils;

import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.Mock;
import org.mockito.MockedStatic;
import org.mockito.junit.jupiter.MockitoExtension;

import javax.servlet.RequestDispatcher;
import javax.servlet.ServletException;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import javax.servlet.http.HttpSession;
import java.security.GeneralSecurityException;
import java.sql.SQLException;
import java.util.HashMap;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.lenient;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.mockStatic;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * Tests for {@link CreateNewUser}: the duplicate-username gate in front of
 * {@code UserDAO.createUser}, the validation-forward path back to
 * {@code /admin/CreateUser}, the null-email-to-empty-string coercion, the
 * success redirect to {@code /admin/User?userId=<new-id>}, and the
 * ServletException wrapping of SQL/security failures.
 *
 * <p>
 * The happy paths run against a real embedded Derby database (booted by
 * {@link TestJDBCConfiguration#forceTestingConfiguration()}), so created
 * users are read back through the DAO. The rejection paths mock
 * {@link UserDAO} statically and assert the servlet never called
 * {@code createUser}, which pins "no user created" directly.
 * </p>
 *
 * <p>
 * Issue proposal 5 (a non-admin request to {@code /admin/CreateNewUser} is
 * denied before user creation) is deliberately NOT duplicated here: the
 * servlet performs no role check of its own — denial happens in the
 * {@code RoleFilter} instance guarding {@code /admin/*} — and that denial
 * is already covered by
 * {@code com.enterprisepasswordsafe.ui.web.servletfilter.RoleFilterTests}
 * (see {@code testDeniesSessionWithoutAdminFlagOnAdminAreaFilter}, added
 * for issue #286).
 * </p>
 */
@ExtendWith(MockitoExtension.class)
public class CreateNewUserTests {

    private static final String CREATE_USER_PAGE = "/admin/CreateUser";

    @Mock
    HttpServletRequest request;
    @Mock
    HttpServletResponse response;
    @Mock
    HttpSession session;
    @Mock
    RequestDispatcher dispatcher;

    private final CreateNewUser servlet = new CreateNewUser();

    /**
     * The request parameters the servlet should see for the test; anything
     * absent reads as null, exactly like an unsupplied form field.
     */
    private final Map<String, String> parameters = new HashMap<>();

    @BeforeAll
    public static void initialiseDatabase() throws Exception {
        TestJDBCConfiguration.forceTestingConfiguration();
    }

    @BeforeEach
    public void stubParameterLookup() {
        parameters.clear();
        lenient().when(request.getParameter(anyString()))
                .thenAnswer(invocation -> parameters.get(invocation.getArgument(0, String.class)));
    }

    /**
     * A fully valid set of form fields; individual tests remove or alter
     * the entries they need.
     */
    private void validParameters(final String username) {
        parameters.put("username", username);
        parameters.put("fn", "Alice Example");
        parameters.put("em", "alice@example.com");
        parameters.put("password_1", "Password1!");
        parameters.put("password_2", "Password1!");
    }

    /**
     * The decrypted seeded admin user (password "admin"), used as the
     * remote/creating user in the database-backed tests.
     */
    private User adminUser() throws Exception {
        User admin = UserDAO.getInstance().getByName("admin");
        assertNotNull(admin, "The seeded admin user must exist");
        admin.decryptAccessKey("admin");
        return admin;
    }

    //------------------------
    // Servlet contract
    //------------------------

    @Test
    public void servletPublishesItsErrorPageAndInfo() {
        assertEquals(CREATE_USER_PAGE, servlet.getErrorPage(request));
        assertEquals("Creates a new user", servlet.getServletInfo());
    }

    //------------------------
    // Duplicate usernames (issue item 1)
    //------------------------

    @Test
    public void duplicateUsernameIsRejectedWithoutCallingCreateUser()
            throws Exception {
        validParameters("alice");

        User existingUser = mock(User.class);
        try (MockedStatic<UserDAO> userDAOStatic = mockStatic(UserDAO.class)) {
            UserDAO dao = mock(UserDAO.class);
            userDAOStatic.when(UserDAO::getInstance).thenReturn(dao);
            when(dao.getByName("alice")).thenReturn(existingUser);

            ServletException thrown = assertThrows(ServletException.class,
                    () -> servlet.doPost(request, response));

            assertEquals("The username specified (alice) has already been used."
                    + " Please use a different username.", thrown.getMessage());
            // The rejection must happen before any creation attempt.
            verify(dao, never()).createUser(any(), any(), any(), any(), any());
        }

        verify(response, never()).sendRedirect(anyString());
        verify(request, never()).getRequestDispatcher(anyString());
    }

    /**
     * Issue item 1, second half: a missing username must take the
     * validation-forward path rather than an unchecked DAO/null failure.
     * This runs against the real DAO to pin that {@code getByName(null)}
     * really is harmless (it binds a null parameter and finds no row), so
     * the servlet reaches the validation branch instead of blowing up.
     */
    @Test
    public void missingUsernameIsHandledByValidationRatherThanAFailingDaoLookup()
            throws Exception {
        // No username parameter at all: the request supplies null.
        parameters.put("fn", "Alice Example");
        parameters.put("em", "alice@example.com");
        parameters.put("password_1", "Password1!");
        parameters.put("password_2", "Password1!");
        when(request.getSession(true)).thenReturn(session);
        when(request.getRequestDispatcher(CREATE_USER_PAGE)).thenReturn(dispatcher);

        servlet.doPost(request, response);

        verify(session).setAttribute(BaseServlet.ERROR_ATTRIBUTE,
                "A username was not specified.");
        verify(dispatcher).forward(request, response);
        verify(response, never()).sendRedirect(anyString());
    }

    //------------------------
    // Validation forwards (issue item 2)
    //------------------------

    @Test
    public void nullFullNameForwardsToTheCreateUserPageWithAnError()
            throws Exception {
        parameters.put("username", "alice");
        // fn deliberately absent.
        parameters.put("em", "alice@example.com");
        parameters.put("password_1", "Password1!");
        parameters.put("password_2", "Password1!");
        stubForwardPath();

        try (MockedStatic<UserDAO> userDAOStatic = mockStatic(UserDAO.class)) {
            UserDAO dao = mock(UserDAO.class);
            userDAOStatic.when(UserDAO::getInstance).thenReturn(dao);

            servlet.doPost(request, response);

            verify(dao, never()).createUser(any(), any(), any(), any(), any());
        }

        verify(session).setAttribute(BaseServlet.ERROR_ATTRIBUTE,
                "The users full name was not specified.");
        verify(response, never()).sendRedirect(anyString());
    }

    @Test
    public void blankFullNameForwardsToTheCreateUserPageWithAnError()
            throws Exception {
        parameters.put("username", "alice");
        parameters.put("fn", "");
        parameters.put("em", "alice@example.com");
        parameters.put("password_1", "Password1!");
        parameters.put("password_2", "Password1!");
        stubForwardPath();

        try (MockedStatic<UserDAO> userDAOStatic = mockStatic(UserDAO.class)) {
            UserDAO dao = mock(UserDAO.class);
            userDAOStatic.when(UserDAO::getInstance).thenReturn(dao);

            servlet.doPost(request, response);

            verify(dao, never()).createUser(any(), any(), any(), any(), any());
        }

        verify(session).setAttribute(BaseServlet.ERROR_ATTRIBUTE,
                "The users full name was not specified.");
        verify(response, never()).sendRedirect(anyString());
    }

    @Test
    public void missingPasswordForwardsToTheCreateUserPageWithTheMismatchError()
            throws Exception {
        parameters.put("username", "alice");
        parameters.put("fn", "Alice Example");
        parameters.put("em", "alice@example.com");
        // password_1 deliberately absent; only the second half supplied.
        parameters.put("password_2", "Password1!");
        stubForwardPath();

        try (MockedStatic<UserDAO> userDAOStatic = mockStatic(UserDAO.class)) {
            UserDAO dao = mock(UserDAO.class);
            userDAOStatic.when(UserDAO::getInstance).thenReturn(dao);

            servlet.doPost(request, response);

            verify(dao, never()).createUser(any(), any(), any(), any(), any());
        }

        verify(session).setAttribute(BaseServlet.ERROR_ATTRIBUTE,
                "The passwords you typed did not match.");
        verify(response, never()).sendRedirect(anyString());
    }

    @Test
    public void mismatchedPasswordsForwardToTheCreateUserPageWithTheMismatchError()
            throws Exception {
        validParameters("alice");
        parameters.put("password_2", "Password2!");
        stubForwardPath();

        try (MockedStatic<UserDAO> userDAOStatic = mockStatic(UserDAO.class)) {
            UserDAO dao = mock(UserDAO.class);
            userDAOStatic.when(UserDAO::getInstance).thenReturn(dao);

            servlet.doPost(request, response);

            verify(dao, never()).createUser(any(), any(), any(), any(), any());
        }

        verify(session).setAttribute(BaseServlet.ERROR_ATTRIBUTE,
                "The passwords you typed did not match.");
        verify(response, never()).sendRedirect(anyString());
    }

    //------------------------
    // Success path (issue item 3)
    //------------------------

    @Test
    public void validInputCreatesTheUserAsTheRemoteUserAndRedirectsToTheNewUser()
            throws Exception {
        validParameters("alice");
        User remoteUser = mock(User.class);
        User newUser = mock(User.class);
        when(newUser.getId()).thenReturn("42");
        lenient().when(request.getSession(true)).thenReturn(session);
        lenient().when(request.getContextPath()).thenReturn("");

        try (MockedStatic<UserDAO> userDAOStatic = mockStatic(UserDAO.class);
                MockedStatic<SecurityUtils> securityUtils = mockStatic(SecurityUtils.class)) {
            UserDAO dao = mock(UserDAO.class);
            userDAOStatic.when(UserDAO::getInstance).thenReturn(dao);
            securityUtils.when(() -> SecurityUtils.getRemoteUser(request)).thenReturn(remoteUser);
            when(dao.createUser(remoteUser, "alice", "Alice Example", "Password1!",
                    "alice@example.com")).thenReturn(newUser);

            servlet.doPost(request, response);
        }

        // The success message and the redirect to the new user's page.
        verify(session).setAttribute(BaseServlet.MESSAGE_ATTRIBUTE,
                "The user was successfully created.");
        verify(session, never()).setAttribute(eq(BaseServlet.ERROR_ATTRIBUTE), anyString());
        verify(response).sendRedirect("/admin/User?userId=42");
    }

    @Test
    public void nullEmailIsCoercedToAnEmptyStringBeforeCreation()
            throws Exception {
        validParameters("alice");
        parameters.remove("em");
        User remoteUser = mock(User.class);
        User newUser = mock(User.class);
        when(newUser.getId()).thenReturn("43");
        lenient().when(request.getSession(true)).thenReturn(session);
        lenient().when(request.getContextPath()).thenReturn("");

        UserDAO dao = mock(UserDAO.class);
        try (MockedStatic<UserDAO> userDAOStatic = mockStatic(UserDAO.class);
                MockedStatic<SecurityUtils> securityUtils = mockStatic(SecurityUtils.class)) {
            userDAOStatic.when(UserDAO::getInstance).thenReturn(dao);
            securityUtils.when(() -> SecurityUtils.getRemoteUser(request)).thenReturn(remoteUser);
            when(dao.createUser(remoteUser, "alice", "Alice Example", "Password1!", ""))
                    .thenReturn(newUser);

            servlet.doPost(request, response);
        }

        // The absent email parameter was coerced to the empty string.
        verify(dao).createUser(remoteUser, "alice", "Alice Example", "Password1!", "");
        verify(session).setAttribute(BaseServlet.MESSAGE_ATTRIBUTE,
                "The user was successfully created.");
        verify(response).sendRedirect("/admin/User?userId=43");
    }

    /**
     * The real-database happy path: a valid submission creates a real user
     * (as the remote user), the success message is set, and the redirect
     * carries the id of the user that was actually persisted.
     */
    @Test
    public void validInputCreatesARealUserAndRedirectsToItsId()
            throws Exception {
        final String username = "cnu-" + System.nanoTime();
        validParameters(username);
        User admin = adminUser();
        lenient().when(request.getSession(true)).thenReturn(session);
        lenient().when(request.getContextPath()).thenReturn("");

        try (MockedStatic<SecurityUtils> securityUtils = mockStatic(SecurityUtils.class)) {
            securityUtils.when(() -> SecurityUtils.getRemoteUser(request)).thenReturn(admin);

            servlet.doPost(request, response);
        }

        verify(session).setAttribute(BaseServlet.MESSAGE_ATTRIBUTE,
                "The user was successfully created.");

        ArgumentCaptor<String> redirectCaptor = ArgumentCaptor.forClass(String.class);
        verify(response).sendRedirect(redirectCaptor.capture());
        String redirect = redirectCaptor.getValue();
        assertTrue(redirect.startsWith("/admin/User?userId="),
                "The redirect should target the new user's page: " + redirect);
        String createdUserId = redirect.substring("/admin/User?userId=".length());

        // The user must really exist in the database, with the id the
        // redirect points at.
        User created = UserDAO.getInstance().getByName(username);
        assertNotNull(created, "The user should have been persisted");
        assertEquals(createdUserId, created.getId());
        assertEquals("Alice Example", created.getFullName());
        assertEquals("alice@example.com", created.getEmail());
    }

    //------------------------
    // Failure wrapping (issue item 4)
    //------------------------

    @Test
    public void sqlFailureDuringCreationIsWrappedInAServletExceptionWithoutSuccessRedirect()
            throws Exception {
        validParameters("alice");
        User remoteUser = mock(User.class);
        SQLException failure = new SQLException("the database went away");
        lenient().when(request.getSession(true)).thenReturn(session);

        try (MockedStatic<UserDAO> userDAOStatic = mockStatic(UserDAO.class);
                MockedStatic<SecurityUtils> securityUtils = mockStatic(SecurityUtils.class)) {
            UserDAO dao = mock(UserDAO.class);
            userDAOStatic.when(UserDAO::getInstance).thenReturn(dao);
            securityUtils.when(() -> SecurityUtils.getRemoteUser(request)).thenReturn(remoteUser);
            when(dao.createUser(any(), any(), any(), any(), any())).thenThrow(failure);

            ServletException thrown = assertThrows(ServletException.class,
                    () -> servlet.doPost(request, response));

            assertEquals("The user could not be added due to an error.", thrown.getMessage());
            assertEquals(failure, thrown.getCause());
        }

        verify(session, never()).setAttribute(eq(BaseServlet.MESSAGE_ATTRIBUTE), anyString());
        verify(response, never()).sendRedirect(anyString());
    }

    @Test
    public void securityFailureDuringCreationIsWrappedInAServletExceptionWithoutSuccessRedirect()
            throws Exception {
        validParameters("alice");
        User remoteUser = mock(User.class);
        GeneralSecurityException failure = new GeneralSecurityException("key trouble");
        lenient().when(request.getSession(true)).thenReturn(session);

        try (MockedStatic<UserDAO> userDAOStatic = mockStatic(UserDAO.class);
                MockedStatic<SecurityUtils> securityUtils = mockStatic(SecurityUtils.class)) {
            UserDAO dao = mock(UserDAO.class);
            userDAOStatic.when(UserDAO::getInstance).thenReturn(dao);
            securityUtils.when(() -> SecurityUtils.getRemoteUser(request)).thenReturn(remoteUser);
            when(dao.createUser(any(), any(), any(), any(), any())).thenThrow(failure);

            ServletException thrown = assertThrows(ServletException.class,
                    () -> servlet.doPost(request, response));

            assertEquals("The user could not be added due to an error.", thrown.getMessage());
            assertEquals(failure, thrown.getCause());
        }

        verify(session, never()).setAttribute(eq(BaseServlet.MESSAGE_ATTRIBUTE), anyString());
        verify(response, never()).sendRedirect(anyString());
    }

    //------------------------
    // Characterisation of a production bug (do not "fix" in the servlet
    // without updating this test)
    //------------------------

    /**
     * Characterisation of a genuine production bug: the validation in
     * {@code doPost} is an {@code else if} ladder in which the
     * {@code email == null} branch (which coerces the email to an empty
     * string) sits between the full-name check and the password check.
     * When the email parameter is null, the ladder short-circuits at the
     * email branch and the password validation is skipped entirely — so a
     * submission with null email and mismatched passwords reaches
     * {@code UserDAO.createUser} with the first password, instead of being
     * rejected. The issue text ("null email becomes an empty string")
     * describes the coercion, but the validation bypass it drags along is
     * clearly unintended; it is characterised here, not fixed.
     */
    @Test
    public void nullEmailWithMismatchedPasswordsBypassesPasswordValidation()
            throws Exception {
        validParameters("alice");
        parameters.remove("em");
        parameters.put("password_2", "Password2!");
        User remoteUser = mock(User.class);
        User newUser = mock(User.class);
        when(newUser.getId()).thenReturn("44");
        lenient().when(request.getSession(true)).thenReturn(session);
        lenient().when(request.getContextPath()).thenReturn("");

        try (MockedStatic<UserDAO> userDAOStatic = mockStatic(UserDAO.class);
                MockedStatic<SecurityUtils> securityUtils = mockStatic(SecurityUtils.class)) {
            UserDAO dao = mock(UserDAO.class);
            userDAOStatic.when(UserDAO::getInstance).thenReturn(dao);
            securityUtils.when(() -> SecurityUtils.getRemoteUser(request)).thenReturn(remoteUser);
            when(dao.createUser(remoteUser, "alice", "Alice Example", "Password1!", ""))
                    .thenReturn(newUser);

            servlet.doPost(request, response);

            // BUG: despite the mismatched passwords, creation proceeds.
            verify(dao).createUser(remoteUser, "alice", "Alice Example", "Password1!", "");
        }

        // No error message was generated, and the user is sent on to the
        // (nonexistent) new user's page.
        verify(session, never()).setAttribute(eq(BaseServlet.ERROR_ATTRIBUTE), anyString());
        verify(response).sendRedirect("/admin/User?userId=44");
    }

    //------------------------
    // Helpers
    //------------------------

    /**
     * Stubs the forward path used by the validation branches: a real
     * session (for the error attribute set by {@code ServletUtils}) and a
     * dispatcher for the {@code /admin/CreateUser} forward.
     */
    private void stubForwardPath() {
        when(request.getSession(true)).thenReturn(session);
        when(request.getRequestDispatcher(CREATE_USER_PAGE)).thenReturn(dispatcher);
    }
}