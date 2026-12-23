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

import com.enterprisepasswordsafe.database.ConfigurationDAO;
import com.enterprisepasswordsafe.database.ConfigurationOption;
import com.enterprisepasswordsafe.database.Password;
import com.enterprisepasswordsafe.database.PasswordDAO;
import com.enterprisepasswordsafe.database.User;
import com.enterprisepasswordsafe.database.UserDAO;
import com.enterprisepasswordsafe.engine.configuration.TestJDBCConfiguration;
import com.enterprisepasswordsafe.engine.tests.utils.PasswordTestUtils;
import com.enterprisepasswordsafe.ui.web.utils.NavigationException;
import com.enterprisepasswordsafe.ui.web.utils.RestrictedAccessEnforcer;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import javax.servlet.RequestDispatcher;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import javax.servlet.http.HttpSession;
import java.lang.reflect.InvocationTargetException;
import java.io.UnsupportedEncodingException;
import java.security.GeneralSecurityException;
import java.sql.SQLException;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * Tests for navigation out of the servlets: the RA enforcer and the
 * password-changing servlets must navigate with an explicit FORWARD
 * action (their destinations depend on request attributes the thrower
 * has just set), while failed logins redirect to the login page. The
 * servlet-level tests pin the observable behaviour — forward vs
 * sendRedirect — so the shared NavigationException handling cannot
 * silently change it.
 */

public class ServletNavigationTests {

    @BeforeAll
    public static void initialise()
            throws SQLException, ClassNotFoundException, GeneralSecurityException,
            IllegalAccessException, UnsupportedEncodingException, InstantiationException,
            NoSuchMethodException, InvocationTargetException {
        TestJDBCConfiguration.forceTestingConfiguration();
    }

    private User getAdminUser() throws SQLException, GeneralSecurityException {
        User admin = UserDAO.getInstance().getByName("admin");
        admin.decryptAccessKey("admin");
        return admin;
    }

    /**
     * The RA enforcer diverts to pages that render from request
     * attributes ("id", the RA refresh markers), so its navigation must
     * be a forward, and it must say so explicitly on the exception
     * rather than relying on the catch site to guess.
     */

    @Test
    public void testRestrictedAccessEnforcerSignalsForwardNavigationToTheRaPage() throws Exception {
        String runId = Long.toString(System.currentTimeMillis());
        User admin = getAdminUser();
        String passwordId = PasswordTestUtils.createPassword(runId, admin);
        Password password = PasswordDAO.getInstance().getById(admin, passwordId);
        password.setRaEnabled(true);

        HttpServletRequest request = mock(HttpServletRequest.class);
        HttpSession session = mock(HttpSession.class);
        when(request.getSession()).thenReturn(session);

        NavigationException navigation = assertThrows(NavigationException.class,
                () -> new RestrictedAccessEnforcer()
                        .ensureRestrictedAccessConditionsHaveBeenMet(request, admin, password));

        assertEquals(NavigationException.Action.FORWARD, navigation.getAction());
        assertEquals("/system/ra_reason.jsp", navigation.getDestination());
    }

    /**
     * When a reason for viewing is required and none has been supplied,
     * the enforcer diverts to the reason page carrying request
     * attributes ("display", "id") and a session error message — again
     * an explicit forward, not a catch-site guess.
     */

    @Test
    public void testRestrictedAccessEnforcerSignalsForwardNavigationWhenAViewReasonIsRequired()
            throws Exception {
        ConfigurationDAO.getInstance().set(ConfigurationOption.PASSWORD_REASON_FOR_VIEWING_REQUIRED, "y");
        try {
            String runId = Long.toString(System.currentTimeMillis());
            User admin = getAdminUser();
            String passwordId = PasswordTestUtils.createPassword(runId, admin);
            Password password = PasswordDAO.getInstance().getById(admin, passwordId);

            HttpServletRequest request = mock(HttpServletRequest.class);
            HttpSession session = mock(HttpSession.class);
            when(request.getSession()).thenReturn(session);
            when(request.getSession(true)).thenReturn(session);

            NavigationException navigation = assertThrows(NavigationException.class,
                    () -> new RestrictedAccessEnforcer().ensureReasonSuppliedIfRequired(request, password));

            assertEquals(NavigationException.Action.FORWARD, navigation.getAction());
            assertEquals("/system/view_password_reason.jsp", navigation.getDestination());
        } finally {
            ConfigurationDAO.getInstance().delete(ConfigurationOption.PASSWORD_REASON_FOR_VIEWING_REQUIRED);
        }
    }

    /**
     * Asking to add a new custom field returns to the edit page with the
     * (updated) custom fields on the request — a forward, not a redirect.
     * (Before the fix this site caught a RedirectException and forwarded
     * anyway; the behaviour is pinned here so the unification cannot
     * silently turn it into a redirect.)
     */

    @Test
    public void testChangePasswordForwardsToEditPasswordWhenANewCustomFieldIsRequested()
            throws Exception {
        HttpServletRequest request = mock(HttpServletRequest.class);
        HttpServletResponse response = mock(HttpServletResponse.class);
        HttpSession session = mock(HttpSession.class);
        RequestDispatcher dispatcher = mock(RequestDispatcher.class);
        when(request.getSession(true)).thenReturn(session);
        when(session.getAttribute("csrfToken")).thenReturn("token-value");
        when(request.getParameter("token")).thenReturn("token-value");
        when(request.getParameter("newCF")).thenReturn("field-name");
        when(request.getRequestDispatcher("/system/EditPassword")).thenReturn(dispatcher);

        new ChangePassword().doPost(request, response);

        verify(request).getRequestDispatcher("/system/EditPassword");
        verify(dispatcher).forward(request, response);
        verify(response, never()).sendRedirect(anyString());
    }

    /**
     * A login attempt for an unknown user redirects back to the login
     * page: the error message travels in the session, so no request
     * attributes need to survive.
     */

    @Test
    public void testVerifyLoginRedirectsToTheLoginPageForAnUnknownUser() throws Exception {
        HttpServletRequest request = mock(HttpServletRequest.class);
        HttpServletResponse response = mock(HttpServletResponse.class);
        HttpSession session = mock(HttpSession.class);
        when(request.getSession()).thenReturn(session);
        when(request.getSession(true)).thenReturn(session);
        when(request.getParameter("username")).thenReturn("no_such_user_navigation_test");
        when(request.getParameter("password")).thenReturn("not_the_password");
        when(request.getContextPath()).thenReturn("/eps");

        new VerifyLogin().doPost(request, response);

        verify(response).sendRedirect("/eps/Login");
        verify(request, never()).getRequestDispatcher(anyString());
    }
}