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

import com.enterprisepasswordsafe.database.AuthenticationSource;
import com.enterprisepasswordsafe.database.AuthenticationSourceDAO;
import com.enterprisepasswordsafe.database.ConfigurationDAO;
import com.enterprisepasswordsafe.database.ConfigurationOption;
import com.enterprisepasswordsafe.engine.configuration.TestJDBCConfiguration;
import com.enterprisepasswordsafe.ui.web.utils.JSTLParameterNameSanitiser;

import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.MockedStatic;
import org.mockito.junit.jupiter.MockitoExtension;

import javax.servlet.RequestDispatcher;
import javax.servlet.ServletException;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import javax.servlet.http.HttpSession;

import java.lang.reflect.Field;
import java.sql.SQLException;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyBoolean;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.mockStatic;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * Tests for {@link Configure}, the admin configuration servlet.
 *
 * <p>
 * The GET path must load every supported {@link ConfigurationOption} into
 * the request (under its JSTL-sanitised name), add the authentication
 * source list and the default source's name, and forward to
 * {@code /admin/configure.jsp}. A default source that no longer exists
 * must be reported as "0" rather than blowing up.
 * </p>
 * <p>
 * The POST path must reject non-numeric session timeout / password-on-screen
 * values with the exact error messages and without touching any
 * configuration; a valid submission must persist only the parameters that
 * were actually supplied, store the success message and redirect back to
 * {@code /admin/Configure}. Database failures on either path must surface
 * as {@link ServletException}s with the exact wrapped messages — and a
 * failed update must emit neither the success message nor the redirect.
 * </p>
 *
 * <p>
 * Configuration reads and writes go against a real embedded Derby database
 * so the assertions exercise the actual {@link ConfigurationDAO}; only the
 * database-failure paths use a statically mocked DAO. The servlet's private
 * OPTIONS list is read by reflection so the GET test pins every option the
 * servlet claims to support, not a hand-copied subset.
 * </p>
 */
@ExtendWith(MockitoExtension.class)
public class ConfigureTests {

    @Mock
    HttpServletRequest request;
    @Mock
    HttpServletResponse response;
    @Mock
    HttpSession session;
    @Mock
    RequestDispatcher dispatcher;

    @BeforeAll
    public static void initialiseDatabase() throws Exception {
        TestJDBCConfiguration.forceTestingConfiguration();
    }

    //------------------------
    // GET: load options and the authentication source list
    //------------------------

    /**
     * Every option in the servlet's OPTIONS list must be loaded from the
     * configuration and set as a request attribute under the
     * JSTL-sanitised parameter name, the authentication source list must be
     * attached, and the request must be forwarded to the configure JSP.
     */
    @Test
    public void getLoadsEverySupportedOptionAndForwardsToTheConfigureJsp() throws Exception {
        // A value that differs from the option's default proves the GET
        // reads the stored configuration rather than the defaults.
        ConfigurationDAO dao = ConfigurationDAO.getInstance();
        dao.set(ConfigurationOption.SMTP_HOST, "mail.example.test");

        when(request.getRequestDispatcher("/admin/configure.jsp")).thenReturn(dispatcher);

        new Configure().doGet(request, response);

        for (ConfigurationOption option : supportedOptions()) {
            verify(request).setAttribute(
                    JSTLParameterNameSanitiser.santiseName(option.getPropertyName()),
                    dao.get(option));
        }

        verify(request).setAttribute("auth_list", AuthenticationSourceDAO.getInstance().getAll());
        // No default source was supplied with the request, so the built-in
        // default source ("The EPS") is used and its name is rendered.
        verify(request).setAttribute("user_defaultAuthSourceName",
                AuthenticationSource.DEFAULT_SOURCE_NAME);
        verify(dispatcher).forward(request, response);
    }

    /**
     * When the request's default authentication source cannot be resolved
     * (e.g. it was deleted), the servlet must fall back to "0" for the
     * {@code user_defaultAuthSource} attribute instead of a source name,
     * and still attach the source list and forward to the JSP.
     */
    @Test
    public void getHandlesAMissingDefaultAuthenticationSource() throws Exception {
        ConfigurationDAO dao = ConfigurationDAO.getInstance();
        // Make the configured default different from the fallback so the
        // two writes to the user_defaultAuthSource attribute can be told
        // apart: the options loop renders the configured value, then the
        // missing-source handling overwrites it with "0".
        dao.set(ConfigurationOption.DEFAULT_AUTHENTICATION_SOURCE_ID, "12345");

        when(request.getAttribute("user.default_auth_source")).thenReturn("999999");
        when(request.getRequestDispatcher("/admin/configure.jsp")).thenReturn(dispatcher);

        new Configure().doGet(request, response);

        verify(request).setAttribute("user_defaultAuthSource", "12345");
        verify(request).setAttribute("user_defaultAuthSource", "0");
        verify(request, never()).setAttribute(eq("user_defaultAuthSourceName"), any());
        verify(request).setAttribute("auth_list", AuthenticationSourceDAO.getInstance().getAll());
        verify(dispatcher).forward(request, response);
    }

    //------------------------
    // POST: numeric parameter validation
    //------------------------

    /**
     * A non-numeric session timeout must be rejected with the exact error
     * message, a redirect back to the configure page, and no configuration
     * writes at all.
     */
    @Test
    public void postWithNonNumericSessionTimeoutRedirectsWithErrorAndWritesNothing() throws Exception {
        ConfigurationDAO dao = ConfigurationDAO.getInstance();
        String timeoutBefore = dao.get(ConfigurationOption.SESSION_TIMEOUT);
        String onscreenBefore = dao.get(ConfigurationOption.PASSWORD_ON_SCREEN_TIME);

        when(request.getContextPath()).thenReturn("");
        when(request.getParameter(ConfigurationOption.SESSION_TIMEOUT.getPropertyName()))
                .thenReturn("not-a-number");
        when(request.getSession(true)).thenReturn(session);

        new Configure().doPost(request, response);

        verify(session).setAttribute(BaseServlet.ERROR_ATTRIBUTE,
                "The session timeout value must be an integer.");
        verify(response).sendRedirect("/admin/Configure");
        verify(session, never()).setAttribute(eq(BaseServlet.MESSAGE_ATTRIBUTE), any());
        assertEquals(timeoutBefore, dao.get(ConfigurationOption.SESSION_TIMEOUT));
        assertEquals(onscreenBefore, dao.get(ConfigurationOption.PASSWORD_ON_SCREEN_TIME));
    }

    /**
     * A non-numeric password-on-screen time (here: a decimal) must be
     * rejected with the exact HTML-entity-laden error message, a redirect
     * back to the configure page, and no configuration writes at all —
     * even when the session timeout itself is valid.
     */
    @Test
    public void postWithNonNumericPasswordOnScreenTimeRedirectsWithErrorAndWritesNothing() throws Exception {
        ConfigurationDAO dao = ConfigurationDAO.getInstance();
        String timeoutBefore = dao.get(ConfigurationOption.SESSION_TIMEOUT);
        String onscreenBefore = dao.get(ConfigurationOption.PASSWORD_ON_SCREEN_TIME);

        when(request.getContextPath()).thenReturn("");
        when(request.getParameter(ConfigurationOption.SESSION_TIMEOUT.getPropertyName()))
                .thenReturn("30");
        when(request.getParameter(ConfigurationOption.PASSWORD_ON_SCREEN_TIME.getPropertyName()))
                .thenReturn("5.5");
        when(request.getSession(true)).thenReturn(session);

        new Configure().doPost(request, response);

        verify(session).setAttribute(BaseServlet.ERROR_ATTRIBUTE,
                "The &quot;password on screen&quot; time must be an integer.");
        verify(response).sendRedirect("/admin/Configure");
        verify(session, never()).setAttribute(eq(BaseServlet.MESSAGE_ATTRIBUTE), any());
        assertEquals(timeoutBefore, dao.get(ConfigurationOption.SESSION_TIMEOUT));
        assertEquals(onscreenBefore, dao.get(ConfigurationOption.PASSWORD_ON_SCREEN_TIME));
    }

    //------------------------
    // POST: valid submission
    //------------------------

    /**
     * A valid submission must persist exactly the parameters that were
     * supplied (leaving untouched options alone), store the success
     * message in the session and redirect to the configure page.
     */
    @Test
    public void postPersistsOnlySuppliedParametersAndRedirectsWithSuccessMessage() throws Exception {
        ConfigurationDAO dao = ConfigurationDAO.getInstance();
        // An option that is not supplied with this request; a non-default
        // stored value proves it is neither overwritten nor reset.
        dao.set(ConfigurationOption.LOGIN_ATTEMPTS, "7");

        when(request.getContextPath()).thenReturn("");
        when(request.getParameter(ConfigurationOption.SESSION_TIMEOUT.getPropertyName()))
                .thenReturn("45");
        when(request.getParameter(ConfigurationOption.PASSWORD_ON_SCREEN_TIME.getPropertyName()))
                .thenReturn("12");
        when(request.getParameter(ConfigurationOption.SMTP_HOST.getPropertyName()))
                .thenReturn("mail.updated.test");
        when(request.getSession(true)).thenReturn(session);

        new Configure().doPost(request, response);

        verify(session).setAttribute(BaseServlet.MESSAGE_ATTRIBUTE,
                "The settings have been updated.");
        verify(session, never()).setAttribute(eq(BaseServlet.ERROR_ATTRIBUTE), any());
        verify(response).sendRedirect("/admin/Configure");

        assertEquals("45", dao.get(ConfigurationOption.SESSION_TIMEOUT));
        assertEquals("12", dao.get(ConfigurationOption.PASSWORD_ON_SCREEN_TIME));
        assertEquals("mail.updated.test", dao.get(ConfigurationOption.SMTP_HOST));
        assertEquals("7", dao.get(ConfigurationOption.LOGIN_ATTEMPTS));
    }

    //------------------------
    // Database failures
    //------------------------

    /**
     * A SQLException while reading the configuration must be wrapped in a
     * ServletException with the exact (typo-preserving) message and the
     * original exception as the cause; no forward may happen.
     */
    @Test
    public void getWrapsConfigurationReadFailuresInAServletException() throws Exception {
        SQLException failure = new SQLException("Configuration table unavailable");

        try (MockedStatic<ConfigurationDAO> daoMock = mockStatic(ConfigurationDAO.class)) {
            ConfigurationDAO brokenDao = mock(ConfigurationDAO.class);
            daoMock.when(ConfigurationDAO::getInstance).thenReturn(brokenDao);
            when(brokenDao.get(any(ConfigurationOption.class))).thenThrow(failure);

            ServletException thrown = assertThrows(ServletException.class,
                    () -> new Configure().doGet(request, response));

            assertEquals("The settings could not be retreived due to an error.",
                    thrown.getMessage());
            assertSame(failure, thrown.getCause());
        }

        verify(request, never()).getRequestDispatcher(anyString());
    }

    /**
     * A SQLException while writing the configuration must be wrapped in a
     * ServletException with the exact message and the original exception as
     * the cause. The failed update must not store the success message (the
     * session is not even touched) and must not redirect.
     */
    @Test
    public void postWrapsConfigurationWriteFailuresInAServletExceptionWithoutSuccessOrRedirect() throws Exception {
        SQLException failure = new SQLException("Configuration table unavailable");

        // Both numeric parameters must be valid for the write path to be
        // reached; the write itself then fails in the mocked DAO.
        when(request.getParameter(ConfigurationOption.SESSION_TIMEOUT.getPropertyName()))
                .thenReturn("30");
        when(request.getParameter(ConfigurationOption.PASSWORD_ON_SCREEN_TIME.getPropertyName()))
                .thenReturn("5");

        try (MockedStatic<ConfigurationDAO> daoMock = mockStatic(ConfigurationDAO.class)) {
            ConfigurationDAO brokenDao = mock(ConfigurationDAO.class);
            daoMock.when(ConfigurationDAO::getInstance).thenReturn(brokenDao);
            doThrow(failure).when(brokenDao).set(any(ConfigurationOption.class), any());

            ServletException thrown = assertThrows(ServletException.class,
                    () -> new Configure().doPost(request, response));

            assertEquals("The settings could not be updated due to an error.",
                    thrown.getMessage());
            assertSame(failure, thrown.getCause());
            verify(brokenDao).set(ConfigurationOption.SESSION_TIMEOUT, "30");
        }

        verify(request, never()).getSession(anyBoolean());
        verify(response, never()).sendRedirect(anyString());
    }

    //------------------------

    /**
     * The servlet's private OPTIONS list, read reflectively so this test
     * class pins every option the servlet supports rather than a copy that
     * could silently drift out of date.
     */
    private static ConfigurationOption[] supportedOptions() throws Exception {
        Field optionsField = Configure.class.getDeclaredField("OPTIONS");
        optionsField.setAccessible(true);
        return (ConfigurationOption[]) optionsField.get(null);
    }
}