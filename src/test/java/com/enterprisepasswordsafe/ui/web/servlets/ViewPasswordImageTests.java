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

import com.enterprisepasswordsafe.database.AccessControlDAO;
import com.enterprisepasswordsafe.database.Group;
import com.enterprisepasswordsafe.database.HistoricalPassword;
import com.enterprisepasswordsafe.database.HistoricalPasswordDAO;
import com.enterprisepasswordsafe.database.Password;
import com.enterprisepasswordsafe.database.PasswordDAO;
import com.enterprisepasswordsafe.database.UnfilteredPasswordDAO;
import com.enterprisepasswordsafe.database.User;
import com.enterprisepasswordsafe.database.UserDAO;
import com.enterprisepasswordsafe.engine.accesscontrol.AccessControl;
import com.enterprisepasswordsafe.engine.configuration.TestJDBCConfiguration;
import com.enterprisepasswordsafe.engine.tests.utils.PasswordTestUtils;
import com.enterprisepasswordsafe.engine.users.UserClassifier;

import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.ArgumentMatchers;
import org.mockito.Mock;
import org.mockito.MockedStatic;
import org.mockito.junit.jupiter.MockitoExtension;

import javax.imageio.ImageIO;
import javax.servlet.ServletConfig;
import javax.servlet.ServletContext;
import javax.servlet.ServletOutputStream;
import javax.servlet.WriteListener;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import javax.servlet.http.HttpSession;

import java.awt.image.BufferedImage;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.sql.SQLException;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.lenient;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.mockStatic;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * Tests for {@link ViewPasswordImage}, the servlet that renders the
 * password itself as a JPEG image.
 *
 * <p>
 * The tests run against a real embedded Derby database (so the access
 * control and password lookups are the production ones) and only mock the
 * servlet request/response/session. Where the DAO choice itself is the
 * behaviour under test — current versus historical lookup, and the
 * privileged versus ordinary access-control lookup — the DAO singletons are
 * replaced with mocks via {@code mockStatic} so the exact method invoked can
 * be verified.
 * </p>
 */
@ExtendWith(MockitoExtension.class)
public class ViewPasswordImageTests {

    private static final String OTID_SESSION_ATTRIBUTE = "otid";
    private static final String NEXT_OTID_ATTRIBUTE = "nextOtid";
    private static final String OTID_VALUE = "otid-42";

    @Mock
    HttpServletRequest request;
    @Mock
    HttpServletResponse response;
    @Mock
    HttpSession session;
    @Mock
    ServletConfig config;
    @Mock
    ServletContext servletContext;

    /** Everything the servlet writes to the response body. */
    private final CapturingServletOutputStream responseBody = new CapturingServletOutputStream();

    private final ViewPasswordImage servlet = new ViewPasswordImage();

    private String runId;

    @BeforeAll
    public static void initialiseDatabase() throws Exception {
        TestJDBCConfiguration.forceTestingConfiguration();
    }

    @BeforeEach
    public void setUp() throws Exception {
        runId = Long.toString(System.nanoTime());
        lenient().when(response.getOutputStream()).thenReturn(responseBody);
        // The servlet logs through GenericServlet, which needs an
        // initialised ServletConfig — the container always provides one
        // before service() in production, but not here.
        lenient().when(config.getServletContext()).thenReturn(servletContext);
        servlet.init(config);
    }

    // ------------------------------------------------------------------
    // Access control
    // ------------------------------------------------------------------

    /**
     * No password ID at all: the access-control lookup finds nothing, so
     * the request is rejected with 403 and no image is produced. The
     * servlet must not fall through to rendering an empty image, which is
     * what a 200 with no body looks like to the browser.
     */
    @Test
    public void missingPasswordIdIsForbiddenAndNoImageIsWritten() throws Exception {
        givenLoggedUserIn(adminUser());

        servlet.doGet(request, response);

        verify(response).sendError(HttpServletResponse.SC_FORBIDDEN);
        assertNoImageWasWritten();
    }

    /**
     * A password ID that does not exist in the database: same contract as
     * a missing ID — 403 and no image.
     */
    @Test
    public void unknownPasswordIdIsForbiddenAndNoImageIsWritten() throws Exception {
        givenLoggedUserIn(adminUser());
        when(request.getParameter(SharedParameterNames.PASSWORD_ID_PARAMETER))
                .thenReturn("no-such-password-" + runId);

        servlet.doGet(request, response);

        verify(response).sendError(HttpServletResponse.SC_FORBIDDEN);
        assertNoImageWasWritten();
    }

    /**
     * Regression coverage for issue #377: a user who holds no access control
     * at all over an <em>existing</em> password used not to get a 403 — the
     * {@code ac == null} check in {@code doGet} ran <em>after</em> the
     * password had already been loaded and decrypted, so decrypting with a
     * null access control threw, the exception was swallowed by the
     * catch-all, and the client was left with a 200 that had no body and no
     * content type. The null check now runs ahead of the password load, so
     * the request is rejected with a 403 before any decryption is attempted.
     */
    @Test
    public void passwordWithoutAnyAccessControlForTheUserIsForbidden() throws Exception {
        String passwordId = PasswordTestUtils.createPassword(runId, adminUser());
        User ordinaryUser = createOrdinaryUser();
        givenLoggedUserIn(ordinaryUser);
        when(request.getParameter(SharedParameterNames.PASSWORD_ID_PARAMETER))
                .thenReturn(passwordId);

        assertFalse(new UserClassifier().isPriviledgedUser(ordinaryUser),
                "The fixture user must not be a privileged user for this test to mean anything");

        servlet.doGet(request, response);

        verify(response).sendError(HttpServletResponse.SC_FORBIDDEN);
        verify(response, never()).setContentType(anyString());
        assertNoImageWasWritten();
    }

    /**
     * A privileged user (the admin is a member of the admin group) must use
     * {@code getAccessControlEvenIfDisabled}, so disabled group access
     * controls still resolve.
     */
    @Test
    public void privilegedUserUsesTheEvenIfDisabledAccessControlLookup() throws Exception {
        User admin = adminUser();
        assertTrue(new UserClassifier().isPriviledgedUser(admin));
        String passwordId = PasswordTestUtils.createPassword(runId, admin);
        givenLoggedUserIn(admin);
        when(request.getParameter(SharedParameterNames.PASSWORD_ID_PARAMETER))
                .thenReturn(passwordId);

        AccessControlDAO accessControlDAO = mock(AccessControlDAO.class);
        AccessControl accessControl = mock(AccessControl.class);
        when(accessControlDAO.getAccessControlEvenIfDisabled(admin, passwordId))
                .thenReturn(accessControl);
        Password password = storedPassword(admin, passwordId);

        try (MockedStatic<AccessControlDAO> acDao = mockStatic(AccessControlDAO.class);
             MockedStatic<UnfilteredPasswordDAO> passwords = mockStatic(UnfilteredPasswordDAO.class)) {
            acDao.when(AccessControlDAO::getInstance).thenReturn(accessControlDAO);
            UnfilteredPasswordDAO passwordDAO = mock(UnfilteredPasswordDAO.class);
            passwords.when(UnfilteredPasswordDAO::getInstance).thenReturn(passwordDAO);
            when(passwordDAO.getById(passwordId, accessControl)).thenReturn(password);

            servlet.doGet(request, response);

            verify(accessControlDAO).getAccessControlEvenIfDisabled(admin, passwordId);
            verify(accessControlDAO, never()).getAccessControl(any(User.class), anyString());
        }
        assertJpegWasWritten();
    }

    /**
     * The mirror of the test above: an ordinary user is resolved through the
     * restricted {@code getAccessControl} lookup only.
     */
    @Test
    public void ordinaryUserUsesTheRestrictedAccessControlLookup() throws Exception {
        User ordinaryUser = createOrdinaryUser();
        User admin = adminUser();
        String passwordId = PasswordTestUtils.createPassword(runId, admin);
        givenLoggedUserIn(ordinaryUser);
        when(request.getParameter(SharedParameterNames.PASSWORD_ID_PARAMETER))
                .thenReturn(passwordId);

        AccessControlDAO accessControlDAO = mock(AccessControlDAO.class);
        AccessControl accessControl = mock(AccessControl.class);
        when(accessControlDAO.getAccessControl(ordinaryUser, passwordId))
                .thenReturn(accessControl);
        Password password = storedPassword(admin, passwordId);

        try (MockedStatic<AccessControlDAO> acDao = mockStatic(AccessControlDAO.class);
             MockedStatic<UnfilteredPasswordDAO> passwords = mockStatic(UnfilteredPasswordDAO.class)) {
            acDao.when(AccessControlDAO::getInstance).thenReturn(accessControlDAO);
            UnfilteredPasswordDAO passwordDAO = mock(UnfilteredPasswordDAO.class);
            passwords.when(UnfilteredPasswordDAO::getInstance).thenReturn(passwordDAO);
            when(passwordDAO.getById(passwordId, accessControl)).thenReturn(password);

            servlet.doGet(request, response);

            verify(accessControlDAO).getAccessControl(ordinaryUser, passwordId);
            verify(accessControlDAO, never())
                    .getAccessControlEvenIfDisabled(any(User.class), anyString());
        }
        assertJpegWasWritten();
    }

    // ------------------------------------------------------------------
    // Current versus historical lookups
    // ------------------------------------------------------------------

    /**
     * With no timestamp the servlet must read the <em>current</em> password
     * through {@link UnfilteredPasswordDAO} and must not leave the
     * {@code dt} request attribute set (the attribute is what tells the
     * rendered page it is showing history).
     */
    @Test
    public void withoutATimestampTheCurrentPasswordIsRead() throws Exception {
        User admin = adminUser();
        String passwordId = PasswordTestUtils.createPassword(runId, admin);
        givenLoggedUserIn(admin);
        when(request.getParameter(SharedParameterNames.PASSWORD_ID_PARAMETER))
                .thenReturn(passwordId);

        Password password = storedPassword(admin, passwordId);
        HistoricalPasswordDAO historicalPasswordDAO = mock(HistoricalPasswordDAO.class);

        try (MockedStatic<UnfilteredPasswordDAO> passwords = mockStatic(UnfilteredPasswordDAO.class);
             MockedStatic<HistoricalPasswordDAO> history = mockStatic(HistoricalPasswordDAO.class)) {
            UnfilteredPasswordDAO passwordDAO = mock(UnfilteredPasswordDAO.class);
            passwords.when(UnfilteredPasswordDAO::getInstance).thenReturn(passwordDAO);
            when(passwordDAO.getById(eq(passwordId), any(AccessControl.class))).thenReturn(password);
            history.when(HistoricalPasswordDAO::getInstance).thenReturn(historicalPasswordDAO);

            servlet.doGet(request, response);

            ArgumentCaptor<AccessControl> usedAc = ArgumentCaptor.forClass(AccessControl.class);
            verify(passwordDAO).getById(eq(passwordId), usedAc.capture());
            assertEquals(passwordId, usedAc.getValue().getItemId(),
                    "The current-password lookup must carry the access control for the password");
            verify(historicalPasswordDAO, never()).getByIdForTime(
                    any(AccessControl.class), anyString(), ArgumentMatchers.anyLong());
        }
        verify(request, never()).setAttribute(eq(BaseServlet.DATE_TIME_PARAMETER), any());
        assertJpegWasWritten();
    }

    /**
     * With a timestamp the servlet must read the password <em>as at that
     * time</em> through {@link HistoricalPasswordDAO}, and must preserve the
     * timestamp as a request attribute so the page it feeds can show which
     * point in time is being rendered.
     */
    @Test
    public void withATimestampTheHistoricalPasswordIsReadAndTheTimestampIsPreserved() throws Exception {
        User admin = adminUser();
        String passwordId = PasswordTestUtils.createPassword(runId, admin);
        String timestamp = Long.toString(System.currentTimeMillis());
        givenLoggedUserIn(admin);
        when(request.getParameter(SharedParameterNames.PASSWORD_ID_PARAMETER))
                .thenReturn(passwordId);
        when(request.getParameter(BaseServlet.DATE_TIME_PARAMETER)).thenReturn(timestamp);

        Password password = storedPassword(admin, passwordId);

        try (MockedStatic<UnfilteredPasswordDAO> passwords = mockStatic(UnfilteredPasswordDAO.class);
             MockedStatic<HistoricalPasswordDAO> history = mockStatic(HistoricalPasswordDAO.class)) {
            UnfilteredPasswordDAO passwordDAO = mock(UnfilteredPasswordDAO.class);
            passwords.when(UnfilteredPasswordDAO::getInstance).thenReturn(passwordDAO);

            HistoricalPasswordDAO historicalPasswordDAO = mock(HistoricalPasswordDAO.class);
            history.when(HistoricalPasswordDAO::getInstance).thenReturn(historicalPasswordDAO);
            // HistoricalPassword is final; the inline mock maker stubs it.
            HistoricalPassword historical = mock(HistoricalPassword.class);
            when(historicalPasswordDAO.getByIdForTime(any(AccessControl.class), eq(passwordId),
                    eq(Long.parseLong(timestamp)))).thenReturn(historical);

            servlet.doGet(request, response);

            ArgumentCaptor<AccessControl> usedAc = ArgumentCaptor.forClass(AccessControl.class);
            verify(historicalPasswordDAO).getByIdForTime(usedAc.capture(), eq(passwordId),
                    eq(Long.parseLong(timestamp)));
            assertEquals(passwordId, usedAc.getValue().getItemId(),
                    "The historical lookup must carry the access control for the password");
            verify(passwordDAO, never()).getById(anyString(), any(AccessControl.class));
        }
        verify(request).setAttribute(BaseServlet.DATE_TIME_PARAMETER, timestamp);
        assertJpegWasWritten();
    }

    // ------------------------------------------------------------------
    // Rendering
    // ------------------------------------------------------------------

    /**
     * The happy path against the real database: a real password renders as a
     * non-empty JPEG, and the session's current otid is handed back to the
     * caller as {@code nextOtid} so the next page does not look like a back
     * button press.
     */
    @Test
    public void aStoredPasswordIsRenderedAsAJpegAndTheOtidIsCarriedOver() throws Exception {
        User admin = adminUser();
        String passwordId = PasswordTestUtils.createPassword(runId, admin);
        givenLoggedUserIn(admin);
        when(request.getParameter(SharedParameterNames.PASSWORD_ID_PARAMETER))
                .thenReturn(passwordId);
        Password password = storedPassword(admin, passwordId);

        servlet.doGet(request, response);

        verify(request).getSession();
        verify(request).setAttribute(NEXT_OTID_ATTRIBUTE, OTID_VALUE);
        assertJpegWasWritten();
    }

    /**
     * A password with no value must still render: the servlet substitutes a
     * "not set" placeholder rather than drawing nothing. Drawing an empty
     * string would produce a zero-width image (and so an
     * {@code IllegalArgumentException} from {@code BufferedImage}), so the
     * rendered image is visibly wider than one drawn for a password that
     * does have a value — which is what the placeholder branch produces.
     */
    @Test
    public void anEmptyPasswordStillRendersANonEmptyImage() throws Exception {
        User admin = adminUser();
        String passwordWithAValue = PasswordTestUtils.createPassword(runId, admin);
        String emptyPasswordId = createPasswordWithValue(runId + "e", admin, "");
        givenLoggedUserIn(admin);

        int widthWithAValue = renderPasswordImage(passwordWithAValue);
        int widthOfTheEmptyPassword = renderPasswordImage(emptyPasswordId);

        assertTrue(widthOfTheEmptyPassword > widthWithAValue,
                "An empty password must render the 'not set' placeholder, not nothing");
        verify(request, times(2)).setAttribute(NEXT_OTID_ATTRIBUTE, OTID_VALUE);
    }

    /**
     * Regression coverage for issue #377: a timestamp that is not a number
     * used to make {@code Long.parseLong} throw inside the try block, with
     * the exception caught and only logged, so the client got a 200 with no
     * body and no content type instead of a 4xx. The malformed value is now
     * reported as a 400 with an explanatory message.
     */
    @Test
    public void aMalformedTimestampIsRejectedWithABadRequest() throws Exception {
        User admin = adminUser();
        String passwordId = PasswordTestUtils.createPassword(runId, admin);
        givenLoggedUserIn(admin);
        when(request.getParameter(SharedParameterNames.PASSWORD_ID_PARAMETER))
                .thenReturn(passwordId);
        when(request.getParameter(BaseServlet.DATE_TIME_PARAMETER)).thenReturn("yesterday-ish");

        servlet.doGet(request, response);

        verify(response).sendError(HttpServletResponse.SC_BAD_REQUEST,
                "The date/time parameter must be a number.");
        verify(response, never()).setContentType(anyString());
        assertNoImageWasWritten();
    }

    /**
     * Regression coverage for issue #377: a historical lookup that finds
     * nothing used to dereference the null password and leak the exception
     * into the catch-all, giving the client an empty 200 rather than a 404.
     * The missing historical entry is now reported as a 404.
     */
    @Test
    public void aMissingHistoricalPasswordIsRejectedWithANotFound() throws Exception {
        User admin = adminUser();
        String passwordId = PasswordTestUtils.createPassword(runId, admin);
        givenLoggedUserIn(admin);
        when(request.getParameter(SharedParameterNames.PASSWORD_ID_PARAMETER))
                .thenReturn(passwordId);
        when(request.getParameter(BaseServlet.DATE_TIME_PARAMETER)).thenReturn("1234567890123");

        HistoricalPasswordDAO historicalPasswordDAO = mock(HistoricalPasswordDAO.class);

        try (MockedStatic<HistoricalPasswordDAO> history = mockStatic(HistoricalPasswordDAO.class)) {
            history.when(HistoricalPasswordDAO::getInstance).thenReturn(historicalPasswordDAO);
            when(historicalPasswordDAO.getByIdForTime(any(AccessControl.class), eq(passwordId),
                    eq(1234567890123L))).thenReturn(null);

            servlet.doGet(request, response);
        }

        verify(response).sendError(HttpServletResponse.SC_NOT_FOUND);
        verify(response, never()).setContentType(anyString());
        assertNoImageWasWritten();
        // The timestamp attribute is recorded before the lookup result is
        // dereferenced, so it survives even though nothing is rendered.
        verify(request).setAttribute(BaseServlet.DATE_TIME_PARAMETER, "1234567890123");
    }

    /**
     * Regression coverage for issue #377: a DAO failure (here, the database
     * refusing the lookup) used to be caught by the servlet's catch-all and
     * merely logged, so the caller saw a 200 with no body — no status, no
     * content type — rather than an error it could react to. Genuine
     * server-side failures are now reported as a 500.
     */
    @Test
    public void aFailingPasswordDaoIsReportedAsAnInternalServerError() throws Exception {
        User admin = adminUser();
        String passwordId = PasswordTestUtils.createPassword(runId, admin);
        givenLoggedUserIn(admin);
        when(request.getParameter(SharedParameterNames.PASSWORD_ID_PARAMETER))
                .thenReturn(passwordId);

        UnfilteredPasswordDAO passwordDAO = mock(UnfilteredPasswordDAO.class);
        when(passwordDAO.getById(eq(passwordId), any(AccessControl.class)))
                .thenThrow(new SQLException("database on fire"));

        try (MockedStatic<UnfilteredPasswordDAO> passwords = mockStatic(UnfilteredPasswordDAO.class)) {
            passwords.when(UnfilteredPasswordDAO::getInstance).thenReturn(passwordDAO);

            servlet.doGet(request, response);
        }

        verify(response).sendError(HttpServletResponse.SC_INTERNAL_SERVER_ERROR);
        verify(response, never()).setContentType(anyString());
        assertNoImageWasWritten();
    }

    /**
     * Regression coverage for issue #377: a request with no logged-in user
     * raises a ServletException from the access-control lookup, which used
     * to be swallowed into a silent empty 200. It is now reported as a 403
     * carrying the servlet's message.
     */
    @Test
    public void aRequestWithoutALoggedInUserIsForbidden() throws Exception {
        givenLoggedUserIn(null);
        when(request.getParameter(SharedParameterNames.PASSWORD_ID_PARAMETER))
                .thenReturn("some-password-id");

        servlet.doGet(request, response);

        verify(response).sendError(HttpServletResponse.SC_FORBIDDEN,
                "Please log in again to continue using the EPS");
        assertNoImageWasWritten();
    }

    @Test
    public void servletInfoDescribesTheGraphicalRepresentation() {
        assertEquals("Gets a graphical representation of a password.",
                servlet.getServletInfo());
    }

    // ------------------------------------------------------------------
    // Helpers
    // ------------------------------------------------------------------

    /** Puts a user in the session and hands the servlet an otid to carry over. */
    private void givenLoggedUserIn(final User user) {
        lenient().when(request.getSession(false)).thenReturn(session);
        lenient().when(request.getSession()).thenReturn(session);
        lenient().when(session.getAttribute(
                LoginAuthenticationServlet.USER_OBJECT_SESSION_ATTRIBUTE)).thenReturn(user);
        lenient().when(session.getAttribute(OTID_SESSION_ATTRIBUTE)).thenReturn(OTID_VALUE);
    }

    private User adminUser() throws Exception {
        User admin = UserDAO.getInstance().getByName("admin");
        admin.decryptAccessKey("admin");
        return admin;
    }

    /**
     * A user that belongs to neither the admin nor the sub-admin group, so
     * {@code UserClassifier.isPriviledgedUser} reports false for it.
     */
    private User createOrdinaryUser() throws Exception {
        String name = "ordinary-" + runId;
        User user = new User(name, "password", "Ordinary User", name + "@example.com");
        Group adminGroup = new Group(Group.ADMIN_GROUP_ID, "Password Safe Administrators", true);
        UserDAO.getInstance().write(user, adminGroup, "password");
        user.decryptAccessKey("password");
        return user;
    }

    private String createPasswordWithValue(final String idPart, final User admin, final String value)
            throws Exception {
        Password newPassword = new Password("u" + idPart, value, "l" + idPart, "n" + idPart);
        return PasswordDAO.getInstance().storeNewPassword(newPassword, admin).getItemId();
    }

    /**
     * Reads a stored password back through the production DAO, so the tests
     * that need a concrete {@code Password} instance get a fully decrypted
     * one.
     */
    private Password storedPassword(final User user, final String passwordId) throws Exception {
        Password password = PasswordDAO.getInstance().getById(user, passwordId);
        assertNotNull(password, "The fixture password should have been stored");
        return password;
    }

    private void assertNoImageWasWritten() throws Exception {
        assertEquals(0, responseBody.toByteArray().length,
                "Nothing should have been written to the response body");
        verify(response, never()).setContentType(anyString());
    }

    private void assertJpegWasWritten() throws Exception {
        byte[] jpeg = responseBody.toByteArray();
        assertTrue(jpeg.length > 0, "The response body should hold the rendered image");
        assertJpegMagicBytes(jpeg);
    }

    /**
     * Renders the given password through the servlet and returns the width of
     * the decoded image, which is the width of the text the servlet drew.
     */
    private int renderPasswordImage(final String passwordId) throws Exception {
        responseBody.reset();
        when(request.getParameter(SharedParameterNames.PASSWORD_ID_PARAMETER))
                .thenReturn(passwordId);

        servlet.doGet(request, response);

        assertJpegWasWritten();
        BufferedImage image = ImageIO.read(new ByteArrayInputStream(responseBody.toByteArray()));
        assertNotNull(image, "The response body should decode as an image");
        return image.getWidth();
    }

    /**
     * A {@code ServletOutputStream} that records everything written to it, so
     * the test can inspect the rendered image bytes.
     */
    private static final class CapturingServletOutputStream extends ServletOutputStream {

        private final ByteArrayOutputStream out = new ByteArrayOutputStream();

        @Override
        public void write(final int b) {
            out.write(b);
        }

        @Override
        public boolean isReady() {
            return true;
        }

        @Override
        public void setWriteListener(final WriteListener writeListener) {
            // Not used: the servlet writes synchronously.
        }

        private byte[] toByteArray() {
            return out.toByteArray();
        }

        private void reset() {
            out.reset();
        }
    }

    private void assertJpegMagicBytes(final byte[] jpeg) {
        assertEquals((byte) 0xFF, jpeg[0], "JPEG images start with 0xFF");
        assertEquals((byte) 0xD8, jpeg[1], "JPEG images start with 0xFFD8");
        assertEquals((byte) 0xFF, jpeg[jpeg.length - 2], "JPEG images end with 0xFFD9");
        assertEquals((byte) 0xD9, jpeg[jpeg.length - 1], "JPEG images end with 0xFFD9");
    }
}