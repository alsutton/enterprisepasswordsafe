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

package com.enterprisepasswordsafe.ui.web.rawapi;

import com.enterprisepasswordsafe.database.IPZone;
import com.enterprisepasswordsafe.database.IPZoneDAO;
import com.enterprisepasswordsafe.database.Password;
import com.enterprisepasswordsafe.database.PasswordDAO;
import com.enterprisepasswordsafe.database.User;
import com.enterprisepasswordsafe.database.UserDAO;
import com.enterprisepasswordsafe.database.UserIPZoneRestriction;
import com.enterprisepasswordsafe.database.UserIPZoneRestrictionDAO;
import com.enterprisepasswordsafe.engine.configuration.TestJDBCConfiguration;
import com.enterprisepasswordsafe.engine.tests.utils.PasswordTestUtils;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.mockito.Mockito;

import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.io.PrintWriter;
import java.io.StringWriter;
import java.io.UnsupportedEncodingException;
import java.lang.reflect.InvocationTargetException;
import java.security.GeneralSecurityException;
import java.sql.SQLException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.logging.Handler;
import java.util.logging.LogRecord;
import java.util.logging.Logger;

/**
 * Tests for the raw API servlets' shared {@code doPost} template: the
 * caller is authenticated from the request parameters, the response is
 * set up for plain text, the endpoint's own work runs, and anything that
 * goes wrong is logged under the failing endpoint's own name and answered
 * with a 400.
 *
 * <p>Each endpoint is driven through the public {@code service()} entry
 * point — exactly how the container dispatches a POST — so the tests work
 * against both the pre- and post-template code, where {@code doPost}
 * lives on the endpoint classes or on the shared base respectively.</p>
 */
public class RawApiServletTests {

    private static final RawAPIServlet[] ALL_ENDPOINTS = {
            new GetPassword(), new FindIds(), new CreatePassword(), new UpdatePassword()
    };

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
     * Every endpoint must log its failures under its own name: the
     * hand-rolled copies used to blame other endpoints ("Error during
     * GetPassword" in CreatePassword and UpdatePassword, "Error during
     * FindPassword" in FindIds).
     */

    @Test
    public void testEveryEndpointLogsFailuresUnderItsOwnName() throws Exception {
        for (RawAPIServlet endpoint : ALL_ENDPOINTS) {
            StringWriter body = new StringWriter();
            HttpServletResponse response = plainTextResponse(body);
            HttpServletRequest request = requestWith(
                    "username", "no_such_user_for_this_test",
                    "password", "not_the_password");

            List<String> logged = captureLogs(() -> {
                endpoint.service(request, response);
            });

            Mockito.verify(response).sendError(HttpServletResponse.SC_BAD_REQUEST);
            Assertions.assertTrue(
                    logged.contains("Error during " + endpoint.getClass().getSimpleName()),
                    endpoint.getClass().getSimpleName()
                            + " should log failures under its own name, but logged: " + logged);
        }
    }

    /**
     * Exceptions thrown by the endpoint's own work (here: CreatePassword
     * refusing to run without data) also flow through the template's
     * failure handling, still attributed to the right endpoint.
     */

    @Test
    public void testCreatePasswordWithoutDataFailsWithBadRequest() throws Exception {
        HttpServletResponse response = plainTextResponse(new StringWriter());
        HttpServletRequest request = requestWith(
                "username", "admin",
                "password", "admin");

        List<String> logged = captureLogs(() -> {
            new CreatePassword().service(request, response);
        });

        Mockito.verify(response).sendError(HttpServletResponse.SC_BAD_REQUEST);
        Assertions.assertTrue(logged.contains("Error during CreatePassword"),
                "logged: " + logged);
    }

    @Test
    public void testGetPasswordReturnsThePasswordAsPlainText() throws Exception {
        String runId = Long.toString(System.currentTimeMillis());
        String passwordId = PasswordTestUtils.createPassword(runId, getAdminUser());

        StringWriter body = new StringWriter();
        HttpServletResponse response = plainTextResponse(body);
        HttpServletRequest request = requestWith(
                "username", "admin",
                "password", "admin",
                "id", passwordId);

        new GetPassword().service(request, response);

        Mockito.verify(response).setContentType("text/plain");
        Mockito.verify(response).setCharacterEncoding("UTF-8");
        Mockito.verify(response, Mockito.never()).sendError(Mockito.anyInt());
        Assertions.assertEquals("p" + runId, body.toString().trim());
    }

    @Test
    public void testUpdatePasswordUpdatesThePasswordAndReturnsIt() throws Exception {
        String runId = Long.toString(System.currentTimeMillis());
        String passwordId = PasswordTestUtils.createPassword(runId, getAdminUser());
        String newPassword = "updated" + runId;

        StringWriter body = new StringWriter();
        HttpServletResponse response = plainTextResponse(body);
        HttpServletRequest request = requestWith(
                "username", "admin",
                "password", "admin",
                "id", passwordId,
                "newPassword", newPassword);

        new UpdatePassword().service(request, response);

        Mockito.verify(response).setContentType("text/plain");
        Mockito.verify(response, Mockito.never()).sendError(Mockito.anyInt());
        Assertions.assertEquals(newPassword, body.toString().trim());

        Password updated = PasswordDAO.getInstance().getById(getAdminUser(), passwordId);
        Assertions.assertEquals(newPassword, updated.getPassword());
    }

    @Test
    public void testFindIdsReturnsMatchingIds() throws Exception {
        String runId = Long.toString(System.currentTimeMillis());
        String passwordId = PasswordTestUtils.createPassword(runId, getAdminUser());

        StringWriter body = new StringWriter();
        HttpServletResponse response = plainTextResponse(body);
        HttpServletRequest request = requestWith(
                "username", "admin",
                "password", "admin",
                "searchUsername", "u" + runId,
                "searchSystem", "l" + runId);

        new FindIds().service(request, response);

        Mockito.verify(response).setContentType("text/plain");
        Mockito.verify(response, Mockito.never()).sendError(Mockito.anyInt());
        Set<String> ids = new HashSet<>(Arrays.asList(body.toString().trim().split(",")));
        Assertions.assertTrue(ids.contains(passwordId),
                "expected the new password's id in: " + body);
    }

    @Test
    public void testCreatePasswordImportsCsvData() throws Exception {
        String runId = Long.toString(System.currentTimeMillis());

        HttpServletResponse response = plainTextResponse(new StringWriter());
        HttpServletRequest request = requestWith(
                "username", "admin",
                "password", "admin",
                "passwordData", "location,username,password\n"
                        + "l" + runId + ",u" + runId + ",p" + runId);

        new CreatePassword().service(request, response);

        Mockito.verify(response, Mockito.never()).sendError(Mockito.anyInt());

        Set<String> ids = PasswordDAO.getInstance()
                .performRawAPISearch(getAdminUser(), "u" + runId, "l" + runId);
        Assertions.assertFalse(ids.isEmpty(),
                "the CSV row should have created a searchable password");
    }

    /**
     * These endpoints authenticate their callers from request parameters and
     * sit outside the session filters which guard the UI, so the IP-zone login
     * rule — an access control an administrator sets — has to be applied here
     * as well as at /Login. Before it was, an address refused by the rule
     * could read the same plaintext through /api/GetPassword that it was
     * denied at the login form.
     */
    @Test
    public void anAddressRefusedByTheLoginRuleIsRefusedByEveryEndpoint() throws Exception {
        String runId = Long.toString(System.currentTimeMillis());
        User restrictedUser = UserDAO.getInstance().createUser(getAdminUser(),
                "zonerefused" + runId, "Zone Refused", "zonepassword",
                "zonerefused" + runId + "@example.com");

        IPZone localZone = new IPZone("local-" + runId, 4, "127000000001", "127000000255");
        IPZoneDAO.getInstance().store(localZone);
        UserIPZoneRestrictionDAO.getInstance().create(localZone.getId(), restrictedUser.getId(),
                UserIPZoneRestriction.DENY_INT);

        for (RawAPIServlet endpoint : ALL_ENDPOINTS) {
            StringWriter body = new StringWriter();
            HttpServletResponse response = plainTextResponse(body);
            HttpServletRequest request = requestWith(
                    "username", restrictedUser.getUserName(),
                    "password", "zonepassword");
            Mockito.when(request.getRemoteAddr()).thenReturn("127.0.0.1");

            endpoint.service(request, response);

            String which = endpoint.getClass().getSimpleName();
            Mockito.verify(response).sendError(HttpServletResponse.SC_FORBIDDEN);
            Mockito.verify(response, Mockito.never()).sendError(HttpServletResponse.SC_BAD_REQUEST);
            Assertions.assertEquals("", body.toString(),
                    which + " must not write a body for a refused address");
        }
    }

    /**
     * The refusal must not depend on the credentials being wrong or right: the
     * rule is about the address, so a request from a refused address never
     * reaches authentication and cannot be turned into an oracle for the
     * password.
     */
    @Test
    public void anAddressRefusedByTheLoginRuleIsNotAuthenticatedAgainst() throws Exception {
        String runId = Long.toString(System.currentTimeMillis());
        User restrictedUser = UserDAO.getInstance().createUser(getAdminUser(),
                "zonenoauth" + runId, "Zone No Auth", "zonepassword",
                "zonenoauth" + runId + "@example.com");

        IPZone localZone = new IPZone("local-noauth-" + runId, 4, "127000000001", "127000000255");
        IPZoneDAO.getInstance().store(localZone);
        UserIPZoneRestrictionDAO.getInstance().create(localZone.getId(), restrictedUser.getId(),
                UserIPZoneRestriction.DENY_INT);

        HttpServletResponse response = plainTextResponse(new StringWriter());
        HttpServletRequest request = requestWith(
                "username", restrictedUser.getUserName(),
                "password", "not-the-password-but-never-tried");
        Mockito.when(request.getRemoteAddr()).thenReturn("127.0.0.1");

        new GetPassword().service(request, response);

        Mockito.verify(response).sendError(HttpServletResponse.SC_FORBIDDEN);
        Assertions.assertEquals(0, UserDAO.getInstance().getFailedLoginAttempts(restrictedUser),
                "A refused address must not be counted as a failed login");
    }

    /**
     * Each endpoint's servlet info must describe that endpoint: the
     * copy-pasted "find a password id from a x@y format" used to be
     * shared verbatim by GetPassword, FindIds and UpdatePassword.
     */

    @Test
    public void testServletInfoIsEndpointSpecific() {
        List<String> infos = new ArrayList<>();
        for (RawAPIServlet endpoint : ALL_ENDPOINTS) {
            String info = endpoint.getServletInfo();
            Assertions.assertNotNull(info,
                    endpoint.getClass().getSimpleName() + " has no servlet info");
            Assertions.assertFalse(info.isBlank(),
                    endpoint.getClass().getSimpleName() + " has blank servlet info");
            Assertions.assertFalse(infos.contains(info),
                    "Two raw API endpoints share the same servlet info: \"" + info + "\"");
            infos.add(info);
        }
    }

    @Test
    public void testGetIsRejected() throws Exception {
        for (RawAPIServlet endpoint : ALL_ENDPOINTS) {
            HttpServletRequest request = Mockito.mock(HttpServletRequest.class);
            HttpServletResponse response = Mockito.mock(HttpServletResponse.class);

            endpoint.doGet(request, response);

            Mockito.verify(response).sendError(HttpServletResponse.SC_BAD_REQUEST);
        }
    }

    private interface EndpointCall {
        void call() throws Exception;
    }

    /**
     * Run the action with a handler attached to the root logger — every
     * record from every endpoint logger propagates there — and return
     * the messages logged.
     */

    private List<String> captureLogs(EndpointCall call) throws Exception {
        List<String> messages = new ArrayList<>();
        Logger rootLogger = Logger.getLogger("");
        Handler handler = new Handler() {
            @Override
            public void publish(LogRecord record) {
                messages.add(record.getMessage());
            }

            @Override
            public void flush() {
            }

            @Override
            public void close() {
            }
        };
        rootLogger.addHandler(handler);
        try {
            call.call();
        } finally {
            rootLogger.removeHandler(handler);
        }
        return messages;
    }

    private HttpServletRequest requestWith(String... nameValuePairs) {
        HttpServletRequest request = Mockito.mock(HttpServletRequest.class);
        Mockito.when(request.getMethod()).thenReturn("POST");
        for (int i = 0; i < nameValuePairs.length; i += 2) {
            Mockito.when(request.getParameter(nameValuePairs[i]))
                    .thenReturn(nameValuePairs[i + 1]);
        }
        return request;
    }

    private HttpServletResponse plainTextResponse(StringWriter body) throws IOException {
        HttpServletResponse response = Mockito.mock(HttpServletResponse.class);
        Mockito.when(response.getWriter()).thenReturn(new PrintWriter(body));
        return response;
    }
}