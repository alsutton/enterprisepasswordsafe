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

import com.enterprisepasswordsafe.database.BOMFactory;
import com.enterprisepasswordsafe.database.UserDAO;
import com.enterprisepasswordsafe.engine.configuration.TestJDBCConfiguration;

import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.mockito.Mock;
import org.mockito.MockedStatic;
import org.mockito.junit.jupiter.MockitoExtension;

import javax.servlet.RequestDispatcher;
import javax.servlet.ServletException;
import javax.servlet.ServletContext;
import javax.servlet.ServletConfig;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;

import java.io.File;
import java.lang.reflect.Method;
import java.sql.Connection;
import java.sql.DatabaseMetaData;
import java.sql.SQLException;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.SortedMap;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.mockStatic;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

/**
 * Tests for {@link ViewSystem}, the admin servlet that reports system
 * metadata on the "view system" screen.
 *
 * <p>
 * The successful GET path must build a sorted map of system metadata —
 * the active user count from {@link UserDAO}, the EPS version string, the
 * database product name and URL from the JDBC connection metadata, the OS
 * and JVM properties and the converted classpath — set it as the
 * {@code sysinfo} request attribute and forward to
 * {@code /admin/showsystem.jsp}. The active user count is read from a real
 * embedded Derby database so the assertions exercise the actual DAO; only
 * the failure paths replace {@link BOMFactory} with a static mock.
 * </p>
 * <p>
 * The private classpath converter must turn the platform path separator
 * into line breaks and pass {@code null} and empty input through unchanged
 * (pinned by reflection, since the converter is private). A failure to
 * count active users must be logged through the servlet context while the
 * rest of the metadata collection and the forward still happen; a failure
 * to obtain the connection or its metadata must surface as a
 * {@link ServletException} with the exact wrapped message and must not
 * forward to the JSP.
 * </p>
 */
@ExtendWith(MockitoExtension.class)
public class ViewSystemTests {

    @Mock
    HttpServletRequest request;
    @Mock
    HttpServletResponse response;
    @Mock
    RequestDispatcher dispatcher;

    @BeforeAll
    public static void initialiseDatabase() throws Exception {
        TestJDBCConfiguration.forceTestingConfiguration();
    }

    //------------------------
    // Successful GET: sorted sysinfo map + forward
    //------------------------

    /**
     * The GET must collect every metadata item into a sorted map, expose it
     * as the {@code sysinfo} request attribute and forward to
     * {@code /admin/showsystem.jsp}. The user count comes from the real
     * embedded database, the database product/URL from the real connection
     * metadata and the OS/JVM values from the live system properties.
     */
    @Test
    public void successfulGetBuildsSortedSysinfoMapAndForwardsToShowSystemJsp() throws Exception {
        when(request.getRequestDispatcher("/admin/showsystem.jsp")).thenReturn(dispatcher);

        new ViewSystem().doGet(request, response);

        @SuppressWarnings("unchecked")
        ArgumentCaptor<Map<String, String>> sysinfoCaptor =
                (ArgumentCaptor<Map<String, String>>) (ArgumentCaptor<?>)
                        ArgumentCaptor.forClass(Map.class);
        verify(request).setAttribute(eq("sysinfo"), sysinfoCaptor.capture());
        Map<String, String> sysinfo = sysinfoCaptor.getValue();

        // The map must be sorted (a TreeMap), not an arbitrary HashMap.
        assertInstanceOf(SortedMap.class, sysinfo);
        List<String> keys = new ArrayList<>(sysinfo.keySet());
        List<String> sortedKeys = new ArrayList<>(keys);
        Collections.sort(sortedKeys);
        assertEquals(sortedKeys, keys, "The sysinfo map must iterate in sorted key order");

        // Exactly the ten documented metadata items, no more and no less.
        assertEquals(Set.of(
                "Database",
                "Database URL",
                "Enabled Users",
                "EPS Version",
                "JVM Classes",
                "JVM Name",
                "JVM Vendor",
                "JVM Version",
                "OS",
                "System Type"), sysinfo.keySet());

        // The user count must be the real count from the embedded database.
        assertEquals(Integer.toString(UserDAO.getInstance().countActiveUsers()),
                sysinfo.get("Enabled Users"));

        assertEquals("20120418-DEV", sysinfo.get("EPS Version"));

        DatabaseMetaData expectedMetaData =
                BOMFactory.getCurrentConntection().getMetaData();
        assertEquals(expectedMetaData.getDatabaseProductName(), sysinfo.get("Database"));
        assertEquals(expectedMetaData.getURL(), sysinfo.get("Database URL"));

        assertEquals(System.getProperty("os.name"), sysinfo.get("OS"));
        assertEquals(System.getProperty("os.arch"), sysinfo.get("System Type"));
        assertEquals(System.getProperty("java.vm.vendor"), sysinfo.get("JVM Vendor"));
        assertEquals(System.getProperty("java.vm.name"), sysinfo.get("JVM Name"));
        assertEquals(System.getProperty("java.vm.version"), sysinfo.get("JVM Version"));

        // The classpath must be the live java.class.path with every
        // platform path separator replaced by a line break.
        assertEquals(convertSemisToLineBreaks(System.getProperty("java.class.path")),
                sysinfo.get("JVM Classes"));

        verify(dispatcher).forward(request, response);

        assertEquals("Servlet to show information relating to the system",
                new ViewSystem().getServletInfo());
    }

    //------------------------
    // Classpath conversion
    //------------------------

    /**
     * The private converter must return null for null, the empty string for
     * the empty string, and replace every platform path separator with a
     * line break, leaving separator-free input unchanged.
     */
    @Test
    public void convertSemisToLineBreaksHandlesNullEmptyAndSeparatorInput() throws Exception {
        Method converter =
                ViewSystem.class.getDeclaredMethod("convertSemisToLineBreaks", String.class);
        converter.setAccessible(true);
        ViewSystem servlet = new ViewSystem();

        assertNull(converter.invoke(servlet, (Object) null),
                "A null classpath must stay null");
        assertEquals("", converter.invoke(servlet, ""),
                "An empty classpath must stay empty");
        assertEquals("first\nsecond\nthird", converter.invoke(servlet,
                "first" + File.pathSeparatorChar
                        + "second" + File.pathSeparatorChar
                        + "third"),
                "Every path separator must become a line break");
        assertEquals("unchanged", converter.invoke(servlet, "unchanged"),
                "Input without path separators must be returned unchanged");
    }

    /**
     * End-to-end check that the map's "JVM Classes" entry is the
     * java.class.path system property with the platform path separator
     * converted to line breaks (including a trailing separator).
     */
    @Test
    public void successfulGetConvertsClasspathSeparatorsToLineBreaks() throws Exception {
        when(request.getRequestDispatcher("/admin/showsystem.jsp")).thenReturn(dispatcher);

        String originalClasspath = System.getProperty("java.class.path");
        try {
            System.setProperty("java.class.path",
                    "first" + File.pathSeparatorChar + "second" + File.pathSeparatorChar);

            new ViewSystem().doGet(request, response);

            @SuppressWarnings("unchecked")
            ArgumentCaptor<Map<String, String>> sysinfoCaptor =
                    (ArgumentCaptor<Map<String, String>>) (ArgumentCaptor<?>)
                            ArgumentCaptor.forClass(Map.class);
            verify(request).setAttribute(eq("sysinfo"), sysinfoCaptor.capture());
            assertEquals("first\nsecond\n", sysinfoCaptor.getValue().get("JVM Classes"));
        } finally {
            System.setProperty("java.class.path", originalClasspath);
        }
    }

    //------------------------
    // Active-user count failure: logged, but collection and forward continue
    //------------------------

    /**
     * A failure to count active users must be logged through the servlet
     * context (GenericServlet.log prefixes the servlet name) while the rest
     * of the metadata is still collected and the request still forwarded to
     * the JSP — only the "Enabled Users" entry is missing.
     */
    @Test
    public void userCountFailureIsLoggedButMetadataCollectionAndForwardContinue() throws Exception {
        SQLException countFailure = new SQLException("users table unavailable");
        DatabaseMetaData metaData = mock(DatabaseMetaData.class);
        when(metaData.getDatabaseProductName()).thenReturn("Test Database");
        when(metaData.getURL()).thenReturn("jdbc:test:url");

        Connection connection = mock(Connection.class);
        when(connection.getMetaData()).thenReturn(metaData);
        when(connection.createStatement()).thenThrow(countFailure);

        ServletContext servletContext = mock(ServletContext.class);
        ServletConfig config = mock(ServletConfig.class);
        when(config.getServletContext()).thenReturn(servletContext);
        when(config.getServletName()).thenReturn("ViewSystem");
        ViewSystem servlet = new ViewSystem();
        servlet.init(config);

        when(request.getRequestDispatcher("/admin/showsystem.jsp")).thenReturn(dispatcher);

        try (MockedStatic<BOMFactory> bomFactory = mockStatic(BOMFactory.class)) {
            bomFactory.when(BOMFactory::getCurrentConntection).thenReturn(connection);

            servlet.doGet(request, response);
        }

        // The failure must have been logged with the servlet-name prefix
        // GenericServlet applies, carrying the original exception.
        verify(servletContext).log("ViewSystem: Error counting enabled users.", countFailure);

        @SuppressWarnings("unchecked")
        ArgumentCaptor<Map<String, String>> sysinfoCaptor =
                (ArgumentCaptor<Map<String, String>>) (ArgumentCaptor<?>)
                        ArgumentCaptor.forClass(Map.class);
        verify(request).setAttribute(eq("sysinfo"), sysinfoCaptor.capture());
        Map<String, String> sysinfo = sysinfoCaptor.getValue();

        assertFalse(sysinfo.containsKey("Enabled Users"),
                "The failed user count must not appear in the map");
        assertEquals("Test Database", sysinfo.get("Database"));
        assertEquals("jdbc:test:url", sysinfo.get("Database URL"));
        assertEquals("20120418-DEV", sysinfo.get("EPS Version"));
        assertEquals(System.getProperty("os.name"), sysinfo.get("OS"));

        // The page must still render despite the count failure.
        verify(dispatcher).forward(request, response);
    }

    //------------------------
    // Connection/metadata failure: ServletException, no forward
    //------------------------

    /**
     * If the database connection cannot be obtained at all, the servlet must
     * wrap the failure in a ServletException with the exact message the JSP
     * error handling expects (note the production message contains the
     * doubled word "the the" — pinned verbatim) and must not forward.
     */
    @Test
    public void connectionFailureThrowsServletExceptionWithoutForwarding() {
        SQLException connectionFailure = new SQLException("database is down");

        try (MockedStatic<BOMFactory> bomFactory = mockStatic(BOMFactory.class)) {
            bomFactory.when(BOMFactory::getCurrentConntection).thenThrow(connectionFailure);

            ServletException thrown = assertThrows(ServletException.class,
                    () -> new ViewSystem().doGet(request, response));

            assertEquals("There was a problem obtaining the the information to show.",
                    thrown.getMessage());
            assertSame(connectionFailure, thrown.getCause());
        }

        verifyNoInteractions(request);
        verifyNoInteractions(dispatcher);
    }

    /**
     * If the connection metadata cannot be read, the failure must be wrapped
     * in a ServletException the same way and the JSP must not be reached.
     */
    @Test
    public void metadataFailureThrowsServletExceptionWithoutForwarding() throws Exception {
        SQLException metadataFailure = new SQLException("metadata unavailable");
        Connection connection = mock(Connection.class);
        when(connection.getMetaData()).thenThrow(metadataFailure);

        try (MockedStatic<BOMFactory> bomFactory = mockStatic(BOMFactory.class)) {
            bomFactory.when(BOMFactory::getCurrentConntection).thenReturn(connection);

            ServletException thrown = assertThrows(ServletException.class,
                    () -> new ViewSystem().doGet(request, response));

            assertEquals("There was a problem obtaining the the information to show.",
                    thrown.getMessage());
            assertSame(metadataFailure, thrown.getCause());
        }

        verify(request, never()).getRequestDispatcher(anyString());
        verifyNoInteractions(dispatcher);
    }

    //------------------------
    // Helpers
    //------------------------

    /**
     * Test-side reference implementation of the servlet's private converter:
     * replaces every platform path separator with a line break.
     */
    private static String convertSemisToLineBreaks(final String original) {
        if (original == null) {
            return null;
        }
        StringBuilder converted = new StringBuilder(original.length());
        for (int i = 0; i < original.length(); i++) {
            char character = original.charAt(i);
            converted.append(character == File.pathSeparatorChar ? '\n' : character);
        }
        return converted.toString();
    }
}