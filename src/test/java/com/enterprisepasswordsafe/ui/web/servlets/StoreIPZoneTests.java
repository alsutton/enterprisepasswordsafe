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

import com.enterprisepasswordsafe.database.IPZone;
import com.enterprisepasswordsafe.database.IPZoneDAO;
import com.enterprisepasswordsafe.engine.configuration.TestJDBCConfiguration;

import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.MockedStatic;
import org.mockito.junit.jupiter.MockitoExtension;

import javax.servlet.ServletException;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import javax.servlet.http.HttpSession;

import java.sql.SQLException;
import java.text.ParseException;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.mockStatic;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * Tests for {@link StoreIPZone}: the create/update form handler for IP
 * zones. The happy paths run against the real embedded Derby database, so
 * the canonical buffer encodings the servlet computes are asserted on the
 * rows actually stored, and the error paths assert both the exception the
 * servlet lets escape doPost() and that nothing was written.
 *
 * <p>
 * Regression coverage for issue #376: the form validation gaps this class
 * used to pin (raw {@link NumberFormatException}s for a missing/non-numeric
 * ip.version, a non-numeric IPv4 octet and a malformed IPv6 section; an NPE
 * for an unknown zoneid; no 0-255 octet range checks; UPDATE not rebinding
 * ip_version; "updated" announced for a freshly created zone; the "count
 * not" typo in the ParseException wrapper) are all fixed, and the tests
 * below pin the corrected behaviour:
 * <ul>
 * <li>a missing or non-numeric ip.version is rejected with a friendly
 * ServletException;</li>
 * <li>malformed IPv4/IPv6 addresses are reported as a ServletException
 * wrapping a ParseException ("The IP zone could not be saved.");</li>
 * <li>IPv4 octets outside 0-255 are rejected;</li>
 * <li>an unknown zoneid is rejected with "The IP zone no longer exists.";</li>
 * <li>IPZoneDAO's UPDATE rebinds ip_version;</li>
 * <li>the success message distinguishes "created" from "updated".</li>
 * </ul>
 */
@ExtendWith(MockitoExtension.class)
public class StoreIPZoneTests {

    @Mock
    HttpServletRequest request;
    @Mock
    HttpServletResponse response;
    @Mock
    HttpSession session;

    private IPZoneDAO dao;

    @BeforeAll
    public static void initialiseDatabase() throws Exception {
        TestJDBCConfiguration.forceTestingConfiguration();
    }

    /**
     * The embedded database is shared by every test method in this class,
     * so each test starts from an empty ip_zones table to keep the
     * getAll() assertions deterministic. The wipe goes through the DAO
     * itself, so no hand-written SQL is needed.
     */
    @BeforeEach
    public void clearZoneTable() throws SQLException {
        dao = IPZoneDAO.getInstance();
        for (IPZone zone : dao.getAll()) {
            dao.delete(zone);
        }
    }

    //------------------------
    // Form validation: name and ip.version.
    //------------------------

    @Test
    public void missingZoneNameIsRejectedWithServletError() throws Exception {
        ServletException ex = assertThrows(ServletException.class,
                () -> new StoreIPZone().doPost(request, response));

        assertEquals("A name must be specified.", ex.getMessage());
        assertTrue(dao.getAll().isEmpty(),
                "No zone must be written when the name is missing");
        verify(response, never()).sendRedirect(anyString());
    }

    @Test
    public void emptyZoneNameIsRejectedWithServletError() throws Exception {
        when(request.getParameter("zonename")).thenReturn("");

        ServletException ex = assertThrows(ServletException.class,
                () -> new StoreIPZone().doPost(request, response));

        assertEquals("A name must be specified.", ex.getMessage());
        assertTrue(dao.getAll().isEmpty(),
                "No zone must be written when the name is empty");
        verify(response, never()).sendRedirect(anyString());
    }

    /**
     * Regression coverage for issue #376: a missing ip.version is now
     * rejected with a friendly ServletException instead of leaking a raw
     * NumberFormatException. No zone is written and no redirect happens.
     */
    @Test
    public void missingIpVersionIsRejectedWithServletError() throws Exception {
        when(request.getParameter("zonename")).thenReturn("office-lan");

        ServletException ex = assertThrows(ServletException.class,
                () -> new StoreIPZone().doPost(request, response));

        assertEquals("An IP version must be specified.", ex.getMessage());
        assertTrue(dao.getAll().isEmpty(),
                "No zone must be written when ip.version is missing");
        verify(response, never()).sendRedirect(anyString());
    }

    /**
     * Regression coverage for issue #376: as above, a non-numeric
     * ip.version is now rejected with a friendly ServletException.
     */
    @Test
    public void nonNumericIpVersionIsRejectedWithServletError() throws Exception {
        when(request.getParameter("zonename")).thenReturn("office-lan");
        when(request.getParameter("ip.version")).thenReturn("abc");

        ServletException ex = assertThrows(ServletException.class,
                () -> new StoreIPZone().doPost(request, response));

        assertEquals("The IP version must be a number.", ex.getMessage());
        assertTrue(dao.getAll().isEmpty(),
                "No zone must be written when ip.version is not numeric");
        verify(response, never()).sendRedirect(anyString());
    }

    @Test
    public void unsupportedIpVersionIsRejectedWithServletError() throws Exception {
        when(request.getParameter("zonename")).thenReturn("office-lan");
        when(request.getParameter("ip.version")).thenReturn("5");

        ServletException ex = assertThrows(ServletException.class,
                () -> new StoreIPZone().doPost(request, response));

        assertEquals("IP Version type unknown (5)", ex.getMessage());
        assertTrue(dao.getAll().isEmpty(),
                "No zone must be written for an unsupported IP version");
        verify(response, never()).sendRedirect(anyString());
    }

    //------------------------
    // Happy path: IPv4 creation.
    //------------------------

    @Test
    public void validIpv4ZoneIsCreatedWithCanonicalEncodingMessageAndRedirect() throws Exception {
        when(request.getParameter("zonename")).thenReturn("office-lan");
        when(request.getParameter("ip.version")).thenReturn("4");
        when(request.getParameter("start")).thenReturn("192.168.1.1");
        when(request.getParameter("end")).thenReturn("192.168.1.255");
        when(request.getContextPath()).thenReturn("/eps");
        when(request.getSession(true)).thenReturn(session);

        new StoreIPZone().doPost(request, response);

        List<IPZone> zones = dao.getAll();
        assertEquals(1, zones.size(), "Exactly one zone must be created");
        IPZone zone = zones.get(0);
        assertEquals("office-lan", zone.getName());
        assertEquals(4, zone.getIpVersion());
        // Each octet becomes a 3-digit decimal field: 192->"192",
        // 168->"168", 1->"001", 1->"001".
        assertEquals("192168001001", zone.getStartIp());
        assertEquals("192168001255", zone.getEndIp());

        // Regression coverage for issue #376: the message now says
        // "created" for a freshly created zone.
        verify(session).setAttribute(BaseServlet.MESSAGE_ATTRIBUTE,
                "The zone has been created.");
        verify(response).sendRedirect("/eps/admin/EditIPZones");
    }

    //------------------------
    // IPv6 canonicalisation on create.
    //------------------------

    /**
     * "::" is stored as 48 zeros and the leading-compressed form "::1"
     * expands to seven zero sections followed by 0:0:1 (7*6 + 6 = 48
     * decimal characters).
     */
    @Test
    public void ipv6AllZerosAndLeadingCompressionAreCanonicalisedOnCreate() throws Exception {
        when(request.getParameter("zonename")).thenReturn("ipv6-all-zeros");
        when(request.getParameter("ip.version")).thenReturn("6");
        when(request.getParameter("start")).thenReturn("::");
        when(request.getParameter("end")).thenReturn("::1");
        when(request.getSession(true)).thenReturn(session);

        new StoreIPZone().doPost(request, response);

        List<IPZone> zones = dao.getAll();
        assertEquals(1, zones.size());
        IPZone zone = zones.get(0);
        assertEquals(6, zone.getIpVersion());
        assertEquals("0".repeat(48), zone.getStartIp(),
                ":: must canonicalise to all zeros");
        assertEquals("0".repeat(47) + "1", zone.getEndIp(),
                "::1 must expand to 0:0:0:0:0:0:0:0:1 in decimal-byte form");
    }

    /**
     * "fe80::" is trailing-compressed: it expands to fe80 followed by
     * seven zero sections (0xfe80 -> "254"+"128", then 42 zeros).
     * "fe80::ffff" expands to fe80 + six zero sections + ffff
     * (0xffff -> "255"+"255").
     */
    @Test
    public void ipv6TrailingCompressionIsCanonicalisedOnCreate() throws Exception {
        when(request.getParameter("zonename")).thenReturn("ipv6-link-local");
        when(request.getParameter("ip.version")).thenReturn("6");
        when(request.getParameter("start")).thenReturn("fe80::");
        when(request.getParameter("end")).thenReturn("fe80::ffff");
        when(request.getSession(true)).thenReturn(session);

        new StoreIPZone().doPost(request, response);

        List<IPZone> zones = dao.getAll();
        assertEquals(1, zones.size());
        IPZone zone = zones.get(0);
        assertEquals("254128" + "0".repeat(42), zone.getStartIp(),
                "fe80:: must expand to fe80:0:0:0:0:0:0:0");
        assertEquals("254128" + "0".repeat(36) + "255255", zone.getEndIp(),
                "fe80::ffff must expand to fe80:0:0:0:0:0:0:ffff");
    }

    /**
     * Middle-compressed "2001:db8::1" and the equivalent full address
     * "2001:db8:0:0:0:0:0:1" must canonicalise identically: 0x2001 ->
     * "032"+"001", 0x0db8 -> "013"+"184", five zero sections (30 zeros),
     * then 0x0001 -> "000"+"001".
     */
    @Test
    public void ipv6MiddleCompressionAndFullAddressAreCanonicalisedOnCreate() throws Exception {
        when(request.getParameter("zonename")).thenReturn("ipv6-documentation");
        when(request.getParameter("ip.version")).thenReturn("6");
        when(request.getParameter("start")).thenReturn("2001:db8::1");
        when(request.getParameter("end")).thenReturn("2001:db8:0:0:0:0:0:1");
        when(request.getSession(true)).thenReturn(session);

        new StoreIPZone().doPost(request, response);

        List<IPZone> zones = dao.getAll();
        assertEquals(1, zones.size());
        IPZone zone = zones.get(0);
        String expected = "032001" + "013184" + "0".repeat(30) + "000001";
        assertEquals(expected, zone.getStartIp(),
                "2001:db8::1 must expand to 2001:db8:0:0:0:0:0:1");
        assertEquals(expected, zone.getEndIp(),
                "The full address must canonicalise identically");
    }

    //------------------------
    // Update path: existing zoneid.
    //------------------------

    /**
     * A non-empty zoneid must update the loaded zone in place rather than
     * creating a second one: the row count stays at one, the same ID keeps
     * its new name and addresses, and the success message plus redirect
     * still happen.
     */
    @Test
    public void existingZoneIdUpdatesLoadedZoneInsteadOfCreatingNewOne() throws Exception {
        dao.create("old-name", 4, "192168001001", "192168001255");
        String zoneId = dao.getAll().get(0).getId();

        when(request.getParameter("zoneid")).thenReturn(zoneId);
        when(request.getParameter("zonename")).thenReturn("new-name");
        when(request.getParameter("ip.version")).thenReturn("4");
        when(request.getParameter("start")).thenReturn("10.0.0.1");
        when(request.getParameter("end")).thenReturn("10.0.0.255");
        when(request.getContextPath()).thenReturn("/eps");
        when(request.getSession(true)).thenReturn(session);

        new StoreIPZone().doPost(request, response);

        List<IPZone> zones = dao.getAll();
        assertEquals(1, zones.size(),
                "An update must not create a second zone");
        IPZone zone = zones.get(0);
        assertEquals(zoneId, zone.getId(), "The same zone row must be reused");
        assertEquals("new-name", zone.getName());
        assertEquals(4, zone.getIpVersion());
        // 10->"010", 0->"000", 0->"000", 1->"001" / 255->"255".
        assertEquals("010000000001", zone.getStartIp());
        assertEquals("010000000255", zone.getEndIp());

        verify(session).setAttribute(BaseServlet.MESSAGE_ATTRIBUTE,
                "The zone has been updated.");
        verify(response).sendRedirect("/eps/admin/EditIPZones");
    }

    /**
     * IPv6 values must be canonicalised the same way on update as on
     * create: "2001:db8::" expands to 2001:db8 + six zero sections and
     * "2001:db8::ffff" to 2001:db8 + five zero sections + ffff.
     */
    @Test
    public void ipv6ZoneIsCanonicalisedOnUpdate() throws Exception {
        dao.create("v6-range", 6, "0".repeat(48), "0".repeat(47) + "1");
        String zoneId = dao.getAll().get(0).getId();

        when(request.getParameter("zoneid")).thenReturn(zoneId);
        when(request.getParameter("zonename")).thenReturn("v6-range-renamed");
        when(request.getParameter("ip.version")).thenReturn("6");
        when(request.getParameter("start")).thenReturn("2001:db8::");
        when(request.getParameter("end")).thenReturn("2001:db8::ffff");
        when(request.getContextPath()).thenReturn("/eps");
        when(request.getSession(true)).thenReturn(session);

        new StoreIPZone().doPost(request, response);

        List<IPZone> zones = dao.getAll();
        assertEquals(1, zones.size());
        IPZone zone = zones.get(0);
        assertEquals("v6-range-renamed", zone.getName());
        assertEquals("032001" + "013184" + "0".repeat(36), zone.getStartIp(),
                "2001:db8:: must expand to 2001:db8:0:0:0:0:0:0");
        assertEquals("032001" + "013184" + "0".repeat(30) + "255255",
                zone.getEndIp(),
                "2001:db8::ffff must expand to 2001:db8:0:0:0:0:0:ffff");
        verify(response).sendRedirect("/eps/admin/EditIPZones");
    }

    /**
     * Regression coverage for issue #376: IPZoneDAO's UPDATE_ZONE
     * statement used to bind name, start, end and the ID but not
     * ip_version, so posting a different ip.version for an existing zone
     * never changed the stored version. The update now rebinds it (observed
     * first in the IPZoneDAOTests work for issue #241).
     */
    @Test
    public void updateRebindsStoredIpVersion() throws Exception {
        dao.create("legacy-zone", 4, "192168001001", "192168001255");
        String zoneId = dao.getAll().get(0).getId();

        when(request.getParameter("zoneid")).thenReturn(zoneId);
        when(request.getParameter("zonename")).thenReturn("legacy-zone-v6");
        when(request.getParameter("ip.version")).thenReturn("6");
        when(request.getParameter("start")).thenReturn("::");
        when(request.getParameter("end")).thenReturn("::1");
        when(request.getContextPath()).thenReturn("/eps");
        when(request.getSession(true)).thenReturn(session);

        new StoreIPZone().doPost(request, response);

        IPZone zone = dao.getById(zoneId);
        assertEquals("legacy-zone-v6", zone.getName());
        assertEquals("0".repeat(48), zone.getStartIp());
        assertEquals("0".repeat(47) + "1", zone.getEndIp());
        assertEquals(6, zone.getIpVersion(),
                "UPDATE must rebind ip_version, so the stored version "
                        + "follows the form");
        verify(response).sendRedirect("/eps/admin/EditIPZones");
    }

    //------------------------
    // Malformed addresses.
    //------------------------

    /**
     * Wrong octet counts (too few on the start address, too many on the
     * end address) must be rejected as a ServletException wrapping a
     * ParseException, without any zone being written. The wrapper message
     * used to contain the production typo "count not"; since the issue
     * #376 rework of these error paths it reads "The IP zone could not be
     * saved.".
     */
    @Test
    public void malformedIpv4OctetCountIsRejectedWithServletException() throws Exception {
        when(request.getParameter("zonename")).thenReturn("office-lan");
        when(request.getParameter("ip.version")).thenReturn("4");
        when(request.getParameter("start")).thenReturn("1.2.3");

        ServletException tooFewEx = assertThrows(ServletException.class,
                () -> new StoreIPZone().doPost(request, response));
        assertEquals("The IP zone could not be saved.", tooFewEx.getMessage());
        assertInstanceOf(ParseException.class, tooFewEx.getCause());
        assertEquals("Incorrect number of values for an IPv4 address",
                tooFewEx.getCause().getMessage());

        HttpServletRequest tooManyRequest = mock(HttpServletRequest.class);
        when(tooManyRequest.getParameter("zonename")).thenReturn("office-lan");
        when(tooManyRequest.getParameter("ip.version")).thenReturn("4");
        when(tooManyRequest.getParameter("start")).thenReturn("1.2.3.4");
        when(tooManyRequest.getParameter("end")).thenReturn("1.2.3.4.5");

        ServletException tooManyEx = assertThrows(ServletException.class,
                () -> new StoreIPZone().doPost(tooManyRequest, response));
        assertEquals("The IP zone could not be saved.", tooManyEx.getMessage());
        assertInstanceOf(ParseException.class, tooManyEx.getCause());

        assertTrue(dao.getAll().isEmpty(),
                "No zone must be written for a malformed IPv4 address");
        verify(response, never()).sendRedirect(anyString());
    }

    /**
     * Regression coverage for issue #376: a non-numeric IPv4 octet is now
     * reported as a ServletException wrapping a ParseException instead of
     * leaking a raw NumberFormatException, with no zone written and no
     * redirect.
     */
    @Test
    public void nonNumericIpv4OctetIsRejectedWithServletException() throws Exception {
        when(request.getParameter("zonename")).thenReturn("office-lan");
        when(request.getParameter("ip.version")).thenReturn("4");
        when(request.getParameter("start")).thenReturn("1.2.3.x");

        ServletException ex = assertThrows(ServletException.class,
                () -> new StoreIPZone().doPost(request, response));

        assertEquals("The IP zone could not be saved.", ex.getMessage());
        assertInstanceOf(ParseException.class, ex.getCause());
        assertEquals("IPv4 address octets must be numbers.",
                ex.getCause().getMessage());

        assertTrue(dao.getAll().isEmpty(),
                "No zone must be written for a non-numeric octet");
        verify(response, never()).sendRedirect(anyString());
    }

    /**
     * Regression coverage for issue #376: octets used to be only counted,
     * never range-checked, so "999.1.1.1" was stored verbatim (and an
     * octet of 1000+ would corrupt the 3-digit field layout). Octets
     * outside 0-255 are now rejected.
     */
    @Test
    public void numericOutOfRangeIpv4OctetsAreRejectedWithServletException() throws Exception {
        when(request.getParameter("zonename")).thenReturn("out-of-range");
        when(request.getParameter("ip.version")).thenReturn("4");
        when(request.getParameter("start")).thenReturn("999.1.1.1");

        ServletException ex = assertThrows(ServletException.class,
                () -> new StoreIPZone().doPost(request, response));

        assertEquals("The IP zone could not be saved.", ex.getMessage());
        assertInstanceOf(ParseException.class, ex.getCause());
        assertEquals("IPv4 address octets must be between 0 and 255.",
                ex.getCause().getMessage());

        assertTrue(dao.getAll().isEmpty(),
                "No zone must be written for out-of-range octets");
        verify(response, never()).sendRedirect(anyString());
    }

    /**
     * Regression coverage for issue #376: a malformed IPv6 section
     * (non-hex digits) used to leak a raw NumberFormatException; it is now
     * reported as a ServletException wrapping a ParseException. No zone is
     * written, no redirect.
     */
    @Test
    public void malformedIpv6SectionIsRejectedWithServletException() throws Exception {
        when(request.getParameter("zonename")).thenReturn("bad-ipv6");
        when(request.getParameter("ip.version")).thenReturn("6");
        when(request.getParameter("start")).thenReturn("gg::1");

        ServletException ex = assertThrows(ServletException.class,
                () -> new StoreIPZone().doPost(request, response));

        assertEquals("The IP zone could not be saved.", ex.getMessage());
        assertInstanceOf(ParseException.class, ex.getCause());
        assertEquals("IPv6 address sections must be hexadecimal numbers.",
                ex.getCause().getMessage());

        assertTrue(dao.getAll().isEmpty(),
                "No zone must be written for a malformed IPv6 section");
        verify(response, never()).sendRedirect(anyString());
    }

    //------------------------
    // SQLException paths (mocked DAO so the failure is injectable).
    //------------------------

    @Test
    public void sqlExceptionOnCreateIsReportedAsServletErrorWithoutRedirect() throws Exception {
        SQLException sqlException = new SQLException("Simulated database failure");
        IPZoneDAO failingDao = mock(IPZoneDAO.class);
        doThrow(sqlException).when(failingDao)
                .create(anyString(), anyInt(), anyString(), anyString());

        when(request.getParameter("zonename")).thenReturn("office-lan");
        when(request.getParameter("ip.version")).thenReturn("4");
        when(request.getParameter("start")).thenReturn("192.168.1.1");
        when(request.getParameter("end")).thenReturn("192.168.1.255");

        try (MockedStatic<IPZoneDAO> mockedDao = mockStatic(IPZoneDAO.class)) {
            mockedDao.when(IPZoneDAO::getInstance).thenReturn(failingDao);

            ServletException ex = assertThrows(ServletException.class,
                    () -> new StoreIPZone().doPost(request, response));

            assertEquals("The IP zone could not be created.", ex.getMessage());
            assertSame(sqlException, ex.getCause());
        }

        verify(response, never()).sendRedirect(anyString());
    }

    @Test
    public void sqlExceptionOnUpdateIsReportedAsServletErrorWithoutRedirect() throws Exception {
        SQLException sqlException = new SQLException("Simulated database failure");
        IPZoneDAO failingDao = mock(IPZoneDAO.class);
        doThrow(sqlException).when(failingDao).getById("zone-1");

        when(request.getParameter("zoneid")).thenReturn("zone-1");
        when(request.getParameter("zonename")).thenReturn("office-lan");
        when(request.getParameter("ip.version")).thenReturn("4");
        when(request.getParameter("start")).thenReturn("192.168.1.1");
        when(request.getParameter("end")).thenReturn("192.168.1.255");

        try (MockedStatic<IPZoneDAO> mockedDao = mockStatic(IPZoneDAO.class)) {
            mockedDao.when(IPZoneDAO::getInstance).thenReturn(failingDao);

            ServletException ex = assertThrows(ServletException.class,
                    () -> new StoreIPZone().doPost(request, response));

            assertEquals("The IP zone could not be created.", ex.getMessage());
            assertSame(sqlException, ex.getCause());
        }

        verify(response, never()).sendRedirect(anyString());
    }

    //------------------------
    // Other characterisations.
    //------------------------

    /**
     * Regression coverage for issue #376: a zoneid that matches no row
     * used to make the servlet dereference the null IPZone and leak an NPE;
     * it is now rejected with a friendly ServletException and nothing is
     * written.
     */
    @Test
    public void unknownZoneIdIsRejectedWithServletError() throws Exception {
        when(request.getParameter("zoneid")).thenReturn("no-such-zone");
        when(request.getParameter("zonename")).thenReturn("ghost-zone");
        when(request.getParameter("ip.version")).thenReturn("4");
        when(request.getParameter("start")).thenReturn("192.168.1.1");
        when(request.getParameter("end")).thenReturn("192.168.1.255");

        ServletException ex = assertThrows(ServletException.class,
                () -> new StoreIPZone().doPost(request, response));

        assertEquals("The IP zone no longer exists.", ex.getMessage());
        assertTrue(dao.getAll().isEmpty(),
                "No zone must be written when the zoneid is unknown");
        verify(response, never()).sendRedirect(anyString());
    }

    /**
     * Regression coverage for issue #376: a completely missing address
     * parameter used to leak a raw NullPointerException from the address
     * parsers; it is now reported as a ServletException wrapping a
     * ParseException.
     */
    @Test
    public void missingAddressParameterIsRejectedWithServletException() throws Exception {
        when(request.getParameter("zonename")).thenReturn("no-address");
        when(request.getParameter("ip.version")).thenReturn("4");

        ServletException ex = assertThrows(ServletException.class,
                () -> new StoreIPZone().doPost(request, response));

        assertEquals("The IP zone could not be saved.", ex.getMessage());
        assertInstanceOf(ParseException.class, ex.getCause());
        assertEquals("An IPv4 address must be specified.",
                ex.getCause().getMessage());

        assertTrue(dao.getAll().isEmpty(),
                "No zone must be written when the address parameter is missing");
        verify(response, never()).sendRedirect(anyString());
    }

    @Test
    public void getServletInfoDescribesTheServlet() {
        assertEquals("Servlet to store information about a network zone.",
                new StoreIPZone().getServletInfo());
    }
}