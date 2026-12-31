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

package com.enterprisepasswordsafe.database;

import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.Test;
import org.mockito.Mockito;

import java.net.UnknownHostException;
import java.security.GeneralSecurityException;
import java.sql.ResultSet;
import java.sql.SQLException;

/**
 * Tests for the IP address zone conversion helpers.
 */
public class IPZoneTests {

    @Test
    public void testConvertIP4ToDBStringZeroPadsSections() throws GeneralSecurityException {
        Assertions.assertEquals("192168001001", IPZone.convertIP4ToDBString("192.168.1.1"));
        Assertions.assertEquals("000000000000", IPZone.convertIP4ToDBString("0.0.0.0"));
        Assertions.assertEquals("255255255255", IPZone.convertIP4ToDBString("255.255.255.255"));
    }

    @Test
    public void testConvertIP4ToDBStringRejectsShortAddresses() {
        Assertions.assertThrows(GeneralSecurityException.class,
                () -> IPZone.convertIP4ToDBString("192.168.1"));
    }

    @Test
    public void testConvertIP4ToDBStringRejectsOutOfRangeOctets() {
        // Regression coverage for issue #376: octets are stored as three
        // decimal digits, so 999 fits the layout but is not a valid octet,
        // and values >= 1000 (or negative) would overflow it. They are now
        // rejected instead of being stored verbatim.
        GeneralSecurityException thrown = Assertions.assertThrows(
                GeneralSecurityException.class,
                () -> IPZone.convertIP4ToDBString("999.1.1.1"));
        Assertions.assertTrue(thrown.getMessage().contains("between 0 and 255"),
                "Unexpected message: " + thrown.getMessage());

        Assertions.assertThrows(GeneralSecurityException.class,
                () -> IPZone.convertIP4ToDBString("1000.1.1.1"));
        Assertions.assertThrows(GeneralSecurityException.class,
                () -> IPZone.convertIP4ToDBString("-1.1.1.1"));
    }

    @Test
    public void testConvertIP4ToDBStringRejectsNonNumericOctets() {
        // Regression coverage for issue #376: a non-numeric octet used to
        // leak a raw NumberFormatException; it is now reported as a
        // GeneralSecurityException like the other invalid-address cases.
        Assertions.assertThrows(GeneralSecurityException.class,
                () -> IPZone.convertIP4ToDBString("1.2.3.x"));
    }

    @Test
    public void testAddToBufferZeroPadsToThreeCharacters() {
        StringBuilder buffer = new StringBuilder();

        IPZone.addToBuffer(buffer, 5);
        IPZone.addToBuffer(buffer, 42);
        IPZone.addToBuffer(buffer, 123);

        Assertions.assertEquals("005042123", buffer.toString());
    }

    @Test
    public void testStartIpTextConvertsVersion4ZonesBack() throws GeneralSecurityException {
        String dbString = IPZone.convertIP4ToDBString("192.168.1.1");
        IPZone zone = new IPZone("test-zone", 4, dbString, dbString);

        Assertions.assertEquals("192.168.1.1", zone.getStartIpText());
        Assertions.assertEquals("192.168.1.1", zone.getEndIpText());
    }

    @Test
    public void testStartIpTextConvertsVersion6ZonesBack()
            throws UnknownHostException, GeneralSecurityException {
        String dbString = IPZone.convertIP6ToDBString("::1");
        IPZone zone = new IPZone("test-zone", 6, dbString, dbString);

        // 16 bytes of zero followed by a one, rendered as colon-separated hex
        Assertions.assertEquals("0:0:0:0:0:0:0:1", zone.getStartIpText());
        Assertions.assertEquals(48, dbString.length());
    }

    @Test
    public void testConvertIP6ToDBStringProducesExpectedLength()
            throws UnknownHostException, GeneralSecurityException {
        String dbString = IPZone.convertIP6ToDBString("2001:DB8::FFFF");

        Assertions.assertEquals(48, dbString.length());
    }

    @Test
    public void testCombineSectionsJoinsWithSeparator() {
        IPZone zone = new IPZone("test-zone", 4, "000000000000", "000000000000");

        Assertions.assertEquals("a-b-c", zone.combineSections(new String[] {"a", "b", "c"}, '-'));
    }

    @Test
    public void testZoneReportsNameVersionAndAddresses() {
        IPZone zone = new IPZone("office", 4, "001002003004", "005006007008");

        Assertions.assertEquals("office", zone.getName());
        Assertions.assertEquals(4, zone.getIpVersion());
        Assertions.assertEquals("001002003004", zone.getStartIp());
        Assertions.assertEquals("005006007008", zone.getEndIp());
        Assertions.assertNotNull(zone.getId());

        zone.setName("datacenter");
        Assertions.assertEquals("datacenter", zone.getName());

        zone.setIpVersion(6);
        Assertions.assertEquals(6, zone.getIpVersion());
    }

    //------------------------
    // ResultSet-based construction: the five columns of ip_zones must be
    // read in a fixed order (id, name, ip_version, ip_start, ip_end).
    //------------------------

    @Test
    public void testResultSetConstructorMapsEveryColumnInOrder() throws SQLException {
        ResultSet rs = Mockito.mock(ResultSet.class);
        Mockito.when(rs.getString(1)).thenReturn("zone-id");
        Mockito.when(rs.getString(2)).thenReturn("office-lan");
        Mockito.when(rs.getInt(3)).thenReturn(4);
        Mockito.when(rs.getString(4)).thenReturn("192168001001");
        Mockito.when(rs.getString(5)).thenReturn("192168001255");

        IPZone zone = new IPZone(rs);

        Assertions.assertEquals("zone-id", zone.getId());
        Assertions.assertEquals("office-lan", zone.getName());
        Assertions.assertEquals(4, zone.getIpVersion());
        Assertions.assertEquals("192168001001", zone.getStartIp());
        Assertions.assertEquals("192168001255", zone.getEndIp());

        // Pin the column order too: any change to the idx++ sequence would
        // read a different column and fail the assertions above.
        Mockito.verify(rs).getString(1);
        Mockito.verify(rs).getString(2);
        Mockito.verify(rs).getInt(3);
        Mockito.verify(rs).getString(4);
        Mockito.verify(rs).getString(5);
    }

    @Test
    public void testResultSetConstructorForVersion4ZoneRendersDottedText()
            throws SQLException, GeneralSecurityException {
        ResultSet rs = Mockito.mock(ResultSet.class);
        Mockito.when(rs.getString(1)).thenReturn("zone-id");
        Mockito.when(rs.getString(2)).thenReturn("office-lan");
        Mockito.when(rs.getInt(3)).thenReturn(4);
        Mockito.when(rs.getString(4)).thenReturn(IPZone.convertIP4ToDBString("192.168.1.1"));
        Mockito.when(rs.getString(5)).thenReturn(IPZone.convertIP4ToDBString("192.168.1.255"));

        IPZone zone = new IPZone(rs);

        Assertions.assertEquals("192.168.1.1", zone.getStartIpText());
        Assertions.assertEquals("192.168.1.255", zone.getEndIpText());
    }

    @Test
    public void testStartAndEndIpTextReturnNullForUnsupportedIpVersions() {
        IPZone zone = new IPZone("unsupported", 9, "192168001001", "192168001255");

        Assertions.assertNull(zone.getStartIpText());
        Assertions.assertNull(zone.getEndIpText());

        // Zero is as unsupported as any other version: only 4 and 6 are
        // rendered, everything else yields null rather than throwing.
        zone.setIpVersion(0);
        Assertions.assertNull(zone.getStartIpText());
        Assertions.assertNull(zone.getEndIpText());

        // The stored values are untouched by the failed rendering.
        Assertions.assertEquals("192168001001", zone.getStartIp());
        Assertions.assertEquals("192168001255", zone.getEndIp());
    }

    //------------------------
    // convertToIPv6Address(): the private helper behind getStartIpText()
    // and getEndIpText() for IPv6 zones.
    //------------------------

    @Test
    public void testConvertToIPv6AddressRejectsShortDatabaseStrings()
            throws UnknownHostException, GeneralSecurityException {
        String dbString = IPZone.convertIP6ToDBString("::1");
        Assertions.assertEquals(48, dbString.length());

        // Anything shorter than the 48 characters a full IPv6 address needs
        // is reported as a bad address rather than being parsed.
        IPZone zone = new IPZone("test-zone", 6, dbString.substring(0, 6), "");

        Assertions.assertEquals("Bad Address", zone.getStartIpText());
        Assertions.assertEquals("Bad Address", zone.getEndIpText());
    }

    @Test
    public void testConvertToIPv6AddressRendersFull48CharacterDatabaseString()
            throws UnknownHostException, GeneralSecurityException {
        String dbString = IPZone.convertIP6ToDBString("2001:db8::1");
        IPZone zone = new IPZone("test-zone", 6, dbString, dbString);

        // Each pair of three character decimal sections becomes one
        // hexadecimal group, so the round trip reproduces the JVM's
        // (uncompressed) text form.
        Assertions.assertEquals("032001013184000000000000000000000000000000000001",
                dbString);
        Assertions.assertEquals("2001:db8:0:0:0:0:0:1", zone.getStartIpText());
        Assertions.assertEquals("2001:db8:0:0:0:0:0:1", zone.getEndIpText());
    }

    @Test
    public void testConvertToIPv6AddressRendersBadAddressForNonNumericSections()
            throws UnknownHostException, GeneralSecurityException {
        // 48 characters, so the length check passes, but the sections are
        // not decimal numbers. Since the issue #376 fix a corrupt stored
        // value renders as "Bad Address" instead of letting a
        // NumberFormatException escape into JSP rendering.
        String malformed = "00x".repeat(16);
        Assertions.assertEquals(48, malformed.length());

        IPZone zone = new IPZone("test-zone", 6, malformed, malformed);

        Assertions.assertEquals("Bad Address", zone.getStartIpText());
        Assertions.assertEquals("Bad Address", zone.getEndIpText());
    }

    //------------------------
    // convertIP6ToDBString(): the defensive paths around whatever the JVM
    // hands back for a given input.
    //------------------------

    @Test
    public void testConvertIP6ToDBStringExpandsIpv6AddressesTo48DecimalCharacters()
            throws UnknownHostException, GeneralSecurityException {
        Assertions.assertEquals("032001013184000000000000000000000000000000000001",
                IPZone.convertIP6ToDBString("2001:db8::1"));
        Assertions.assertEquals("000000000000000000000000000000000000000000000001",
                IPZone.convertIP6ToDBString("::1"));

        // Hex groups are matched case-insensitively, and each group is
        // stored as two zero padded decimal bytes (0xff -> "255255").
        String expanded = IPZone.convertIP6ToDBString("2001:DB8::FFFF");
        Assertions.assertEquals(48, expanded.length());
        Assertions.assertEquals("032001013184000000000000000000000000000000255255",
                expanded);
    }

    @Test
    public void testConvertIP6ToDBStringRejectsIpv4Representations() {
        // The JVM reports IPv4 - and IPv4 mapped IPv6 - addresses in dotted
        // form, which never yields the eight groups IPv6 needs.
        GeneralSecurityException gse = Assertions.assertThrows(GeneralSecurityException.class,
                () -> IPZone.convertIP6ToDBString("192.168.1.1"));
        Assertions.assertEquals(
                "Your JVM does not represent IPv6 Addresses correctly (192.168.1.1)",
                gse.getMessage());

        gse = Assertions.assertThrows(GeneralSecurityException.class,
                () -> IPZone.convertIP6ToDBString("::ffff:192.168.1.1"));
        Assertions.assertEquals(
                "Your JVM does not represent IPv6 Addresses correctly (192.168.1.1)",
                gse.getMessage());
    }

    @Test
    public void testConvertIP6ToDBStringReturnsNullWhenAGroupIsNotHexadecimal()
            throws UnknownHostException, GeneralSecurityException {
        // A scoped link-local address keeps its "%<scope id>" suffix in the
        // JVM's text form, so the last of the eight groups is not
        // hexadecimal; the conversion gives up and returns null instead of
        // throwing.
        Assertions.assertNull(IPZone.convertIP6ToDBString("fe80::1%1"));
    }

    @Test
    public void testSetStartIpAndSetEndIpReplaceTheStoredRange() {
        IPZone zone = new IPZone("test-zone", 4, "192168001001", "192168001001");

        zone.setStartIp("192168001010");
        zone.setEndIp("192168001020");

        Assertions.assertEquals("192168001010", zone.getStartIp());
        Assertions.assertEquals("192168001020", zone.getEndIp());
        Assertions.assertEquals("192.168.1.10", zone.getStartIpText());
        Assertions.assertEquals("192.168.1.20", zone.getEndIpText());
    }
}
