/*
 * Copyright (c) 2017 Carbon Security Ltd. <opensource@carbonsecurity.co.uk>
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

import java.net.UnknownHostException;
import java.security.GeneralSecurityException;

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
}
