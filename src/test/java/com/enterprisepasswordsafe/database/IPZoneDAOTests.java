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

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.net.UnknownHostException;
import java.security.GeneralSecurityException;
import java.sql.SQLException;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Round-trip tests for {@link IPZoneDAO} against the embedded Derby
 * database: every statement the DAO issues (INSERT, UPDATE, DELETE and the
 * two SELECTs) is exercised, and the stored values are read back through
 * the DAO itself so the bindings of id, name, ip_version, ip_start and
 * ip_end are all pinned.
 */
public class IPZoneDAOTests extends EmbeddedDatabaseTestBase {

    private IPZoneDAO dao;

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
    // create()/store(): all five columns must round-trip.
    //------------------------

    @Test
    public void testStorePersistsAllZoneFields() throws SQLException {
        IPZone zone = new IPZone("office-lan", 4, "192168001001", "192168001255");

        dao.store(zone);

        IPZone fetched = dao.getById(zone.getId());
        assertNotNull(fetched);
        assertEquals(zone.getId(), fetched.getId(),
                "store() must persist the entity's generated ID");
        assertEquals("office-lan", fetched.getName());
        assertEquals(4, fetched.getIpVersion());
        assertEquals("192168001001", fetched.getStartIp());
        assertEquals("192168001255", fetched.getEndIp());
    }

    @Test
    public void testCreatePersistsAllZoneFieldsForVersion4() throws SQLException {
        dao.create("guest-wifi", 4, "192168016001", "192168016255");

        List<IPZone> zones = dao.getAll();
        assertEquals(1, zones.size());

        IPZone fetched = zones.get(0);
        assertNotNull(fetched.getId(), "create() must generate an ID for the new zone");
        assertEquals("guest-wifi", fetched.getName());
        assertEquals(4, fetched.getIpVersion());
        assertEquals("192168016001", fetched.getStartIp());
        assertEquals("192168016255", fetched.getEndIp());
    }

    @Test
    public void testCreatePersistsAllZoneFieldsForVersion6()
            throws SQLException, UnknownHostException, GeneralSecurityException {
        String startIp = IPZone.convertIP6ToDBString("2001:db8::");
        String endIp = IPZone.convertIP6ToDBString("2001:db8::ffff");

        dao.create("ipv6-range", 6, startIp, endIp);

        List<IPZone> zones = dao.getAll();
        assertEquals(1, zones.size());

        IPZone fetched = zones.get(0);
        assertEquals("ipv6-range", fetched.getName());
        assertEquals(6, fetched.getIpVersion());
        assertEquals(startIp, fetched.getStartIp());
        assertEquals(endIp, fetched.getEndIp());
    }

    //------------------------
    // update()/delete(): the right row and the right columns.
    //------------------------

    @Test
    public void testUpdatePersistsNameAndAddressesAgainstTheZoneId() throws SQLException {
        IPZone target = new IPZone("branch-office", 4, "192168010000", "192168010255");
        IPZone other = new IPZone("head-office", 4, "192168020000", "192168020255");
        dao.store(target);
        dao.store(other);

        target.setName("renamed-branch");
        target.setStartIp("192168011000");
        target.setEndIp("192168011255");
        dao.update(target);

        IPZone updated = dao.getById(target.getId());
        assertNotNull(updated);
        assertEquals(target.getId(), updated.getId());
        assertEquals("renamed-branch", updated.getName());
        assertEquals("192168011000", updated.getStartIp());
        assertEquals("192168011255", updated.getEndIp());

        // The UPDATE must be scoped by ip_zone_id and touch only that row.
        IPZone untouched = dao.getById(other.getId());
        assertNotNull(untouched);
        assertEquals("head-office", untouched.getName());
        assertEquals("192168020000", untouched.getStartIp());
        assertEquals("192168020255", untouched.getEndIp());
    }

    /**
     * Regression coverage for issue #376: UPDATE_ZONE used to bind name,
     * start, end and the ID, but not ip_version, so changing the version on
     * the entity and calling update() left the stored version alone. The
     * edit JSP posts ip.version and StoreIPZone sets it on the entity
     * before updating, so version changes are meant to stick; the update
     * now rebinds ip_version.
     */

    @Test
    public void testUpdateRebindsIpVersion() throws SQLException {
        IPZone zone = new IPZone("versioned-zone", 4, "192168001001", "192168001255");
        dao.store(zone);

        zone.setIpVersion(6);
        dao.update(zone);

        IPZone fetched = dao.getById(zone.getId());
        assertNotNull(fetched);
        assertEquals(6, fetched.getIpVersion(),
                "update() must rebind ip_version, so the stored version follows the entity");
    }

    @Test
    public void testDeleteRemovesOnlyTheTargetZone() throws SQLException {
        IPZone first = new IPZone("zone-a", 4, "192168001001", "192168001255");
        IPZone second = new IPZone("zone-b", 4, "192168002001", "192168002255");
        dao.store(first);
        dao.store(second);

        dao.delete(first);

        assertNull(dao.getById(first.getId()));
        assertNotNull(dao.getById(second.getId()));

        List<IPZone> remaining = dao.getAll();
        assertEquals(1, remaining.size());
        assertEquals("zone-b", remaining.get(0).getName());

        // Deleting an ID that is already gone must not fail.
        dao.delete(first);
        assertNull(dao.getById(first.getId()));
    }

    //------------------------
    // getById()/getAll(): found, missing, empty and multiple rows.
    //------------------------

    @Test
    public void testGetByIdReturnsNullForMissingZone() throws SQLException {
        assertNull(dao.getById("does-not-exist"));
    }

    @Test
    public void testGetAllReturnsEmptyListWhenNoZonesExist() throws SQLException {
        List<IPZone> zones = dao.getAll();

        assertNotNull(zones);
        assertTrue(zones.isEmpty());
    }

    @Test
    public void testGetAllReturnsEveryZoneOrderedByName() throws SQLException {
        dao.create("zebra-zone", 4, "192168003001", "192168003255");
        dao.create("apple-zone", 4, "192168004001", "192168004255");
        dao.create("mango-zone", 4, "192168005001", "192168005255");

        List<IPZone> zones = dao.getAll();

        assertEquals(3, zones.size());
        assertEquals("apple-zone", zones.get(0).getName());
        assertEquals("mango-zone", zones.get(1).getName());
        assertEquals("zebra-zone", zones.get(2).getName());
        assertEquals(3L, zones.stream().map(IPZone::getId).distinct().count(),
                "each stored zone must keep its own generated ID");
    }
}