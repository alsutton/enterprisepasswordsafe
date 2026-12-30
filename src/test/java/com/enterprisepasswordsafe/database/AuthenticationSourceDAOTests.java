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

import com.enterprisepasswordsafe.engine.jaas.EPSJAASConfiguration;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.security.GeneralSecurityException;
import java.sql.PreparedStatement;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Round-trip tests for {@link AuthenticationSourceDAO} against the
 * embedded Derby database: create()/existsByName() duplicate handling,
 * store()/update() writing the name, JAAS type and arbitrary properties as
 * batched parameter rows, getById() special-casing the null/default IDs,
 * and getUsernames()/delete()/getAll() over populated and empty tables.
 */
public class AuthenticationSourceDAOTests extends EmbeddedDatabaseTestBase {

    private AuthenticationSourceDAO dao;

    /**
     * The embedded database is shared by every test method in this class,
     * so each test starts from an empty auth_sources table (emptied through
     * the DAO itself) to keep the getAll()/existsByName() assertions
     * deterministic.
     */
    @BeforeEach
    public void clearSourceTable() throws SQLException {
        dao = AuthenticationSourceDAO.getInstance();
        for (AuthenticationSource source : dao.getAll()) {
            dao.delete(source);
        }
    }

    //------------------------
    // create()/existsByName()
    //------------------------

    @Test
    public void testExistsByNameTreatsNullAndDefaultNamesAsExisting() throws SQLException {
        assertTrue(dao.existsByName(null),
                "a null name must be treated as the default source, so it always exists");
        assertTrue(dao.existsByName(AuthenticationSource.DEFAULT_SOURCE_NAME),
                "the default source name must always be treated as existing");
        assertFalse(dao.existsByName("brand-new-source"),
                "an unknown name must not exist in an empty table");
    }

    @Test
    public void testCreatePersistsSourceAndRejectsDuplicateNames()
            throws SQLException, GeneralSecurityException {
        Map<String,String> properties = new LinkedHashMap<>();
        properties.put("server", "ldap.example.com");
        properties.put("port", "389");

        dao.create("ldap-source", EPSJAASConfiguration.LDAP_APPLICATION_CONFIGURATION,
                properties);

        assertTrue(dao.existsByName("ldap-source"),
                "create() must persist a sourceName parameter row");

        GeneralSecurityException ex = assertThrows(GeneralSecurityException.class,
                () -> dao.create("ldap-source",
                        EPSJAASConfiguration.DATABASE_APPLICATION_CONFIGURATION,
                        new HashMap<>()));
        assertEquals("A source with that name already exists", ex.getMessage());
    }

    @Test
    public void testCreateRejectsNullNameAsDuplicateOfDefaultSource() {
        // existsByName(null) is unconditionally true, so a null name must
        // be rejected as a duplicate rather than stored.
        GeneralSecurityException ex = assertThrows(GeneralSecurityException.class,
                () -> dao.create(null, EPSJAASConfiguration.DATABASE_APPLICATION_CONFIGURATION,
                        new HashMap<>()));
        assertEquals("A source with that name already exists", ex.getMessage());
    }

    //------------------------
    // store()/getById(): batched name, JAAS type and properties
    //------------------------

    @Test
    public void testStoreRoundTripsNameJaasTypeAndProperties() throws SQLException {
        Map<String,String> properties = new LinkedHashMap<>();
        properties.put("server", "ldap.example.com");
        properties.put("port", "389");
        properties.put("ssl", "true");

        AuthenticationSource source = new AuthenticationSource(
                "src-store-1", "Round trip source",
                EPSJAASConfiguration.RFC2307_APPLICATION_CONFIGURATION, properties);

        dao.store(source);

        AuthenticationSource fetched = dao.getById("src-store-1");
        assertNotNull(fetched);
        assertEquals("src-store-1", fetched.getSourceId());
        assertEquals("Round trip source", fetched.getName(),
                "the sourceName parameter must be stored and read back");
        assertEquals(EPSJAASConfiguration.RFC2307_APPLICATION_CONFIGURATION,
                fetched.getJaasType(),
                "the jaasType parameter must be stored and read back");
        assertEquals("ldap.example.com", fetched.get("server"));
        assertEquals("389", fetched.get("port"));
        assertEquals("true", fetched.get("ssl"));
    }

    @Test
    public void testStoreWritesExactlyOneRowPerParameter() throws SQLException {
        Map<String,String> properties = new LinkedHashMap<>();
        properties.put("server", "ldap.example.com");
        properties.put("port", "389");

        dao.store(new AuthenticationSource("src-count", "Counted source",
                EPSJAASConfiguration.LDAP_APPLICATION_CONFIGURATION, properties));

        // Name + JAAS type + two arbitrary properties: the batch must be
        // executed exactly once per parameter, with no duplicates.
        assertEquals(4, countRows("SELECT COUNT(*) FROM auth_sources "
                + "WHERE source_id = 'src-count'"));
    }

    @Test
    public void testStoreWithNoPropertiesWritesNameAndJaasTypeOnly() throws SQLException {
        dao.store(new AuthenticationSource("src-bare", "Bare source",
                EPSJAASConfiguration.DATABASE_APPLICATION_CONFIGURATION,
                new HashMap<>()));

        AuthenticationSource fetched = dao.getById("src-bare");
        assertNotNull(fetched);
        assertEquals("Bare source", fetched.getName());
        assertEquals(EPSJAASConfiguration.DATABASE_APPLICATION_CONFIGURATION,
                fetched.getJaasType());
        assertEquals(2, countRows("SELECT COUNT(*) FROM auth_sources "
                + "WHERE source_id = 'src-bare'"));
    }

    @Test
    public void testGetByIdHandlesNullAndDefaultIds() throws SQLException {
        assertSame(AuthenticationSource.DEFAULT_SOURCE, dao.getById(null),
                "a null ID must resolve to the default source");
        assertSame(AuthenticationSource.DEFAULT_SOURCE,
                dao.getById(AuthenticationSource.DEFAULT_SOURCE_ID),
                "the default source ID must resolve to the default source");
        assertEquals(AuthenticationSource.DEFAULT_SOURCE_NAME,
                dao.getById(null).getName());
    }

    @Test
    public void testGetByIdReturnsNullForUnknownId() throws SQLException {
        assertNull(dao.getById("no-such-source"),
                "an ID with no parameter rows must return null, not an empty source");
    }

    //------------------------
    // update()
    //------------------------

    @Test
    public void testUpdatePersistsChangedNameJaasTypeAndPropertyValues() throws SQLException {
        Map<String,String> properties = new LinkedHashMap<>();
        properties.put("server", "old.example.com");
        properties.put("port", "389");

        AuthenticationSource source = new AuthenticationSource(
                "src-update-1", "Original name",
                EPSJAASConfiguration.LDAP_APPLICATION_CONFIGURATION, properties);
        dao.store(source);

        source.setName("Renamed source");
        properties.put("server", "new.example.com");
        properties.put("port", "636");

        // There is no setJaasType(); setProperties() with the special
        // JAAS_TYPE_PARAMETER key is how a source changes its type. The
        // key is extracted (and removed) from the map, leaving the
        // server/port properties in place for the update batch.
        properties.put(AuthenticationSource.JAAS_TYPE_PARAMETER,
                EPSJAASConfiguration.RFC2307_APPLICATION_CONFIGURATION);
        source.setProperties(properties);
        assertEquals(EPSJAASConfiguration.RFC2307_APPLICATION_CONFIGURATION,
                source.getJaasType());
        assertEquals("new.example.com", source.get("server"));

        dao.update(source);

        AuthenticationSource fetched = dao.getById("src-update-1");
        assertNotNull(fetched);
        assertEquals("Renamed source", fetched.getName());
        assertEquals(EPSJAASConfiguration.RFC2307_APPLICATION_CONFIGURATION,
                fetched.getJaasType());
        assertEquals("new.example.com", fetched.get("server"));
        assertEquals("636", fetched.get("port"));
    }

    @Test
    public void testUpdateLeavesOtherSourcesUntouched() throws SQLException {
        dao.store(new AuthenticationSource("src-update-a", "Source A",
                EPSJAASConfiguration.DATABASE_APPLICATION_CONFIGURATION,
                new HashMap<>()));
        dao.store(new AuthenticationSource("src-update-b", "Source B",
                EPSJAASConfiguration.DATABASE_APPLICATION_CONFIGURATION,
                new HashMap<>()));

        AuthenticationSource target = dao.getById("src-update-a");
        target.setName("Source A renamed");
        dao.update(target);

        assertEquals("Source A renamed", dao.getById("src-update-a").getName());
        assertEquals("Source B", dao.getById("src-update-b").getName(),
                "update() must only affect the rows of the supplied source ID");
    }

    //------------------------
    // getUsernames()
    //------------------------

    @Test
    public void testGetUsernamesReturnsOnlyEnabledUsersOfTheSource() throws Exception {
        dao.create("user-source", EPSJAASConfiguration.DATABASE_APPLICATION_CONFIGURATION,
                new HashMap<>());
        String sourceId = findIdByName("user-source");

        seedUser("ldap-user-1", sourceId, "N");
        seedUser("ldap-user-2", sourceId, "N");
        seedUser("ldap-user-deleted", sourceId, User.DELETED_VALUE);
        seedUser("other-user", "some-other-source", "N");

        AuthenticationSource source = new AuthenticationSource(sourceId,
                "user-source", EPSJAASConfiguration.DATABASE_APPLICATION_CONFIGURATION,
                new HashMap<>());

        List<String> usernames = dao.getUsernames(source);
        assertEquals(2, usernames.size(),
                "only enabled users of this source must be returned, got: " + usernames);
        assertTrue(usernames.contains("ldap-user-1"));
        assertTrue(usernames.contains("ldap-user-2"));
        assertFalse(usernames.contains("ldap-user-deleted"),
                "soft-deleted users (disabled = 'D') must be excluded");
        assertFalse(usernames.contains("other-user"),
                "users of other authentication sources must be excluded");
    }

    @Test
    public void testGetUsernamesReturnsEmptyListForUnknownSource() throws SQLException {
        AuthenticationSource source = new AuthenticationSource("no-users-here",
                "Unknown source", EPSJAASConfiguration.DATABASE_APPLICATION_CONFIGURATION,
                new HashMap<>());

        List<String> usernames = dao.getUsernames(source);
        assertNotNull(usernames);
        assertTrue(usernames.isEmpty());
    }

    //------------------------
    // delete()
    //------------------------

    @Test
    public void testDeleteRemovesAllParameterRowsOfTheSource() throws SQLException {
        Map<String,String> properties = new HashMap<>();
        properties.put("server", "ldap.example.com");
        dao.store(new AuthenticationSource("src-delete-1", "Doomed source",
                EPSJAASConfiguration.LDAP_APPLICATION_CONFIGURATION, properties));

        AuthenticationSource doomed = new AuthenticationSource("src-delete-1",
                "Doomed source", EPSJAASConfiguration.LDAP_APPLICATION_CONFIGURATION,
                new HashMap<>());
        dao.delete(doomed);

        assertFalse(dao.existsByName("Doomed source"));
        assertNull(dao.getById("src-delete-1"));
        assertEquals(0, countRows("SELECT COUNT(*) FROM auth_sources "
                + "WHERE source_id = 'src-delete-1'"));
        assertTrue(dao.getAll().isEmpty(),
                "the table must be empty once the only source is deleted");
    }

    //------------------------
    // getAll()
    //------------------------

    @Test
    public void testGetAllReturnsEmptyListOnEmptyTable() throws SQLException {
        List<AuthenticationSource> sources = dao.getAll();
        assertNotNull(sources);
        assertTrue(sources.isEmpty());
    }

    @Test
    public void testGetAllGroupsRowsPerSourceAndSortsByName() throws SQLException {
        dao.store(new AuthenticationSource("src-zeta", "Zeta source",
                EPSJAASConfiguration.DATABASE_APPLICATION_CONFIGURATION,
                new HashMap<>()));
        dao.store(new AuthenticationSource("src-alpha", "Alpha source",
                EPSJAASConfiguration.LDAP_APPLICATION_CONFIGURATION,
                sourceProperties("datacenter", "eu-west-1")));
        dao.store(new AuthenticationSource("src-mid", "Middle source",
                EPSJAASConfiguration.RFC2307_APPLICATION_CONFIGURATION,
                new HashMap<>()));

        List<AuthenticationSource> sources = dao.getAll();
        assertEquals(3, sources.size());
        assertEquals("Alpha source", sources.get(0).getName(),
                "getAll() must sort sources by name");
        assertEquals("Middle source", sources.get(1).getName());
        assertEquals("Zeta source", sources.get(2).getName());

        assertEquals("src-alpha", sources.get(0).getSourceId());
        assertEquals(EPSJAASConfiguration.LDAP_APPLICATION_CONFIGURATION,
                sources.get(0).getJaasType());
        assertEquals("eu-west-1", sources.get(0).get("datacenter"),
                "arbitrary properties must survive the getAll() grouping");
        assertNull(sources.get(0).get("server"));
        assertEquals(EPSJAASConfiguration.RFC2307_APPLICATION_CONFIGURATION,
                sources.get(1).getJaasType());
    }

    //------------------------
    // Helpers: all fixture SQL goes through BOMFactory like the other
    // DAO tests in this package.
    //------------------------

    private static Map<String,String> sourceProperties(final String... keyValues) {
        Map<String,String> properties = new LinkedHashMap<>();
        for (int i = 0; i < keyValues.length; i += 2) {
            properties.put(keyValues[i], keyValues[i + 1]);
        }
        return properties;
    }

    private static String findIdByName(final String name) throws SQLException {
        try (PreparedStatement ps = BOMFactory.getCurrentConntection().prepareStatement(
                "SELECT source_id FROM auth_sources WHERE param_name = ? AND param_value = ?")) {
            ps.setString(1, AuthenticationSource.NAME_PARAMETER);
            ps.setString(2, name);
            try (var rs = ps.executeQuery()) {
                assertTrue(rs.next(), "expected a stored source named " + name);
                return rs.getString(1);
            }
        }
    }

    private static void seedUser(final String userId, final String authSource,
            final String disabled) throws SQLException {
        try (PreparedStatement ps = BOMFactory.getCurrentConntection().prepareStatement(
                "INSERT INTO application_users (user_id, user_name, auth_source, disabled) "
                + "VALUES (?, ?, ?, ?)")) {
            ps.setString(1, userId);
            ps.setString(2, userId);
            ps.setString(3, authSource);
            ps.setString(4, disabled);
            ps.executeUpdate();
        }
    }

    private static int countRows(final String sql) throws SQLException {
        try (Statement stmt = BOMFactory.getCurrentConntection().createStatement()) {
            try (var rs = stmt.executeQuery(sql)) {
                rs.next();
                return rs.getInt(1);
            }
        }
    }
}