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

import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Tests for {@link AuthenticationSource}: the module lookup behind its
 * configuration options and notes, its property handling (special-key
 * extraction, absent keys, null properties), ID generation and name
 * ordering.
 */
public class AuthenticationSourceTests {

    /**
     * An unrecognised JAAS type used to leave the module null and fail with
     * a NullPointerException somewhere deeper; it must now be rejected with
     * an error naming the type.
     */
    @Test
    public void unknownJaasTypeIsRejectedWithAClearError() {
        AuthenticationSource source = new AuthenticationSource("src-1", "Test source",
                "NotAType", new HashMap<>());

        IllegalArgumentException ex = assertThrows(IllegalArgumentException.class,
                source::getSourceOptions);

        assertTrue(ex.getMessage().contains("NotAType"),
                "the error should name the rejected type, but was: " + ex.getMessage());
    }

    /**
     * Characterisation of the supported path: a known type must provide its
     * module's configuration options and notes.
     */
    @Test
    public void knownJaasTypeProvidesTheModuleOptionsAndNotes() {
        AuthenticationSource source = new AuthenticationSource("src-1", "Test source",
                EPSJAASConfiguration.RFC2307_APPLICATION_CONFIGURATION, new HashMap<>());

        assertFalse(source.getSourceOptions().isEmpty());
        assertNotNull(source.getSourceNotes());
    }

    /**
     * setProperties() must pull the special name and JAAS type entries out of
     * the supplied Map (removing them) while leaving any other properties in
     * place and reachable through get()/getProperties().
     */
    @Test
    public void setPropertiesExtractsAndRemovesTheSpecialKeys() {
        Map<String,String> properties = new HashMap<>();
        properties.put(AuthenticationSource.NAME_PARAMETER, "Renamed source");
        properties.put(AuthenticationSource.JAAS_TYPE_PARAMETER,
                EPSJAASConfiguration.LDAP_APPLICATION_CONFIGURATION);
        properties.put("server", "ldap.example.com");
        properties.put("port", "389");

        AuthenticationSource source = new AuthenticationSource("src-1", "Original name",
                "OriginalType", new HashMap<>());

        source.setProperties(properties);

        assertEquals("Renamed source", source.getName());
        assertEquals(EPSJAASConfiguration.LDAP_APPLICATION_CONFIGURATION, source.getJaasType());

        // The special keys must have been removed from the Map...
        assertFalse(source.getProperties().containsKey(AuthenticationSource.NAME_PARAMETER));
        assertFalse(source.getProperties().containsKey(AuthenticationSource.JAAS_TYPE_PARAMETER));
        // ...but the other properties kept.
        assertEquals("ldap.example.com", source.get("server"));
        assertEquals("389", source.get("port"));
        assertEquals(2, source.getProperties().size());
    }

    /**
     * A Map without the special keys must leave the existing name and JAAS
     * type untouched while still replacing the properties.
     */
    @Test
    public void setPropertiesWithoutSpecialKeysKeepsExistingValues() {
        AuthenticationSource source = new AuthenticationSource("src-1", "Original name",
                "OriginalType", new HashMap<>());

        Map<String,String> properties = new HashMap<>();
        properties.put("server", "ldap.example.com");
        source.setProperties(properties);

        assertEquals("Original name", source.getName());
        assertEquals("OriginalType", source.getJaasType());
        assertEquals("ldap.example.com", source.get("server"));
        assertEquals(1, source.getProperties().size());
    }

    /**
     * get() must return null (rather than throw) when the source was
     * constructed without a properties Map.
     */
    @Test
    public void getReturnsNullWhenThereAreNoProperties() {
        AuthenticationSource source = new AuthenticationSource("src-1", "No properties",
                EPSJAASConfiguration.DATABASE_APPLICATION_CONFIGURATION, null);

        assertNull(source.get("anything"));
        assertNull(source.getProperties());
    }

    /**
     * The (id, Map) constructor must extract the special keys when present
     * (removing them from the Map) and keep the supplied ID.
     */
    @Test
    public void mapConstructorExtractsSpecialKeysWhenPresent() {
        Map<String,String> properties = new HashMap<>();
        properties.put(AuthenticationSource.NAME_PARAMETER, "Map source");
        properties.put(AuthenticationSource.JAAS_TYPE_PARAMETER,
                EPSJAASConfiguration.RFC2307_APPLICATION_CONFIGURATION);
        properties.put("server", "ldap.example.com");

        AuthenticationSource source = new AuthenticationSource("src-2", properties);

        assertEquals("src-2", source.getSourceId());
        assertEquals("Map source", source.getName());
        assertEquals(EPSJAASConfiguration.RFC2307_APPLICATION_CONFIGURATION, source.getJaasType());
        assertFalse(properties.containsKey(AuthenticationSource.NAME_PARAMETER));
        assertFalse(properties.containsKey(AuthenticationSource.JAAS_TYPE_PARAMETER));
        assertEquals("ldap.example.com", source.get("server"));
    }

    /**
     * The (id, Map) constructor must cope with a Map that has neither of the
     * special keys: the name and JAAS type stay null and the other properties
     * are retained.
     */
    @Test
    public void mapConstructorHandlesAbsentSpecialKeys() {
        Map<String,String> properties = new HashMap<>();
        properties.put("server", "ldap.example.com");

        AuthenticationSource source = new AuthenticationSource("src-3", properties);

        assertEquals("src-3", source.getSourceId());
        assertNull(source.getName());
        assertNull(source.getJaasType());
        assertEquals("ldap.example.com", source.get("server"));
    }

    /**
     * The three-argument constructor generates an ID when none is supplied;
     * generated IDs must be non-null, non-empty and unique per source.
     */
    @Test
    public void missingIdIsGeneratedAndUnique() {
        AuthenticationSource first = new AuthenticationSource("First",
                EPSJAASConfiguration.DATABASE_APPLICATION_CONFIGURATION, new HashMap<>());
        AuthenticationSource second = new AuthenticationSource("Second",
                EPSJAASConfiguration.DATABASE_APPLICATION_CONFIGURATION, new HashMap<>());

        assertNotNull(first.getSourceId());
        assertNotNull(second.getSourceId());
        assertFalse(first.getSourceId().isEmpty());
        assertFalse(second.getSourceId().isEmpty());
        assertNotEquals(first.getSourceId(), second.getSourceId());
        assertEquals("First", first.getName());
        assertEquals(EPSJAASConfiguration.DATABASE_APPLICATION_CONFIGURATION, first.getJaasType());
    }

    /**
     * compareTo() must order sources by their names.
     */
    @Test
    public void compareToOrdersSourcesByName() {
        AuthenticationSource zeta = new AuthenticationSource("id-z", "Zeta",
                EPSJAASConfiguration.DATABASE_APPLICATION_CONFIGURATION, new HashMap<>());
        AuthenticationSource alpha = new AuthenticationSource("id-a", "Alpha",
                EPSJAASConfiguration.DATABASE_APPLICATION_CONFIGURATION, new HashMap<>());
        AuthenticationSource middle = new AuthenticationSource("id-m", "Middle",
                EPSJAASConfiguration.DATABASE_APPLICATION_CONFIGURATION, new HashMap<>());

        assertTrue(alpha.compareTo(middle) < 0);
        assertTrue(middle.compareTo(zeta) < 0);
        assertTrue(zeta.compareTo(alpha) > 0);

        List<AuthenticationSource> sources = new ArrayList<>(List.of(zeta, alpha, middle));
        Collections.sort(sources);
        assertEquals(List.of(alpha, middle, zeta), sources);
    }

    /**
     * Sources with equal names must compare as equal regardless of their
     * IDs.
     */
    @Test
    public void compareToReturnsZeroForEqualNames() {
        AuthenticationSource first = new AuthenticationSource("id-1", "Same name",
                EPSJAASConfiguration.DATABASE_APPLICATION_CONFIGURATION, new HashMap<>());
        AuthenticationSource second = new AuthenticationSource("id-2", "Same name",
                EPSJAASConfiguration.DATABASE_APPLICATION_CONFIGURATION, new HashMap<>());

        assertEquals(0, first.compareTo(second));
        assertEquals(0, second.compareTo(first));
    }
}