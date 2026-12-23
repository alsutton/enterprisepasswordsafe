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

package com.enterprisepasswordsafe.engine.configuration;

import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.Test;

/**
 * Tests for the {@link GenericJDBCConnectionInformation} record.
 *
 * <p>The class used to be a mutable POJO whose equals was an overload
 * rather than an override (so equality through the interface was
 * identity based), whose hashCode OR-combined the component hashes, and
 * whose toString printed the database password in clear text. These
 * tests pin the corrected behaviour.
 */
public class GenericJDBCConnectionInformationTests {

    private static final String PASSWORD = "s3cr3t-pa55w0rd";

    private static GenericJDBCConnectionInformation sample() {
        return new GenericJDBCConnectionInformation(
                "Apache Derby",
                "org.apache.derby.jdbc.EmbeddedDriver",
                "jdbc:derby:memory:test;create=true",
                "user",
                PASSWORD);
    }

    @Test
    public void testToStringMasksThePassword() {
        String printed = sample().toString();

        Assertions.assertFalse(printed.contains(PASSWORD),
                "toString must not leak the database password, but printed: " + printed);
        Assertions.assertTrue(printed.contains("****"),
                "toString should mask the password explicitly, but printed: " + printed);
        // Everything else stays readable for debugging.
        Assertions.assertTrue(printed.contains("Apache Derby"));
        Assertions.assertTrue(printed.contains("org.apache.derby.jdbc.EmbeddedDriver"));
        Assertions.assertTrue(printed.contains("jdbc:derby:memory:test;create=true"));
        Assertions.assertTrue(printed.contains("user"));
    }

    @Test
    public void testEqualsIsValueBasedThroughTheInterface() {
        // The old equals(GenericJDBCConnectionInformation) overload meant
        // Object.equals stayed identity based, so two equally-configured
        // instances compared unequal through the interface — which is how
        // DatabasePool.isUsingConfiguration sees them.
        JDBCConnectionInformation first = sample();
        JDBCConnectionInformation second = sample();

        Assertions.assertEquals(first, second);
        Assertions.assertEquals(first.hashCode(), second.hashCode());
    }

    @Test
    public void testNotEqualWhenAnyComponentDiffers() {
        GenericJDBCConnectionInformation base = sample();

        Assertions.assertNotEquals(base, new GenericJDBCConnectionInformation(
                "MySQL", "org.apache.derby.jdbc.EmbeddedDriver",
                "jdbc:derby:memory:test;create=true", "user", PASSWORD));
        Assertions.assertNotEquals(base, new GenericJDBCConnectionInformation(
                "Apache Derby", "com.mysql.cj.jdbc.Driver",
                "jdbc:derby:memory:test;create=true", "user", PASSWORD));
        Assertions.assertNotEquals(base, new GenericJDBCConnectionInformation(
                "Apache Derby", "org.apache.derby.jdbc.EmbeddedDriver",
                "jdbc:derby:memory:other;create=true", "user", PASSWORD));
        Assertions.assertNotEquals(base, new GenericJDBCConnectionInformation(
                "Apache Derby", "org.apache.derby.jdbc.EmbeddedDriver",
                "jdbc:derby:memory:test;create=true", "other-user", PASSWORD));
        Assertions.assertNotEquals(base, new GenericJDBCConnectionInformation(
                "Apache Derby", "org.apache.derby.jdbc.EmbeddedDriver",
                "jdbc:derby:memory:test;create=true", "user", "another-password"));
    }

    @Test
    public void testEqualsNullAndForeignTypes() {
        GenericJDBCConnectionInformation info = sample();

        Assertions.assertNotEquals(info, null);
        Assertions.assertFalse(info.equals("jdbc:derby:memory:test;create=true"));
        Assertions.assertFalse(info.equals(new Object()));
    }

    @Test
    public void testHashCodeNoLongerOrCombinesComponents() {
        // The old hashCode OR-combined the five component hashes, so any
        // two instances built from the same multiset of components
        // collided (and disagreed with equals). The record's positional
        // hash separates them.
        GenericJDBCConnectionInformation x = new GenericJDBCConnectionInformation(
                "Apache Derby", "org.apache.derby.jdbc.EmbeddedDriver",
                "jdbc:derby:memory:test;create=true", "user", PASSWORD);
        GenericJDBCConnectionInformation y = new GenericJDBCConnectionInformation(
                "org.apache.derby.jdbc.EmbeddedDriver", "Apache Derby",
                "jdbc:derby:memory:test;create=true", "user", PASSWORD);

        Assertions.assertNotEquals(x, y);
        Assertions.assertNotEquals(x.hashCode(), y.hashCode());
    }

    @Test
    public void testIsValid() {
        Assertions.assertTrue(sample().isValid());

        Assertions.assertFalse(new GenericJDBCConnectionInformation(
                null, "driver", "url", "user", "pass").isValid());
        Assertions.assertFalse(new GenericJDBCConnectionInformation(
                "type", null, "url", "user", "pass").isValid());
        Assertions.assertFalse(new GenericJDBCConnectionInformation(
                "type", "driver", null, "user", "pass").isValid());
        Assertions.assertFalse(new GenericJDBCConnectionInformation(
                "type", "driver", "url", null, "pass").isValid());
        Assertions.assertFalse(new GenericJDBCConnectionInformation(
                "type", "driver", "url", "user", null).isValid());
    }

    @Test
    public void testNullComponentsAreComparable() {
        // The old equals overload would have thrown a NullPointerException
        // for null components had it ever been called through the exact
        // type; records handle nulls properly.
        GenericJDBCConnectionInformation allNull = new GenericJDBCConnectionInformation(
                null, null, null, null, null);
        GenericJDBCConnectionInformation allNullAgain = new GenericJDBCConnectionInformation(
                null, null, null, null, null);

        Assertions.assertEquals(allNull, allNullAgain);
        Assertions.assertEquals(allNull.hashCode(), allNullAgain.hashCode());
        Assertions.assertFalse(allNull.isValid());
    }

    @Test
    public void testInterfaceAccessorsDelegateToComponents() {
        JDBCConnectionInformation info = sample();

        Assertions.assertEquals("Apache Derby", info.getDbType());
        Assertions.assertEquals("org.apache.derby.jdbc.EmbeddedDriver", info.getDriver());
        Assertions.assertEquals("jdbc:derby:memory:test;create=true", info.getUrl());
        Assertions.assertEquals("user", info.getUsername());
        Assertions.assertEquals(PASSWORD, info.getPassword());
    }
}