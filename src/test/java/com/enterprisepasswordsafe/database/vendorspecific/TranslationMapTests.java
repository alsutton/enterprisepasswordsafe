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

package com.enterprisepasswordsafe.database.vendorspecific;

import com.enterprisepasswordsafe.database.schema.ColumnSpecification;
import com.enterprisepasswordsafe.database.vendorspecific.implementations.ApacheDerbyDAL;
import com.enterprisepasswordsafe.database.vendorspecific.implementations.Db2DAL;
import com.enterprisepasswordsafe.database.vendorspecific.implementations.GenericDAL;
import com.enterprisepasswordsafe.database.vendorspecific.implementations.HsqldbDAL;
import com.enterprisepasswordsafe.database.vendorspecific.implementations.JavadbDAL;
import com.enterprisepasswordsafe.database.vendorspecific.implementations.MysqlDAL;
import com.enterprisepasswordsafe.database.vendorspecific.implementations.OracleDAL;
import com.enterprisepasswordsafe.database.vendorspecific.implementations.PostgresqlDAL;
import com.enterprisepasswordsafe.database.vendorspecific.implementations.SqlserverDAL;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.Test;

import java.util.HashMap;
import java.util.Map;

/**
 * Pins the type translation map of every DAL implementation.
 *
 * <p>The per-vendor maps used to be copy-pasted into each constructor and
 * had drifted (most notably SQL Server mapped {@code TYPE_LONG} to
 * {@code "LONG"}, a type SQL Server does not have). The maps now start
 * from {@link AbstractDAL#DEFAULT_TRANSLATION_MAP} and each vendor
 * customises only its genuine overrides; these tests lock in the exact
 * resulting mapping for every vendor so the duplication cannot come back
 * and the defaults cannot drift unnoticed.
 *
 * <p>Written as literals so that they describe the required behaviour
 * independently of the implementation.
 */
public class TranslationMapTests {

    @Test
    public void testDefaultTranslationMap() {
        Map<Integer, String> expected = mapOf(
                ColumnSpecification.TYPE_LONG, "BIGINT",
                ColumnSpecification.TYPE_INT, "INTEGER",
                ColumnSpecification.TYPE_CHAR, "CHAR",
                ColumnSpecification.TYPE_ID, "VARCHAR(20)",
                ColumnSpecification.TYPE_SHORT_STRING, "VARCHAR(255)",
                ColumnSpecification.TYPE_LONG_STRING, "VARCHAR(3072)",
                ColumnSpecification.TYPE_BLOB, "BLOB",
                ColumnSpecification.TYPE_MULTI_BLOB, "BLOB",
                ColumnSpecification.TYPE_KEY, "BLOB",
                ColumnSpecification.TYPE_IP_ADDRESS, "VARCHAR(50)");

        Assertions.assertEquals(expected, AbstractDAL.DEFAULT_TRANSLATION_MAP);
    }

    @Test
    public void testDefaultTranslationMapIsImmutable() {
        Assertions.assertThrows(UnsupportedOperationException.class,
                () -> AbstractDAL.DEFAULT_TRANSLATION_MAP.put(
                        ColumnSpecification.TYPE_LONG, "MUTATED"));
    }

    @Test
    public void testApacheDerbyUsesTheDefaultMap() {
        assertMapEqualsDefaults(new ApacheDerbyDAL());
    }

    @Test
    public void testGenericUsesTheDefaultMap() {
        // GenericDAL is the fallback for unknown EPS_DATABASE_TYPE values;
        // it must produce usable DDL rather than rendering "null" as the
        // column type.
        assertMapEqualsDefaults(new GenericDAL());
    }

    @Test
    public void testHsqldbMap() {
        Assertions.assertEquals(defaultMapWith(
                ColumnSpecification.TYPE_BLOB, "LONGVARBINARY",
                ColumnSpecification.TYPE_MULTI_BLOB, "LONGVARBINARY",
                ColumnSpecification.TYPE_KEY, "LONGVARBINARY"),
                new HsqldbDAL().translationMap);
    }

    @Test
    public void testDb2Map() {
        Assertions.assertEquals(defaultMapWith(
                ColumnSpecification.TYPE_BLOB, "BLOB(2M)",
                ColumnSpecification.TYPE_MULTI_BLOB, "BLOB(2M)",
                ColumnSpecification.TYPE_KEY, "BLOB(1K)"),
                new Db2DAL().translationMap);
    }

    @Test
    public void testMysqlMap() {
        Assertions.assertEquals(defaultMapWith(
                ColumnSpecification.TYPE_INT, "INT",
                ColumnSpecification.TYPE_SHORT_STRING, "VARCHAR(200)",
                ColumnSpecification.TYPE_LONG_STRING, "TEXT",
                ColumnSpecification.TYPE_BLOB, "LONGBLOB",
                ColumnSpecification.TYPE_MULTI_BLOB, "LONGBLOB",
                ColumnSpecification.TYPE_KEY, "VARBINARY(1024)"),
                new MysqlDAL().translationMap);
    }

    @Test
    public void testOracleMap() {
        Assertions.assertEquals(defaultMapWith(
                ColumnSpecification.TYPE_LONG, "NUMBER",
                ColumnSpecification.TYPE_INT, "NUMBER",
                ColumnSpecification.TYPE_ID, "VARCHAR2(20)",
                ColumnSpecification.TYPE_SHORT_STRING, "VARCHAR2(255)",
                ColumnSpecification.TYPE_LONG_STRING, "VARCHAR2(3072)",
                ColumnSpecification.TYPE_BLOB, "LONG RAW",
                ColumnSpecification.TYPE_MULTI_BLOB, "RAW(2000)",
                ColumnSpecification.TYPE_KEY, "RAW(1024)",
                ColumnSpecification.TYPE_IP_ADDRESS, "VARCHAR2(50)"),
                new OracleDAL().translationMap);
    }

    @Test
    public void testPostgresqlMap() {
        Assertions.assertEquals(defaultMapWith(
                ColumnSpecification.TYPE_LONG_STRING, "TEXT",
                ColumnSpecification.TYPE_BLOB, "BYTEA",
                ColumnSpecification.TYPE_MULTI_BLOB, "BYTEA",
                ColumnSpecification.TYPE_KEY, "BYTEA"),
                new PostgresqlDAL().translationMap);
    }

    @Test
    public void testSqlserverMap() {
        // TYPE_LONG deliberately absent: SQL Server has no LONG type, so
        // BIGINT columns (e.g. last_login_l) must use the default BIGINT.
        Assertions.assertEquals(defaultMapWith(
                ColumnSpecification.TYPE_INT, "INT",
                ColumnSpecification.TYPE_BLOB, "IMAGE",
                ColumnSpecification.TYPE_MULTI_BLOB, "IMAGE",
                ColumnSpecification.TYPE_KEY, "VARBINARY(1024)"),
                new SqlserverDAL().translationMap);
    }

    @Test
    public void testJavadbMap() {
        Assertions.assertEquals(defaultMapWith(
                ColumnSpecification.TYPE_LONG, "INTEGER",
                ColumnSpecification.TYPE_CHAR, "CHARACTER",
                ColumnSpecification.TYPE_ID, "CHARACTER VARYING(20)",
                ColumnSpecification.TYPE_SHORT_STRING, "CHARACTER VARYING(255)",
                ColumnSpecification.TYPE_LONG_STRING, "CHARACTER VARYING(3072)",
                ColumnSpecification.TYPE_IP_ADDRESS, "CHARACTER VARYING(50)"),
                new JavadbDAL().translationMap);
    }

    @Test
    public void testVendorMapsAreIndependentInstances() {
        SqlserverDAL first = new SqlserverDAL();
        SqlserverDAL second = new SqlserverDAL();

        Assertions.assertNotSame(first.translationMap, second.translationMap);
        Assertions.assertEquals(second.translationMap, first.translationMap);

        first.translationMap.put(ColumnSpecification.TYPE_LONG, "MUTATED");
        Assertions.assertEquals("BIGINT", second.translationMap.get(
                ColumnSpecification.TYPE_LONG));
        Assertions.assertEquals("BIGINT",
                AbstractDAL.DEFAULT_TRANSLATION_MAP.get(
                        ColumnSpecification.TYPE_LONG));
    }

    private static void assertMapEqualsDefaults(AbstractDAL dal) {
        Assertions.assertEquals(AbstractDAL.DEFAULT_TRANSLATION_MAP, dal.translationMap);
        Assertions.assertEquals(10, dal.translationMap.size());
    }

    /**
     * The default map with the given literal overrides applied, so each
     * vendor test only spells out its genuine deviations.
     */

    private static Map<Integer, String> defaultMapWith(Object... overrides) {
        Map<Integer, String> map = new HashMap<>(AbstractDAL.DEFAULT_TRANSLATION_MAP);
        for (int i = 0; i < overrides.length; i += 2) {
            map.put((Integer) overrides[i], (String) overrides[i + 1]);
        }
        return map;
    }

    private static Map<Integer, String> mapOf(Object... keyValues) {
        Map<Integer, String> map = new HashMap<>();
        for (int i = 0; i < keyValues.length; i += 2) {
            map.put((Integer) keyValues[i], (String) keyValues[i + 1]);
        }
        return map;
    }
}