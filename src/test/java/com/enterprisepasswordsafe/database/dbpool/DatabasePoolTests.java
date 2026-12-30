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

package com.enterprisepasswordsafe.database.dbpool;

import com.enterprisepasswordsafe.engine.configuration.GenericJDBCConnectionInformation;
import com.enterprisepasswordsafe.engine.configuration.JDBCConnectionInformation;
import com.enterprisepasswordsafe.engine.configuration.TestConfigurationJDBCConfigurationRepository;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.Test;
import org.mockito.Mockito;

import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.lang.reflect.Proxy;
import java.sql.Connection;
import java.sql.DatabaseMetaData;
import java.sql.Driver;
import java.sql.DriverPropertyInfo;
import java.sql.DriverManager;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.SQLFeatureNotSupportedException;
import java.sql.Statement;
import java.util.Properties;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.logging.Logger;

/**
 * Test cases for {@link DatabasePool}: the thin wrapper that wires a
 * commons-dbcp2 pool from a {@link JDBCConnectionInformation} and publishes
 * it to the JVM under the DBCP driver service name
 * {@code jdbc:apache:commons:dbcp:pwsafe}.
 *
 * <p>The pool registry inside the DBCP driver is JVM-global, so every test
 * here cleans up after itself: {@link #restoreGlobalState()} removes any
 * {@code pwsafe} pool left registered and deregisters the fake JDBC driver,
 * keeping the rest of the suite unaffected.
 *
 * <p>Happy paths run against the real embedded Derby configuration used by
 * the rest of the test suite; failure paths (missing drivers, connections
 * that cannot be established, metadata that cannot be read) are driven by a
 * controllable fake {@link Driver} registered with {@link DriverManager} for
 * the duration of a single test. The dbcp2/pool2 types themselves are not
 * test dependencies, so anything that has to touch them directly (the
 * exploding-pool shutdown test) goes through reflection.
 */
public class DatabasePoolTests {

    private static final String DBCP_SERVICE_URL = "jdbc:apache:commons:dbcp:";
    private static final String POOL_NAME = "pwsafe";
    private static final String DERBY_DRIVER = "org.apache.derby.jdbc.EmbeddedDriver";

    /** Set by tests that need the fake driver; removed again in @AfterEach. */
    private FakeDriver fakeDriver;

    @AfterEach
    public void restoreGlobalState()
            throws Exception {
        // Unregister any pool left under the shared "pwsafe" name so later
        // tests see a clean pool registry. Closing an unregistered name is
        // a no-op. The DBCP driver's closePool() is reached reflectively
        // because the dbcp2 types are not dependencies of this test.
        try {
            Driver dbcpDriver = dbcpDriver();
            Method closePool = dbcpDriver.getClass()
                    .getMethod("closePool", String.class);
            try {
                closePool.invoke(dbcpDriver, POOL_NAME);
            } catch (InvocationTargetException ite) {
                // A pool left behind failed to shut down; what matters for
                // the rest of the suite is that the name is unregistered,
                // which happens before the pool is closed.
            }
        } catch (SQLException sqle) {
            // The DBCP driver was never loaded in this JVM, so nothing could
            // have been registered against it.
        }

        if (fakeDriver != null) {
            DriverManager.deregisterDriver(fakeDriver);
            fakeDriver = null;
        }
    }

    @Test
    public void testCloseClosesThePwsafePool()
            throws Exception {
        DatabasePool pool = new DatabasePool(derbyConfiguration());
        Assertions.assertTrue(pool.isConfigured(),
                "The constructor must publish the pool under the shared DBCP name");

        pool.close();

        // close() must actually remove and close the pool: the DBCP driver
        // no longer knows "pwsafe", so connections through the pool fail.
        Assertions.assertFalse(pool.isConfigured());
        Assertions.assertThrows(SQLException.class, pool::getConnection);
    }

    @Test
    public void testCloseLogsTheSqlFailureInsteadOfThrowing()
            throws Exception {
        DatabasePool pool = new DatabasePool(derbyConfiguration());

        // Replace the registered pool with one whose shutdown blows up: the
        // DBCP driver wraps the failure in a SQLException, which
        // DatabasePool.close() must log rather than propagate.
        AtomicInteger closeCalls = new AtomicInteger();
        registerExplodingPool(closeCalls);

        Assertions.assertDoesNotThrow(pool::close,
                "A SQL failure during pool shutdown must be logged, not thrown");

        Assertions.assertEquals(1, closeCalls.get(),
                "close() must shut down the pool registered as \"pwsafe\"");
        // The pool is dropped from the registry even when closing fails.
        Assertions.assertFalse(pool.isConfigured());
    }

    @Test
    public void testIsConfiguredIsTrueWhileThePwsafePoolIsRegistered()
            throws Exception {
        try (DatabasePool pool = new DatabasePool(derbyConfiguration())) {
            Assertions.assertTrue(pool.isConfigured());
        }
    }

    @Test
    public void testIsConfiguredIsFalseWhenNoPoolIsRegistered()
            throws Exception {
        DatabasePool pool = new DatabasePool(derbyConfiguration());
        pool.close(); // unregisters "pwsafe"

        // The DBCP driver answers "Pool not registered" with a SQLException,
        // which isConfigured() must swallow and report as false.
        Assertions.assertFalse(pool.isConfigured());
    }

    @Test
    public void testIsValidShortCircuitsWhenTheConfigurationIsInvalid()
            throws Exception {
        JDBCConnectionInformation configuration = Mockito.mock(JDBCConnectionInformation.class);
        Mockito.when(configuration.isValid()).thenReturn(false);
        // The constructor needs a loadable driver class, but isValid() must
        // never get as far as looking one up.
        Mockito.when(configuration.getDriver()).thenReturn(DERBY_DRIVER);

        try (DatabasePool pool = new DatabasePool(configuration)) {
            Assertions.assertFalse(pool.isValid());
        }

        // The constructor is the only place getDriver() is called: proving
        // it was called exactly once pins that isValid() short-circuited on
        // isValid() == false instead of probing the driver.
        Mockito.verify(configuration, Mockito.times(1)).getDriver();
        Mockito.verify(configuration, Mockito.times(1)).isValid();
    }

    @Test
    public void testIsValidIsFalseWhenTheDriverIsMissing()
            throws Exception {
        JDBCConnectionInformation configuration = Mockito.mock(JDBCConnectionInformation.class);
        Mockito.when(configuration.isValid()).thenReturn(true);
        Mockito.when(configuration.getDriver()).thenReturn(DERBY_DRIVER);

        try (DatabasePool pool = new DatabasePool(configuration)) {
            // The pool was constructed while the driver class was loadable,
            // but by the time isValid() runs the class is gone: validation
            // must re-check Class.forName and report false rather than
            // throwing the ClassNotFoundException.
            Mockito.when(configuration.getDriver()).thenReturn(
                    "com.enterprisepasswordsafe.database.dbpool.DriverWentMissing");

            Assertions.assertFalse(pool.isValid());
        }
    }

    @Test
    public void testGetConnectionBorrowsFromTheRegisteredPwsafePool()
            throws Exception {
        try (DatabasePool pool = new DatabasePool(derbyConfiguration())) {
            Assertions.assertTrue(pool.isConfigured());

            try (Connection connection = pool.getConnection()) {
                Assertions.assertNotNull(connection);
                Assertions.assertFalse(connection.isClosed());

                // Prove the borrowed connection really talks to the
                // embedded Derby database behind the pool.
                try (Statement statement = connection.createStatement();
                     ResultSet resultSet = statement.executeQuery("VALUES 1")) {
                    Assertions.assertTrue(resultSet.next());
                    Assertions.assertEquals(1, resultSet.getInt(1));
                }
            }
        }
    }

    @Test
    public void testIsValidReturnsTrueAgainstAUsableDatabase()
            throws Exception {
        try (DatabasePool pool = new DatabasePool(derbyConfiguration())) {
            Assertions.assertTrue(pool.isValid());

            // isValid() builds a throwaway pool under the shared "pwsafe"
            // name and closes it again when it is done, so nothing is left
            // registered behind it.
            Assertions.assertFalse(pool.isConfigured(),
                    "The throwaway pool built for verification must be closed again");
        }
    }

    @Test
    public void testIsValidIsFalseWhenTheConnectionCannotBeEstablished()
            throws Exception {
        fakeDriver = registerFakeDriver();
        fakeDriver.connectFailure = new SQLException("Simulated connection failure");

        try (DatabasePool pool = new DatabasePool(fakeConfiguration("jdbc:dbcpfake:unreachable"))) {
            Assertions.assertFalse(pool.isValid());

            // The throwaway pool built for verification is closed even
            // though no connection could ever be established through it.
            Assertions.assertFalse(pool.isConfigured());
        }
    }

    @Test
    public void testIsValidIsFalseWhenTheConnectionMetadataFails()
            throws Exception {
        Connection connection = Mockito.mock(Connection.class);
        Mockito.when(connection.getMetaData())
                .thenThrow(new SQLException("Simulated metadata failure"));
        fakeDriver = registerFakeDriver();
        fakeDriver.connectionToReturn = connection;

        try (DatabasePool pool = new DatabasePool(fakeConfiguration("jdbc:dbcpfake:nometadata"))) {
            Assertions.assertFalse(pool.isValid());

            // The borrowed connection is returned to the pool, and shutting
            // the pool down closes the physical connection.
            Mockito.verify(connection).close();
            Assertions.assertFalse(pool.isConfigured());
        }
    }

    @Test
    public void testIsValidReturnsTrueWhenTheConnectionMetadataIsReadable()
            throws Exception {
        DatabaseMetaData metaData = Mockito.mock(DatabaseMetaData.class);
        Mockito.when(metaData.getDatabaseProductName()).thenReturn("FakeDB");
        Connection connection = Mockito.mock(Connection.class);
        Mockito.when(connection.getMetaData()).thenReturn(metaData);
        fakeDriver = registerFakeDriver();
        fakeDriver.connectionToReturn = connection;

        try (DatabasePool pool = new DatabasePool(fakeConfiguration("jdbc:dbcpfake:healthy"))) {
            Assertions.assertTrue(pool.isValid());

            // The metadata read is what makes the connection usable, and
            // the physical connection is closed when the throwaway pool
            // shuts down.
            Mockito.verify(metaData).getDatabaseProductName();
            Mockito.verify(connection).close();
            Assertions.assertFalse(pool.isConfigured());
        }
    }

    private static JDBCConnectionInformation derbyConfiguration() {
        return new TestConfigurationJDBCConfigurationRepository().get();
    }

    private static JDBCConnectionInformation fakeConfiguration(String url) {
        return new GenericJDBCConnectionInformation(
                "Fake", FakeDriver.class.getName(), url, "", "");
    }

    private static Driver dbcpDriver()
            throws SQLException {
        return DriverManager.getDriver(DBCP_SERVICE_URL);
    }

    /**
     * Registers a stand-in pool under "pwsafe" whose {@code close()} throws,
     * so that {@link DatabasePool#close()} has to cope with the
     * {@link SQLException} the DBCP driver wraps around it. The pool is
     * built reflectively (and via a dynamic proxy) because the pool2/dbcp2
     * types are not dependencies of the test target.
     */
    private static void registerExplodingPool(AtomicInteger closeCalls)
            throws Exception {
        Class<?> objectPoolInterface = Class.forName("org.apache.commons.pool2.ObjectPool");
        Object explodingPool = Proxy.newProxyInstance(
                objectPoolInterface.getClassLoader(),
                new Class<?>[] { objectPoolInterface },
                (proxy, method, methodArgs) -> {
                    switch (method.getName()) {
                        case "close":
                            closeCalls.incrementAndGet();
                            throw new RuntimeException("Simulated pool close failure");
                        case "toString":
                            return "ExplodingPool";
                        case "hashCode":
                            return System.identityHashCode(proxy);
                        case "equals":
                            return proxy == methodArgs[0];
                        default:
                            return primitiveDefault(method.getReturnType());
                    }
                });

        Driver dbcpDriver = dbcpDriver();
        Method registerPool = dbcpDriver.getClass()
                .getMethod("registerPool", String.class, objectPoolInterface);
        registerPool.invoke(dbcpDriver, POOL_NAME, explodingPool);
    }

    private static Object primitiveDefault(Class<?> returnType) {
        if (!returnType.isPrimitive()) {
            return null;
        }
        if (returnType == boolean.class) {
            return Boolean.FALSE;
        }
        if (returnType == byte.class) {
            return (byte) 0;
        }
        if (returnType == short.class) {
            return (short) 0;
        }
        if (returnType == char.class) {
            return (char) 0;
        }
        if (returnType == int.class) {
            return 0;
        }
        if (returnType == long.class) {
            return 0L;
        }
        if (returnType == float.class) {
            return 0f;
        }
        if (returnType == double.class) {
            return 0d;
        }
        return null;
    }

    private FakeDriver registerFakeDriver()
            throws SQLException {
        FakeDriver driver = new FakeDriver();
        DriverManager.registerDriver(driver);
        return driver;
    }

    /**
     * A JDBC driver that lets a test control exactly what the pool sees when
     * it dials out: either a {@link SQLException} on connect, or a canned
     * {@link Connection} whose metadata can be made to fail. Registered with
     * {@link DriverManager} only for the duration of a single test and
     * deregistered again by {@link #restoreGlobalState()}.
     */
    private static final class FakeDriver implements Driver {

        private static final String URL_PREFIX = "jdbc:dbcpfake:";

        private SQLException connectFailure;
        private Connection connectionToReturn;

        @Override
        public Connection connect(String url, Properties info)
                throws SQLException {
            if (!acceptsURL(url)) {
                return null;
            }
            if (connectFailure != null) {
                throw connectFailure;
            }
            return connectionToReturn;
        }

        @Override
        public boolean acceptsURL(String url) {
            return url != null && url.startsWith(URL_PREFIX);
        }

        @Override
        public DriverPropertyInfo[] getPropertyInfo(String url, Properties info) {
            return new DriverPropertyInfo[0];
        }

        @Override
        public int getMajorVersion() {
            return 1;
        }

        @Override
        public int getMinorVersion() {
            return 0;
        }

        @Override
        public boolean jdbcCompliant() {
            return false;
        }

        @Override
        public Logger getParentLogger()
                throws SQLFeatureNotSupportedException {
            throw new SQLFeatureNotSupportedException();
        }
    }
}