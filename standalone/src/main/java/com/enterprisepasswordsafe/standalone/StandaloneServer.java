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

package com.enterprisepasswordsafe.standalone;

import com.enterprisepasswordsafe.database.dbpool.DatabasePool;
import com.enterprisepasswordsafe.database.vendorspecific.SupportedDatabase;
import com.enterprisepasswordsafe.engine.Repositories;
import com.enterprisepasswordsafe.engine.configuration.GenericJDBCConnectionInformation;
import com.enterprisepasswordsafe.engine.configuration.JDBCConnectionInformation;

import org.apache.catalina.Context;
import org.apache.catalina.loader.WebappLoader;
import org.apache.catalina.startup.Tomcat;
import org.apache.tomcat.util.scan.StandardJarScanner;

import java.io.IOException;
import java.io.InputStream;
import java.io.UncheckedIOException;
import java.net.HttpURLConnection;
import java.net.URL;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.nio.file.StandardCopyOption;
import java.util.Comparator;
import java.util.logging.Level;
import java.util.logging.Logger;
import java.util.stream.Stream;
import java.util.zip.ZipEntry;
import java.util.zip.ZipInputStream;

/**
 * Launcher for running Enterprise Password Safe as a standalone application:
 * a single {@code bazel run //:run} command starts the web application on an
 * embedded Tomcat together with all of the infrastructure it needs.
 * <p>
 * Database configuration is taken from the {@code EPS_*} environment variables
 * (see the README). When they are not set, an embedded Apache Derby database
 * is created under {@code .standalone/derby} in the workspace; the schema and
 * the default groups/admin user are seeded on first start and the data
 * persists between runs.
 * <p>
 * The complete deployable WAR from {@code //src/main/webapp:eps_full_war} is
 * extracted into {@code .standalone/webapp} on every start. The launcher and
 * web application share the system classpath for application classes so the
 * database repositories initialised by the launcher remain the same objects;
 * the WAR's {@code WEB-INF/lib} still supplies the jars needed for TLD and
 * servlet-container-initializer discovery.
 */
public final class StandaloneServer {

    /**
     * The name of the environment variable used to override the HTTP port
     * (defaults to 8080).
     */
    private static final String PORT_ENVIRONMENT_VARIABLE = "EPS_STANDALONE_PORT";

    private static final String DEFAULT_PORT = "8080";

    private static final Logger LOG = Logger.getLogger(StandaloneServer.class.getName());

    private StandaloneServer() {
        // Utility class.
    }

    public static void main(final String[] arguments) throws Exception {
        // The application renders password images with AWT; headless mode
        // avoids any attempts to connect to a display.
        System.setProperty("java.awt.headless", "true");

        final Path workspaceDirectory = resolveWorkspaceDirectory();
        final Path stateDirectory = workspaceDirectory.resolve(".standalone");
        Files.createDirectories(stateDirectory);

        final JDBCConnectionInformation configuration =
                resolveDatabaseConfiguration(stateDirectory);

        initialiseDatabase(configuration);

        final Path webappDirectory = extractWebApplication(stateDirectory);

        startTomcat(stateDirectory, webappDirectory, resolvePort());
    }

    /**
     * Resolves the workspace directory used to store the standalone state
     * (Derby database, extracted webapp, Tomcat base directory). Under
     * {@code bazel run} the working directory is the runfiles tree, so
     * {@code BUILD_WORKSPACE_DIRECTORY} is used when available.
     */
    private static Path resolveWorkspaceDirectory() {
        final String workspaceDirectory = System.getenv("BUILD_WORKSPACE_DIRECTORY");
        if (workspaceDirectory != null && !workspaceDirectory.isEmpty()) {
            return Paths.get(workspaceDirectory);
        }
        return Paths.get("").toAbsolutePath();
    }

    /**
     * Returns the database configuration from the environment, falling back
     * to an embedded Apache Derby database when the environment does not
     * provide a complete configuration.
     */
    private static JDBCConnectionInformation resolveDatabaseConfiguration(final Path stateDirectory) {
        final JDBCConnectionInformation configured = Repositories.jdbcConfigurationRepository.get();
        if (configured != null && configured.isValid()) {
            return configured;
        }

        try {
            final Path derbyHome = stateDirectory.resolve("derby");
            Files.createDirectories(derbyHome);

            final GenericJDBCConnectionInformation derby =
                    new GenericJDBCConnectionInformation(
                            SupportedDatabase.APACHE_DERBY.getType(),
                            "org.apache.derby.jdbc.EmbeddedDriver",
                            "jdbc:derby:" + derbyHome.toAbsolutePath() + "/pwsafe;create=true",
                            "",
                            "");

            // Replace the repository so that all application code (filters,
            // servlets and DAOs) sees the same configuration the connection
            // pool was created with.
            Repositories.jdbcConfigurationRepository = () -> derby;

            LOG.log(Level.INFO,
                    "No database configuration found in the environment ({0}, {1}, {2}, {3}, {4}); "
                            + "using an embedded Apache Derby database in {5}",
                    new Object[] {
                            "EPS_DATABASE_TYPE",
                            "EPS_JDBC_DRIVER_CLASS",
                            "EPS_JDBC_URL",
                            "EPS_DATABASE_USERNAME",
                            "EPS_DATABASE_PASSWORD",
                            derbyHome,
                    });
            return derby;
        } catch (final IOException e) {
            throw new IllegalStateException("Could not create the Derby database directory.", e);
        }
    }

    /**
     * Creates the connection pool and initialises (or upgrades) the database
     * schema, seeding the default groups and the admin user on a fresh
     * database.
     */
    private static void initialiseDatabase(final JDBCConnectionInformation configuration)
            throws Exception {
        Repositories.databasePoolFactory.setConfiguration(configuration);

        final DatabasePool pool = Repositories.databasePoolFactory.getInstance();
        pool.initialiseDatabase();

        LOG.log(Level.INFO, "Database ready ({0}).", configuration.getDbType());
    }

    /**
     * Extracts the complete deployable WAR from the runfiles into the
     * directory deployed to Tomcat.
     */
    private static Path extractWebApplication(final Path stateDirectory) throws IOException {
        final Path war = resolveRunfilesPath("src/main/webapp/enterprisepasswordsafe.war");

        final Path webappDirectory = stateDirectory.resolve("webapp");
        deleteRecursively(webappDirectory);
        Files.createDirectories(webappDirectory);
        extractZip(war, webappDirectory);
        return webappDirectory;
    }

    /**
     * Resolves a path relative to the runfiles tree, as laid out by
     * {@code bazel run} (the working directory is the runfiles {@code _main}
     * directory).
     */
    private static Path resolveRunfilesPath(final String workspaceRelativePath) {
        final Path path = Paths.get(workspaceRelativePath);
        if (Files.isRegularFile(path)) {
            return path;
        }

        throw new IllegalStateException("Could not find " + workspaceRelativePath
                + " relative to the working directory (" + Paths.get("").toAbsolutePath()
                + "). This program is expected to be launched via `bazel run //:run`.");
    }

    private static void extractZip(final Path zipFile, final Path targetDirectory)
            throws IOException {
        try (final ZipInputStream zip = new ZipInputStream(Files.newInputStream(zipFile))) {
            ZipEntry entry;
            while ((entry = zip.getNextEntry()) != null) {
                final Path resolved = targetDirectory.resolve(entry.getName()).normalize();
                if (!resolved.startsWith(targetDirectory)) {
                    throw new IOException(
                            "Zip entry would escape the target directory: " + entry.getName());
                }
                if (entry.isDirectory()) {
                    Files.createDirectories(resolved);
                } else {
                    Files.createDirectories(resolved.getParent());
                    Files.copy(zip, resolved, StandardCopyOption.REPLACE_EXISTING);
                }
                zip.closeEntry();
            }
        }
    }

    private static void deleteRecursively(final Path root) throws IOException {
        if (!Files.exists(root)) {
            return;
        }
        try (final Stream<Path> paths = Files.walk(root)) {
            paths.sorted(Comparator.reverseOrder()).forEach(path -> {
                try {
                    Files.delete(path);
                } catch (final IOException e) {
                    throw new UncheckedIOException(e);
                }
            });
        }
    }

    private static int resolvePort() {
        final String port = System.getenv().getOrDefault(PORT_ENVIRONMENT_VARIABLE, DEFAULT_PORT);
        try {
            return Integer.parseInt(port.trim());
        } catch (final NumberFormatException e) {
            throw new IllegalStateException(
                    PORT_ENVIRONMENT_VARIABLE + " must be a number, got: " + port, e);
        }
    }

    /**
     * Starts embedded Tomcat serving the assembled web application at the
     * root context and blocks until the server is stopped.
     */
    private static void startTomcat(final Path stateDirectory, final Path webappDirectory,
            final int port) throws Exception {
        final Path tomcatBaseDirectory = stateDirectory.resolve("tomcat");
        Files.createDirectories(tomcatBaseDirectory.resolve("logs"));
        Files.createDirectories(tomcatBaseDirectory.resolve("work"));

        final Tomcat tomcat = new Tomcat();
        tomcat.setBaseDir(tomcatBaseDirectory.toString());
        tomcat.setPort(port);
        tomcat.getConnector();

        // addWebapp registers the default servlet and the JSP servlet for us
        // and parses WEB-INF/web.xml.
        final Context context = tomcat.addWebapp("", webappDirectory.toString());

        // The launcher initialises the database before Tomcat starts. Use
        // parent-first loading so the webapp uses those same EPS classes and
        // repository singletons rather than a second copy from the WAR.
        final WebappLoader loader = new WebappLoader();
        loader.setDelegate(true);
        context.setLoader(loader);

        // The Derby jars on the classpath carry a Class-Path manifest
        // attribute listing the jars of the Apache Derby binary distribution
        // (derbyshared.jar, derbynet.jar, the locale jars, ...), which do not
        // exist next to the Maven artifacts. Tomcat's jar scanner follows
        // those entries and logs a NoSuchFileException warning with a full
        // stack trace for each one of them. Manifest scanning is not needed
        // here: every runtime jar is available on the system classpath or in
        // the deployed WAR's WEB-INF/lib.
        final StandardJarScanner jarScanner = new StandardJarScanner();
        jarScanner.setScanManifest(false);
        context.setJarScanner(jarScanner);

        Runtime.getRuntime().addShutdownHook(new Thread(() -> {
            try {
                tomcat.stop();
                tomcat.destroy();
            } catch (final Exception e) {
                LOG.log(Level.WARNING, "Error stopping Tomcat.", e);
            }
        }, "standalone-tomcat-shutdown"));

        tomcat.start();

        // The launcher has already created and seeded the database, but the
        // application's "is the database initialised?" check does not know
        // that yet (see verifyDatabaseConfiguration). Running the check once
        // here means the first browser request is taken straight to the login
        // page instead of the intermediate configuration page.
        verifyDatabaseConfiguration(port);

        LOG.log(Level.INFO,
                "Enterprise Password Safe is running at http://localhost:{0}/ "
                        + "(default username/password: admin/admin).",
                // String.valueOf: java.util.logging runs MessageFormat over
                // the parameters, which would render 8080 as "8,080".
                String.valueOf(port));

        tomcat.getServer().await();
    }

    /**
     * Runs the application's JDBC configuration verification once against
     * the freshly started server.
     * <p>
     * The launcher has already created and seeded the database, but the
     * application's "has the database been initialised?" check looks up a
     * user with the hard-coded id {@code "0"}
     * ({@code UserClassifier.ADMIN_USER_ID}), which the seeded admin --
     * created with a generated id -- does not satisfy. The check therefore
     * fails on the very first request and the visitor would land on the
     * intermediate database configuration page. The check caches the
     * configuration it has verified, so performing it once here means the
     * first browser request is redirected straight to the login page.
     * <p>
     * The request is best-effort: any failure is logged and does not stop
     * the server from starting.
     */
    private static void verifyDatabaseConfiguration(final int port) {
        final String url = "http://localhost:" + port + "/VerifyJDBCConfiguration";
        final HttpURLConnection connection;
        try {
            connection = (HttpURLConnection) new URL(url).openConnection();
        } catch (final IOException e) {
            LOG.log(Level.WARNING,
                    "Could not connect to " + url + " to pre-verify the database configuration.",
                    e);
            return;
        }

        try {
            connection.setConnectTimeout(10_000);
            // The first request compiles the configuration JSP, which can
            // take a few seconds.
            connection.setReadTimeout(60_000);
            connection.setRequestMethod("GET");
            final int status = connection.getResponseCode();
            try (final InputStream body = status >= 400
                    ? connection.getErrorStream()
                    : connection.getInputStream()) {
                if (body != null) {
                    final byte[] buffer = new byte[8192];
                    while (body.read(buffer) != -1) {
                        // Discard the body so the server completes the exchange.
                    }
                }
            }
            LOG.log(Level.FINE, "Database configuration pre-verification returned HTTP {0}.",
                    // String.valueOf: see the note in startTomcat.
                    String.valueOf(status));
        } catch (final IOException e) {
            LOG.log(Level.WARNING,
                    "Pre-verifying the database configuration at " + url + " failed; the first "
                            + "browser request may briefly show the database configuration page.",
                    e);
        } finally {
            connection.disconnect();
        }
    }
}