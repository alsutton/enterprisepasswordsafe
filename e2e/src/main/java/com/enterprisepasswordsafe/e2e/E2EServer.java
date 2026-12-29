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

package com.enterprisepasswordsafe.e2e;

import java.io.IOException;
import java.net.HttpURLConnection;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.URL;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Map;
import java.util.concurrent.TimeUnit;
import java.util.stream.Stream;

/**
 * Owns an isolated standalone EPS process for one E2E test target.
 *
 * <p>The application keeps database and repository state in static objects, so
 * a server must not be started twice in the test JVM. Launching {@code //:run}
 * in a child process gives every test target a fresh Derby database and avoids
 * that restriction. The child works from the test runfiles directory because
 * the standalone launcher discovers the WAR relative to its working directory.
 */
public final class E2EServer implements AutoCloseable {

    private static final long STARTUP_TIMEOUT_MILLIS = 120_000;
    private static final long POLL_INTERVAL_MILLIS = 250;

    private Process process;
    private Path stateDirectory;
    private Path logFile;
    private int port;
    private String baseUrl;

    private E2EServer() {
        // Use start().
    }

    /**
     * Starts a standalone server and waits until its login endpoint responds.
     */
    public static E2EServer start() throws Exception {
        final E2EServer server = new E2EServer();
        try {
            server.launch();
            server.awaitReady();
            return server;
        } catch (final Exception e) {
            try {
                server.close();
            } catch (final Exception cleanupFailure) {
                e.addSuppressed(cleanupFailure);
            }
            throw e;
        }
    }

    public String getBaseUrl() {
        return baseUrl;
    }

    public int getPort() {
        return port;
    }

    private void launch() throws Exception {
        final Path runfiles = findRunfiles();
        final Path executable = runfiles.resolve("run");
        stateDirectory = Files.createTempDirectory("eps-e2e-state-");
        logFile = stateDirectory.resolve("standalone.log");
        port = findFreePort();
        baseUrl = "http://127.0.0.1:" + port;

        final ProcessBuilder builder = new ProcessBuilder(executable.toAbsolutePath().toString());
        builder.directory(runfiles.toFile());
        builder.redirectErrorStream(true);
        builder.redirectOutput(logFile.toFile());

        final Map<String, String> environment = builder.environment();
        // Do not accidentally use a developer's configured external database.
        for (final String name : List.of(
                "EPS_DATABASE_TYPE", "EPS_JDBC_DRIVER_CLASS", "EPS_JDBC_URL",
                "EPS_DATABASE_USERNAME", "EPS_DATABASE_PASSWORD")) {
            environment.remove(name);
        }
        environment.put("BUILD_WORKSPACE_DIRECTORY", stateDirectory.toAbsolutePath().toString());
        environment.put("EPS_STANDALONE_PORT", Integer.toString(port));
        final String javaHome = System.getProperty("java.home");
        if (javaHome != null && !javaHome.isEmpty()) {
            environment.put("JAVA_HOME", javaHome);
        }

        process = builder.start();
    }

    private void awaitReady() throws Exception {
        final long deadline = System.nanoTime()
                + TimeUnit.MILLISECONDS.toNanos(STARTUP_TIMEOUT_MILLIS);
        while (System.nanoTime() < deadline) {
            if (!process.isAlive()) {
                throw new IOException("Standalone EPS exited during startup (exit code "
                        + process.exitValue() + ").\n" + logTail());
            }
            if (loginResponds()) {
                return;
            }
            Thread.sleep(POLL_INTERVAL_MILLIS);
        }
        throw new IOException("Standalone EPS did not become ready within "
                + STARTUP_TIMEOUT_MILLIS + " ms.\n" + logTail());
    }

    private boolean loginResponds() {
        HttpURLConnection connection = null;
        try {
            connection = (HttpURLConnection) new URL(baseUrl + "/Login").openConnection();
            connection.setConnectTimeout(2_000);
            connection.setReadTimeout(5_000);
            connection.setInstanceFollowRedirects(false);
            final int status = connection.getResponseCode();
            return status >= 200 && status < 500;
        } catch (final IOException e) {
            return false;
        } finally {
            if (connection != null) {
                connection.disconnect();
            }
        }
    }

    private static int findFreePort() throws IOException {
        try (ServerSocket socket = new ServerSocket(0, 0, InetAddress.getLoopbackAddress())) {
            return socket.getLocalPort();
        }
    }

    /**
     * Finds the main-repository runfiles directory containing both //:run and
     * the complete WAR. Bazel versions and invocation modes use different
     * main-repository directory names, so consider the common candidates.
     */
    private static Path findRunfiles() throws IOException {
        final List<Path> candidates = new ArrayList<>();
        candidates.add(Paths.get("").toAbsolutePath());
        final String testSrcDir = System.getenv("TEST_SRCDIR");
        if (testSrcDir != null && !testSrcDir.isEmpty()) {
            final String workspace = System.getenv("TEST_WORKSPACE");
            if (workspace != null && !workspace.isEmpty()) {
                candidates.add(Paths.get(testSrcDir, workspace));
            }
            candidates.add(Paths.get(testSrcDir, "_main"));
            candidates.add(Paths.get(testSrcDir, "enterprisepasswordsafe"));
        }

        for (final Path candidate : candidates) {
            if (Files.isRegularFile(candidate.resolve("run"))
                    && Files.isRegularFile(candidate.resolve(
                            "src/main/webapp/enterprisepasswordsafe.war"))) {
                return candidate;
            }
        }
        throw new IOException("Could not locate //:run and the complete EPS WAR in the "
                + "test runfiles. Candidates: " + candidates);
    }

    private String logTail() {
        try {
            if (logFile == null || !Files.isRegularFile(logFile)) {
                return "No standalone log was created.";
            }
            final String log = Files.readString(logFile);
            return log.length() <= 20_000 ? log : log.substring(log.length() - 20_000);
        } catch (final IOException e) {
            return "Could not read standalone log: " + e.getMessage();
        }
    }

    @Override
    public void close() throws Exception {
        if (process != null) {
            process.destroy();
            if (!process.waitFor(10, TimeUnit.SECONDS)) {
                process.destroyForcibly();
                process.waitFor(5, TimeUnit.SECONDS);
            }
        }
        if (stateDirectory != null) {
            deleteRecursively(stateDirectory);
        }
    }

    private static void deleteRecursively(final Path root) throws IOException {
        if (!Files.exists(root)) {
            return;
        }
        try (Stream<Path> paths = Files.walk(root)) {
            for (final Path path : paths.sorted(Comparator.reverseOrder()).toList()) {
                Files.deleteIfExists(path);
            }
        }
    }
}
