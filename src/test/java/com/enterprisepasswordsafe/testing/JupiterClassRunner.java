/*
 * Copyright (c) 2017 Carbon Security Ltd. <opensource@carbonsecurity.co.uk>
 *
 * Permission to use, copy, modify, and distribute this software for any
 * purpose with or without fee is hereby granted, provided that the above
 * copyright notice and this permission notice appear in all copies.
 *
 * THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
 * WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
 * MERCHANTABILITY OR FITNESS FOR A PARTICULAR PURPOSE. IN NO EVENT SHALL THE
 * AUTHOR BE LIABLE FOR ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES
 * OR ANY DAMAGES WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER
 * IN AN ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF
 * OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
 */

package com.enterprisepasswordsafe.testing;

import org.junit.platform.engine.TestExecutionResult;
import org.junit.platform.engine.discovery.DiscoverySelectors;
import org.junit.platform.launcher.Launcher;
import org.junit.platform.launcher.LauncherDiscoveryRequest;
import org.junit.platform.launcher.TestExecutionListener;
import org.junit.platform.launcher.TestIdentifier;
import org.junit.platform.launcher.core.LauncherDiscoveryRequestBuilder;
import org.junit.platform.launcher.core.LauncherFactory;

import java.io.IOException;
import java.io.PrintWriter;
import java.io.StringWriter;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/**
 * Minimal JUnit Jupiter (JUnit 5) test runner for use with Bazel's
 * {@code java_test} rule.
 *
 * <p>
 * The test runner bundled with rules_java only supports JUnit 4, so this
 * runner is used instead via {@code java_test(use_testrunner = False,
 * main_class = "...JupiterClassRunner", arguments = ["<test class>"])}.
 * </p>
 *
 * <p>
 * The runner executes exactly one test class and writes a JUnit-style XML
 * report to the file named by the {@code XML_OUTPUT_FILE} environment
 * variable (the location Bazel's TestAction expects), so that test results
 * are picked up by {@code bazel test}. The process exits with a non-zero
 * status if any test failed or errored.
 * </p>
 */
public final class JupiterClassRunner {

    private JupiterClassRunner() {
        // Utility class.
    }

    public static void main(String[] args) {
        // The test class is normally supplied via the -Deps.test.class system
        // property (java_test has no "arguments" attribute, but supports
        // jvm_flags). A command-line argument is accepted for manual runs.
        final String testClassName = args.length == 1
                ? args[0]
                : System.getProperty("eps.test.class");

        if (testClassName == null || testClassName.isEmpty()) {
            System.err.println("Usage: JupiterClassRunner <fully.qualified.TestClassName>"
                    + " (or set -Deps.test.class=<class>)");
            System.exit(2);
        }

        final LauncherDiscoveryRequest discoveryRequest = LauncherDiscoveryRequestBuilder.request()
                .selectors(DiscoverySelectors.selectClass(testClassName))
                .build();

        final String xmlOutputPath = System.getenv("XML_OUTPUT_FILE");
        final ReportListener listener = new ReportListener(testClassName);

        final Launcher launcher = LauncherFactory.create();
        launcher.execute(discoveryRequest, listener);

        if (xmlOutputPath != null) {
            try {
                Files.write(
                        Path.of(xmlOutputPath),
                        listener.buildXmlReport().getBytes(StandardCharsets.UTF_8));
            } catch (IOException e) {
                System.err.println("ERROR: Could not write JUnit XML report to " + xmlOutputPath);
                e.printStackTrace();
            }
        }

        listener.printSummary();

        if (listener.getFailureCount() > 0 || listener.getErrorCount() > 0) {
            System.exit(1);
        }
    }

    /**
     * Collects test results as they are reported by the JUnit platform and
     * renders them as a JUnit XML {@code <testsuite>} document.
     */
    private static final class ReportListener implements TestExecutionListener {

        private final String testClassName;
        private final List<String> testCaseElements = new ArrayList<>();
        private final Map<TestIdentifier, Long> startTimesNanos = new HashMap<>();
        private final long startNanos = System.nanoTime();

        private int testCount;
        private int failureCount;
        private int errorCount;
        private int skippedCount;

        ReportListener(String testClassName) {
            this.testClassName = testClassName;
        }

        @Override
        public void executionStarted(TestIdentifier testIdentifier) {
            startTimesNanos.put(testIdentifier, System.nanoTime());
        }

        @Override
        public void executionFinished(TestIdentifier testIdentifier, TestExecutionResult result) {
            final TestExecutionResult.Status status = result.getStatus();

            if (testIdentifier.isTest()) {
                testCount++;
                if (status == TestExecutionResult.Status.FAILED) {
                    failureCount++;
                    printFailure(testIdentifier, result);
                } else if (status == TestExecutionResult.Status.ABORTED) {
                    errorCount++;
                    printFailure(testIdentifier, result);
                }
                testCaseElements.add(buildTestCaseElement(testIdentifier, result));
            } else if (testIdentifier.isContainer() && status != TestExecutionResult.Status.SUCCESSFUL) {
                // Surface container-level failures (e.g. an exception thrown
                // from a @BeforeAll method) so they are visible in the report
                // and fail the build.
                errorCount++;
                printFailure(testIdentifier, result);
                testCaseElements.add(buildContainerFailureElement(testIdentifier, result));
            }
        }

        String buildXmlReport() {
            final StringBuilder xml = new StringBuilder();
            xml.append("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n");
            xml.append("<testsuite name=\"").append(escapeXml(testClassName)).append('"')
                    .append(" tests=\"").append(testCount).append('"')
                    .append(" failures=\"").append(failureCount).append('"')
                    .append(" errors=\"").append(errorCount).append('"')
                    .append(" skipped=\"").append(skippedCount).append('"')
                    .append(" time=\"").append(formatSeconds(System.nanoTime() - startNanos)).append("\">");
            for (String testCaseElement : testCaseElements) {
                xml.append(testCaseElement);
            }
            xml.append("</testsuite>");
            return xml.toString();
        }

        void printSummary() {
            final long elapsedNanos = System.nanoTime() - startNanos;
            System.out.println("================================================================");
            System.out.println(testClassName + ": " + testCount + " test(s), "
                    + failureCount + " failure(s), " + errorCount + " error(s), "
                    + skippedCount + " skipped, took " + formatSeconds(elapsedNanos) + "s");
            System.out.println("================================================================");
        }

        int getFailureCount() {
            return failureCount;
        }

        int getErrorCount() {
            return errorCount;
        }

        private String buildTestCaseElement(TestIdentifier testIdentifier, TestExecutionResult result) {
            final StringBuilder element = new StringBuilder();
            element.append("<testcase name=\"").append(escapeXml(testIdentifier.getDisplayName())).append('"')
                    .append(" classname=\"").append(escapeXml(testClassName)).append('"')
                    .append(" time=\"").append(formatDuration(testIdentifier)).append("\">");
            final TestExecutionResult.Status status = result.getStatus();
            if (status == TestExecutionResult.Status.FAILED
                    || status == TestExecutionResult.Status.ABORTED) {
                final String tagName = status == TestExecutionResult.Status.FAILED ? "failure" : "error";
                element.append(buildResultElement(tagName, result));
                element.append("</").append(tagName).append('>');
                element.append("</testcase>");
            } else {
                // Self-closing element for successful tests.
                element.setLength(element.length() - 1);
                element.append("/>");
            }
            return element.toString();
        }

        private String buildContainerFailureElement(TestIdentifier testIdentifier, TestExecutionResult result) {
            final StringBuilder element = new StringBuilder();
            element.append("<testcase name=\"").append(escapeXml(testIdentifier.getDisplayName())).append('"')
                    .append(" classname=\"").append(escapeXml(testClassName)).append('"')
                    .append(" time=\"0\">");
            element.append(buildResultElement("error", result));
            element.append("</error>");
            element.append("</testcase>");
            return element.toString();
        }

        private String buildResultElement(String tagName, TestExecutionResult result) {
            final Throwable throwable = result.getThrowable().orElse(null);
            if (throwable == null) {
                return "<" + tagName + " message=\"test failed\" type=\"unknown\"/>";
            }
            final StringBuilder element = new StringBuilder();
            element.append('<').append(tagName)
                    .append(" message=\"").append(escapeXml(throwable.toString())).append('"')
                    .append(" type=\"").append(escapeXml(throwable.getClass().getName())).append("\">");
            element.append(escapeXml(stackTraceOf(throwable)));
            return element.toString();
        }

        private void printFailure(TestIdentifier testIdentifier, TestExecutionResult result) {
            System.out.println("---- " + testIdentifier.getDisplayName() + " ----");
            final Throwable throwable = result.getThrowable().orElse(null);
            if (throwable != null) {
                throwable.printStackTrace(System.out);
            } else {
                System.out.println("Test failed with no throwable reported.");
            }
        }

        private String formatDuration(TestIdentifier testIdentifier) {
            final Long started = startTimesNanos.get(testIdentifier);
            if (started == null) {
                return "0";
            }
            return formatSeconds(System.nanoTime() - started);
        }

        private static String formatSeconds(long nanos) {
            return String.format(java.util.Locale.ROOT, "%.3f", nanos / 1_000_000_000.0);
        }

        private static String stackTraceOf(Throwable throwable) {
            final StringWriter stringWriter = new StringWriter();
            throwable.printStackTrace(new PrintWriter(stringWriter));
            return stringWriter.toString();
        }

        private static String escapeXml(String value) {
            final StringBuilder escaped = new StringBuilder(value.length());
            for (int i = 0; i < value.length(); i++) {
                final char c = value.charAt(i);
                switch (c) {
                    case '&':
                        escaped.append("&amp;");
                        break;
                    case '<':
                        escaped.append("&lt;");
                        break;
                    case '>':
                        escaped.append("&gt;");
                        break;
                    case '"':
                        escaped.append("&quot;");
                        break;
                    case '\'':
                        escaped.append("&apos;");
                        break;
                    default:
                        // Strip XML-1.0-illegal control characters so the
                        // document remains well-formed.
                        if (c >= 0x20 || c == '\t' || c == '\n' || c == '\r') {
                            escaped.append(c);
                        }
                        break;
                }
            }
            return escaped.toString();
        }
    }
}