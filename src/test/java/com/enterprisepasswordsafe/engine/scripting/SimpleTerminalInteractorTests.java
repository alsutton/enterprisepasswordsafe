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

package com.enterprisepasswordsafe.engine.scripting;

import org.junit.jupiter.api.Test;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.Charset;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.logging.Handler;
import java.util.logging.Level;
import java.util.logging.LogRecord;
import java.util.logging.Logger;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Test cases for {@link SimpleTerminalInteractor}.
 *
 * <p>The interactor is driven entirely by the streams handed to its
 * constructor - it never touches {@code System.in}/{@code System.out} - so
 * every test here runs against in-memory streams and needs no global state.
 */
public class SimpleTerminalInteractorTests {

    /**
     * The scripts are built from ASCII-only text so that the platform default
     * charset used by {@code String.getBytes()} in the production code cannot
     * change the expected bytes.
     */
    private static final Charset ASCII = StandardCharsets.US_ASCII;

    // ---------------------------------------------------------------------
    // removeEscapeCharacters()
    // ---------------------------------------------------------------------

    @Test
    public void removeEscapeCharacters_decodesKnownEscapes() {
        assertEquals("\n\r\t",
                SimpleTerminalInteractor.removeEscapeCharacters("\\n\\r\\t"));
        assertEquals('\n', SimpleTerminalInteractor.removeEscapeCharacters("\\n").charAt(0));
        assertEquals('\r', SimpleTerminalInteractor.removeEscapeCharacters("\\r").charAt(0));
        assertEquals('\t', SimpleTerminalInteractor.removeEscapeCharacters("\\t").charAt(0));

        // Ordinary characters are copied through untouched, including the
        // characters that only look like they might need escaping.
        assertEquals("plain text 123!@# $%^( )",
                SimpleTerminalInteractor.removeEscapeCharacters("plain text 123!@# $%^( )"));
        assertEquals("", SimpleTerminalInteractor.removeEscapeCharacters(""));
    }

    @Test
    public void removeEscapeCharacters_preservesUnknownEscapesAndDecodesBackslashes() {
        assertEquals("\\q", SimpleTerminalInteractor.removeEscapeCharacters("\\q"));
        assertEquals("a\\qb", SimpleTerminalInteractor.removeEscapeCharacters("a\\qb"));
        assertEquals("\\ ", SimpleTerminalInteractor.removeEscapeCharacters("\\ "));

        // An escaped backslash produces one literal backslash. Decoding does
        // not rescan that backslash together with a following character.
        assertEquals("\\", SimpleTerminalInteractor.removeEscapeCharacters("\\\\"));
        assertEquals("\\n", SimpleTerminalInteractor.removeEscapeCharacters("\\\\n"));
    }

    @Test
    public void removeEscapeCharacters_preservesTrailingBackslash() {
        assertEquals("password\\",
                SimpleTerminalInteractor.removeEscapeCharacters("password\\"));
        assertEquals("\\", SimpleTerminalInteractor.removeEscapeCharacters("\\"));
        assertEquals("\n\\", SimpleTerminalInteractor.removeEscapeCharacters("\\n\\"));
    }

    // ---------------------------------------------------------------------
    // substituteParameters()
    // ---------------------------------------------------------------------

    @Test
    public void substituteParameters_handlesMultipleMissingAndMalformedPlaceholders() {
        Map<String, String> values = Map.of(
                "user", "admin",
                "password", "s3cret");

        // Several placeholders in one line, and the same one twice, are all
        // replaced.
        assertEquals("admin:s3cret",
                SimpleTerminalInteractor.substituteParameters(values, "${user}:${password}"));
        assertEquals("admin/admin",
                SimpleTerminalInteractor.substituteParameters(values, "${user}/${user}"));
        assertEquals("prefixs3cretsuffix",
                SimpleTerminalInteractor.substituteParameters(values, "prefix${password}suffix"));

        // A placeholder with no entry in the map is removed completely - the
        // braces and the name go too - rather than being left in the text.
        assertEquals(":", SimpleTerminalInteractor.substituteParameters(values, "${missing}:"));
        assertEquals("ab", SimpleTerminalInteractor.substituteParameters(values, "${x}${y}ab"));
        assertEquals("", SimpleTerminalInteractor.substituteParameters(Map.of(), "${only}"));

        // An unclosed placeholder has no closing brace, so the scan gives up
        // and returns the text unchanged from that point on.
        assertEquals("${user logged in",
                SimpleTerminalInteractor.substituteParameters(values, "${user logged in"));
        assertEquals("a${", SimpleTerminalInteractor.substituteParameters(values, "a${"));

        // Text with no placeholder is returned as it was.
        assertEquals("nothing to substitute",
                SimpleTerminalInteractor.substituteParameters(values, "nothing to substitute"));

    }

    @Test
    public void substituteParameters_insertsValuesWithoutRescanningThem() {
        Map<String, String> values = Map.of("a", "${b}", "b", "B");
        assertEquals("${b}", SimpleTerminalInteractor.substituteParameters(values, "${a}"));
        assertEquals("${b}/B",
                SimpleTerminalInteractor.substituteParameters(values, "${a}/${b}"));

        // A self-referencing value is data, not another substitution request.
        Map<String, String> selfReferencing = Map.of("a", "${a}");
        assertEquals("${a}",
                SimpleTerminalInteractor.substituteParameters(selfReferencing, "${a}"));
    }

    // ---------------------------------------------------------------------
    // runScript()
    // ---------------------------------------------------------------------

    @Test
    public void runScript_sendSubstitutesDecodesWritesAndFlushes() throws IOException {
        RecordingOutputStream stdin = new RecordingOutputStream();
        SimpleTerminalInteractor interactor = new SimpleTerminalInteractor(
                new ByteArrayInputStream(new byte[0]), stdin);

        Map<String, String> parameters = Map.of(
                "user", "admin",
                // A literal backslash + "n" in the parameter value remains
                // literal because values are not escape-decoded.
                "secret", "p@ss\\nword");

        // Blank lines, whitespace-only lines and "#" comments are skipped; the
        // command word is matched case-insensitively. Script escapes are
        // decoded before parameters are substituted, so escapes in values are
        // not processed. A plain "\n" below ends a script line, while "\\r"/
        // "\\n" in the script are escape sequences handed to the endpoint.
        String script =
                  "# this comment is ignored\n"
                + "\n"
                + "   \n"
                + "SEND ${user}\\r\n"
                + "send ${secret}\\n\n"
                + "SeNd done";

        interactor.runScript(parameters, script);

        // The script's "\\n" after the placeholder is decoded and written; the
        // plain "\n" after it is only the script's own line separator. The
        // backslash + "n" inside the parameter value is written literally.
        byte[] expected = ("admin" + '\r'
                + "p@ss\\nword" + '\n'
                + "done").getBytes(ASCII);
        assertArrayEquals(expected, stdin.toByteArray());

        // One flush per send command, so the endpoint sees each line in order.
        assertEquals(3, stdin.getFlushCount());
    }

    @Test
    public void runScript_ignoresCommentsAndBlankLinesWithoutWriting() throws IOException {
        RecordingOutputStream stdin = new RecordingOutputStream();
        SimpleTerminalInteractor interactor = new SimpleTerminalInteractor(
                new ByteArrayInputStream(new byte[0]), stdin);

        interactor.runScript(Map.of(), "# only a comment\n\n   \n\t\n");

        assertEquals(0, stdin.toByteArray().length);
        assertEquals(0, stdin.getFlushCount());
    }

    @Test
    public void runScript_sendWithNoArgumentWritesNothingButStillFlushes() throws IOException {
        RecordingOutputStream stdin = new RecordingOutputStream();
        SimpleTerminalInteractor interactor = new SimpleTerminalInteractor(
                new ByteArrayInputStream(new byte[0]), stdin);

        // "send " (with a trailing space) has an empty payload: an empty write
        // still happens and the stream is still flushed.
        interactor.runScript(Map.of(), "send ");

        assertArrayEquals(new byte[0], stdin.toByteArray());
        assertEquals(1, stdin.getFlushCount());
    }

    @Test
    public void runScript_waitforCommandWaitsOnTheStandardOutput() throws IOException {
        RecordingOutputStream stdin = new RecordingOutputStream();
        SimpleTerminalInteractor interactor = new SimpleTerminalInteractor(
                new ByteArrayInputStream("Password for admin:".getBytes(ASCII)), stdin);

        // The text is already on the stream, so the wait returns immediately
        // and nothing is written to the endpoint.
        interactor.runScript(Map.of("user", "admin"),
                "# wait for the prompt\nwaitfor stdout:Password for ${user}:");

        assertEquals(0, stdin.toByteArray().length);
        assertEquals(0, stdin.getFlushCount());
    }

    @Test
    public void runScript_rejectsMalformedAndUnknownCommands() throws IOException {
        RecordingOutputStream stdin = new RecordingOutputStream();
        SimpleTerminalInteractor interactor = new SimpleTerminalInteractor(
                new ByteArrayInputStream(new byte[0]), stdin);

        // runScript() reports the offending line through java.util.logging
        // (the logger is named after the Class#toString() of the interactor),
        // so capture it rather than letting it reach the console.
        Logger logger = Logger.getLogger(SimpleTerminalInteractor.class.toString());
        CapturingHandler handler = new CapturingHandler();
        boolean previousUseParentHandlers = logger.getUseParentHandlers();
        Level previousLevel = logger.getLevel();
        logger.addHandler(handler);
        logger.setUseParentHandlers(false);
        try {
            // A line with no space in it has no command word at all.
            IOException notFound = assertThrows(IOException.class,
                    () -> interactor.runScript(Map.of(), "# header\nsendme"));
            assertEquals("Command not found.", notFound.getMessage());

            LogRecord malformedRecord = handler.lastRecord();
            assertNotNull(malformedRecord);
            assertEquals(Level.WARNING, malformedRecord.getLevel());
            assertTrue(malformedRecord.getMessage().contains("line 2"),
                    malformedRecord.getMessage());
            assertTrue(malformedRecord.getMessage().contains("\"sendme\""),
                    malformedRecord.getMessage());
            assertSame(notFound, malformedRecord.getThrown());

            // An unrecognised command names the command it could not understand.
            handler.records.clear();
            IOException unknown = assertThrows(IOException.class,
                    () -> interactor.runScript(Map.of(), "frobnicate the widget"));
            assertEquals("Command not recognised: frobnicate", unknown.getMessage());

            LogRecord unknownRecord = handler.lastRecord();
            assertNotNull(unknownRecord);
            assertTrue(unknownRecord.getMessage().contains("line 1"),
                    unknownRecord.getMessage());
            assertTrue(unknownRecord.getMessage().contains("\"frobnicate the widget\""),
                    unknownRecord.getMessage());
            assertSame(unknown, unknownRecord.getThrown());

            // Neither bad line sent anything to the endpoint.
            assertEquals(0, stdin.toByteArray().length);
            assertEquals(0, stdin.getFlushCount());
        } finally {
            logger.removeHandler(handler);
            logger.setUseParentHandlers(previousUseParentHandlers);
            logger.setLevel(previousLevel);
        }
    }

    // ---------------------------------------------------------------------
    // waitForString()
    // ---------------------------------------------------------------------

    @Test
    public void waitForString_routesStreamsAndReportsFailures() throws IOException {
        // Distinct content on each stream, so a swapped routing would be
        // caught rather than accidentally satisfied.
        InputStream stdout = new ByteArrayInputStream("only-on-stdout".getBytes(ASCII));
        InputStream stderr = new ByteArrayInputStream("only-on-stderr".getBytes(ASCII));
        RecordingOutputStream stdin = new RecordingOutputStream();
        SimpleTerminalInteractor interactor = new SimpleTerminalInteractor(stdout, stderr, stdin);

        // The stream is selected by the "stdout:"/"stderr:" prefix; the text
        // waited for is everything after the prefix (from the seventh
        // character of the argument).
        interactor.waitForString("stdout:only-on-stdout");
        interactor.waitForString("stderr:only-on-stderr");

        // Anything else is rejected before any stream is touched.
        IOException unknown = assertThrows(IOException.class,
                () -> interactor.waitForString("stdin:only-on-stdout"));
        assertEquals("Unknown stream", unknown.getMessage());

        assertEquals(0, stdin.toByteArray().length);
    }

    @Test
    public void waitForString_propagatesFailuresFromTheStream() {
        // A stream that fails immediately: the exception raised inside the
        // waiting thread is rethrown to the caller unchanged.
        InputStream broken = new InputStream() {
            @Override
            public int read() throws IOException {
                throw new IOException("endpoint disappeared");
            }
        };
        RecordingOutputStream stdin = new RecordingOutputStream();
        SimpleTerminalInteractor interactor = new SimpleTerminalInteractor(broken, broken, stdin);

        IOException thrown = assertThrows(IOException.class,
                () -> interactor.waitForString("stdout:hello"));

        assertEquals("endpoint disappeared", thrown.getMessage());
    }

    @Test
    public void waitForString_reportsTextThatNeverArrives() {
        // NOTE: this is deliberately slow. WAIT_TIMEOUT is a hard-coded 60s
        // constant with no way to inject a shorter one, and the waiting thread
        // polls the end of the stream every 100ms until that timeout expires,
        // so the failure below only surfaces after roughly a minute.
        InputStream stdout = new ByteArrayInputStream(new byte[0]);
        RecordingOutputStream stdin = new RecordingOutputStream();
        SimpleTerminalInteractor interactor = new SimpleTerminalInteractor(stdout, stdin);

        IOException thrown = assertThrows(IOException.class,
                () -> interactor.waitForString("stdout:password"));

        // The stream ran out without the text ever appearing, so the waiter
        // reports no exception of its own and the interactor builds the
        // "was not found" message from the prefix it was given.
        assertEquals("The string \"password\" was not found on stdout", thrown.getMessage());
    }

    // ---------------------------------------------------------------------
    // Test helpers
    // ---------------------------------------------------------------------

    /**
     * Records everything written to it and counts {@code flush()} calls, so
     * tests can pin both the exact bytes and that each command flushed.
     */
    private static final class RecordingOutputStream extends OutputStream {

        private final ByteArrayOutputStream buffer = new ByteArrayOutputStream();

        private int flushCount;

        @Override
        public void write(int b) {
            buffer.write(b);
        }

        @Override
        public void write(byte[] b, int off, int len) {
            buffer.write(b, off, len);
        }

        @Override
        public void flush() {
            flushCount++;
        }

        byte[] toByteArray() {
            return buffer.toByteArray();
        }

        int getFlushCount() {
            return flushCount;
        }
    }

    /**
     * Keeps published {@link LogRecord}s so a test can assert on what the
     * interactor logged alongside the exception it rethrows.
     */
    private static final class CapturingHandler extends Handler {

        private final List<LogRecord> records = new ArrayList<>();

        @Override
        public void publish(LogRecord record) {
            records.add(record);
        }

        @Override
        public void flush() {
            // Nothing to flush.
        }

        @Override
        public void close() {
            // Nothing to close.
        }

        LogRecord lastRecord() {
            return records.isEmpty() ? null : records.get(records.size() - 1);
        }
    }
}