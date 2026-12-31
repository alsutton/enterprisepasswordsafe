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

import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.Test;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;

/**
 * Tests for {@link InputWaiter}.
 *
 * <p>{@link InputWaiter} is a thread that scans an {@link InputStream} for a
 * given piece of text, polling (sleeping 100ms at a time) while the stream is
 * at EOF until a wait timeout expires. Matching uses Knuth-Morris-Pratt so
 * overlapping partial matches are found, and empty search text is handled
 * gracefully (issue #382). Wherever possible the tests below call
 * {@code run()} directly on the test thread (rather than starting a real
 * thread) so that results are deterministic and the tests stay fast; where
 * the threaded behaviour itself matters (graceful handling of empty search
 * text) a real thread is started with a per-thread uncaught-exception handler.
 */
public class InputWaiterTests {

    @Test
    @SuppressWarnings("DoNotCall") // run() is called directly (not via start()) deliberately: it keeps the scan on the test thread, making the tests deterministic and fast.
    public void run_findsTextAndSetsFlag() {
        InputStream input = new ByteArrayInputStream(
                "user: s3cr3t password".getBytes(StandardCharsets.US_ASCII));
        InputWaiter waiter = new InputWaiter(input, "password", 1000);

        waiter.run();

        Assertions.assertTrue(waiter.textFound());
        Assertions.assertNull(waiter.getException());
    }

    @Test
    @SuppressWarnings("DoNotCall") // run() is called directly (not via start()) deliberately: it keeps the scan on the test thread, making the tests deterministic and fast.
    public void run_findsOverlappingPartialMatches() {
        // REGRESSION COVERAGE FOR ISSUE #382: waiting for "abc" in "aabc"
        // must find the valid match starting at index 1. The old
        // hold-and-pushback logic dropped the one-character partial match
        // (unread(bytes, 1, 0) is a no-op) and missed the match entirely;
        // the Knuth-Morris-Pratt scan now falls back through the failure
        // function instead.
        InputWaiter overlapping = new InputWaiter(
                new ByteArrayInputStream("aabc".getBytes(StandardCharsets.US_ASCII)),
                "abc",
                250);
        overlapping.run();
        Assertions.assertTrue(overlapping.textFound(),
                "the valid 'abc' match inside 'aabc' must be found");
        Assertions.assertNull(overlapping.getException());

        // Control that already worked before the fix: a two-character
        // partial match survived the old pushback, so "ababc" was found.
        InputWaiter control = new InputWaiter(
                new ByteArrayInputStream("ababc".getBytes(StandardCharsets.US_ASCII)),
                "abc",
                250);
        control.run();
        Assertions.assertTrue(control.textFound());
        Assertions.assertNull(control.getException());

        // Further overlap cases for the failure function: "aaab" waiting
        // for "aab" and "aaaab" waiting for "aaab" must both be found.
        InputWaiter aab = new InputWaiter(
                new ByteArrayInputStream("aaab".getBytes(StandardCharsets.US_ASCII)),
                "aab",
                250);
        aab.run();
        Assertions.assertTrue(aab.textFound());
        Assertions.assertNull(aab.getException());

        InputWaiter aaab = new InputWaiter(
                new ByteArrayInputStream("aaaab".getBytes(StandardCharsets.US_ASCII)),
                "aaab",
                250);
        aaab.run();
        Assertions.assertTrue(aaab.textFound());
        Assertions.assertNull(aaab.getException());

        // Text that never contains the search text must not be found.
        InputWaiter absent = new InputWaiter(
                new ByteArrayInputStream("zzzabcx".getBytes(StandardCharsets.US_ASCII)),
                "abcz",
                250);
        absent.run();
        Assertions.assertFalse(absent.textFound());
        Assertions.assertNull(absent.getException());
    }

    @Test
    @SuppressWarnings("DoNotCall") // run() is called directly (not via start()) deliberately: it keeps the scan on the test thread, making the tests deterministic and fast.
    public void run_handlesEOFPollingAndTimeout() {
        // EOF from the start: the waiter polls (100ms sleeps) until the
        // timeout expires, then returns without a match and without an
        // exception.
        InputWaiter eofWaiter = new InputWaiter(
                new ByteArrayInputStream(new byte[0]), "password", 300);
        eofWaiter.run();
        Assertions.assertFalse(eofWaiter.textFound());
        Assertions.assertNull(eofWaiter.getException());

        // Delayed data: the stream reports EOF for the first two reads and
        // then delivers the searched text. The polling loop picks the data
        // up as soon as it arrives and finds the match.
        InputStream delayed = new InputStream() {
            private int eofReadsRemaining = 2;
            private final byte[] data = "OK".getBytes(StandardCharsets.US_ASCII);
            private int dataIdx = 0;

            @Override
            public int read() {
                if (eofReadsRemaining > 0) {
                    eofReadsRemaining--;
                    return -1;
                }
                if (dataIdx < data.length) {
                    return data[dataIdx++] & 0xFF;
                }
                return -1;
            }
        };
        InputWaiter delayedWaiter = new InputWaiter(delayed, "OK", 5000);
        delayedWaiter.run();
        Assertions.assertTrue(delayedWaiter.textFound());
        Assertions.assertNull(delayedWaiter.getException());

        // Data that never matches, then permanent EOF: the timeout expires
        // with textFound() false and no exception.
        InputWaiter noMatchWaiter = new InputWaiter(
                new ByteArrayInputStream("xyz".getBytes(StandardCharsets.US_ASCII)),
                "abc",
                300);
        noMatchWaiter.run();
        Assertions.assertFalse(noMatchWaiter.textFound());
        Assertions.assertNull(noMatchWaiter.getException());
    }

    @Test
    @SuppressWarnings("DoNotCall") // run() is called directly (not via start()) deliberately: it keeps the scan on the test thread, making the tests deterministic and fast.
    public void run_capturesIOException() {
        IOException failure = new IOException("stream broken");
        InputStream broken = new InputStream() {
            @Override
            public int read() throws IOException {
                throw failure;
            }
        };

        InputWaiter waiter = new InputWaiter(broken, "password", 1000);
        waiter.run();

        Assertions.assertFalse(waiter.textFound());
        Assertions.assertSame(failure, waiter.getException());
    }

    @Test
    @SuppressWarnings("DoNotCall") // run() is called directly (not via start()) deliberately: it keeps the scan on the test thread, making the tests deterministic and fast.
    public void run_handlesEmptySearchTextGracefully() throws InterruptedException {
        // REGRESSION COVERAGE FOR ISSUE #382: an empty search text is
        // rejected gracefully. run() returns immediately with textFound()
        // false and no exception, instead of dying on text.charAt(0) with
        // an uncaught StringIndexOutOfBoundsException. waitForString()
        // then reports its controlled "not found" IOException.
        InputWaiter waiter = new InputWaiter(
                new ByteArrayInputStream("anything".getBytes(StandardCharsets.US_ASCII)),
                "",
                1000);
        waiter.run();
        Assertions.assertFalse(waiter.textFound());
        Assertions.assertNull(waiter.getException());

        // In production the waiter is started as a thread
        // (SimpleTerminalInteractor.waitForString calls start()/join()), so
        // the old bug killed the thread silently. Now the thread completes
        // normally with no uncaught exception.
        Throwable[] uncaught = new Throwable[1];
        InputWaiter threaded = new InputWaiter(
                new ByteArrayInputStream("anything".getBytes(StandardCharsets.US_ASCII)),
                "",
                1000);
        threaded.setUncaughtExceptionHandler((thread, error) -> uncaught[0] = error);
        threaded.start();
        threaded.join(5000);
        Assertions.assertNull(uncaught[0],
                "the waiter thread must complete without an uncaught exception but got: " + uncaught[0]);
        Assertions.assertFalse(threaded.textFound());
        Assertions.assertNull(threaded.getException());

        // With an empty stream (immediate EOF) the behaviour is unchanged:
        // the waiter reports the text as not found without throwing.
        InputWaiter emptyStream = new InputWaiter(
                new ByteArrayInputStream(new byte[0]),
                "",
                0);
        emptyStream.run();
        Assertions.assertFalse(emptyStream.textFound());
        Assertions.assertNull(emptyStream.getException());
    }
}