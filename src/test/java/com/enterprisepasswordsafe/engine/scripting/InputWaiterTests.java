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
 * at EOF until a wait timeout expires. Wherever possible the tests below call
 * {@code run()} directly on the test thread (rather than starting a real
 * thread) so that results are deterministic and the tests stay fast; where
 * the threaded behaviour itself matters (the empty-search-text production
 * bug) a real thread is started with a per-thread uncaught-exception handler.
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
    public void run_preservesOverlappingPartialMatches() {
        // CHARACTERISATION OF A PRODUCTION BUG: waiting for "abc" in "aabc"
        // should find the valid match starting at index 1, but it does not.
        //
        // When the second 'a' fails to match text.charAt(1) ('b'), the
        // mismatch branch pushes back textHold minus its first character:
        // reader.unread(bytes, 1, textHold.length() - 1). With only one
        // character held ("a") that is unread(bytes, 1, 0) - a no-op - so
        // the second 'a' is consumed and dropped instead of being
        // re-examined. The following 'b' and 'c' are then compared against
        // text.charAt(0) ('a') and the match is missed entirely; the waiter
        // only stops when the timeout expires.
        InputWaiter overlapping = new InputWaiter(
                new ByteArrayInputStream("aabc".getBytes(StandardCharsets.US_ASCII)),
                "abc",
                250);
        overlapping.run();
        Assertions.assertFalse(overlapping.textFound(),
                "BUG: the valid 'abc' match inside 'aabc' is missed because the "
                        + "pushback logic drops the one-character partial match");
        Assertions.assertNull(overlapping.getException());

        // Control: a two-character partial match survives the pushback (the
        // held text is re-read from offset 1, skipping only the first
        // character), so "ababc" is found correctly.
        InputWaiter control = new InputWaiter(
                new ByteArrayInputStream("ababc".getBytes(StandardCharsets.US_ASCII)),
                "abc",
                250);
        control.run();
        Assertions.assertTrue(control.textFound());
        Assertions.assertNull(control.getException());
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
    public void run_handlesEmptySearchText() throws InterruptedException {
        // CHARACTERISATION OF A PRODUCTION BUG: an empty search string is
        // never validated. As soon as a single character is read, the
        // comparison text.charAt(currentFoundIdx) throws
        // StringIndexOutOfBoundsException. run() only catches IOException
        // and InterruptedException, so the exception escapes run().
        InputWaiter waiter = new InputWaiter(
                new ByteArrayInputStream("anything".getBytes(StandardCharsets.US_ASCII)),
                "",
                1000);
        Assertions.assertThrows(StringIndexOutOfBoundsException.class, waiter::run);

        // In production the waiter is started as a thread
        // (SimpleTerminalInteractor.waitForString calls start()/join()), so
        // the exception simply kills the thread and the caller observes a
        // silent failure: textFound() false and getException() null. Pin
        // that consequence as well.
        Throwable[] uncaught = new Throwable[1];
        InputWaiter threaded = new InputWaiter(
                new ByteArrayInputStream("anything".getBytes(StandardCharsets.US_ASCII)),
                "",
                1000);
        threaded.setUncaughtExceptionHandler((thread, error) -> uncaught[0] = error);
        threaded.start();
        threaded.join(5000);
        Assertions.assertTrue(uncaught[0] instanceof StringIndexOutOfBoundsException,
                "expected the waiter thread to die with a StringIndexOutOfBoundsException "
                        + "but got: " + uncaught[0]);
        Assertions.assertFalse(threaded.textFound());
        Assertions.assertNull(threaded.getException());

        // With an empty stream (immediate EOF) the charAt(0) path is never
        // reached: the waiter times out and reports the text as not found
        // without throwing.
        InputWaiter emptyStream = new InputWaiter(
                new ByteArrayInputStream(new byte[0]),
                "",
                0);
        emptyStream.run();
        Assertions.assertFalse(emptyStream.textFound());
        Assertions.assertNull(emptyStream.getException());
    }
}