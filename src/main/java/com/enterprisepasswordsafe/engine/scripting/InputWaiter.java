package com.enterprisepasswordsafe.engine.scripting;

import java.io.IOException;
import java.io.InputStream;
import java.io.PushbackInputStream;

class InputWaiter extends Thread {

    private static final int PUSHBACK_SIZE = 1024;
    private final PushbackInputStream reader;
    private final String text;
    private final long waitTimeout;
    private boolean textFound = false;
    private IOException ioException;

    InputWaiter(InputStream theInput, String theText, long waitTimeout) {
        reader = new PushbackInputStream(theInput, PUSHBACK_SIZE);
        text = theText;
        this.waitTimeout = waitTimeout;
    }

    public void run() {
        // An empty (or missing) search text has nothing to look for: report
        // "not found" instead of dying on text.charAt(0) with an uncaught
        // StringIndexOutOfBoundsException, which in production silently
        // killed the waiter thread (issue #382).
        if( text == null || text.length() == 0 ) {
            return;
        }

        long startTime = System.currentTimeMillis();

        // Knuth-Morris-Pratt matching: on a mismatch the failure function
        // falls back to the longest proper prefix of the search text that
        // is also a suffix of everything matched so far, so overlapping
        // partial matches (waiting for "abc" in "aabc", for example) are
        // found instead of being dropped by the old hold-and-pushback
        // logic (issue #382).
        final int[] failure = computeFailureFunction();
        int matchedLength = 0;
        try {
            int thisChar;
            while( true ) {
                if( (thisChar = reader.read()) == -1 ) {
                    if( System.currentTimeMillis() - startTime < waitTimeout) {
                        Thread.sleep(100);
                        continue;
                    } else {
                        return;
                    }
                }
                char thisCharacter = (char) thisChar;
                while( matchedLength > 0
                        && thisCharacter != text.charAt(matchedLength) ) {
                    matchedLength = failure[matchedLength - 1];
                }
                if( thisCharacter == text.charAt(matchedLength) ) {
                    matchedLength++;
                    if( matchedLength == text.length() ) {
                        textFound = true;
                        break;
                    }
                }
            }
        } catch( IOException ioe ) {
            ioException = ioe;
        } catch( InterruptedException ie ) {
            // Continue if interrupted
        }
    }

    /**
     * The Knuth-Morris-Pratt failure function for the search text:
     * {@code failure[i]} is the length of the longest proper prefix of
     * {@code text[0..i]} that is also a suffix of it.
     */

    private int[] computeFailureFunction() {
        final int[] failure = new int[ text.length() ];
        int length = 0;
        int index = 1;
        while( index < text.length() ) {
            if( text.charAt(index) == text.charAt(length) ) {
                failure[index] = ++length;
                index++;
            } else if( length > 0 ) {
                length = failure[length - 1];
            } else {
                failure[index] = 0;
                index++;
            }
        }
        return failure;
    }

    boolean textFound() {
        return textFound;
    }

    IOException getException() {
        return ioException;
    }
}
