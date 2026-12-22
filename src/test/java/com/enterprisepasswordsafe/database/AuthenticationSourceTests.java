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

package com.enterprisepasswordsafe.database;

import com.enterprisepasswordsafe.engine.jaas.EPSJAASConfiguration;

import org.junit.jupiter.api.Test;

import java.util.HashMap;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Tests for the module lookup behind {@link AuthenticationSource}'s
 * configuration options and notes.
 */
public class AuthenticationSourceTests {

    /**
     * An unrecognised JAAS type used to leave the module null and fail with
     * a NullPointerException somewhere deeper; it must now be rejected with
     * an error naming the type.
     */
    @Test
    public void unknownJaasTypeIsRejectedWithAClearError() {
        AuthenticationSource source = new AuthenticationSource("src-1", "Test source",
                "NotAType", new HashMap<>());

        IllegalArgumentException ex = assertThrows(IllegalArgumentException.class,
                source::getSourceOptions);

        assertTrue(ex.getMessage().contains("NotAType"),
                "the error should name the rejected type, but was: " + ex.getMessage());
    }

    /**
     * Characterisation of the supported path: a known type must provide its
     * module's configuration options and notes.
     */
    @Test
    public void knownJaasTypeProvidesTheModuleOptionsAndNotes() {
        AuthenticationSource source = new AuthenticationSource("src-1", "Test source",
                EPSJAASConfiguration.RFC2307_APPLICATION_CONFIGURATION, new HashMap<>());

        assertFalse(source.getSourceOptions().isEmpty());
        assertNotNull(source.getSourceNotes());
    }
}