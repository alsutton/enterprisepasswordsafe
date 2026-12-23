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

package com.enterprisepasswordsafe.engine.utils;

import com.enterprisepasswordsafe.database.Password;
import com.enterprisepasswordsafe.engine.accesscontrol.AccessControl;
import org.junit.jupiter.api.Test;
import org.mockito.Mockito;

import java.util.Properties;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.when;

/**
 * Test cases for {@link PasswordUtils}.
 */
public class PasswordUtilsTests {

    private static final byte[] TEST_ENCRYPTED_PASSWORD = {0x01, 0x02, 0x03};

    @Test
    public void testCorruptExpiryFallsBackToNonExpiringDefault()
            throws Exception {
        Password password = new Password();
        AccessControl accessControl = decryptingAccessControlReturning("_expiry=not_a_number\n");

        // Regression: the expiry parse used to catch IllegalFormatException,
        // which Long.parseLong never throws, so a corrupt _expiry value
        // propagated out of decrypt() instead of falling back to the
        // non-expiring default the comment promises.
        PasswordUtils.decrypt(password, accessControl, TEST_ENCRYPTED_PASSWORD, new Properties());

        assertEquals(Long.MAX_VALUE, password.getExpiry());
    }

    @Test
    public void testValidExpiryAndFieldsAreApplied()
            throws Exception {
        Password password = new Password();
        AccessControl accessControl = decryptingAccessControlReturning(
                "_expiry=12345\n_username=testuser\n_location=testlocation\n");

        PasswordUtils.decrypt(password, accessControl, TEST_ENCRYPTED_PASSWORD, new Properties());

        assertEquals(12345L, password.getExpiry());
        assertEquals("testuser", password.getUsername());
        assertEquals("testlocation", password.getLocation());
    }

    private static AccessControl decryptingAccessControlReturning(final String decryptedProperties)
            throws Exception {
        AccessControl accessControl = Mockito.mock(AccessControl.class);
        when(accessControl.decrypt(any(byte[].class))).thenReturn(decryptedProperties);
        return accessControl;
    }
}