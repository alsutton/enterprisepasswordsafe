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

package com.enterprisepasswordsafe.engine.jaas;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Tests for {@link AuthenticationSourceModuleFactory}: every supported JAAS
 * type must map to its module class, and unknown types must be rejected
 * loudly rather than left to fail obscurely later.
 */
public class AuthenticationSourceModuleFactoryTests {

    @Test
    public void everySupportedTypeMapsToItsModuleClass() {
        assertSame(LDAPLoginModule.class,
                AuthenticationSourceModuleFactory
                        .create(EPSJAASConfiguration.LDAP_APPLICATION_CONFIGURATION)
                        .getClass());
        assertSame(JndiLoginModuleDummy.class,
                AuthenticationSourceModuleFactory
                        .create(EPSJAASConfiguration.RFC2307_APPLICATION_CONFIGURATION)
                        .getClass());
        assertSame(LDAPSearchAndBindLoginModule.class,
                AuthenticationSourceModuleFactory
                        .create(EPSJAASConfiguration.LDAP_SANDB_APPLICATION_CONFIGURATION)
                        .getClass());
        assertSame(ActiveDirectoryLoginModule.class,
                AuthenticationSourceModuleFactory
                        .create(EPSJAASConfiguration.AD_APPLICATION_CONFIGURATION)
                        .getClass());
        assertSame(ActiveDirectoryNonAnonymousLoginModule.class,
                AuthenticationSourceModuleFactory
                        .create(EPSJAASConfiguration.AD_NONANON_APPLICATION_CONFIGURATION)
                        .getClass());
        assertSame(ActiveDirectoryDomainLoginModule.class,
                AuthenticationSourceModuleFactory
                        .create(EPSJAASConfiguration.AD_DOMAIN_APPLICATION_CONFIGURATION)
                        .getClass());
    }

    @Test
    public void unknownTypeIsRejectedWithAClearError() {
        IllegalArgumentException ex = assertThrows(IllegalArgumentException.class,
                () -> AuthenticationSourceModuleFactory.create("NotAType"));

        assertTrue(ex.getMessage().contains("NotAType"),
                "the error should name the rejected type, but was: " + ex.getMessage());
    }
}