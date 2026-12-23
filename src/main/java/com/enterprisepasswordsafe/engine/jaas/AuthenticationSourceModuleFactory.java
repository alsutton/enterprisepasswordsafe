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

/**
 * Creates the {@link AuthenticationSourceModule} for a JAAS type.
 *
 * <p>
 * The type-to-module mapping used to be duplicated in
 * {@code AuthenticationSource} and {@code AddAuthSourceStage2}; this is
 * the single home for it.
 * </p>
 */
public final class AuthenticationSourceModuleFactory {

    private AuthenticationSourceModuleFactory() {
        // Static factory; not instantiable.
    }

    /**
     * Create the authentication source module for the given JAAS type.
     *
     * @param jaasType
     *            The JAAS type of the authentication source.
     *
     * @return The user-configurable module for this type.
     *
     * @throws IllegalArgumentException
     *             If the type is not one of the supported authentication
     *             source types.
     */
    public static AuthenticationSourceModule create(final String jaasType) {
        switch (jaasType) {
            case EPSJAASConfiguration.LDAP_APPLICATION_CONFIGURATION:
                return new LDAPLoginModule();
            case EPSJAASConfiguration.RFC2307_APPLICATION_CONFIGURATION:
                return new JndiLoginModuleDummy();
            case EPSJAASConfiguration.LDAP_SANDB_APPLICATION_CONFIGURATION:
                return new LDAPSearchAndBindLoginModule();
            case EPSJAASConfiguration.AD_APPLICATION_CONFIGURATION:
                return new ActiveDirectoryLoginModule();
            case EPSJAASConfiguration.AD_NONANON_APPLICATION_CONFIGURATION:
                return new ActiveDirectoryNonAnonymousLoginModule();
            case EPSJAASConfiguration.AD_DOMAIN_APPLICATION_CONFIGURATION:
                return new ActiveDirectoryDomainLoginModule();
            default:
                throw new IllegalArgumentException(
                        "Unknown authentication source type: " + jaasType);
        }
    }
}