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

import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Locks in the configuration options and notes exposed by each
 * authentication source module, i.e. exactly what the administration UI
 * renders on the "add authentication source" pages.
 *
 * <p>The AD modules now share their common option definitions and the
 * LDAPS warning via {@link BaseActiveDirectoryLoginModule}; these tests
 * guarantee the consolidation did not change the configuration surface
 * of any module. All expectations are written as literals so that they
 * describe the required behaviour independently of the implementation.
 */
public class AuthenticationSourceConfigurationTests {

    private static final String SSL_WARNING = "Warning: Connecting over SSL may not work if your Active Directory Server is using an SSL Certificate from a certificate authority which is not known by your Java Virtual Machine.";

    @Test
    public void testActiveDirectoryModuleOptions() {
        List<AuthenticationSourceConfigurationOption> options =
                orderedOptions(new ActiveDirectoryLoginModule().getConfigurationOptions());

        Assertions.assertEquals(4, options.size());
        assertTextInputOption(options.get(0), "Domain Controller Server Name",
                "ad.domaincontroller", "pdc01");
        assertTextInputOption(options.get(1), "Location of users branch relative to the domain",
                "ad.oulocation", "cn=Users");
        assertTextInputOption(options.get(2), "Domain to authenticate",
                "ad.domain", "mydomain.mycompany.com");
        assertSslOption(options.get(3));
    }

    @Test
    public void testActiveDirectoryNonAnonymousModuleOptions() {
        List<AuthenticationSourceConfigurationOption> options =
                orderedOptions(new ActiveDirectoryNonAnonymousLoginModule().getConfigurationOptions());

        Assertions.assertEquals(6, options.size());
        assertTextInputOption(options.get(0), "Domain Controller Server Name",
                "ad.domaincontroller", "pdc01");
        assertTextInputOption(options.get(1), "Location of users branch relative\nto the domain",
                "ad.useroulocation", "cn=Users");
        assertTextInputOption(options.get(2), "Domain to authenticate",
                "ad.domain", "mydomain.mycompany.com");
        assertTextInputOption(options.get(3), "Name or LDAP FQDN of user to connect as",
                "ad.user", "EPS User");
        AuthenticationSourceConfigurationOption passwordOption = options.get(4);
        Assertions.assertEquals("Password to connect with", passwordOption.getDisplayName());
        Assertions.assertEquals("ad.userpass", passwordOption.getInternalName());
        Assertions.assertEquals(AuthenticationSourceConfigurationOption.PASSWORD_INPUT_BOX,
                passwordOption.getOptionType());
        Assertions.assertNull(passwordOption.getValues());
        Assertions.assertEquals("null", passwordOption.getValue());
        assertSslOption(options.get(5));
    }

    @Test
    public void testActiveDirectoryDomainModuleOptions() {
        List<AuthenticationSourceConfigurationOption> options =
                orderedOptions(new ActiveDirectoryDomainLoginModule().getConfigurationOptions());

        Assertions.assertEquals(3, options.size());
        assertTextInputOption(options.get(0), "Domain", "ad.domain", "DOMAIN");
        assertTextInputOption(options.get(1), "Domain Controllers",
                "ad.domaincontroller", "pdc01;bdc01");
        assertSslOption(options.get(2));
    }

    @Test
    public void testLdapSearchAndBindModuleOptions() {
        List<AuthenticationSourceConfigurationOption> options =
                orderedOptions(new LDAPSearchAndBindLoginModule().getConfigurationOptions());

        Assertions.assertEquals(3, options.size());
        assertTextInputOption(options.get(0), "Directory URL",
                "jndi.url", "ldap://[machine_name]:389/");
        assertTextInputOption(options.get(1), "Search Base",
                "jndi.search.base", null);
        assertTextInputOption(options.get(2), "Search Prefix",
                "jndi.search.attr", "cn");
    }

    @Test
    public void testLdapModuleOptions() {
        List<AuthenticationSourceConfigurationOption> options =
                orderedOptions(new LDAPLoginModule().getConfigurationOptions());

        Assertions.assertEquals(3, options.size());
        assertTextInputOption(options.get(0), "Directory URL",
                "url", "ldap://[machine_name]:389/");
        assertTextInputOption(options.get(1), "User Base", "base", null);
        assertTextInputOption(options.get(2), "Username Prefix", "prefix", "cn");
    }

    @Test
    public void testJndiDummyModuleOptions() {
        List<AuthenticationSourceConfigurationOption> options =
                orderedOptions(new JndiLoginModuleDummy().getConfigurationOptions());

        Assertions.assertEquals(2, options.size());
        assertTextInputOption(options.get(0), "User URL", "user.provider.url",
                "ldap://user_ldap_server:389/ou=People,dc=some,dc=com");
        assertTextInputOption(options.get(1), "Group URL", "group.provider.url",
                "ldap://group_ldap_server:389/ou=Groups,dc=some,dc=com");
    }

    @Test
    public void testSharedAdOptionsAreIdenticalAcrossModules() {
        Set<AuthenticationSourceConfigurationOption> anonymousOptions =
                new ActiveDirectoryLoginModule().getConfigurationOptions();
        Set<AuthenticationSourceConfigurationOption> nonAnonymousOptions =
                new ActiveDirectoryNonAnonymousLoginModule().getConfigurationOptions();

        assertSameOptionDefinition(
                optionWithInternalName(anonymousOptions, "ad.domaincontroller"),
                optionWithInternalName(nonAnonymousOptions, "ad.domaincontroller"));
        assertSameOptionDefinition(
                optionWithInternalName(anonymousOptions, "ad.domain"),
                optionWithInternalName(nonAnonymousOptions, "ad.domain"));
        assertSameOptionDefinition(
                optionWithInternalName(anonymousOptions, "ad.ldaps"),
                optionWithInternalName(nonAnonymousOptions, "ad.ldaps"));
    }

    @Test
    public void testAdModulesShareLdapsWarning() {
        Assertions.assertEquals(SSL_WARNING,
                new ActiveDirectoryNonAnonymousLoginModule().getConfigurationNotes());
        Assertions.assertEquals(SSL_WARNING,
                new ActiveDirectoryDomainLoginModule().getConfigurationNotes());

        String anonymousNotes = new ActiveDirectoryLoginModule().getConfigurationNotes();
        Assertions.assertTrue(anonymousNotes.startsWith(SSL_WARNING + "\n\n"),
                "The anonymous AD module's notes must start with the shared SSL warning");
        Assertions.assertTrue(anonymousNotes.contains(
                "Please Note : In order to successfully authenticate users against Active Directory"));
        Assertions.assertTrue(anonymousNotes.contains(
                "List Contents - on the user container for the domain you are authenticating against"));
        Assertions.assertTrue(anonymousNotes.contains("Read All Properties - on User objects"));
        Assertions.assertTrue(anonymousNotes.contains("Read All Properties - on Group objects"));
    }

    @Test
    public void testLdapModuleNotesUnchanged() {
        Assertions.assertTrue(new LDAPSearchAndBindLoginModule().getConfigurationNotes()
                        .startsWith("The search prefix is prepended to the username"),
                "The search-and-bind module's notes should be unchanged");
        Assertions.assertTrue(new LDAPLoginModule().getConfigurationNotes()
                        .startsWith("The username prefix is prepended to the username"),
                "The LDAP bind module's notes should be unchanged");
        Assertions.assertEquals("", new JndiLoginModuleDummy().getConfigurationNotes());
    }

    /**
     * The modules return their options in a TreeSet ordered by display
     * order; capture that order for index-based assertions.
     */

    private static List<AuthenticationSourceConfigurationOption> orderedOptions(
            Set<AuthenticationSourceConfigurationOption> options) {
        return new ArrayList<>(options);
    }

    private static void assertTextInputOption(
            AuthenticationSourceConfigurationOption option,
            String displayName,
            String internalName,
            String defaultValue) {
        Assertions.assertEquals(displayName, option.getDisplayName());
        Assertions.assertEquals(internalName, option.getInternalName());
        Assertions.assertEquals(AuthenticationSourceConfigurationOption.TEXT_INPUT_BOX,
                option.getOptionType());
        Assertions.assertNull(option.getValues());
        Assertions.assertEquals(defaultValue, option.getValue());
    }

    private static void assertSslOption(AuthenticationSourceConfigurationOption option) {
        Assertions.assertEquals("Connect using SSL", option.getDisplayName());
        Assertions.assertEquals("ad.ldaps", option.getInternalName());
        Assertions.assertEquals(AuthenticationSourceConfigurationOption.RADIO_BOX,
                option.getOptionType());
        Assertions.assertEquals("N", option.getValue());

        Map<String, String> values = new HashMap<>();
        for (AuthenticationSourceConfigurationOptionValue value : option.getValues()) {
            values.put(value.getDisplayName(), value.getValue());
        }
        Assertions.assertEquals(2, values.size());
        Assertions.assertEquals("Y", values.get("Yes"));
        Assertions.assertEquals("N", values.get("No"));
    }

    private static AuthenticationSourceConfigurationOption optionWithInternalName(
            Set<AuthenticationSourceConfigurationOption> options, String internalName) {
        for (AuthenticationSourceConfigurationOption option : options) {
            if (internalName.equals(option.getInternalName())) {
                return option;
            }
        }
        Assertions.fail("No option with internal name " + internalName);
        return null;
    }

    private static void assertSameOptionDefinition(
            AuthenticationSourceConfigurationOption expected,
            AuthenticationSourceConfigurationOption actual) {
        Assertions.assertEquals(expected.getDisplayName(), actual.getDisplayName());
        Assertions.assertEquals(expected.getInternalName(), actual.getInternalName());
        Assertions.assertEquals(expected.getOptionType(), actual.getOptionType());
        Assertions.assertEquals(expected.getValue(), actual.getValue());
        if (expected.getValues() == null) {
            Assertions.assertNull(actual.getValues());
        } else {
            Map<String, String> expectedValues = new HashMap<>();
            for (AuthenticationSourceConfigurationOptionValue value : expected.getValues()) {
                expectedValues.put(value.getDisplayName(), value.getValue());
            }
            Map<String, String> actualValues = new HashMap<>();
            for (AuthenticationSourceConfigurationOptionValue value : actual.getValues()) {
                actualValues.put(value.getDisplayName(), value.getValue());
            }
            Assertions.assertEquals(expectedValues, actualValues);
        }
    }
}