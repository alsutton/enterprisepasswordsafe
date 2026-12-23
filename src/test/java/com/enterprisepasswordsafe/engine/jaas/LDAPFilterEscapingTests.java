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

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Test cases for RFC 4515 escaping of values embedded in LDAP search
 * filters ({@link BaseLDAPLoginModule#escapeLdapFilterValue(String)}).
 *
 * <p>Without escaping, a username containing {@code *}, {@code (},
 * {@code )}, {@code \} or NUL can alter the logic of the filter it is
 * concatenated into (LDAP filter injection).</p>
 */
public class LDAPFilterEscapingTests {

    @Test
    public void testWildcardIsEscaped() {
        assertEquals("\\2A", BaseLDAPLoginModule.escapeLdapFilterValue("*"));
    }

    @Test
    public void testParenthesesAreEscaped() {
        assertEquals("\\29\\28", BaseLDAPLoginModule.escapeLdapFilterValue(")("));
    }

    @Test
    public void testBackslashIsEscaped() {
        assertEquals("a\\5Cb", BaseLDAPLoginModule.escapeLdapFilterValue("a\\b"));
    }

    @Test
    public void testNulIsEscaped() {
        assertEquals("user\\00name", BaseLDAPLoginModule.escapeLdapFilterValue("user\0name"));
    }

    @Test
    public void testEmptyValueStaysEmpty() {
        assertEquals("", BaseLDAPLoginModule.escapeLdapFilterValue(""));
    }

    @Test
    public void testSafeValueIsUnchanged() {
        assertEquals("jsmith", BaseLDAPLoginModule.escapeLdapFilterValue("jsmith"));
        assertEquals("user@example.com", BaseLDAPLoginModule.escapeLdapFilterValue("user@example.com"));
        assertEquals("cn=John Smith,ou=Users", BaseLDAPLoginModule.escapeLdapFilterValue("cn=John Smith,ou=Users"));
    }

    @Test
    public void testControlCharactersAreHexEscaped() {
        assertEquals("a\\01b", BaseLDAPLoginModule.escapeLdapFilterValue("a\u0001b"));
        assertEquals("\\7F", BaseLDAPLoginModule.escapeLdapFilterValue("\u007f"));
    }

    @Test
    public void testInjectionPayloadIsFullyEscaped() {
        // The classic filter-breaking username: close the sAMAccountName
        // assertion, open a new one and match everything.
        assertEquals("user\\29\\28sAMAccountName=\\2A",
                BaseLDAPLoginModule.escapeLdapFilterValue("user)(sAMAccountName=*"));
    }

    @Test
    public void testEscapedValuesContainNoUnescapedSpecialCharacters() {
        String[] hostileUsernames = {
                "*",
                ")(",
                "\\",
                "",
                "user\0name",
                "user)(sAMAccountName=*",
                "*)(|&",
                "a\u0001b",
                "\u007f",
        };

        for (String username : hostileUsernames) {
            assertNoUnescapedSpecialCharacters(BaseLDAPLoginModule.escapeLdapFilterValue(username), username);
        }
    }

    @Test
    public void testAdFilterWithEscapedUsernameKeepsItsStructure() {
        // Mirrors the filter construction in the Active Directory login
        // modules: the hostile username can no longer add or close
        // assertions.
        String escaped = BaseLDAPLoginModule.escapeLdapFilterValue("user)(sAMAccountName=*");
        String filter = "(&(objectClass=user)(sAMAccountName=" + escaped + "))";

        assertEquals("(&(objectClass=user)(sAMAccountName=user\\29\\28sAMAccountName=\\2A))", filter);
    }

    @Test
    public void testSearchAndBindFilterWithEscapedUsername() {
        // Mirrors the filter construction in LDAPSearchAndBindLoginModule.
        String escaped = BaseLDAPLoginModule.escapeLdapFilterValue("1234*");

        assertEquals("(cn=1234\\2A)", "(" + "cn" + "=" + escaped + ")");
    }

    private static void assertNoUnescapedSpecialCharacters(final String escaped, final String original) {
        for (int i = 0; i < escaped.length(); i++) {
            char currentChar = escaped.charAt(i);
            if (currentChar == '\\') {
                assertTrue(i + 2 < escaped.length(),
                        "Trailing escape sequence for '" + original + "' in '" + escaped + "'");
                assertTrue(isHexDigit(escaped.charAt(i + 1)) && isHexDigit(escaped.charAt(i + 2)),
                        "Malformed escape sequence for '" + original + "' in '" + escaped + "'");
                i += 2;
            } else {
                assertTrue(currentChar != '*' && currentChar != '(' && currentChar != ')'
                                && currentChar != '\0' && currentChar != 0x7f && currentChar >= 0x20,
                        "Unescaped special character in '" + escaped + "' (from '" + original + "')");
            }
        }
    }

    private static boolean isHexDigit(final char c) {
        return (c >= '0' && c <= '9') || (c >= 'A' && c <= 'F');
    }
}