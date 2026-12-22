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

import java.util.Map;

/**
 * Tests for the shared domain-component builder on
 * {@link BaseActiveDirectoryLoginModule}, which replaces the three
 * hand-rolled "dc=x,dc=y" implementations in the Active Directory login
 * modules.
 */
public class BaseActiveDirectoryLoginModuleTests {

    @Test
    public void testMultiLabelDomain() {
        Assertions.assertEquals("dc=mydomain,dc=mycompany,dc=com",
                BaseActiveDirectoryLoginModule.buildDomainComponentList("mydomain.mycompany.com"));
    }

    @Test
    public void testSingleLabelDomain() {
        Assertions.assertEquals("dc=pdc01",
                BaseActiveDirectoryLoginModule.buildDomainComponentList("pdc01"));
    }

    @Test
    public void testEmptyTokensAreSkipped() {
        Assertions.assertEquals("dc=my,dc=company",
                BaseActiveDirectoryLoginModule.buildDomainComponentList("my..company."));
    }

    @Test
    public void testEmptyDomainProducesEmptyString() {
        Assertions.assertEquals("",
                BaseActiveDirectoryLoginModule.buildDomainComponentList(""));
    }

    @Test
    public void testNullDomainProducesEmptyString() {
        Assertions.assertEquals("",
                BaseActiveDirectoryLoginModule.buildDomainComponentList(null));
    }

    @Test
    public void testBuildDomainBaseReadsConfiguredOption() {
        ActiveDirectoryLoginModule module = new ActiveDirectoryLoginModule();
        module.options = Map.of(BaseActiveDirectoryLoginModule.DOMAIN_PARAMETERNAME,
                "mydomain.mycompany.com");

        Assertions.assertEquals("dc=mydomain,dc=mycompany,dc=com",
                module.buildDomainBase(BaseActiveDirectoryLoginModule.DOMAIN_PARAMETERNAME));
    }

    @Test
    public void testBuildDomainBaseWithMissingOption() {
        ActiveDirectoryLoginModule module = new ActiveDirectoryLoginModule();
        module.options = Map.of("unrelated.option", "value");

        Assertions.assertEquals("",
                module.buildDomainBase(BaseActiveDirectoryLoginModule.DOMAIN_PARAMETERNAME));
    }
}