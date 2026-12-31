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

package com.enterprisepasswordsafe.ui.web.servlets;

import com.enterprisepasswordsafe.ui.web.servlets.EditIMScriptBase.ScriptProperties;
import org.junit.jupiter.api.Test;

import java.util.Arrays;
import java.util.List;
import java.util.Set;
import java.util.TreeSet;
import java.util.stream.Collectors;

import static org.junit.jupiter.api.Assertions.assertEquals;

/**
 * Focused regression tests for {@link ScriptProperties} ordering and set
 * membership, independently of the servlet's DAO and request handling.
 */
public class EditIMScriptBasePropertiesTests {

    @Test
    public void duplicateDisplayNamesRetainDistinctPropertiesInInternalNameOrder() {
        Set<ScriptProperties> properties = new TreeSet<>();
        properties.add(new ScriptProperties("Same", "second", "value-second"));
        properties.add(new ScriptProperties("Same", "first", "value-first"));

        assertEquals(2, properties.size());
        List<ScriptProperties> ordered = properties.stream().collect(Collectors.toList());
        assertEquals(Arrays.asList("first", "second"), ordered.stream()
                .map(ScriptProperties::getInternalName)
                .collect(Collectors.toList()));
        assertEquals("value-first", ordered.get(0).getCurrentValue());
        assertEquals("value-second", ordered.get(1).getCurrentValue());
    }

    @Test
    public void distinctPropertiesRetainDisplayNameOrdering() {
        Set<ScriptProperties> properties = new TreeSet<>();
        properties.add(new ScriptProperties("Zebra", "zebra", "value-zebra"));
        properties.add(new ScriptProperties("Apple", "apple", "value-apple"));
        properties.add(new ScriptProperties("Mango", "mango", "value-mango"));

        assertEquals(3, properties.size());
        assertEquals(Arrays.asList("Apple", "Mango", "Zebra"), properties.stream()
                .map(ScriptProperties::getDisplayName)
                .collect(Collectors.toList()));
    }
}
