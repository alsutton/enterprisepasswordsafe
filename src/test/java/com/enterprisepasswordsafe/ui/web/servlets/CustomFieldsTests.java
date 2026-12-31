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

import com.enterprisepasswordsafe.ui.web.password.CustomFieldPopulator;

import org.junit.jupiter.api.Test;
import org.mockito.MockedConstruction;

import javax.servlet.ServletException;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import java.sql.SQLException;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.mockConstruction;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;

/** Tests for {@link CustomFields}. */
public class CustomFieldsTests {

    @Test
    public void doGetWrapsPopulationFailuresWithTheCorrectMessage() throws Exception {
        HttpServletRequest request = mock(HttpServletRequest.class);
        HttpServletResponse response = mock(HttpServletResponse.class);
        SQLException failure = new SQLException("Custom field configuration unavailable");

        try (MockedConstruction<CustomFieldPopulator> ignored = mockConstruction(
                CustomFieldPopulator.class,
                (populator, context) -> doThrow(failure).when(populator)
                        .populateRequestWithDefaultCustomFields(request))) {
            ServletException thrown = assertThrows(ServletException.class,
                    () -> new CustomFields().doGet(request, response));

            assertEquals("The custom fields cannot be altered at this time.",
                    thrown.getMessage());
            assertSame(failure, thrown.getCause());
        }

        verify(request, never()).getRequestDispatcher(anyString());
    }
}
