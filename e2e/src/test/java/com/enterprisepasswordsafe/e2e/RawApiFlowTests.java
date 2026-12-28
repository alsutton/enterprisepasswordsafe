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

package com.enterprisepasswordsafe.e2e;

import com.gargoylesoftware.htmlunit.Page;
import org.junit.jupiter.api.Test;

import java.util.HashMap;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** End-to-end coverage for the parameter-authenticated raw password API. */
public final class RawApiFlowTests extends E2ETestBase {

    private static final String[] ENDPOINTS = {
            "/api/CreatePassword", "/api/FindIds", "/api/GetPassword", "/api/UpdatePassword"
    };

    @Test
    public void createFindGetAndUpdateFormAPersistentRoundTrip() throws Exception {
        final String location = unique("raw-location");
        final String username = unique("raw-user");
        final String secret = unique("raw-secret");
        final String updatedSecret = unique("raw-updated-secret");

        final Page created = post("/api/CreatePassword", credentials()
                .with("passwordData", "location,username,password\n"
                        + location + "," + username + "," + secret));
        assertEquals(200, created.getWebResponse().getStatusCode());
        assertTrue(created.getWebResponse().getContentType().startsWith("text/plain"));

        final Page found = post("/api/FindIds", credentials()
                .with("searchUsername", username)
                .with("searchSystem", location));
        assertEquals(200, found.getWebResponse().getStatusCode());
        assertTrue(found.getWebResponse().getContentType().startsWith("text/plain"));
        final String id = found.getWebResponse().getContentAsString().trim();
        assertFalse(id.isEmpty(), "FindIds should return the created password id");
        assertFalse(id.contains(","), "The unique fixture should have exactly one matching id");

        assertEquals(secret, storedPassword(id));

        final Page updated = post("/api/UpdatePassword", credentials()
                .with("id", id)
                .with("newPassword", updatedSecret));
        assertEquals(200, updated.getWebResponse().getStatusCode());
        assertTrue(updated.getWebResponse().getContentType().startsWith("text/plain"));
        assertEquals(updatedSecret, updated.getWebResponse().getContentAsString().trim());
        assertEquals(updatedSecret, storedPassword(id),
                "A later GetPassword request must observe the persisted update");
    }

    @Test
    public void everyEndpointRejectsBadCredentials() throws Exception {
        for (final String endpoint : ENDPOINTS) {
            // An unknown account avoids changing the seeded administrator's
            // failed-login state, which is shared by tests in this class.
            final Page response = post(endpoint, credentials("no-such-user", "incorrect")
                    .with("id", "not-a-password")
                    .with("passwordData", "location,username,password\nlocation,user,secret")
                    .with("newPassword", "replacement"));
            assertEquals(400, response.getWebResponse().getStatusCode(), endpoint);
        }
    }

    @Test
    public void createWithoutPasswordDataReturnsBadRequest() throws Exception {
        final Page response = post("/api/CreatePassword", credentials());
        assertEquals(400, response.getWebResponse().getStatusCode());
    }

    @Test
    public void everyEndpointRejectsGetRequests() throws Exception {
        for (final String endpoint : ENDPOINTS) {
            final Page response = browser.getPage(endpoint);
            assertEquals(400, response.getWebResponse().getStatusCode(), endpoint);
        }
    }

    private String storedPassword(final String id) throws Exception {
        final Page response = post("/api/GetPassword", credentials().with("id", id));
        assertEquals(200, response.getWebResponse().getStatusCode());
        assertTrue(response.getWebResponse().getContentType().startsWith("text/plain"));
        return response.getWebResponse().getContentAsString().trim();
    }

    private static RequestParameters credentials() {
        return credentials("admin", "admin");
    }

    private static RequestParameters credentials(final String username, final String password) {
        return new RequestParameters(username, password);
    }

    /** Small immutable builder which keeps each request's parameters explicit. */
    private static final class RequestParameters {
        private final Map<String, String> values = new HashMap<>();

        private RequestParameters(final String username, final String password) {
            values.put("username", username);
            values.put("password", password);
        }

        private RequestParameters with(final String name, final String value) {
            values.put(name, value);
            return this;
        }

        private Map<String, String> asMap() {
            return values;
        }
    }

    private Page post(final String endpoint, final RequestParameters parameters) throws Exception {
        return browser.post(endpoint, parameters.asMap());
    }
}
