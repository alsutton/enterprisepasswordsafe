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

import com.gargoylesoftware.htmlunit.html.HtmlAnchor;
import com.gargoylesoftware.htmlunit.html.HtmlPage;
import com.gargoylesoftware.htmlunit.util.Cookie;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** Browser tests for the application's login and session lifecycle. */
public final class LoginFlowTests extends E2ETestBase {

    private static final String LOGIN_ERROR = "There was a problem authorising your details";
    private static final String SESSION_ERROR = "Your session timed out. Please login again.";

    @Test
    public void validAdminCredentialsOpenThePasswordHierarchy() throws Exception {
        final HtmlPage page = browser.loginAsAdmin();

        assertEquals(200, page.getWebResponse().getStatusCode());
        assertEquals("/system/Explorer", page.getUrl().getPath());
        assertTrue(page.getTitleText().contains("Password Hierarchy"));
        assertNotNull(page.getFormByName("search_form"));
        assertNotNull(page.getAnchorByHref("/Logout"));
    }

    @Test
    public void incorrectPasswordReturnsToLoginWithAnError() throws Exception {
        final HtmlPage page = browser.login("admin", "not-the-admin-password");

        assertLoginPage(page);
        assertError(page, LOGIN_ERROR);
    }

    @Test
    public void logoutInvalidatesTheAuthenticatedSession() throws Exception {
        final HtmlPage explorer = browser.loginAsAdmin();
        final HtmlAnchor logout = explorer.getAnchorByHref("/Logout");
        final HtmlPage loggedOut = logout.click();

        assertLoginPage(loggedOut);

        final HtmlPage protectedPage = browser.getHtml("/system/Explorer");
        assertLoginPage(protectedPage);
        assertError(protectedPage, SESSION_ERROR);
    }

    /**
     * The session a browser has before it authenticates must not be the
     * session it goes on to use: an identifier an attacker planted or
     * captured earlier cannot be replayed against an authenticated vault
     * (CWE-384). The cookie must also stay out of reach of page script
     * (HttpOnly, CWE-1004) and out of URLs (CWE-599), where it would end up
     * in browser history, Referer headers and access logs.
     */
    @Test
    public void loginReplacesTheSessionIdentifierWithoutEverPuttingItInAUrl() throws Exception {
        final HtmlPage loginPage = browser.getHtml("/Login");
        final Cookie beforeLogin = sessionCookie();
        assertNotNull(beforeLogin, "The login page is expected to establish a session");
        assertTrue(beforeLogin.isHttpOnly(), "The session cookie must be flagged HttpOnly");

        final HtmlPage explorer = browser.loginAsAdmin();

        assertEquals("/system/Explorer", explorer.getUrl().getPath());
        final Cookie afterLogin = sessionCookie();
        assertNotNull(afterLogin);
        assertNotEquals(beforeLogin.getValue(), afterLogin.getValue(),
                "Logging in must replace the session identifier");

        // COOKIE-only tracking: nothing rendered may carry the identifier.
        assertFalse(loginPage.getWebResponse().getContentAsString().toLowerCase().contains("jsessionid"),
                "The login page must not rewrite URLs with the session identifier");
        assertFalse(explorer.getWebResponse().getContentAsString().toLowerCase().contains("jsessionid"),
                "The hierarchy page must not rewrite URLs with the session identifier");
    }

    @Test
    public void protectedRouteRedirectsAnUnauthenticatedBrowserToLogin() throws Exception {
        final HtmlPage loginPage = browser.getHtml("/system/Explorer");

        assertLoginPage(loginPage);
        assertError(loginPage, SESSION_ERROR);

        // The filter remembers the requested URI and Welcome returns to it after login.
        final HtmlPage explorer = browser.loginAsAdmin();
        assertEquals("/system/Explorer", explorer.getUrl().getPath());
        assertTrue(explorer.getTitleText().contains("Password Hierarchy"));
    }

    private static void assertLoginPage(final HtmlPage page) {
        assertEquals(200, page.getWebResponse().getStatusCode());
        assertEquals("/Login", page.getUrl().getPath());
        assertNotNull(page.getFormByName("logindetails"));
    }

    private static void assertError(final HtmlPage page, final String expectedMessage) {
        assertNotNull(page.getElementById("errormessage"));
        assertEquals(expectedMessage, page.getElementById("errormessage").getTextContent().trim());
    }

    /** The session cookie the browser is currently sending, or null if it has none. */
    private Cookie sessionCookie() {
        for (final Cookie cookie : browser.getClient().getCookieManager().getCookies()) {
            if ("JSESSIONID".equals(cookie.getName())) {
                return cookie;
            }
        }
        return null;
    }
}
