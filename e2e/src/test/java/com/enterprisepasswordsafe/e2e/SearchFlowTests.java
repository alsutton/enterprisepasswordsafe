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
import com.gargoylesoftware.htmlunit.html.HtmlForm;
import com.gargoylesoftware.htmlunit.html.HtmlPage;
import org.junit.jupiter.api.Test;

import java.util.Locale;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** Browser tests for advanced password and exact-location searches. */
public final class SearchFlowTests extends E2ETestBase {

    private static final String CREATE_SUCCESS = "The password was successfully created.";
    private static final Pattern RESULT_COUNT = Pattern.compile("Number of matches\\s*:\\s*(\\d+)");

    @Test
    public void advancedSearchFindsUsernameSystemNotesAndCombinedCriteria() throws Exception {
        browser.loginAsAdmin();
        final String username = unique("SearchUser");
        final String location = unique("SearchSystem");
        final String notes = unique("SearchNotes");
        final CreatedPassword created = createPassword(username, location, notes);

        assertSingleResult(advancedSearch(username.toLowerCase(Locale.ROOT), "", ""), created);
        assertSingleResult(advancedSearch("", location.toLowerCase(Locale.ROOT), ""), created);
        assertSingleResult(advancedSearch("", "", notes.toLowerCase(Locale.ROOT)), created);
        assertSingleResult(advancedSearch(username.toLowerCase(Locale.ROOT),
                location.toLowerCase(Locale.ROOT), notes.toLowerCase(Locale.ROOT)), created);
    }

    @Test
    public void advancedSearchIsCaseInsensitive() throws Exception {
        browser.loginAsAdmin();
        final String username = unique("CaseUser");
        final String location = unique("CaseSystem");
        final String notes = unique("CaseNotes");
        final CreatedPassword created = createPassword(username, location, notes);

        final HtmlPage results = advancedSearch(username.toUpperCase(Locale.ROOT),
                location.toUpperCase(Locale.ROOT), notes.toUpperCase(Locale.ROOT));

        assertSingleResult(results, created);
    }

    @Test
    public void advancedSearchWithNoMatchReportsZero() throws Exception {
        browser.loginAsAdmin();
        final CreatedPassword created = createPassword(unique("NoMatchUser"),
                unique("NoMatchSystem"), unique("NoMatchNotes"));

        final HtmlPage results = advancedSearch(unique("missing-user"), "", "");

        assertResultCount(results, 0);
        assertFalse(results.getDocumentElement().getTextContent().contains(passwordLabel(created)),
                "A no-match search must not contain the created password");
    }

    @Test
    public void locationSearchMatchesExactlyWithoutPartialMatches() throws Exception {
        browser.loginAsAdmin();
        final String location = unique("ExactSystem");
        final String partialLocation = location + "-child";
        final CreatedPassword exact = createPassword(unique("ExactUser"), location, unique("ExactNotes"));
        final CreatedPassword partial = createPassword(unique("PartialUser"), partialLocation,
                unique("PartialNotes"));

        browser.getHtml("/system/Explorer?nodeId=0");
        final HtmlPage results = browser.getHtml("/system/SearchLocation?location="
                + location.toUpperCase(Locale.ROOT));

        assertResultCount(results, 1);
        assertPasswordLink(results, exact);
        assertFalse(results.getDocumentElement().getTextContent().contains(passwordLabel(partial)),
                "An exact location search must not include a longer location");
        assertViewDetails(clickPasswordLink(results, exact), exact);
    }

    @Test
    public void searchAllCheckboxShouldSearchFromTopLevel() throws Exception {
        browser.loginAsAdmin();
        final CreatedPassword rootPassword = createPassword(unique("TopLevelUser"),
                unique("TopLevelSystem"), unique("TopLevelNotes"));
        final String folder = unique("SearchFolder");

        final HtmlPage editHierarchy = browser.getHtml("/subadmin/EditHierarchy?nodeId=0");
        final HtmlForm addFolder = editHierarchy.getFormByName("addfolder");
        addFolder.getInputByName("name").setValueAttribute(folder);
        final HtmlPage folderCreated = browser.submit(addFolder);
        assertTrue(folderCreated.getDocumentElement().getTextContent().contains("The node has been created."),
                "The search-all fixture folder must be created through the UI");

        final HtmlPage rootExplorer = browser.getHtml("/system/Explorer?nodeId=0");
        final HtmlAnchor folderLink = rootExplorer.getAnchorByText(folder);
        assertNotNull(folderLink, "The new folder should be visible in the Explorer");
        folderLink.click();

        // The advanced JSP names its checkbox searchAll, while SearchServlet
        // reads searchall. Checking the real form control must still search
        // from the top level as its label promises.
        final HtmlPage search = browser.getHtml("/system/Search");
        final HtmlForm form = search.getFormByName("search_form");
        EpsBrowser.setCheckbox(form, "searchAll", true);
        form.getInputByName("username").setValueAttribute(rootPassword.username);
        final HtmlPage results = browser.submit(form);

        assertSingleResult(results, rootPassword);
    }

    private HtmlPage advancedSearch(final String username, final String system, final String notes)
            throws Exception {
        // Make the intended scope explicit; this helper is for top-level
        // advanced searches, not the search-all regression above.
        browser.getHtml("/system/Explorer?nodeId=0");
        final HtmlPage search = browser.getHtml("/system/Search");
        assertEquals(200, search.getWebResponse().getStatusCode());
        assertEquals("/system/Search", search.getUrl().getPath());
        final HtmlForm form = search.getFormByName("search_form");
        form.getInputByName("username").setValueAttribute(username);
        form.getInputByName("system").setValueAttribute(system);
        form.getInputByName("notes").setValueAttribute(notes);
        final HtmlPage results = browser.submit(form);
        assertEquals(200, results.getWebResponse().getStatusCode());
        return results;
    }

    private CreatedPassword createPassword(final String username, final String location,
                                           final String notes) throws Exception {
        final HtmlPage explorer = browser.getHtml("/system/Explorer?nodeId=0");
        final HtmlPage create = explorer.getAnchorByHref("/system/CreatePassword").click();
        assertEquals(200, create.getWebResponse().getStatusCode());
        assertEquals("/system/CreatePassword", create.getUrl().getPath());

        final HtmlForm form = create.getFormByName("editform");
        form.getInputByName("username").setValueAttribute(username);
        form.getInputByName("location_text").setValueAttribute(location);
        form.getTextAreaByName("notes").setText(notes);
        final String secret = unique("search-secret");
        form.getInputByName("password_1").setValueAttribute(secret);
        form.getInputByName("password_2").setValueAttribute(secret);

        final HtmlPage access = browser.submit(form);
        assertEquals(200, access.getWebResponse().getStatusCode());
        assertEquals("/subadmin/AlterAccess", access.getUrl().getPath());
        assertTrue(access.getDocumentElement().getTextContent().contains(CREATE_SUCCESS),
                "Password creation should succeed");
        final String id = access.getFormByName("editaccess").getInputByName("id").getValueAttribute();
        assertFalse(id.isEmpty(), "Creation must return the new password id");
        return new CreatedPassword(id, username, location, notes);
    }

    private static void assertSingleResult(final HtmlPage results, final CreatedPassword expected)
            throws Exception {
        assertResultCount(results, 1);
        final HtmlPage view = clickPasswordLink(results, expected);
        assertViewDetails(view, expected);
    }

    private static HtmlPage clickPasswordLink(final HtmlPage results, final CreatedPassword expected)
            throws Exception {
        final HtmlAnchor link = results.getAnchorByText(passwordLabel(expected));
        assertNotNull(link, "Expected a result link for " + passwordLabel(expected));
        assertTrue(link.getHrefAttribute().contains("id=" + expected.id),
                "The result link must identify the created password");
        final HtmlPage view = link.click();
        assertEquals(200, view.getWebResponse().getStatusCode());
        assertEquals("/system/ViewPassword", view.getUrl().getPath());
        return view;
    }

    private static void assertPasswordLink(final HtmlPage results, final CreatedPassword expected) {
        final HtmlAnchor link = results.getAnchorByText(passwordLabel(expected));
        assertNotNull(link, "Expected a result link for " + passwordLabel(expected));
        assertTrue(link.getHrefAttribute().contains("id=" + expected.id),
                "The result link must identify the created password");
    }

    private static void assertViewDetails(final HtmlPage view, final CreatedPassword expected) {
        assertEquals(expected.username, view.getElementById("username").getTextContent().trim());
        assertEquals(expected.location, view.getElementById("system").getTextContent().trim());
        assertTrue(view.getDocumentElement().getTextContent().contains(expected.notes),
                "The result link must open the created password details");
    }

    private static void assertResultCount(final HtmlPage results, final int expected) {
        final Matcher matcher = RESULT_COUNT.matcher(results.getDocumentElement().getTextContent());
        assertTrue(matcher.find(), "Expected a result count of " + expected + " on "
                + results.getUrl() + "\n" + results.getDocumentElement().getTextContent());
        assertEquals(expected, Integer.parseInt(matcher.group(1)));
    }

    private static String passwordLabel(final CreatedPassword password) {
        return password.username + "@" + password.location;
    }

    private static final class CreatedPassword {
        private final String id;
        private final String username;
        private final String location;
        private final String notes;

        private CreatedPassword(final String id, final String username, final String location,
                                final String notes) {
            this.id = id;
            this.username = username;
            this.location = location;
            this.notes = notes;
        }
    }
}
