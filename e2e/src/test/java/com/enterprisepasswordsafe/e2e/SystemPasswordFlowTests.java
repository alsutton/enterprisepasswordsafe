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
import com.gargoylesoftware.htmlunit.html.HtmlAnchor;
import com.gargoylesoftware.htmlunit.html.HtmlElement;
import com.gargoylesoftware.htmlunit.html.HtmlForm;
import com.gargoylesoftware.htmlunit.html.HtmlInput;
import com.gargoylesoftware.htmlunit.html.HtmlPage;
import com.gargoylesoftware.htmlunit.html.HtmlRadioButtonInput;
import com.gargoylesoftware.htmlunit.html.HtmlTextArea;
import org.junit.jupiter.api.Test;

import java.util.HashMap;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** Browser tests for the system password create, view, edit, and access flows. */
public final class SystemPasswordFlowTests extends E2ETestBase {

    private static final String CREATE_SUCCESS = "The password was successfully created.";
    private static final String CHANGE_SUCCESS = "The password was successfully changed.";
    private static final String ACCESS_SUCCESS = "The password access rights were updated.";

    @Test
    public void createPersistsUniqueDetailsAndCanBeViewed() throws Exception {
        final String username = unique("created-user");
        final String location = unique("created-location");
        final String notes = unique("created-notes");
        final String secret = unique("created-secret");

        final HtmlPage explorer = browser.loginAsAdmin();
        final CreatedPassword created = createPassword(explorer, username, location, notes, secret);

        final HtmlPage view = openPassword(username);
        assertViewDetails(view, username, location, notes);
        assertEquals(secret, storedPassword(created.id));
    }

    @Test
    public void showAndHidePasswordUseTheCurrentToggleForm() throws Exception {
        final String username = unique("toggle-user");
        final String location = unique("toggle-location");
        final String notes = unique("toggle-notes");
        final String secret = unique("toggle-secret");

        final HtmlPage explorer = browser.loginAsAdmin();
        final CreatedPassword created = createPassword(explorer, username, location, notes, secret);
        final HtmlPage view = openPassword(username);
        assertViewDetails(view, username, location, notes);

        // The default configuration shows a password. The form, rather than a
        // hand-built request, supplies its id, otid, and display values.
        assertToggleState(view, created.id, true);
        final HtmlPage hidden = browser.submit(view.getFormByName("passwordshowhideform"));
        assertToggleState(hidden, created.id, false);

        final HtmlPage shownAgain = browser.submit(hidden.getFormByName("passwordshowhideform"));
        assertToggleState(shownAgain, created.id, true);
        assertEquals(secret, storedPassword(created.id));
    }

    @Test
    public void editPersistsDetailsAndChangesSecret() throws Exception {
        final String username = unique("edit-nonblank-user");
        final String location = unique("edit-nonblank-location");
        final String notes = unique("edit-nonblank-notes");
        final String secret = unique("edit-nonblank-secret");
        final String updatedSecret = unique("edited-nonblank-secret");

        final HtmlPage explorer = browser.loginAsAdmin();
        final CreatedPassword created = createPassword(explorer, username, location, notes, secret);
        final HtmlPage view = openPassword(username);
        final HtmlPage edit = view.getAnchorByText("Edit details").click();
        final HtmlForm form = edit.getFormByName("editform");
        assertHiddenValue(form, "id", created.id);
        assertFalse(hiddenValue(form, "token").isEmpty(), "The edit form must retain its CSRF token");

        final String updatedUsername = unique("edited-nonblank-user");
        final String updatedLocation = unique("edited-nonblank-location");
        final String updatedNotes = unique("edited-nonblank-notes");
        form.getInputByName("username").setValueAttribute(updatedUsername);
        form.getInputByName("location_text").setValueAttribute(updatedLocation);
        form.getTextAreaByName("notes").setText(updatedNotes);
        form.getInputByName("password_1").setValueAttribute(updatedSecret);
        form.getInputByName("password_2").setValueAttribute(updatedSecret);

        final HtmlPage updated = browser.submit(form);
        assertEquals(200, updated.getWebResponse().getStatusCode());
        assertEquals("/system/ViewPassword", updated.getUrl().getPath());
        assertStatus(updated, CHANGE_SUCCESS);
        assertViewDetails(updated, updatedUsername, updatedLocation, updatedNotes);
        assertEquals(updatedSecret, storedPassword(created.id));

        final HtmlPage reloaded = openPassword(updatedUsername);
        assertViewDetails(reloaded, updatedUsername, updatedLocation, updatedNotes);
    }

    @Test
    public void editWithBlankPasswordPreservesSecretAndPersistsDetails() throws Exception {
        final String username = unique("edit-user");
        final String location = unique("edit-location");
        final String notes = unique("edit-notes");
        final String secret = unique("edit-secret");

        final HtmlPage explorer = browser.loginAsAdmin();
        final CreatedPassword created = createPassword(explorer, username, location, notes, secret);
        final HtmlPage view = openPassword(username);
        final HtmlPage edit = view.getAnchorByText("Edit details").click();

        assertEquals(200, edit.getWebResponse().getStatusCode());
        assertEquals("/system/EditPassword", edit.getUrl().getPath());
        final HtmlForm form = edit.getFormByName("editform");
        assertHiddenValue(form, "id", created.id);
        assertFalse(hiddenValue(form, "token").isEmpty(), "The edit form must retain its CSRF token");
        assertEquals(username, form.getInputByName("username").getValueAttribute());
        assertEquals(location, form.getInputByName("location_text").getValueAttribute());
        assertEquals(notes, form.getTextAreaByName("notes").getText());

        final String updatedUsername = unique("edited-user");
        final String updatedLocation = unique("edited-location");
        final String updatedNotes = unique("edited-notes");
        form.getInputByName("username").setValueAttribute(updatedUsername);
        form.getInputByName("location_text").setValueAttribute(updatedLocation);
        form.getTextAreaByName("notes").setText(updatedNotes);
        // Blank password fields mean "leave the stored secret unchanged".
        form.getInputByName("password_1").setValueAttribute("");
        form.getInputByName("password_2").setValueAttribute("");

        final HtmlPage updated = browser.submit(form);
        assertEquals(200, updated.getWebResponse().getStatusCode());
        assertEquals("/system/ViewPassword", updated.getUrl().getPath(), updated.getWebResponse().getContentAsString());
        assertStatus(updated, CHANGE_SUCCESS);
        assertViewDetails(updated, updatedUsername, updatedLocation, updatedNotes);
        assertEquals(secret, storedPassword(created.id));

        // Re-open through the hierarchy to check that the details, not just
        // the redirect response, were persisted.
        final HtmlPage reloaded = openPassword(updatedUsername);
        assertViewDetails(reloaded, updatedUsername, updatedLocation, updatedNotes);
    }

    @Test
    public void accessRuleUpdateIsPersistedAcrossReload() throws Exception {
        final String username = unique("access-user");
        final String location = unique("access-location");
        final String notes = unique("access-notes");
        final String secret = unique("access-secret");

        final HtmlPage explorer = browser.loginAsAdmin();
        final CreatedPassword created = createPassword(explorer, username, location, notes, secret);
        final HtmlPage access = browser.getHtml("/subadmin/AlterAccess?id=" + created.id);
        assertEquals(200, access.getWebResponse().getStatusCode());
        assertEquals("/subadmin/AlterAccess", access.getUrl().getPath());

        final HtmlForm form = access.getFormByName("editaccess");
        assertHiddenValue(form, "id", created.id);
        final String originalRule = selectedAccessRule(form, "g_2");
        assertNotNull(originalRule, "The All Users access rule should have a selected radio button");
        final String newRule = "R".equals(originalRule) ? "N" : "R";
        selectAccessRule(form, "g_2", newRule);

        final HtmlPage updated = browser.submit(form);
        assertEquals(200, updated.getWebResponse().getStatusCode());
        assertStatus(updated, ACCESS_SUCCESS);
        assertHiddenValue(updated.getFormByName("editaccess"), "id", created.id);
        assertEquals(newRule, selectedAccessRule(updated.getFormByName("editaccess"), "g_2"));

        final HtmlPage reloaded = browser.getHtml("/subadmin/AlterAccess?id=" + created.id);
        assertEquals(200, reloaded.getWebResponse().getStatusCode());
        assertEquals(newRule, selectedAccessRule(reloaded.getFormByName("editaccess"), "g_2"));
    }

    private CreatedPassword createPassword(final HtmlPage explorer, final String username,
                                           final String location, final String notes,
                                           final String secret) throws Exception {
        final HtmlPage create = explorer.getAnchorByHref("/system/CreatePassword").click();
        assertEquals(200, create.getWebResponse().getStatusCode());
        assertEquals("/system/CreatePassword", create.getUrl().getPath());

        final HtmlForm form = create.getFormByName("editform");
        form.getInputByName("username").setValueAttribute(username);
        form.getInputByName("location_text").setValueAttribute(location);
        form.getTextAreaByName("notes").setText(notes);
        form.getInputByName("password_1").setValueAttribute(secret);
        form.getInputByName("password_2").setValueAttribute(secret);

        final HtmlPage access = browser.submit(form);
        assertEquals(200, access.getWebResponse().getStatusCode());
        assertEquals("/subadmin/AlterAccess", access.getUrl().getPath());
        assertStatus(access, CREATE_SUCCESS);
        final HtmlForm accessForm = access.getFormByName("editaccess");
        final String id = hiddenValue(accessForm, "id");
        assertFalse(id.isEmpty(), "Creation must return the new password id");
        return new CreatedPassword(id, username, location, notes, secret);
    }

    private HtmlPage openPassword(final String username) throws Exception {
        final HtmlPage explorer = browser.getHtml("/system/Explorer");
        assertEquals(200, explorer.getWebResponse().getStatusCode());
        final HtmlAnchor link = explorer.getAnchorByText(username);
        assertNotNull(link, "The created password should be listed in the hierarchy");
        final HtmlPage view = link.click();
        assertEquals(200, view.getWebResponse().getStatusCode());
        assertEquals("/system/ViewPassword", view.getUrl().getPath());
        return view;
    }

    private String storedPassword(final String id) throws Exception {
        final Map<String, String> parameters = new HashMap<>();
        parameters.put("username", "admin");
        parameters.put("password", "admin");
        parameters.put("id", id);
        final Page response = browser.post("/api/GetPassword", parameters);
        assertEquals(200, response.getWebResponse().getStatusCode());
        return response.getWebResponse().getContentAsString().trim();
    }

    private static void assertViewDetails(final HtmlPage page, final String username,
                                          final String location, final String notes) {
        assertEquals(200, page.getWebResponse().getStatusCode());
        assertTrue(page.getTitleText().contains("View Password"));
        assertEquals(username, page.getElementById("username").getTextContent().trim());
        assertEquals(location, page.getElementById("system").getTextContent().trim());
        assertTrue(page.getDocumentElement().getTextContent().contains(notes), "The view page should contain the saved notes");
        assertNoError(page);
    }

    private static void assertToggleState(final HtmlPage page, final String id,
                                          final boolean shown) {
        assertEquals(200, page.getWebResponse().getStatusCode());
        assertEquals("/system/ViewPassword", page.getUrl().getPath());
        final HtmlForm form = page.getFormByName("passwordshowhideform");
        assertHiddenValue(form, "id", id);
        assertFalse(hiddenValue(form, "otid").isEmpty(), "The toggle form must retain its otid");
        assertHiddenValue(form, "display", Boolean.toString(!shown));

        final boolean displayPresent =
                !page.getDocumentElement().getElementsByAttribute("img", "id", "passworddisplay").isEmpty()
                        || !page.getDocumentElement().getElementsByAttribute("input", "id", "passworddisplay").isEmpty();
        assertEquals(shown, displayPresent, "Password display element does not match the toggle state");

        final String expectedButton = shown ? "Hide Password" : "Show Password";
        boolean buttonFound = false;
        for (final HtmlElement button : form.getElementsByTagName("button")) {
            if (expectedButton.equals(button.getTextContent().trim())) {
                buttonFound = true;
                break;
            }
        }
        assertTrue(buttonFound, "Expected toggle button: " + expectedButton);
        assertNoError(page);
    }

    private static void assertStatus(final HtmlPage page, final String expected) {
        assertEquals(1, page.getDocumentElement().getElementsByAttribute("span", "id", "statusmessage").size(),
                "Expected one status message on " + page.getUrl());
        final HtmlElement status = page.getDocumentElement().getElementsByAttribute("span", "id", "statusmessage").get(0);
        assertEquals(expected, status.getTextContent().trim());
        assertNoError(page);
    }

    private static void assertNoError(final HtmlPage page) {
        assertTrue(page.getDocumentElement().getElementsByAttribute("span", "id", "errormessage").isEmpty(),
                "Unexpected error message on " + page.getUrl());
    }

    private static String hiddenValue(final HtmlForm form, final String name) {
        final HtmlInput input = form.getInputByName(name);
        assertNotNull(input, "Missing hidden form field: " + name);
        assertEquals("hidden", input.getTypeAttribute(), "Form field is not hidden: " + name);
        return input.getValueAttribute();
    }

    private static void assertHiddenValue(final HtmlForm form, final String name,
                                          final String expected) {
        assertEquals(expected, hiddenValue(form, name));
    }

    private static String selectedAccessRule(final HtmlForm form, final String group) {
        String selected = null;
        for (final HtmlElement element : form.getElementsByTagName("input")) {
            if (!(element instanceof HtmlRadioButtonInput)) {
                continue;
            }
            final HtmlRadioButtonInput radio = (HtmlRadioButtonInput) element;
            if (radio.getNameAttribute().startsWith(group + "_a") && radio.isChecked()) {
                selected = radio.getValueAttribute();
            }
        }
        return selected;
    }

    private static void selectAccessRule(final HtmlForm form, final String group,
                                         final String value) {
        for (final HtmlElement element : form.getElementsByTagName("input")) {
            if (!(element instanceof HtmlRadioButtonInput)) {
                continue;
            }
            final HtmlRadioButtonInput radio = (HtmlRadioButtonInput) element;
            if (radio.getNameAttribute().startsWith(group + "_a")
                    && value.equals(radio.getValueAttribute())) {
                radio.setChecked(true);
                return;
            }
        }
        throw new AssertionError("No access radio button for " + group + " with value " + value);
    }

    private static final class CreatedPassword {
        private final String id;
        private final String username;
        private final String location;
        private final String notes;
        private final String secret;

        private CreatedPassword(final String id, final String username, final String location,
                                final String notes, final String secret) {
            this.id = id;
            this.username = username;
            this.location = location;
            this.notes = notes;
            this.secret = secret;
        }
    }
}
