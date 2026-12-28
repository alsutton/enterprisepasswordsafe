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
import org.junit.jupiter.api.Test;

import java.util.HashMap;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** Browser tests for personal password ownership and lifecycle. */
public final class PersonalPasswordFlowTests extends E2ETestBase {

    private static final String CREATED_USER = "The profile has been created.";
    private static final String CREATED_PASSWORD = "The password was successfully created.";
    private static final String CHANGED_PASSWORD = "The password was successfully changed.";
    private static final String DELETED_PASSWORD = "The password has been deleted.";

    @Test
    public void personalPasswordLifecycleAndControls() throws Exception {
        browser.loginAsAdmin();
        final UserFixture owner = createUser();
        browser.getHtml("/Logout");
        browser.login(owner.username, owner.password);

        final HtmlPage emptyFolder = openPersonalFolder();
        assertTrue(emptyFolder.getDocumentElement().getTextContent()
                .contains("You have not created any personal passwords"));

        final String username = unique("personal-user");
        final String location = unique("personal-location");
        final String notes = unique("personal-notes");
        final String secret = unique("personal-secret");
        final CreatedPersonalPassword created = createPersonalPassword(
                emptyFolder, username, location, notes, secret);

        final HtmlPage view = clickAnchor(created.editLink);
        assertViewDetails(view, username, location, notes);
        assertNoSystemOrHistoryControls(view);
        assertNotNull(anchorNamed(view, "deletepassword"),
                "A personal password must offer its own delete control");
        assertEquals(secret, storedPassword(owner, created.id));

        final HtmlPage edit = view.getAnchorByText("Edit details").click();
        assertPage(edit, "/system/EditPassword");
        final HtmlForm form = edit.getFormByName("editform");
        assertHiddenValue(form, "id", created.id);
        final String updatedUsername = unique("updated-personal-user");
        final String updatedLocation = unique("updated-personal-location");
        final String updatedNotes = unique("updated-personal-notes");
        final String updatedSecret = unique("updated-personal-secret");
        form.getInputByName("username").setValueAttribute(updatedUsername);
        form.getInputByName("location_text").setValueAttribute(updatedLocation);
        form.getTextAreaByName("notes").setText(updatedNotes);
        form.getInputByName("password_1").setValueAttribute(updatedSecret);
        form.getInputByName("password_2").setValueAttribute(updatedSecret);

        final HtmlPage updated = browser.submit(form);
        assertPage(updated, "/system/ViewPassword");
        assertStatus(updated, CHANGED_PASSWORD);
        assertViewDetails(updated, updatedUsername, updatedLocation, updatedNotes);
        assertNoSystemOrHistoryControls(updated);
        assertEquals(updatedSecret, storedPassword(owner, created.id));

        final HtmlPage folder = openPersonalFolder();
        final HtmlAnchor updatedEdit = anchorNamed(folder,
                "edit_" + updatedUsername + "@" + updatedLocation);
        assertNotNull(updatedEdit, "The edited personal password must remain listed");
        final HtmlAnchor delete = anchorNamed(folder,
                "delete_" + updatedUsername + "@" + updatedLocation);
        assertNotNull(delete, "The personal-folder row must link to deletion");
        final HtmlPage deleted = delete.click();
        assertPage(deleted, "/system/ViewPersonalFolder");
        assertStatus(deleted, DELETED_PASSWORD);
        assertNull(anchorNamed(deleted, "edit_" + updatedUsername + "@" + updatedLocation),
                "A deleted personal password must disappear from the folder");
        assertTrue(deleted.getDocumentElement().getTextContent()
                .contains("You have not created any personal passwords"));
    }

    @Test
    public void anotherUsersPersonalPasswordIsNotListedOrViewable() throws Exception {
        browser.loginAsAdmin();
        final UserFixture owner = createUser();
        final UserFixture other = createUser();

        browser.getHtml("/Logout");
        browser.login(owner.username, owner.password);
        final HtmlPage ownerFolder = openPersonalFolder();
        final CreatedPersonalPassword ownerPassword = createPersonalPassword(ownerFolder,
                unique("owner-personal-user"), unique("owner-personal-location"),
                unique("owner-personal-notes"), unique("owner-personal-secret"));

        browser.getHtml("/Logout");
        browser.login(other.username, other.password);
        final HtmlPage otherFolder = openPersonalFolder();
        assertFalse(otherFolder.getDocumentElement().getTextContent()
                        .contains(ownerPassword.username),
                "Another user's personal password must not be listed");

        // Obtain a valid one-time token through another real personal-folder
        // link, then use it with the owner's id to isolate object authorization
        // from the back-button token check.
        final CreatedPersonalPassword otherPassword = createPersonalPassword(otherFolder,
                unique("other-personal-user"), unique("other-personal-location"),
                unique("other-personal-notes"), unique("other-personal-secret"));
        final String otid = queryParameter(otherPassword.editLink.getHrefAttribute(), "otid");
        assertFalse(otid.isEmpty(), "The personal-folder link must contain a one-time token");

        final Page direct = browser.getPage("/system/ViewPassword?id=" + ownerPassword.id
                + "&otid=" + otid);
        assertEquals(403, direct.getWebResponse().getStatusCode(),
                "Another user must not be able to view a personal password");
        assertFalse(direct.getWebResponse().getContentAsString().contains(ownerPassword.secret),
                "The response must not disclose the owner's secret");

        final Map<String, String> parameters = new HashMap<>();
        parameters.put("username", other.username);
        parameters.put("password", other.password);
        parameters.put("id", ownerPassword.id);
        final Page api = browser.post("/api/GetPassword", parameters);
        assertEquals(400, api.getWebResponse().getStatusCode());
        assertFalse(api.getWebResponse().getContentAsString().contains(ownerPassword.secret));
    }

    private HtmlPage openPersonalFolder() throws Exception {
        final HtmlPage page = browser.getHtml("/system/Explorer");
        final HtmlAnchor personal = page.getAnchorByText("Personal");
        assertNotNull(personal, "The normal-user navigation must include Personal");
        final HtmlPage folder = personal.click();
        assertPage(folder, "/system/ViewPersonalFolder");
        return folder;
    }

    private CreatedPersonalPassword createPersonalPassword(final HtmlPage folder,
                                                            final String username,
                                                            final String location,
                                                            final String notes,
                                                            final String secret) throws Exception {
        final HtmlPage create = folder.getAnchorByText("Create New Password").click();
        assertPage(create, "/system/CreatePassword");
        final HtmlForm form = create.getFormByName("editform");
        form.getInputByName("username").setValueAttribute(username);
        form.getInputByName("location_text").setValueAttribute(location);
        form.getTextAreaByName("notes").setText(notes);
        form.getInputByName("password_1").setValueAttribute(secret);
        form.getInputByName("password_2").setValueAttribute(secret);

        final HtmlPage created = browser.submit(form);
        assertPage(created, "/system/ViewPersonalFolder");
        assertStatus(created, CREATED_PASSWORD);
        final HtmlAnchor edit = anchorNamed(created, "edit_" + username + "@" + location);
        assertNotNull(edit, "The created password must have a personal-folder view link");
        final HtmlAnchor delete = anchorNamed(created, "delete_" + username + "@" + location);
        assertNotNull(delete, "The created password must have a personal-folder delete link");
        final String id = queryParameter(edit.getHrefAttribute(), "id");
        assertFalse(id.isEmpty(), "The personal-folder link must contain the password id");
        return new CreatedPersonalPassword(id, username, location, notes, secret, edit, delete);
    }

    private UserFixture createUser() throws Exception {
        final String username = unique("PersonalUser");
        final String password = unique("PersonalPassword") + "1!";
        final HtmlPage page = browser.getHtml("/admin/User");
        assertPage(page, "/admin/User");
        final HtmlForm form = page.getFormByName("userdetails");
        form.getInputByName("username").setValueAttribute(username);
        form.getInputByName("fn").setValueAttribute(username);
        form.getInputByName("em").setValueAttribute(username + "@example.com");
        EpsBrowser.setSelect(form, "auth_source", "0");
        EpsBrowser.setSelect(form, "user_type", "N");
        EpsBrowser.setSelect(form, "user_enabled", "Y");
        EpsBrowser.setSelect(form, "force_change_password", "N");
        EpsBrowser.setSelect(form, "noview", "N");
        form.getInputByName("password1").setValueAttribute(password);
        form.getInputByName("password2").setValueAttribute(password);
        final HtmlPage created = browser.submit(form);
        assertStatus(created, CREATED_USER);
        final String id = hiddenValue(created.getFormByName("userdetails"), "userId");
        assertFalse(id.isEmpty(), "User creation must return the real user id");
        return new UserFixture(id, username, password);
    }

    private String storedPassword(final UserFixture user, final String id) throws Exception {
        final Map<String, String> parameters = new HashMap<>();
        parameters.put("username", user.username);
        parameters.put("password", user.password);
        parameters.put("id", id);
        final Page response = browser.post("/api/GetPassword", parameters);
        assertEquals(200, response.getWebResponse().getStatusCode());
        return response.getWebResponse().getContentAsString().trim();
    }

    private static HtmlPage clickAnchor(final HtmlAnchor anchor) throws Exception {
        final Page page = anchor.click();
        assertEquals(200, page.getWebResponse().getStatusCode());
        return (HtmlPage) page;
    }

    private static void assertViewDetails(final HtmlPage page, final String username,
                                          final String location, final String notes) {
        assertPage(page, "/system/ViewPassword");
        assertEquals(username, page.getElementById("username").getTextContent().trim());
        assertEquals(location, page.getElementById("system").getTextContent().trim());
        assertTrue(page.getDocumentElement().getTextContent().contains(notes));
        assertNoError(page);
    }

    private static void assertNoSystemOrHistoryControls(final HtmlPage page) {
        assertNull(anchorWithText(page, "Alter access"),
                "Personal passwords must not expose system access administration");
        assertNull(anchorWithText(page, "Alter integration"),
                "Personal passwords must not expose integration administration");
        assertNull(anchorWithText(page, "View History"),
                "A normal user must not receive history controls for a personal password");
    }

    private static HtmlAnchor anchorWithText(final HtmlPage page, final String text) {
        for (final HtmlAnchor anchor : page.getAnchors()) {
            if (text.equals(anchor.getTextContent().trim())) {
                return anchor;
            }
        }
        return null;
    }

    private static void assertPage(final HtmlPage page, final String path) {
        assertEquals(200, page.getWebResponse().getStatusCode());
        assertEquals(path, page.getUrl().getPath());
    }

    private static void assertStatus(final HtmlPage page, final String expected) {
        assertEquals(expected, message(page, "statusmessage").getTextContent().trim());
        assertNoError(page);
    }

    private static void assertNoError(final HtmlPage page) {
        assertTrue(page.getDocumentElement().getElementsByAttribute("span", "id", "errormessage").isEmpty(),
                "Unexpected error message on " + page.getUrl());
    }

    private static HtmlElement message(final HtmlPage page, final String id) {
        final HtmlElement element = (HtmlElement) page.getElementById(id);
        assertNotNull(element, "Missing message element " + id + " on " + page.getUrl());
        return element;
    }

    private static String hiddenValue(final HtmlForm form, final String name) {
        final HtmlInput input = form.getInputByName(name);
        assertNotNull(input, "Missing hidden form field: " + name);
        assertEquals("hidden", input.getTypeAttribute());
        return input.getValueAttribute();
    }

    private static void assertHiddenValue(final HtmlForm form, final String name,
                                          final String expected) {
        assertEquals(expected, hiddenValue(form, name));
    }

    private static HtmlAnchor anchorNamed(final HtmlPage page, final String name) {
        for (final HtmlAnchor anchor : page.getAnchors()) {
            if (name.equals(anchor.getAttribute("name"))) {
                return anchor;
            }
        }
        return null;
    }

    private static String queryParameter(final String url, final String name) {
        for (final String part : url.split("[?&]")) {
            final int equals = part.indexOf('=');
            if (equals > 0 && name.equals(part.substring(0, equals))) {
                return part.substring(equals + 1);
            }
        }
        return "";
    }

    private static final class UserFixture {
        private final String id;
        private final String username;
        private final String password;

        private UserFixture(final String id, final String username, final String password) {
            this.id = id;
            this.username = username;
            this.password = password;
        }
    }

    private static final class CreatedPersonalPassword {
        private final String id;
        private final String username;
        private final String location;
        private final String notes;
        private final String secret;
        private final HtmlAnchor editLink;
        private final HtmlAnchor deleteLink;

        private CreatedPersonalPassword(final String id, final String username, final String location,
                                        final String notes, final String secret,
                                        final HtmlAnchor editLink, final HtmlAnchor deleteLink) {
            this.id = id;
            this.username = username;
            this.location = location;
            this.notes = notes;
            this.secret = secret;
            this.editLink = editLink;
            this.deleteLink = deleteLink;
        }
    }
}
