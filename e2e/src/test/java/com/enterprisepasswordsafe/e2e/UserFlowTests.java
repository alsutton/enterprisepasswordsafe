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
import com.gargoylesoftware.htmlunit.html.HtmlElement;
import com.gargoylesoftware.htmlunit.html.HtmlForm;
import com.gargoylesoftware.htmlunit.html.HtmlInput;
import com.gargoylesoftware.htmlunit.html.HtmlOption;
import com.gargoylesoftware.htmlunit.html.HtmlPage;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** Browser tests for administrator user management. */
public final class UserFlowTests extends E2ETestBase {

    private static final String CREATED = "The profile has been created.";
    private static final String UPDATED = "The profile has been updated.";
    private static final String PASSWORD_MISMATCH = "The passwords you entered were not the same.";

    @Test
    public void createEditListAndDeleteUser() throws Exception {
        browser.loginAsAdmin();
        final UserFixture user = createUser("N");
        final String fullName = unique("UpdatedFullName");
        final String email = unique("updated-email") + "@example.com";

        HtmlPage page = editUser(user.id);
        HtmlForm form = page.getFormByName("userdetails");
        form.getInputByName("fn").setValueAttribute(fullName);
        form.getInputByName("em").setValueAttribute(email);
        EpsBrowser.setSelect(form, "user_enabled", "N");
        page = browser.submit(form);
        assertStatus(page, UPDATED);
        assertPage(page, "/admin/User");
        form = page.getFormByName("userdetails");
        assertEquals(fullName, form.getInputByName("fn").getValueAttribute());
        assertEquals(email, form.getInputByName("em").getValueAttribute());
        assertSelectedOption(form, "user_enabled", "N");

        HtmlPage list = browser.getHtml("/admin/ViewUsers");
        assertPage(list, "/admin/ViewUsers");
        final HtmlAnchor editLink = anchorNamed(list, "edit_" + user.username);
        assertNotNull(editLink, "The user list must link to the edit form");
        assertTrue(editLink.getHrefAttribute().contains("userId=" + user.id));
        final HtmlAnchor deleteLink = anchorNamed(list, "delete_" + user.username);
        assertNotNull(deleteLink, "The user list must link to deletion");

        final HtmlPage deleted = deleteLink.click();
        assertPage(deleted, "/admin/ViewUsers");
        final String deleteMessage = message(deleted, "statusmessage").getTextContent().trim();
        assertTrue(deleteMessage.contains(user.username), deleteMessage);
        assertTrue(deleteMessage.endsWith("has been deleted"), deleteMessage);
        assertNull(anchorNamed(browser.getHtml("/admin/ViewUsers"), "edit_" + user.username),
                "A deleted user must disappear from the list");
    }

    @Test
    public void passwordMismatchAndResetAreEnforcedAndPersist() throws Exception {
        browser.loginAsAdmin();
        final UserFixture user = createUser("N");
        final String newPassword = unique("ResetPassword") + "2!";

        HtmlPage page = editUser(user.id);
        HtmlForm form = page.getFormByName("userdetails");
        form.getInputByName("password1").setValueAttribute(unique("MismatchOne"));
        form.getInputByName("password2").setValueAttribute(unique("MismatchTwo"));
        page = browser.submit(form);
        assertPage(page, "/admin/User");
        assertError(page, PASSWORD_MISMATCH);

        form = page.getFormByName("userdetails");
        form.getInputByName("password1").setValueAttribute(newPassword);
        form.getInputByName("password2").setValueAttribute(newPassword);
        page = browser.submit(form);
        assertStatus(page, UPDATED);
        assertPage(page, "/admin/User");

        browser.getHtml("/Logout");
        final HtmlPage loggedIn = browser.login(user.username, newPassword);
        assertEquals("/system/Explorer", loggedIn.getUrl().getPath());

        browser.getHtml("/Logout");
        final HtmlPage oldPassword = browser.login(user.username, user.password);
        assertEquals("/Login", oldPassword.getUrl().getPath());
        assertError(oldPassword, "There was a problem authorising your details");
    }

    @Test
    public void membershipAndUserTypeTransitionsPersist() throws Exception {
        browser.loginAsAdmin();
        final String groupId = createGroup();
        final UserFixture user = createUser("N");

        HtmlPage page = editUser(user.id);
        HtmlForm form = page.getFormByName("userdetails");
        EpsBrowser.setCheckbox(form, "group_" + groupId, true);
        EpsBrowser.setSelect(form, "user_type", "P");
        page = browser.submit(form);
        assertStatus(page, UPDATED);
        form = page.getFormByName("userdetails");
        assertSelectedOption(form, "user_type", "P");
        assertTrue(form.getInputByName("group_" + groupId).isChecked(),
                "The group membership must be persisted");

        page = editUser(user.id);
        form = page.getFormByName("userdetails");
        assertSelectedOption(form, "user_type", "P");
        assertTrue(form.getInputByName("group_" + groupId).isChecked());
        EpsBrowser.setSelect(form, "user_type", "A");
        page = browser.submit(form);
        assertStatus(page, UPDATED);
        assertSelectedOption(page.getFormByName("userdetails"), "user_type", "A");

        page = editUser(user.id);
        form = page.getFormByName("userdetails");
        EpsBrowser.setSelect(form, "user_type", "N");
        EpsBrowser.setCheckbox(form, "group_" + groupId, false);
        page = browser.submit(form);
        assertStatus(page, UPDATED);
        form = page.getFormByName("userdetails");
        assertSelectedOption(form, "user_type", "N");
        assertFalse(form.getInputByName("group_" + groupId).isChecked(),
                "Clearing the checkbox must remove the membership");

        page = editUser(user.id);
        form = page.getFormByName("userdetails");
        assertSelectedOption(form, "user_type", "N");
        assertFalse(form.getInputByName("group_" + groupId).isChecked());
    }

    private UserFixture createUser(final String userType) throws Exception {
        final String username = unique("ManagedUser");
        final String password = unique("ManagedPassword") + "1!";
        final HtmlPage newUser = browser.getHtml("/admin/User");
        assertPage(newUser, "/admin/User");
        final HtmlForm form = newUser.getFormByName("userdetails");
        form.getInputByName("username").setValueAttribute(username);
        form.getInputByName("fn").setValueAttribute(username);
        form.getInputByName("em").setValueAttribute(username + "@example.com");
        EpsBrowser.setSelect(form, "auth_source", "0");
        EpsBrowser.setSelect(form, "user_type", userType);
        EpsBrowser.setSelect(form, "user_enabled", "Y");
        EpsBrowser.setSelect(form, "force_change_password", "N");
        EpsBrowser.setSelect(form, "noview", "N");
        form.getInputByName("password1").setValueAttribute(password);
        form.getInputByName("password2").setValueAttribute(password);
        final HtmlPage created = browser.submit(form);
        assertStatus(created, CREATED);
        assertPage(created, "/admin/User");
        final String id = hiddenValue(created.getFormByName("userdetails"), "userId");
        assertFalse(id.isEmpty(), "User creation must return the real user id");
        return new UserFixture(id, username, password);
    }

    private HtmlPage editUser(final String userId) throws Exception {
        final HtmlPage page = browser.getHtml("/admin/User?userId=" + userId);
        assertPage(page, "/admin/User");
        assertHiddenValue(page.getFormByName("userdetails"), "userId", userId);
        return page;
    }

    private String createGroup() throws Exception {
        final String name = unique("ManagedGroup");
        final HtmlPage page = browser.getHtml("/admin/CreateGroup");
        assertPage(page, "/admin/CreateGroup");
        final HtmlForm form = page.getFormByName("newgroupdetails");
        form.getInputByName("groupname").setValueAttribute(name);
        final HtmlPage created = browser.submit(form);
        assertStatus(created, "The group was successfully created.");
        assertPage(created, "/admin/EditGroup");
        final String id = hiddenValue(created.getFormByName("groupdetails"), "group_id");
        assertFalse(id.isEmpty(), "Group creation must return the real group id");
        return id;
    }

    private static void assertPage(final HtmlPage page, final String path) {
        assertEquals(200, page.getWebResponse().getStatusCode());
        assertEquals(path, page.getUrl().getPath());
    }

    private static void assertStatus(final HtmlPage page, final String expected) {
        assertEquals(expected, message(page, "statusmessage").getTextContent().trim());
        assertNoError(page);
    }

    private static void assertError(final HtmlPage page, final String expected) {
        assertEquals(expected, message(page, "errormessage").getTextContent().trim());
    }

    private static void assertNoError(final HtmlPage page) {
        assertTrue(page.getDocumentElement().getElementsByAttribute("span", "id", "errormessage").isEmpty(),
                "Unexpected error message on " + page.getUrl());
    }

    private static HtmlElement message(final HtmlPage page, final String id) {
        final HtmlElement message = (HtmlElement) page.getElementById(id);
        assertNotNull(message, "Missing message element " + id + " on " + page.getUrl());
        return message;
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

    private static void assertSelectedOption(final HtmlForm form, final String name,
                                             final String expected) {
        final HtmlOption selected = form.getSelectByName(name).getSelectedOptions().get(0);
        assertEquals(expected, selected.getValueAttribute());
    }

    private static HtmlAnchor anchorNamed(final HtmlPage page, final String name) {
        for (final HtmlAnchor anchor : page.getAnchors()) {
            if (name.equals(anchor.getAttribute("name"))) {
                return anchor;
            }
        }
        return null;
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
}
