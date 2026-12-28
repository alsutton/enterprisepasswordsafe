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

/** Browser tests for administrator group management. */
public final class GroupFlowTests extends E2ETestBase {

    private static final String CREATED = "The group was successfully created.";
    private static final String UPDATED = "The group information has been updated.";

    @Test
    public void createRenameListAndDeleteGroup() throws Exception {
        browser.loginAsAdmin();
        final String originalName = unique("ManagedGroup");
        final GroupFixture group = createGroup(originalName);

        HtmlPage page = editGroup(group.id);
        final int initialMemberCount = memberCount(page);

        HtmlPage list = browser.getHtml("/admin/ViewGroups");
        assertPage(list, "/admin/ViewGroups");
        assertListEntry(list, originalName, group.id);

        final String renamed = unique("RenamedGroup");
        HtmlForm form = page.getFormByName("groupdetails");
        form.getInputByName("name").setValueAttribute(renamed);
        page = browser.submit(form);
        assertStatus(page, UPDATED);
        assertPage(page, "/admin/EditGroup");
        assertHiddenValue(page.getFormByName("groupdetails"), "group_id", group.id);
        assertEquals(renamed, page.getFormByName("groupdetails").getInputByName("name")
                .getValueAttribute());
        assertSelected(page.getFormByName("groupdetails"), "enabled", "Y");
        assertEquals(initialMemberCount, memberCount(page),
                "Renaming a group must not change its membership count");

        list = browser.getHtml("/admin/ViewGroups");
        assertNull(anchorNamed(list, "edit_" + originalName));
        assertListEntry(list, renamed, group.id);

        final HtmlAnchor deleteLink = anchorNamed(list, "del_" + renamed);
        assertNotNull(deleteLink, "The group list must link to deletion");
        assertTrue(deleteLink.getHrefAttribute().contains("id=" + group.id));
        final HtmlPage deleted = deleteLink.click();
        assertPage(deleted, "/admin/ViewGroups");
        assertEquals("The group " + renamed + " has been deleted",
                message(deleted, "statusmessage").getTextContent().trim());
        assertNull(anchorNamed(browser.getHtml("/admin/ViewGroups"), "edit_" + renamed),
                "A deleted group must disappear from the list");
    }

    @Test
    public void disableAndReenableGroupPreservesMembershipAndListEntry() throws Exception {
        browser.loginAsAdmin();
        final UserFixture user = createUser();
        final GroupFixture group = createGroup(unique("ToggleGroup"));
        final int initialMemberCount = memberCount(editGroup(group.id));

        HtmlPage page = editUser(user.id);
        HtmlForm form = page.getFormByName("userdetails");
        EpsBrowser.setCheckbox(form, "group_" + group.id, true);
        page = browser.submit(form);
        assertStatus(page, "The profile has been updated.");
        assertTrue(page.getFormByName("userdetails").getInputByName("group_" + group.id).isChecked());

        page = editGroup(group.id);
        assertEquals(initialMemberCount + 1, memberCount(page),
                "The user-form membership must increase the group count");

        HtmlForm groupForm = page.getFormByName("groupdetails");
        EpsBrowser.setSelect(groupForm, "enabled", "N");
        page = browser.submit(groupForm);
        assertStatus(page, UPDATED);
        assertSelected(page.getFormByName("groupdetails"), "enabled", "N");
        assertTrue(page.getDocumentElement().getElementsByAttribute("span", "id", "groupcount").isEmpty(),
                "A disabled group does not render its membership panel");

        HtmlPage list = browser.getHtml("/admin/ViewGroups");
        final HtmlAnchor editLink = assertListEntry(list, group.name, group.id);
        assertTrue(((HtmlElement) editLink.getParentNode()).getAttribute("class").contains("enabled_false"),
                "The disabled group must remain visible with its disabled state");

        page = editGroup(group.id);
        groupForm = page.getFormByName("groupdetails");
        EpsBrowser.setSelect(groupForm, "enabled", "Y");
        page = browser.submit(groupForm);
        assertStatus(page, UPDATED);
        assertSelected(page.getFormByName("groupdetails"), "enabled", "Y");
        assertEquals(initialMemberCount + 1, memberCount(page),
                "Re-enabling the group must preserve its membership");
    }

    private GroupFixture createGroup(final String name) throws Exception {
        final HtmlPage page = browser.getHtml("/admin/CreateGroup");
        assertPage(page, "/admin/CreateGroup");
        final HtmlForm form = page.getFormByName("newgroupdetails");
        form.getInputByName("groupname").setValueAttribute(name);
        final HtmlPage created = browser.submit(form);
        assertStatus(created, CREATED);
        assertPage(created, "/admin/EditGroup");
        final String id = hiddenValue(created.getFormByName("groupdetails"), "group_id");
        assertFalse(id.isEmpty(), "Group creation must return the real group id");
        return new GroupFixture(id, name);
    }

    private UserFixture createUser() throws Exception {
        final String username = unique("GroupMember");
        final String password = unique("GroupMemberPassword") + "1!";
        final HtmlPage newUser = browser.getHtml("/admin/User");
        assertPage(newUser, "/admin/User");
        final HtmlForm form = newUser.getFormByName("userdetails");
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
        assertStatus(created, "The profile has been created.");
        assertPage(created, "/admin/User");
        final String id = hiddenValue(created.getFormByName("userdetails"), "userId");
        assertFalse(id.isEmpty(), "User creation must return the real user id");
        return new UserFixture(id);
    }

    private HtmlPage editUser(final String userId) throws Exception {
        final HtmlPage page = browser.getHtml("/admin/User?userId=" + userId);
        assertPage(page, "/admin/User");
        assertHiddenValue(page.getFormByName("userdetails"), "userId", userId);
        return page;
    }

    private HtmlPage editGroup(final String groupId) throws Exception {
        final HtmlPage page = browser.getHtml("/admin/EditGroup?id=" + groupId);
        assertPage(page, "/admin/EditGroup");
        assertHiddenValue(page.getFormByName("groupdetails"), "group_id", groupId);
        return page;
    }

    private static HtmlAnchor assertListEntry(final HtmlPage list, final String name,
                                               final String groupId) {
        final HtmlAnchor editLink = anchorNamed(list, "edit_" + name);
        assertNotNull(editLink, "The group list must link to the edit form");
        assertTrue(editLink.getHrefAttribute().contains("id=" + groupId));
        assertNotNull(anchorNamed(list, "del_" + name), "The group list must link to deletion");
        return editLink;
    }

    private static void assertPage(final HtmlPage page, final String path) {
        assertEquals(200, page.getWebResponse().getStatusCode());
        assertEquals(path, page.getUrl().getPath());
    }

    private static void assertStatus(final HtmlPage page, final String expected) {
        assertEquals(expected, message(page, "statusmessage").getTextContent().trim());
        assertTrue(page.getDocumentElement().getElementsByAttribute("span", "id", "errormessage").isEmpty(),
                "Unexpected error message on " + page.getUrl());
    }

    private static HtmlElement message(final HtmlPage page, final String id) {
        final HtmlElement message = (HtmlElement) page.getElementById(id);
        assertNotNull(message, "Missing message element " + id + " on " + page.getUrl());
        return message;
    }

    private static HtmlElement groupCount(final HtmlPage page) {
        final HtmlElement count = (HtmlElement) page.getElementById("groupcount");
        assertNotNull(count, "An enabled group must render its member count");
        return count;
    }

    private static int memberCount(final HtmlPage page) {
        return Integer.parseInt(groupCount(page).getTextContent().trim());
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

    private static void assertSelected(final HtmlForm form, final String name,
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

    private static final class GroupFixture {
        private final String id;
        private final String name;

        private GroupFixture(final String id, final String name) {
            this.id = id;
            this.name = name;
        }
    }

    private static final class UserFixture {
        private final String id;

        private UserFixture(final String id) {
            this.id = id;
        }
    }
}
