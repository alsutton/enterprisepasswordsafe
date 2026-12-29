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
import com.gargoylesoftware.htmlunit.html.HtmlPage;
import com.gargoylesoftware.htmlunit.html.HtmlRadioButtonInput;
import org.junit.jupiter.api.Test;

import java.util.regex.Matcher;
import java.util.regex.Pattern;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** Browser tests for hierarchy folders, access rules, and password defaults. */
public final class HierarchyFlowTests extends E2ETestBase {

    private static final String ROOT = "0";
    private static final String FOLDER_CREATED = "The node has been created.";
    private static final String FOLDER_ERROR = "The node could not be added due to an error.";
    private static final String PERMISSIONS_UPDATED = "Permissions updated.";
    private static final String DEFAULTS_UPDATED = "The default permissions have been updated";
    private static final String PASSWORD_CREATED = "The password was successfully created.";
    private static final Pattern NODE_ID = Pattern.compile("[?&]nodeId=([^&]+)");

    @Test
    public void folderCreationIsPersistentAndDuplicateIsRejected() throws Exception {
        browser.loginAsAdmin();
        final String folderName = unique("HierarchyFolder");
        final Folder folder = createFolder(ROOT, folderName);

        assertFalse(folder.id.isEmpty(), "The folder link must contain the real node id");
        final HtmlPage child = openNode(folder.id);
        assertHiddenValue(child.getFormByName("editaction"), "nodeId", folder.id);

        final HtmlPage parent = openNode(ROOT);
        assertEquals(1, folderLinkCount(parent, folderName),
                "The new folder must be listed exactly once");
        assertEquals(folder.id, nodeId(parent.getAnchorByText(folderName)));

        final HtmlPage duplicate = submitFolder(ROOT, folderName);
        assertError(duplicate, FOLDER_ERROR);
        assertEquals(1, folderLinkCount(openNode(ROOT), folderName),
                "A duplicate submission must not create another folder");
        assertEquals(folder.id, nodeId(openNode(ROOT).getAnchorByText(folderName)));
    }

    @Test
    public void userHierarchyPermissionsFollowAllowDenyAndDefaultTransitions() throws Exception {
        browser.loginAsAdmin();
        final UserFixture user = createUser();
        final Folder folder = createFolder(ROOT, unique("UserPermissionFolder"));

        openNode(folder.id);
        HtmlPage page = browser.getHtml("/subadmin/NodeUserPermissions");
        assertPage(page, "/subadmin/NodeUserPermissions");
        HtmlForm form = page.getFormByName("permset");
        assertHiddenValue(form, "nodeId", folder.id);
        assertHiddenValue(form, user.id + "_orig", "0");
        assertSelected(form, user.id + "_perms", "0");

        EpsBrowser.setRadio(form, user.id + "_perms", "2");
        page = browser.submit(form);
        assertStatus(page, PERMISSIONS_UPDATED);
        assertPage(page, "/subadmin/NodeUserPermissions");
        form = page.getFormByName("permset");
        assertHiddenValue(form, "nodeId", folder.id);
        assertSelected(form, user.id + "_perms", "2");
        assertHiddenValue(form, user.id + "_orig", "2");

        page = browser.getHtml("/subadmin/NodeUserPermissions");
        form = page.getFormByName("permset");
        assertSelected(form, user.id + "_perms", "2");
        assertHiddenValue(form, user.id + "_orig", "2");
        EpsBrowser.setRadio(form, user.id + "_perms", "1");
        page = browser.submit(form);
        assertStatus(page, PERMISSIONS_UPDATED);
        form = page.getFormByName("permset");
        assertSelected(form, user.id + "_perms", "1");
        assertHiddenValue(form, user.id + "_orig", "1");

        EpsBrowser.setRadio(form, user.id + "_perms", "0");
        page = browser.submit(form);
        assertStatus(page, PERMISSIONS_UPDATED);
        form = page.getFormByName("permset");
        assertSelected(form, user.id + "_perms", "0");
        assertHiddenValue(form, user.id + "_orig", "0");

        page = browser.getHtml("/subadmin/NodeUserPermissions");
        form = page.getFormByName("permset");
        assertSelected(form, user.id + "_perms", "0");
        assertHiddenValue(form, user.id + "_orig", "0");
    }

    @Test
    public void allowedFolderAndInheritedPasswordAccessAreVisibleToAffectedUser() throws Exception {
        browser.loginAsAdmin();
        final UserFixture user = createUser();
        final String folderName = unique("HierarchyFolder");
        final Folder folder = createFolder(ROOT, folderName);
        final String passwordName = unique("HierarchyPasswordUser");
        final String secret = unique("HSecret");

        openNode(folder.id);
        HtmlPage page = browser.getHtml("/subadmin/NodePasswordDefaults");
        HtmlForm form = page.getFormByName("defaultsset");
        EpsBrowser.setRadio(form, "uperm_" + user.id, "1");
        page = browser.submit(form);
        assertStatus(page, DEFAULTS_UPDATED);

        openNode(folder.id);
        page = browser.getHtml("/system/CreatePassword");
        form = page.getFormByName("editform");
        form.getInputByName("username").setValueAttribute(passwordName);
        form.getInputByName("location_text").setValueAttribute(unique("HLocation"));
        form.getInputByName("password_1").setValueAttribute(secret);
        form.getInputByName("password_2").setValueAttribute(secret);
        final HtmlPage created = browser.submit(form);
        assertStatus(created, PASSWORD_CREATED);

        openNode(folder.id);
        page = browser.getHtml("/subadmin/NodeUserPermissions");
        form = page.getFormByName("permset");
        EpsBrowser.setRadio(form, user.id + "_perms", "2");
        page = browser.submit(form);
        assertStatus(page, PERMISSIONS_UPDATED);

        browser.getHtml("/Logout");
        browser.login(user.username, user.password);
        final HtmlPage explorer = browser.getHtml("/system/Explorer");
        assertEquals(200, explorer.getWebResponse().getStatusCode());
        final HtmlAnchor folderLink = explorer.getAnchorByText(folderName);
        assertNotNull(folderLink, "The allowed folder must be visible to the affected user");
        final HtmlPage folderPage = folderLink.click();
        assertEquals(200, folderPage.getWebResponse().getStatusCode());
        assertNotNull(folderPage.getAnchorByText(passwordName),
                "The inherited read default must expose the password to the affected user");
    }

    @Test
    public void groupHierarchyPermissionsFollowAllowDenyAndDefaultTransitions() throws Exception {
        browser.loginAsAdmin();
        final String groupId = createGroup();
        final Folder folder = createFolder(ROOT, unique("GroupPermissionFolder"));

        openNode(folder.id);
        HtmlPage page = browser.getHtml("/subadmin/NodeGroupPermissions");
        assertPage(page, "/subadmin/NodeGroupPermissions");
        HtmlForm form = page.getFormByName("permset");
        assertHiddenValue(form, "nodeId", folder.id);
        assertHiddenValue(form, groupId + "_orig", "0");
        assertSelected(form, groupId + "_perms", "0");

        EpsBrowser.setRadio(form, groupId + "_perms", "2");
        page = browser.submit(form);
        assertStatus(page, PERMISSIONS_UPDATED);
        assertPage(page, "/subadmin/NodeGroupPermissions");
        form = page.getFormByName("permset");
        assertHiddenValue(form, "nodeId", folder.id);
        assertSelected(form, groupId + "_perms", "2");
        assertHiddenValue(form, groupId + "_orig", "2");

        EpsBrowser.setRadio(form, groupId + "_perms", "1");
        page = browser.submit(form);
        assertStatus(page, PERMISSIONS_UPDATED);
        form = page.getFormByName("permset");
        assertSelected(form, groupId + "_perms", "1");
        assertHiddenValue(form, groupId + "_orig", "1");

        EpsBrowser.setRadio(form, groupId + "_perms", "0");
        page = browser.submit(form);
        assertStatus(page, PERMISSIONS_UPDATED);
        form = page.getFormByName("permset");
        assertSelected(form, groupId + "_perms", "0");
        assertHiddenValue(form, groupId + "_orig", "0");

        page = browser.getHtml("/subadmin/NodeGroupPermissions");
        form = page.getFormByName("permset");
        assertSelected(form, groupId + "_perms", "0");
        assertHiddenValue(form, groupId + "_orig", "0");
    }

    @Test
    public void passwordDefaultsPersistAndChildDisplaysInheritedParentValues() throws Exception {
        browser.loginAsAdmin();
        final UserFixture user = createUser();
        final Folder parent = createFolder(ROOT, unique("DefaultParent"));
        final Folder child = createFolder(parent.id, unique("DefaultChild"));

        openNode(parent.id);
        HtmlPage page = browser.getHtml("/subadmin/NodePasswordDefaults");
        assertPage(page, "/subadmin/NodePasswordDefaults");
        HtmlForm form = page.getFormByName("defaultsset");
        assertHiddenValue(form, "nodeId", parent.id);
        EpsBrowser.setRadio(form, "gperm_2", "1");
        EpsBrowser.setRadio(form, "uperm_" + user.id, "2");
        page = browser.submit(form);
        assertStatus(page, DEFAULTS_UPDATED);
        assertPage(page, "/subadmin/NodePasswordDefaults");
        form = page.getFormByName("defaultsset");
        assertHiddenValue(form, "nodeId", parent.id);
        assertSelected(form, "gperm_2", "1");
        assertSelected(form, "uperm_" + user.id, "2");

        page = browser.getHtml("/subadmin/NodePasswordDefaults");
        form = page.getFormByName("defaultsset");
        assertSelected(form, "gperm_2", "1");
        assertSelected(form, "uperm_" + user.id, "2");

        openNode(child.id);
        page = browser.getHtml("/subadmin/NodePasswordDefaults");
        assertPage(page, "/subadmin/NodePasswordDefaults");
        form = page.getFormByName("defaultsset");
        assertHiddenValue(form, "nodeId", child.id);
        assertSelected(form, "gperm_2", "0");
        assertSelected(form, "uperm_" + user.id, "0");
        final String childText = page.getDocumentElement().getTextContent();
        assertTrue(childText.contains(user.username), "The child user row must be rendered");
        assertTrue(childText.contains("Read"), "The child must display the inherited Read default");
        assertTrue(childText.contains("Modify"), "The child must display the inherited Modify default");

        page = browser.getHtml("/subadmin/NodePasswordDefaults");
        form = page.getFormByName("defaultsset");
        assertSelected(form, "gperm_2", "0");
        assertSelected(form, "uperm_" + user.id, "0");
    }

    private Folder createFolder(final String parentId, final String name) throws Exception {
        final HtmlPage created = submitFolder(parentId, name);
        assertStatus(created, FOLDER_CREATED);
        assertPage(created, "/subadmin/CreateNode");
        final HtmlAnchor link = created.getAnchorByText(name);
        assertNotNull(link, "The created folder must be linked from its parent");
        final String id = nodeId(link);
        assertFalse(id.isEmpty(), "The created folder link must contain a node id");
        return new Folder(id);
    }

    private HtmlPage submitFolder(final String parentId, final String name) throws Exception {
        final HtmlPage parent = openNode(parentId);
        final HtmlForm form = parent.getFormByName("addfolder");
        form.getInputByName("name").setValueAttribute(name);
        final HtmlPage result = browser.submit(form);
        assertEquals(200, result.getWebResponse().getStatusCode());
        return result;
    }

    private HtmlPage openNode(final String nodeId) throws Exception {
        final HtmlPage page = browser.getHtml("/subadmin/EditHierarchy?nodeId=" + nodeId);
        assertPage(page, "/subadmin/EditHierarchy");
        assertHiddenValue(page.getFormByName("editaction"), "nodeId", nodeId);
        return page;
    }

    private UserFixture createUser() throws Exception {
        final String username = unique("HierarchyUser");
        final String password = unique("HierarchyPassword") + "1!";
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
        return new UserFixture(id, username, password);
    }

    private String createGroup() throws Exception {
        final String name = unique("HierarchyGroup");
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
        final HtmlElement status = message(page, "statusmessage");
        assertEquals(expected, status.getTextContent().trim());
        assertNoError(page);
    }

    private static void assertError(final HtmlPage page, final String expected) {
        final String actual = message(page, "errormessage").getTextContent().trim();
        assertTrue(actual.startsWith(expected), "Expected error " + expected + " but was " + actual);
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
        assertEquals("hidden", input.getTypeAttribute(), "Form field is not hidden: " + name);
        return input.getValueAttribute();
    }

    private static void assertHiddenValue(final HtmlForm form, final String name,
                                          final String expected) {
        assertEquals(expected, hiddenValue(form, name));
    }

    private static void assertSelected(final HtmlForm form, final String name,
                                       final String expected) {
        String selected = null;
        int checked = 0;
        for (final HtmlRadioButtonInput radio : form.getRadioButtonsByName(name)) {
            if (radio.isChecked()) {
                selected = radio.getValueAttribute();
                checked++;
            }
        }
        assertEquals(1, checked, "Expected exactly one selected radio for " + name);
        assertEquals(expected, selected, "Unexpected selected value for " + name);
    }

    private static int folderLinkCount(final HtmlPage page, final String name) {
        int count = 0;
        for (final HtmlAnchor anchor : page.getAnchors()) {
            if (name.equals(anchor.getTextContent().trim())) {
                count++;
            }
        }
        return count;
    }

    private static String nodeId(final HtmlAnchor link) {
        assertNotNull(link, "Expected a folder link");
        final Matcher matcher = NODE_ID.matcher(link.getHrefAttribute());
        assertTrue(matcher.find(), "Folder link does not contain nodeId: " + link.getHrefAttribute());
        return matcher.group(1);
    }

    private static final class Folder {
        private final String id;

        private Folder(final String id) {
            this.id = id;
        }
    }

    private static final class UserFixture {
        private final String id;
        private final String username;
        @SuppressWarnings("unused")
        private final String password;

        private UserFixture(final String id, final String username, final String password) {
            this.id = id;
            this.username = username;
            this.password = password;
        }
    }
}
