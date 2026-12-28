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
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** Browser tests for role checks and password-object authorization. */
public final class AuthorizationFlowTests extends E2ETestBase {

    private static final String CREATED_USER = "The profile has been created.";
    private static final String CREATED_PASSWORD = "The password was successfully created.";
    private static final String UPDATED_ACCESS = "The password access rights were updated.";

    @Test
    public void roleMatrixProtectsAdminAndSubadminRoutes() throws Exception {
        browser.loginAsAdmin();
        final UserFixture normal = createUser("N", "N");
        final UserFixture passwordAdministrator = createUser("P", "N");
        final UserFixture administrator = createUser("A", "N");
        final CreatedPassword password = createSystemPassword();
        grantAccess(passwordAdministrator.id, password.id, "R");

        assertRoleRoutes(normal, 403, 403, password.id);
        assertRoleRoutes(passwordAdministrator, 403, 200, password.id);
        assertRoleRoutes(administrator, 200, 200, password.id);
    }

    @Test
    public void nonViewingUserCannotListOrDirectlyViewPassword() throws Exception {
        browser.loginAsAdmin();
        final UserFixture user = createUser("N", "Y");
        final CreatedPassword password = createSystemPassword();
        grantAccess(user.id, password.id, "R");

        browser.getHtml("/Logout");
        browser.login(user.username, user.password);
        final HtmlPage explorer = browser.getHtml("/system/Explorer");
        assertEquals(200, explorer.getWebResponse().getStatusCode());
        assertFalse(anchorWithText(explorer, password.username).isPresent(),
                "A non-viewing user must not receive a password link in the explorer");

        final Page direct = browser.getPage("/system/ViewPassword?id=" + password.id);
        assertEquals(403, direct.getWebResponse().getStatusCode(),
                "Direct access must be rejected even when the user has a read grant");
    }

    @Test
    public void readAndModifyGrantsExposeDifferentPasswordControls() throws Exception {
        browser.loginAsAdmin();
        final UserFixture user = createUser("P", "N");
        final CreatedPassword password = createSystemPassword();
        grantAccess(user.id, password.id, "R");

        browser.getHtml("/Logout");
        browser.login(user.username, user.password);
        final HtmlPage readOnly = viewPassword(password);
        assertEquals(200, readOnly.getWebResponse().getStatusCode());
        assertFalse(anchorWithText(readOnly, "Edit details").isPresent(),
                "A read-only grant must not expose editing");
        assertFalse(anchorWithText(readOnly, "Alter access").isPresent(),
                "A read-only grant must not expose access administration");

        browser.getHtml("/Logout");
        browser.loginAsAdmin();
        grantAccess(user.id, password.id, "RM");
        browser.getHtml("/Logout");
        browser.login(user.username, user.password);
        final HtmlPage modifiable = viewPassword(password);
        assertEquals(200, modifiable.getWebResponse().getStatusCode());
        assertTrue(anchorWithText(modifiable, "Edit details").isPresent(),
                "An RM grant must expose editing");
        assertTrue(anchorWithText(modifiable, "Alter access").isPresent(),
                "A password administrator with RM must be able to alter access");
    }

    private HtmlPage viewPassword(final CreatedPassword password) throws Exception {
        final HtmlPage explorer = browser.getHtml("/system/Explorer");
        final HtmlAnchor link = anchorWithText(explorer, password.username)
                .orElseThrow(() -> new AssertionError("Password link missing from explorer"));
        final Page page = link.click();
        assertEquals(200, page.getWebResponse().getStatusCode());
        return (HtmlPage) page;
    }

    private void assertRoleRoutes(final UserFixture user, final int adminStatus,
                                  final int subadminStatus, final String passwordId) throws Exception {
        browser.getHtml("/Logout");
        final HtmlPage loggedIn = browser.login(user.username, user.password);
        assertEquals(200, loggedIn.getWebResponse().getStatusCode());
        assertFalse("/Login".equals(loggedIn.getUrl().getPath()),
                "The fixture credentials must authenticate: " + user.username);

        final Page admin = browser.getPage("/admin/ViewUsers");
        assertEquals(adminStatus, admin.getWebResponse().getStatusCode(),
                "Unexpected admin-route status for " + user.username);
        final Page subadmin = browser.getPage("/subadmin/AlterAccess?id=" + passwordId);
        assertEquals(subadminStatus, subadmin.getWebResponse().getStatusCode(),
                "Unexpected subadmin-route status for " + user.username);
    }

    private UserFixture createUser(final String role, final String noView) throws Exception {
        final String username = unique("AuthorizationUser");
        final String password = unique("AuthorizationPassword") + "1!";
        final HtmlPage page = browser.getHtml("/admin/User");
        assertEquals(200, page.getWebResponse().getStatusCode());
        final HtmlForm form = page.getFormByName("userdetails");
        form.getInputByName("username").setValueAttribute(username);
        form.getInputByName("fn").setValueAttribute(username);
        form.getInputByName("em").setValueAttribute(username + "@example.com");
        EpsBrowser.setSelect(form, "auth_source", "0");
        EpsBrowser.setSelect(form, "user_type", role);
        EpsBrowser.setSelect(form, "user_enabled", "Y");
        EpsBrowser.setSelect(form, "force_change_password", "N");
        EpsBrowser.setSelect(form, "noview", noView);
        form.getInputByName("password1").setValueAttribute(password);
        form.getInputByName("password2").setValueAttribute(password);
        final HtmlPage created = browser.submit(form);
        assertEquals(CREATED_USER, message(created, "statusmessage").getTextContent().trim());
        assertEquals("/admin/User", created.getUrl().getPath());
        final String id = hiddenValue(created.getFormByName("userdetails"), "userId");
        assertFalse(id.isEmpty(), "User creation must return the real user id");
        return new UserFixture(id, username, password);
    }

    private CreatedPassword createSystemPassword() throws Exception {
        final String username = unique("authorization-password-user");
        final String location = unique("authorization-password-location");
        final String secret = unique("authorization-password-secret");
        final HtmlPage create = browser.getHtml("/system/CreatePassword");
        assertEquals(200, create.getWebResponse().getStatusCode());
        final HtmlForm form = create.getFormByName("editform");
        form.getInputByName("username").setValueAttribute(username);
        form.getInputByName("location_text").setValueAttribute(location);
        form.getInputByName("password_1").setValueAttribute(secret);
        form.getInputByName("password_2").setValueAttribute(secret);
        final HtmlPage access = browser.submit(form);
        assertEquals(CREATED_PASSWORD, message(access, "statusmessage").getTextContent().trim());
        assertEquals("/subadmin/AlterAccess", access.getUrl().getPath());
        final String id = hiddenValue(access.getFormByName("editaccess"), "id");
        assertFalse(id.isEmpty(), "Password creation must return the real password id");
        return new CreatedPassword(id, username);
    }

    private void grantAccess(final String userId, final String passwordId,
                             final String rule) throws Exception {
        final HtmlPage page = browser.getHtml("/subadmin/AlterAccess?id=" + passwordId);
        assertEquals(200, page.getWebResponse().getStatusCode());
        final HtmlForm form = page.getFormByName("editaccess");
        final String radioName = accessRadioName(form, "u_" + userId);
        EpsBrowser.setRadio(form, radioName, rule);
        final HtmlPage updated = browser.submit(form);
        assertEquals(UPDATED_ACCESS, message(updated, "statusmessage").getTextContent().trim());
        assertEquals(rule, selectedAccessRule(updated.getFormByName("editaccess"), "u_" + userId));
    }

    private static String accessRadioName(final HtmlForm form, final String prefix) {
        for (final HtmlElement element : form.getElementsByTagName("input")) {
            if (element instanceof HtmlRadioButtonInput) {
                final HtmlRadioButtonInput radio = (HtmlRadioButtonInput) element;
                if (radio.getNameAttribute().startsWith(prefix + "_a")) {
                    return radio.getNameAttribute();
                }
            }
        }
        throw new AssertionError("No access radio group for " + prefix);
    }

    private static String selectedAccessRule(final HtmlForm form, final String prefix) {
        String selected = null;
        for (final HtmlElement element : form.getElementsByTagName("input")) {
            if (element instanceof HtmlRadioButtonInput) {
                final HtmlRadioButtonInput radio = (HtmlRadioButtonInput) element;
                if (radio.getNameAttribute().startsWith(prefix + "_a") && radio.isChecked()) {
                    selected = radio.getValueAttribute();
                }
            }
        }
        return selected;
    }

    private static java.util.Optional<HtmlAnchor> anchorWithText(final HtmlPage page,
                                                                  final String text) {
        for (final HtmlAnchor anchor : page.getAnchors()) {
            if (text.equals(anchor.getTextContent().trim())) {
                return java.util.Optional.of(anchor);
            }
        }
        return java.util.Optional.empty();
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

    private static final class CreatedPassword {
        private final String id;
        private final String username;

        private CreatedPassword(final String id, final String username) {
            this.id = id;
            this.username = username;
        }
    }
}
