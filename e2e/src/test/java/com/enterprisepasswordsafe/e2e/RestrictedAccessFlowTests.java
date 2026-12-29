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

import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** Browser tests for restricted-access requests and approver votes. */
public final class RestrictedAccessFlowTests extends E2ETestBase {

    private static final String CREATED_USER = "The profile has been created.";
    private static final String CREATED_PASSWORD = "The password was successfully created.";
    private static final String UPDATED_ACCESS = "The password access rights were updated.";
    private static final Pattern REQUEST_ID = Pattern.compile("rarId=([0-9a-f]+)");

    @Test
    public void requestApprovalVoteAndNonApproverRejection() throws Exception {
        browser.loginAsAdmin();
        final UserFixture requester = createUser();
        final UserFixture approver = createUser();
        final UserFixture outsider = createUser();
        final CreatedPassword password = createSystemPassword();
        grantReadAccessAndApprover(password, requester, approver);
        enableRestrictedAccess(password);

        final String reason = unique("restricted-access-reason");
        browser.getHtml("/Logout");
        browser.login(requester.username, requester.password);
        final HtmlPage reasonPage = openPassword(password);
        final HtmlForm reasonForm = reasonPage.getFormByName("rareason");
        reasonForm.getTextAreaByName("reason").setText(reason);
        final HtmlPage holding = browser.submit(reasonForm);
        assertTrue(holding.getWebResponse().getContentAsString().contains("Request Awaiting Approval"),
                "Submitting a reason must create an outstanding approval request");

        browser.getHtml("/Logout");
        browser.login(approver.username, approver.password);
        final HtmlPage outstanding = browser.getHtml("/system/ViewRARequests");
        final HtmlAnchor requestLink = anchorNamed(outstanding, "rar_" + password.id);
        assertNotNull(requestLink, "The approver must see the new request");
        final String requestId = requestId(requestLink);
        assertTrue(outstanding.getWebResponse().getContentAsString().contains("Not voted"),
                "An unvoted request must not be described as blocked");

        final HtmlPage votePage = requestLink.click();
        assertEquals(200, votePage.getWebResponse().getStatusCode());
        assertTrue(votePage.getWebResponse().getContentAsString().contains(reason),
                "The vote page must show the requester's reason");
        assertTrue(votePage.getWebResponse().getContentAsString().contains(requester.username),
                "The vote page must show the requester");
        assertFalse(votePage.getWebResponse().getContentAsString().contains("already voted"),
                "A not-selected approver has not voted yet");

        final HtmlForm approveForm = votePage.getFormByName("approve_request");
        assertEquals(requestId, hiddenValue(approveForm, "rar.id"));
        assertEquals("A", hiddenValue(approveForm, "rar_vote"));
        final HtmlPage accepted = browser.submit(approveForm);
        assertTrue(accepted.getWebResponse().getContentAsString().contains("Vote accepted"));
        assertTrue(accepted.getWebResponse().getContentAsString().contains("Approve"),
                "The accepted page must identify the approval vote");

        final HtmlPage outstandingAfterVote = browser.getHtml("/system/ViewRARequests");
        assertTrue(outstandingAfterVote.getWebResponse().getContentAsString().contains("Approve request"),
                "The approver's vote must be persisted");
        final HtmlPage votedPage = anchorNamed(outstandingAfterVote, "rar_" + password.id).click();
        assertTrue(votedPage.getWebResponse().getContentAsString().contains("already voted"),
                "The existing vote must be shown when the request is reopened");

        browser.getHtml("/Logout");
        browser.login(requester.username, requester.password);
        final HtmlPage approvedView = openPassword(password);
        assertEquals(200, approvedView.getWebResponse().getStatusCode());
        assertFalse(approvedView.getWebResponse().getContentAsString().contains("Request Awaiting Approval"),
                "One required approval must release the password view");
        assertTrue(approvedView.getWebResponse().getContentAsString().contains(password.username),
                "The approved request must render the password details");

        browser.getHtml("/Logout");
        browser.login(outsider.username, outsider.password);
        // ErrorCatcherFilter converts authorization failures to redirects. Do
        // not follow them here: Explorer overwrites the original session error
        // for non-administrators, while the redirect still proves rejection.
        final Page rejectedAnalysis;
        browser.getClient().getOptions().setRedirectEnabled(false);
        try {
            rejectedAnalysis = browser.getPage("/system/AnalyseRARequest?rarId=" + requestId);
        } finally {
            browser.getClient().getOptions().setRedirectEnabled(true);
        }
        assertEquals(302, rejectedAnalysis.getWebResponse().getStatusCode(),
                "A non-approver must not be able to analyse the request");
        assertRedirectedToExplorer(rejectedAnalysis);

        final Page rejectedVote;
        browser.getClient().getOptions().setRedirectEnabled(false);
        try {
            rejectedVote = browser.post("/system/SubmitRAVote",
                    Map.of("rar.id", requestId, "rar_vote", "B"));
        } finally {
            browser.getClient().getOptions().setRedirectEnabled(true);
        }
        assertEquals(302, rejectedVote.getWebResponse().getStatusCode(),
                "A non-approver must not be able to submit a vote");
        assertRedirectedToExplorer(rejectedVote);
        assertFalse(rejectedVote.getWebResponse().getContentAsString().contains("Vote accepted"));

        browser.getHtml("/Logout");
        browser.login(approver.username, approver.password);
        final HtmlPage outstandingAfterRejection = browser.getHtml("/system/ViewRARequests");
        assertTrue(outstandingAfterRejection.getWebResponse().getContentAsString().contains("Approve request"),
                "A rejected non-approver vote must not change the recorded vote");
    }

    private UserFixture createUser() throws Exception {
        final String username = unique("RAUser");
        final String password = unique("RAPassword") + "1!";
        final HtmlPage page = browser.getHtml("/admin/User");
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
        assertEquals(CREATED_USER, message(created, "statusmessage").getTextContent().trim());
        final String id = hiddenValue(created.getFormByName("userdetails"), "userId");
        assertFalse(id.isEmpty(), "User creation must return the real user id");
        return new UserFixture(id, username, password);
    }

    private CreatedPassword createSystemPassword() throws Exception {
        final String username = unique("restricted-access-password-user");
        final String location = unique("restricted-access-password-location");
        final String secret = unique("RASecret");
        final HtmlPage create = browser.getHtml("/system/CreatePassword");
        final HtmlForm form = create.getFormByName("editform");
        form.getInputByName("username").setValueAttribute(username);
        form.getInputByName("location_text").setValueAttribute(location);
        form.getInputByName("password_1").setValueAttribute(secret);
        form.getInputByName("password_2").setValueAttribute(secret);
        final HtmlPage access = browser.submit(form);
        assertEquals(CREATED_PASSWORD, message(access, "statusmessage").getTextContent().trim());
        final String id = hiddenValue(access.getFormByName("editaccess"), "id");
        assertFalse(id.isEmpty(), "Password creation must return the real password id");
        return new CreatedPassword(id, username);
    }

    private void grantReadAccessAndApprover(final CreatedPassword password,
                                            final UserFixture requester,
                                            final UserFixture approver) throws Exception {
        final HtmlPage page = browser.getHtml("/subadmin/AlterAccess?id=" + password.id);
        final HtmlForm form = page.getFormByName("editaccess");
        EpsBrowser.setRadio(form, accessRadioName(form, "u_" + requester.id), "R");
        EpsBrowser.setRadio(form, accessRadioName(form, "u_" + approver.id), "R");
        EpsBrowser.setCheckbox(form, "ur_" + approver.id, true);
        final HtmlPage updated = browser.submit(form);
        assertEquals(UPDATED_ACCESS, message(updated, "statusmessage").getTextContent().trim());
        final HtmlForm updatedForm = updated.getFormByName("editaccess");
        assertTrue(updatedForm.getInputByName("ur_" + approver.id).isChecked(),
                "The approver role must be assigned to the selected user, not the logged-in administrator");
        assertFalse(updatedForm.getInputByName("ur_" + requester.id).isChecked(),
                "The requester must not accidentally receive the approver role");
    }

    private void enableRestrictedAccess(final CreatedPassword password) throws Exception {
        final HtmlPage edit = browser.getHtml("/system/EditPassword?id=" + password.id);
        final HtmlForm form = edit.getFormByName("editform");
        EpsBrowser.setRadio(form, "ra_enabled", "Y");
        form.getInputByName("ra_approvers").setValueAttribute("1");
        form.getInputByName("ra_blockers").setValueAttribute("0");
        browser.submit(form);

        final HtmlPage reloaded = browser.getHtml("/system/EditPassword?id=" + password.id);
        final HtmlForm reloadedForm = reloaded.getFormByName("editform");
        assertEquals("Y", selectedRadioValue(reloadedForm, "ra_enabled"),
                "Restricted access must be enabled on the password");
        assertEquals("1", reloadedForm.getInputByName("ra_approvers").getValueAttribute());
        assertEquals("0", reloadedForm.getInputByName("ra_blockers").getValueAttribute());
    }

    private HtmlPage openPassword(final CreatedPassword password) throws Exception {
        final HtmlPage explorer = browser.getHtml("/system/Explorer");
        final HtmlAnchor link = explorer.getAnchorByText(password.username);
        return link.click();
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

    private static String selectedRadioValue(final HtmlForm form, final String name) {
        for (final HtmlRadioButtonInput radio : form.getRadioButtonsByName(name)) {
            if (radio.isChecked()) {
                return radio.getValueAttribute();
            }
        }
        return null;
    }

    private static HtmlAnchor anchorNamed(final HtmlPage page, final String name) {
        for (final HtmlAnchor anchor : page.getAnchors()) {
            if (name.equals(anchor.getAttribute("name"))) {
                return anchor;
            }
        }
        return null;
    }

    private static String requestId(final HtmlAnchor link) {
        final Matcher matcher = REQUEST_ID.matcher(link.getHrefAttribute());
        assertTrue(matcher.find(), "The request link must contain a request id");
        return matcher.group(1);
    }

    private static void assertRedirectedToExplorer(final Page page) {
        final String location = page.getWebResponse().getResponseHeaderValue("Location");
        assertNotNull(location, "The rejected request must use the application error redirect");
        assertTrue(location.endsWith("/system/Explorer"),
                "The rejected request must not render the vote page");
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
