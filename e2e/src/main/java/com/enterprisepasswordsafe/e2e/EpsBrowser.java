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

import com.gargoylesoftware.htmlunit.HttpMethod;
import com.gargoylesoftware.htmlunit.Page;
import com.gargoylesoftware.htmlunit.WebClient;
import com.gargoylesoftware.htmlunit.WebRequest;
import com.gargoylesoftware.htmlunit.html.HtmlCheckBoxInput;
import com.gargoylesoftware.htmlunit.html.HtmlElement;
import com.gargoylesoftware.htmlunit.html.HtmlForm;
import com.gargoylesoftware.htmlunit.html.HtmlOption;
import com.gargoylesoftware.htmlunit.html.HtmlPage;
import com.gargoylesoftware.htmlunit.html.HtmlRadioButtonInput;
import com.gargoylesoftware.htmlunit.html.HtmlSelect;
import com.gargoylesoftware.htmlunit.util.NameValuePair;

import java.io.IOException;
import java.net.URL;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

/**
 * Small HtmlUnit facade used by the E2E tests.
 *
 * <p>JavaScript and CSS are disabled deliberately: the application flows are
 * server-driven HTML forms, and disabling browser-side behaviour makes failures
 * deterministic. Redirects and cookies remain enabled so login and session
 * behaviour is exercised as a user would experience it.
 */
public final class EpsBrowser implements AutoCloseable {

    private final WebClient client;
    private final String baseUrl;

    public EpsBrowser(final String baseUrl) {
        this.baseUrl = baseUrl;
        client = new WebClient();
        client.getOptions().setRedirectEnabled(true);
        client.getOptions().setJavaScriptEnabled(false);
        client.getOptions().setCssEnabled(false);
        client.getOptions().setThrowExceptionOnFailingStatusCode(false);
        client.getOptions().setThrowExceptionOnScriptError(false);
        client.getOptions().setPrintContentOnFailingStatusCode(false);
        client.getOptions().setTimeout(30_000);
    }

    public WebClient getClient() {
        return client;
    }

    public Page getPage(final String path) throws IOException {
        return client.getPage(new URL(url(path)));
    }

    public HtmlPage getHtml(final String path) throws IOException {
        return asHtml(getPage(path), path);
    }

    /**
     * Sends an application/x-www-form-urlencoded POST, including to the raw
     * API endpoints which do not use an HTML form.
     */
    public Page post(final String path, final Map<String, String> parameters) throws IOException {
        final WebRequest request = new WebRequest(new URL(url(path)), HttpMethod.POST);
        final List<NameValuePair> requestParameters = new ArrayList<>();
        for (final Map.Entry<String, String> parameter : parameters.entrySet()) {
            requestParameters.add(new NameValuePair(parameter.getKey(), parameter.getValue()));
        }
        request.setRequestParameters(requestParameters);
        return client.getPage(request);
    }

    /** Logs in through the real login form and returns the resulting page. */
    public HtmlPage login(final String username, final String password) throws IOException {
        final HtmlPage loginPage = getHtml("/Login");
        final HtmlForm form = loginPage.getFormByName("logindetails");
        form.getInputByName("username").setValueAttribute(username);
        form.getInputByName("password").setValueAttribute(password);
        return submit(form);
    }

    public HtmlPage loginAsAdmin() throws IOException {
        return login("admin", "admin");
    }

    /**
     * Submits the primary button, falling back to the first submit control.
     * EPS forms use both HtmlButton and HtmlSubmitInput over time.
     */
    public HtmlPage submit(final HtmlForm form) throws IOException {
        List<HtmlElement> buttons = form.getElementsByAttribute("button", "type", "submit");
        if (buttons.isEmpty()) {
            buttons = new ArrayList<>(form.getElementsByTagName("button"));
        }
        if (buttons.isEmpty()) {
            buttons = form.getElementsByAttribute("input", "type", "submit");
        }
        if (buttons.isEmpty()) {
            throw new IllegalArgumentException("Form " + form.getNameAttribute()
                    + " has no submit button");
        }

        HtmlElement selected = buttons.get(0);
        for (final HtmlElement button : buttons) {
            if (button.getAttribute("class").contains("btn-primary")) {
                selected = button;
                break;
            }
        }
        return asHtml(selected.click(), form.getActionAttribute());
    }

    public static void setRadio(final HtmlForm form, final String name, final String value) {
        for (final HtmlRadioButtonInput radio : form.getRadioButtonsByName(name)) {
            if (value.equals(radio.getValueAttribute())) {
                radio.setChecked(true);
                return;
            }
        }
        throw new IllegalArgumentException("No radio button " + name + " with value " + value);
    }

    public static void setCheckbox(final HtmlForm form, final String name, final boolean checked) {
        final HtmlCheckBoxInput checkbox = form.getInputByName(name);
        checkbox.setChecked(checked);
    }

    public static void setSelect(final HtmlForm form, final String name, final String value) {
        final HtmlSelect select = form.getSelectByName(name);
        final HtmlOption option = select.getOptionByValue(value);
        if (option == null) {
            throw new IllegalArgumentException("No select option " + name + " with value " + value);
        }
        select.setSelectedAttribute(option, true);
    }

    private String url(final String path) {
        if (path.startsWith("http://") || path.startsWith("https://")) {
            return path;
        }
        return baseUrl + (path.startsWith("/") ? path : "/" + path);
    }

    private static HtmlPage asHtml(final Page page, final String path) {
        if (!(page instanceof HtmlPage)) {
            throw new IllegalStateException("Expected an HTML page at " + path + " but got "
                    + page.getClass().getName() + ": "
                    + page.getWebResponse().getContentAsString());
        }
        return (HtmlPage) page;
    }

    @Override
    public void close() {
        client.close();
    }
}
