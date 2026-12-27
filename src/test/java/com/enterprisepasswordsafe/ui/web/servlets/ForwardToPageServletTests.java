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

package com.enterprisepasswordsafe.ui.web.servlets;

import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.w3c.dom.Document;
import org.w3c.dom.Element;
import org.w3c.dom.Node;
import org.w3c.dom.NodeList;

import javax.servlet.RequestDispatcher;
import javax.servlet.ServletException;
import javax.servlet.ServletConfig;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import javax.xml.parsers.DocumentBuilderFactory;
import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Properties;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * Tests for {@link ForwardToPageServlet}: the forwarding behaviour itself,
 * and the {@code web.xml} wiring that replaced the cluster of forward-only
 * stub servlets.
 *
 * <p>
 * The wiring tests parse {@code WEB-INF/web.xml} and the Spring properties from
 * the source tree (see {@code //src/main/webapp:webapp_files}), so they also
 * guard against a mapping losing its {@code jsp} init-param or pointing at a
 * page that does not exist.
 * </p>
 */
@ExtendWith(MockitoExtension.class)
public class ForwardToPageServletTests {

    @Mock
    HttpServletRequest request;
    @Mock
    HttpServletResponse response;
    @Mock
    RequestDispatcher dispatcher;
    @Mock
    ServletConfig config;

    /**
     * The URL patterns of the former forward-only stub servlets, mapped to
     * the JSP page each one used to forward to.
     */
    private static final Map<String, String> LEGACY_FORWARD_ONLY_MAPPINGS =
            new LinkedHashMap<>();

    static {
        LEGACY_FORWARD_ONLY_MAPPINGS.put("/admin/ImportUserFile", "/admin/import_users.jsp");
        LEGACY_FORWARD_ONLY_MAPPINGS.put("/admin/ImportGroupFile", "/admin/import_groups.jsp");
        LEGACY_FORWARD_ONLY_MAPPINGS.put("/subadmin/ImportPasswordFile", "/subadmin/import_passwords.jsp");
        LEGACY_FORWARD_ONLY_MAPPINGS.put("/admin/CreateGroup", "/admin/new_group.jsp");
        LEGACY_FORWARD_ONLY_MAPPINGS.put("/admin/PasswordRestrictionsAddStage1", "/admin/pr_add.jsp");
    }

    /**
     * Locates the webapp source tree. Under Bazel, tests run with the runfiles
     * root as working directory, where main-repo sources live under
     * {@code _main/}; under an IDE the working directory is the project root.
     */
    private static Path findWebappRoot() {
        for (Path candidate : new Path[] {
                Path.of("src/main/webapp"),
                Path.of("_main/src/main/webapp") }) {
            if (Files.isDirectory(candidate)) {
                return candidate;
            }
        }

        throw new IllegalStateException(
                "Could not find the webapp source tree (src/main/webapp).");
    }

    private static final Path WEBAPP_ROOT = findWebappRoot();

    private static Document webApp;
    private static Properties springProperties;

    @BeforeAll
    public static void parseWebXml() throws Exception {
        DocumentBuilderFactory factory = DocumentBuilderFactory.newInstance();
        webApp = factory.newDocumentBuilder()
                .parse(WEBAPP_ROOT.resolve("WEB-INF/web.xml").toFile());

        springProperties = new Properties();
        try (InputStream input = openSpringProperties()) {
            if (input != null) {
                springProperties.load(input);
            }
        }
    }

    private static InputStream openSpringProperties() throws IOException {
        InputStream resource = ForwardToPageServletTests.class
                .getResourceAsStream("/application.properties");
        if (resource != null) {
            return resource;
        }
        for (Path candidate : new Path[] {
                Path.of("src/main/resources/application.properties"),
                Path.of("_main/src/main/resources/application.properties") }) {
            if (Files.isRegularFile(candidate)) {
                return Files.newInputStream(candidate);
            }
        }
        return null;
    }

    @Test
    public void forwardsGetToTheConfiguredPage() throws Exception {
        when(config.getInitParameter(ForwardToPageServlet.JSP_PATH_PARAMETER))
                .thenReturn("/admin/import_users.jsp");
        when(request.getMethod()).thenReturn("GET");
        when(request.getRequestDispatcher("/admin/import_users.jsp")).thenReturn(dispatcher);

        ForwardToPageServlet servlet = new ForwardToPageServlet();
        servlet.init(config);
        servlet.service(request, response);

        verify(dispatcher).forward(request, response);
    }

    @Test
    public void forwardsPostToTheConfiguredPage() throws Exception {
        when(config.getInitParameter(ForwardToPageServlet.JSP_PATH_PARAMETER))
                .thenReturn("/admin/import_users.jsp");
        when(request.getMethod()).thenReturn("POST");
        when(request.getRequestDispatcher("/admin/import_users.jsp")).thenReturn(dispatcher);

        ForwardToPageServlet servlet = new ForwardToPageServlet();
        servlet.init(config);
        servlet.service(request, response);

        verify(dispatcher).forward(request, response);
    }

    @Test
    public void initFailsWithoutTheJspParam() {
        when(config.getInitParameter(ForwardToPageServlet.JSP_PATH_PARAMETER))
                .thenReturn(null);

        ForwardToPageServlet servlet = new ForwardToPageServlet();

        assertThrows(ServletException.class, () -> servlet.init(config));
    }

    @Test
    public void initFailsWithABlankJspParam() {
        when(config.getInitParameter(ForwardToPageServlet.JSP_PATH_PARAMETER))
                .thenReturn("   ");

        ForwardToPageServlet servlet = new ForwardToPageServlet();

        assertThrows(ServletException.class, () -> servlet.init(config));
    }

    /**
     * The five URL patterns that used to be served by dedicated forward-only
     * stub servlets must still exist and now be served by
     * {@link ForwardToPageServlet} with the same target page, so no links
     * break and no page is lost in the consolidation.
     */
    @Test
    public void legacyForwardOnlyMappingsUseTheParameterisedServlet() {
        for (Map.Entry<String, String> entry : LEGACY_FORWARD_ONLY_MAPPINGS.entrySet()) {
            String urlPattern = entry.getKey();

            String springJsp = springJspForUrlPattern(urlPattern);
            if (springJsp != null) {
                assertEquals(entry.getValue(), springJsp,
                        urlPattern + " should forward to " + entry.getValue());
                continue;
            }

            String servletName = servletNameForUrlPattern(urlPattern);
            assertNotNull(servletName, "web.xml has no servlet-mapping for " + urlPattern);

            Element servlet = servletDeclaration(servletName);
            assertNotNull(servlet, "web.xml has no <servlet> declaration for " + servletName);

            assertEquals(ForwardToPageServlet.class.getName(),
                    childText(servlet, "servlet-class"),
                    urlPattern + " should be served by " + ForwardToPageServlet.class.getName());
            assertEquals(entry.getValue(),
                    initParams(servlet).get(ForwardToPageServlet.JSP_PATH_PARAMETER),
                    urlPattern + " should forward to " + entry.getValue());
        }
    }

    /**
     * Every {@link ForwardToPageServlet} mapping in web.xml or Spring
     * properties must name a JSP page that actually exists in the webapp tree,
     * so a typo in an init-param fails this test rather than producing a
     * runtime 404.
     */
    @Test
    public void everyForwardToPageServletTargetJspExists() {
        NodeList servlets = webApp.getElementsByTagName("servlet");

        for (int i = 0; i < servlets.getLength(); i++) {
            Element servlet = (Element) servlets.item(i);
            if (!ForwardToPageServlet.class.getName().equals(childText(servlet, "servlet-class"))) {
                continue;
            }

            assertTargetJspExists(childText(servlet, "servlet-name"),
                    initParams(servlet).get(ForwardToPageServlet.JSP_PATH_PARAMETER));
        }

        for (String key : springProperties.stringPropertyNames()) {
            if (!key.matches("eps\\.web\\.servlets\\[\\d+\\]\\.class-name")
                    || !ForwardToPageServlet.class.getName().equals(
                            springProperties.getProperty(key))) {
                continue;
            }
            String prefix = key.substring(0, key.length() - "class-name".length());
            assertTargetJspExists(springProperties.getProperty(prefix + "name"),
                    springProperties.getProperty(prefix + "init-parameters.jsp"));
        }
    }

    private static void assertTargetJspExists(final String servletName, final String jsp) {
        assertNotNull(jsp, "servlet " + servletName + " is missing the '"
                + ForwardToPageServlet.JSP_PATH_PARAMETER + "' init-param");
        assertFalse(jsp.isBlank(), "servlet " + servletName + " has a blank '"
                + ForwardToPageServlet.JSP_PATH_PARAMETER + "' init-param");

        File target = WEBAPP_ROOT.resolve(jsp.substring(1)).toFile();
        assertTrue(target.isFile(), "servlet " + servletName + " forwards to " + jsp
                + ", which does not exist in the webapp tree");
    }

    private static String springJspForUrlPattern(final String urlPattern) {
        for (String key : springProperties.stringPropertyNames()) {
            if (!key.startsWith("eps.web.servlets[") || !key.contains("].mappings[")
                    || !urlPattern.equals(springProperties.getProperty(key))) {
                continue;
            }
            String prefix = key.substring(0, key.indexOf("].mappings[") + 2);
            if (ForwardToPageServlet.class.getName().equals(
                    springProperties.getProperty(prefix + "class-name"))) {
                return springProperties.getProperty(prefix + "init-parameters.jsp");
            }
        }
        return null;
    }

    private static String servletNameForUrlPattern(final String urlPattern) {
        NodeList mappings = webApp.getElementsByTagName("servlet-mapping");
        for (int i = 0; i < mappings.getLength(); i++) {
            Element mapping = (Element) mappings.item(i);
            if (urlPattern.equals(childText(mapping, "url-pattern"))) {
                return childText(mapping, "servlet-name");
            }
        }
        return null;
    }

    private static Element servletDeclaration(final String servletName) {
        NodeList servlets = webApp.getElementsByTagName("servlet");
        for (int i = 0; i < servlets.getLength(); i++) {
            Element servlet = (Element) servlets.item(i);
            if (servletName.equals(childText(servlet, "servlet-name"))) {
                return servlet;
            }
        }
        return null;
    }

    private static Map<String, String> initParams(final Element servlet) {
        Map<String, String> params = new LinkedHashMap<>();

        NodeList children = servlet.getChildNodes();
        for (int i = 0; i < children.getLength(); i++) {
            Node node = children.item(i);
            if (node.getNodeType() == Node.ELEMENT_NODE
                    && "init-param".equals(node.getNodeName())) {
                Element param = (Element) node;
                String name = childText(param, "param-name");
                if (name != null) {
                    params.put(name, childText(param, "param-value"));
                }
            }
        }

        return params;
    }

    /**
     * The trimmed text of the first direct child element with the given name.
     */
    private static String childText(final Element parent, final String tagName) {
        NodeList children = parent.getChildNodes();
        for (int i = 0; i < children.getLength(); i++) {
            Node node = children.item(i);
            if (node.getNodeType() == Node.ELEMENT_NODE && tagName.equals(node.getNodeName())) {
                return node.getTextContent().trim();
            }
        }
        return null;
    }
}