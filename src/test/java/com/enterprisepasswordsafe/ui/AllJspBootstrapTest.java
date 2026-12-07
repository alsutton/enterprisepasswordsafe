package com.enterprisepasswordsafe.ui;

import org.junit.jupiter.api.Test;
import org.w3c.dom.Document;
import org.w3c.dom.Element;
import org.w3c.dom.Node;
import org.w3c.dom.NodeList;

import javax.xml.parsers.DocumentBuilderFactory;
import java.io.File;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Collectors;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Verifies that every page served by the web application delivers the
 * Bootstrap stylesheet.
 *
 * <p>
 * The application renders its pages through SiteMesh decorators (see
 * WEB-INF/decorators.xml): most JSPs are content wrapped in a decorator
 * that supplies the stylesheet, so they neither reference
 * {@code bootstrap.min.css} themselves nor should they. A JSP therefore
 * passes this check when either:
 * </p>
 *
 * <ul>
 * <li>it includes {@code bootstrap.min.css} directly (standalone pages),
 * or</li>
 * <li>its URL is covered by a SiteMesh decorator that includes
 * {@code bootstrap.min.css}.</li>
 * </ul>
 *
 * <p>
 * Decorator JSPs must include the stylesheet directly (enforced by
 * {@link #decoratorsIncludeBootstrapCss()}). JSP fragments under WEB-INF
 * are pulled into other pages with JSP includes and are never rendered on
 * their own, so they are not checked.
 * </p>
 */
public class AllJspBootstrapTest {

    private static final String BOOTSTRAP_CSS = "bootstrap.min.css";
    private static final String DECORATORS_DIR = "WEB-INF/decorators";
    private static final String DECORATORS_XML = "WEB-INF/decorators.xml";

    /**
     * Matches a class attribute, whatever its quoting style.
     */
    private static final Pattern CLASS_ATTRIBUTE =
            Pattern.compile("class\\s*=\\s*\"([^\"]*)\"");

    /**
     * Patterns for Bootstrap 4/5-only class names. The application bundles
     * Bootstrap 3.3.7, so these classes have no effect and pages must use
     * Bootstrap 3 classes (or eps.css) instead.
     */
    private static final Pattern[] BOOTSTRAP_4_OR_5_ONLY_CLASS_PATTERNS = {
            // Spacing utilities, e.g. mt-5, mb-3, px-2, mx-auto (Bootstrap 4+).
            Pattern.compile("(?<![A-Za-z0-9_-])(?:[mptb][trblxy]?)-(?:[0-9]+|auto)(?![A-Za-z0-9_-])"),
            // Display utilities, e.g. d-none, d-flex (Bootstrap 4+).
            Pattern.compile("(?<![A-Za-z0-9_-])d-(?:none|inline|block|flex|inline-block|table|grid)(?![A-Za-z0-9_-])"),
            // Width/height utilities, e.g. w-100, h-50 (Bootstrap 4+).
            Pattern.compile("(?<![A-Za-z0-9_-])[wh]-[0-9]+(?![A-Za-z0-9_-])"),
            // Form helpers renamed/added in Bootstrap 4, e.g. form-label,
            // form-text (Bootstrap 4+).
            Pattern.compile("(?<![A-Za-z0-9_-])form-(?:label|text)(?![A-Za-z0-9_-])"),
    };

    /**
     * Locates the webapp source tree. Under Bazel, tests run with the runfiles
     * root as working directory, where main-repo sources live under
     * {@code _main/}; under Gradle or an IDE the working directory is the
     * project root.
     */
    private static final Path JSP_ROOT = findWebappRoot();

    private static Path findWebappRoot() {
        for (Path candidate : new Path[] {
                Paths.get("src/main/webapp"),
                Paths.get("_main/src/main/webapp") }) {
            if (Files.isDirectory(candidate)) {
                return candidate;
            }
        }
        return Paths.get("src/main/webapp");
    }

    /**
     * A SiteMesh decorator: the JSP that wraps page content, plus the URL
     * patterns it is applied to.
     */
    private static final class Decorator {
        private final Path page;
        private final List<String> patterns;

        private Decorator(Path page, List<String> patterns) {
            this.page = page;
            this.patterns = patterns;
        }

        private boolean covers(String urlPath) {
            for (String pattern : patterns) {
                if (matchesPattern(pattern, urlPath)) {
                    return true;
                }
            }
            return false;
        }
    }

    @Test
    public void decoratorsIncludeBootstrapCss() throws Exception {
        for (Decorator decorator : loadDecorators()) {
            assertTrue(Files.readString(decorator.page).contains(BOOTSTRAP_CSS),
                    decorator.page + " is a SiteMesh decorator but does not include "
                            + BOOTSTRAP_CSS);
        }
    }

    @Test
    public void allJspFilesReceiveBootstrapCss() throws Exception {
        List<Decorator> decorators = loadDecorators();
        List<String> excludes = loadExcludePatterns();

        List<Path> jspFiles = Files.walk(JSP_ROOT)
                .filter(p -> p.toString().endsWith(".jsp"))
                .sorted()
                .collect(Collectors.toList());
        assertFalse(jspFiles.isEmpty(), "no JSP files found under " + JSP_ROOT);

        for (Path jsp : jspFiles) {
            Path relative = JSP_ROOT.relativize(jsp);

            // Decorators are checked by decoratorsIncludeBootstrapCss(); other
            // WEB-INF JSPs are fragments included into other pages and never
            // rendered on their own.
            if (relative.startsWith("WEB-INF")) {
                continue;
            }

            String urlPath = "/" + relative.toString().replace(File.separatorChar, '/');
            boolean decorated = !matchesAny(excludes, urlPath)
                    && coveredByDecoratorContainingCss(decorators, urlPath);
            boolean includesCss = Files.readString(jsp).contains(BOOTSTRAP_CSS);

            assertTrue(includesCss || decorated, jsp + " does not include " + BOOTSTRAP_CSS
                    + " and is not wrapped in a decorator that includes it (see "
                    + JSP_ROOT.resolve(DECORATORS_XML) + ")");
        }
    }

    @Test
    public void jspPagesDoNotUseBootstrap4Or5OnlyClasses() throws Exception {
        // The application bundles Bootstrap 3.3.7. Classes that only exist
        // in Bootstrap 4 or 5 silently do nothing, so pages must not use
        // them (see issue #2).
        List<Path> jspFiles = Files.walk(JSP_ROOT)
                .filter(p -> p.toString().endsWith(".jsp"))
                .sorted()
                .collect(Collectors.toList());
        assertFalse(jspFiles.isEmpty(), "no JSP files found under " + JSP_ROOT);

        for (Path jsp : jspFiles) {
            Matcher classAttribute = CLASS_ATTRIBUTE.matcher(Files.readString(jsp));
            while (classAttribute.find()) {
                for (String className : classAttribute.group(1).trim().split("\\s+")) {
                    if (className.isEmpty()) {
                        continue;
                    }
                    for (Pattern forbidden : BOOTSTRAP_4_OR_5_ONLY_CLASS_PATTERNS) {
                        assertFalse(forbidden.matcher(className).find(),
                                jsp + " uses the Bootstrap 4/5-only class \"" + className
                                        + "\" which does not exist in the bundled "
                                        + "Bootstrap 3.3.7");
                    }
                }
            }
        }
    }

    /** True if some decorator covering the URL supplies the stylesheet. */
    private static boolean coveredByDecoratorContainingCss(
            List<Decorator> decorators, String urlPath) throws Exception {
        for (Decorator decorator : decorators) {
            if (decorator.covers(urlPath)
                    && Files.readString(decorator.page).contains(BOOTSTRAP_CSS)) {
                return true;
            }
        }
        return false;
    }

    private static List<Decorator> loadDecorators() throws Exception {
        Document document = parseDecoratorsXml();
        Path decoratorsDir = JSP_ROOT.resolve(DECORATORS_DIR);

        List<Decorator> decorators = new ArrayList<>();
        NodeList nodes = document.getElementsByTagName("decorator");
        for (int i = 0; i < nodes.getLength(); i++) {
            Element decorator = (Element) nodes.item(i);
            String page = decorator.getAttribute("page");
            if (page.isEmpty()) {
                throw new IllegalStateException("<decorator> without a page attribute in "
                        + JSP_ROOT.resolve(DECORATORS_XML));
            }
            decorators.add(new Decorator(
                    decoratorsDir.resolve(page), childTexts(decorator, "pattern")));
        }
        return decorators;
    }

    private static List<String> loadExcludePatterns() throws Exception {
        Document document = parseDecoratorsXml();
        List<String> excludes = new ArrayList<>();
        NodeList nodes = document.getElementsByTagName("excludes");
        for (int i = 0; i < nodes.getLength(); i++) {
            excludes.addAll(childTexts((Element) nodes.item(i), "pattern"));
        }
        return excludes;
    }

    private static Document parseDecoratorsXml() throws Exception {
        Path config = JSP_ROOT.resolve(DECORATORS_XML);
        assertTrue(Files.isRegularFile(config), config + " not found");

        DocumentBuilderFactory factory = DocumentBuilderFactory.newInstance();
        // The configuration ships with the repository; keep the parser strict
        // regardless (no doctypes or external entities).
        factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
        return factory.newDocumentBuilder().parse(config.toFile());
    }

    private static List<String> childTexts(Element parent, String tagName) {
        List<String> texts = new ArrayList<>();
        NodeList children = parent.getChildNodes();
        for (int i = 0; i < children.getLength(); i++) {
            Node child = children.item(i);
            if (child instanceof Element && tagName.equals(((Element) child).getTagName())) {
                texts.add(((Element) child).getTextContent().trim());
            }
        }
        return texts;
    }

    private static boolean matchesAny(List<String> patterns, String urlPath) {
        for (String pattern : patterns) {
            if (matchesPattern(pattern, urlPath)) {
                return true;
            }
        }
        return false;
    }

    /**
     * Matches a SiteMesh URL pattern against a request path. Supports the
     * syntax used by WEB-INF/decorators.xml: exact paths and trailing
     * wildcards ("/admin/*" matches everything below /admin/, "/*" matches
     * everything).
     */
    private static boolean matchesPattern(String pattern, String urlPath) {
        if (pattern.endsWith("*")) {
            return urlPath.startsWith(pattern.substring(0, pattern.length() - 1));
        }
        return pattern.equals(urlPath);
    }
}