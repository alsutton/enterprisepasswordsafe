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

import org.junit.jupiter.api.Test;
import org.w3c.dom.Document;
import org.w3c.dom.Element;
import org.w3c.dom.Node;
import org.w3c.dom.NodeList;

import javax.servlet.annotation.WebServlet;
import javax.xml.parsers.DocumentBuilderFactory;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Properties;
import java.util.Set;
import java.util.TreeMap;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Collectors;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.fail;

/** Ensures the legacy and Spring registration sources describe the same web app. */
public class ServletRegistrationCharacterizationTests {

    private static final String MANIFEST_RESOURCE = "/servlet-registration-manifest.tsv";
    private static final String MANIFEST_FILE =
            "src/test/resources/servlet-registration-manifest.tsv";
    private static final Pattern SPRING_PROPERTY = Pattern.compile(
            "^eps\\.web\\.(servlets|filters)\\[(\\d+)\\]\\.(.+)$");
    private static final Pattern MAPPING_SETTING = Pattern.compile(
            "^mappings?\\[(\\d+)\\]$");

    private static final Path WEBAPP_ROOT = findWebappRoot();

    @Test
    public void manifestContainsTheCompleteLegacyInventory() throws Exception {
        List<Entry> manifest = readManifest();
        assertEquals(101, count(manifest, "servlet"));
        assertEquals(102, mappingCount(manifest, "servlet"));
        assertEquals(10, count(manifest, "filter"));
        assertEquals(16, mappingCount(manifest, "filter"));
        assertEquals(1, count(manifest, "annotation"));
    }

    @Test
    public void legacyRegistrationSourcesAreEmpty() throws Exception {
        assertEquals(List.of(), readWebXmlRegistrations());
        assertEquals(List.of(), readAnnotationRegistrations());
    }

    @Test
    public void currentRegistrationsMatchTheManifest() throws Exception {
        List<Entry> expected = readManifest();
        List<Entry> webXml = readWebXmlRegistrations();
        List<Entry> annotations = readAnnotationRegistrations();
        List<Entry> spring = readSpringRegistrations();

        List<Entry> actual = new ArrayList<>(webXml);
        actual.addAll(annotations);
        actual.addAll(spring);
        assertNoDuplicateServletRoutes(actual);
        assertEquals(canonical(expected), canonical(actual),
                "combined web.xml, Spring, and annotation registrations differ from the manifest");

        // Each source retains its own ordering rules during a partial migration.
        assertFilterOrder(expected, webXml, "web.xml");
        assertFilterOrder(expected, spring, "Spring");
    }

    private static Path findWebappRoot() {
        for (Path candidate : new Path[] {
                Path.of("src/main/webapp"), Path.of("_main/src/main/webapp") }) {
            if (Files.isDirectory(candidate)) {
                return candidate;
            }
        }
        throw new IllegalStateException("Could not find the webapp source tree");
    }

    private static List<Entry> readManifest() throws IOException {
        String contents;
        try (InputStream input = openManifest()) {
            contents = new String(input.readAllBytes(), StandardCharsets.UTF_8);
        }
        List<Entry> result = new ArrayList<>();
        for (String line : contents.split("\\R")) {
            if (line.isBlank() || line.startsWith("#")) {
                continue;
            }
            String[] columns = line.split("\\t", -1);
            if (columns.length != 6) {
                throw new IOException("Manifest row must have six TSV columns: " + line);
            }
            if ("record_type".equals(columns[0])) {
                continue;
            }
            result.add(new Entry(columns[0], columns[1], columns[2],
                    parseList(columns[3]), parseInitParams(columns[4]),
                    Integer.parseInt(columns[5])));
        }
        return result;
    }

    private static InputStream openManifest() throws IOException {
        InputStream resource = ServletRegistrationCharacterizationTests.class
                .getResourceAsStream(MANIFEST_RESOURCE);
        if (resource != null) {
            return resource;
        }
        for (Path candidate : new Path[] {
                Path.of(MANIFEST_FILE), Path.of("_main/" + MANIFEST_FILE) }) {
            if (Files.isRegularFile(candidate)) {
                return Files.newInputStream(candidate);
            }
        }
        throw new IOException("Could not find " + MANIFEST_RESOURCE + " or " + MANIFEST_FILE);
    }

    private static List<Entry> readWebXmlRegistrations() throws Exception {
        DocumentBuilderFactory factory = DocumentBuilderFactory.newInstance();
        factory.setNamespaceAware(true);
        Document document = factory.newDocumentBuilder()
                .parse(WEBAPP_ROOT.resolve("WEB-INF/web.xml").toFile());
        Element root = document.getDocumentElement();

        Map<String, List<String>> servletMappings = new HashMap<>();
        for (Element mapping : childElements(root, "servlet-mapping")) {
            String name = childText(mapping, "servlet-name");
            servletMappings.computeIfAbsent(name, ignored -> new ArrayList<>())
                    .addAll(urlPatterns(mapping));
        }
        List<Entry> result = new ArrayList<>();
        for (Element servlet : childElements(root, "servlet")) {
            String name = childText(servlet, "servlet-name");
            result.add(new Entry("servlet", name, childText(servlet, "servlet-class"),
                    servletMappings.getOrDefault(name, List.of()), initParams(servlet), 0));
        }

        Map<String, Integer> filterOrders = new HashMap<>();
        int order = 0;
        for (Element mapping : childElements(root, "filter-mapping")) {
            order++;
            filterOrders.put(childText(mapping, "filter-name"), order);
        }
        Map<String, List<String>> filterMappings = new HashMap<>();
        for (Element mapping : childElements(root, "filter-mapping")) {
            String name = childText(mapping, "filter-name");
            filterMappings.computeIfAbsent(name, ignored -> new ArrayList<>())
                    .addAll(urlPatterns(mapping));
        }
        for (Element filter : childElements(root, "filter")) {
            String name = childText(filter, "filter-name");
            result.add(new Entry("filter", name, childText(filter, "filter-class"),
                    filterMappings.getOrDefault(name, List.of()), initParams(filter),
                    filterOrders.getOrDefault(name, 0)));
        }
        return result;
    }

    private static List<Entry> readAnnotationRegistrations() {
        WebServlet annotation = InitialiseDatabaseServlet.class.getAnnotation(WebServlet.class);
        if (annotation == null) {
            return List.of();
        }
        String[] urls = annotation.urlPatterns().length > 0
                ? annotation.urlPatterns() : annotation.value();
        return List.of(new Entry("annotation", annotation.name(),
                InitialiseDatabaseServlet.class.getName(), List.of(urls), Map.of(), 0));
    }

    private static List<Entry> readSpringRegistrations() throws IOException {
        Properties properties = new Properties();
        try (InputStream input = openSpringProperties()) {
            if (input == null) {
                return List.of();
            }
            properties.load(input);
        }

        Map<String, Spec> specs = new TreeMap<>();
        for (String key : properties.stringPropertyNames()) {
            Matcher matcher = SPRING_PROPERTY.matcher(key);
            if (!matcher.matches()) {
                continue;
            }
            String kind = matcher.group(1);
            int index = Integer.parseInt(matcher.group(2));
            Spec spec = specs.computeIfAbsent(kind + "[" + index + "]",
                    ignored -> new Spec(kind, index));
            applyPropertySetting(spec, matcher.group(3), properties.getProperty(key));
        }

        List<Spec> ordered = new ArrayList<>(specs.values());
        ordered.sort(Comparator.comparingInt(spec -> spec.index));
        List<Entry> result = new ArrayList<>();
        for (Spec spec : ordered) {
            if (spec.name == null || spec.name.isBlank() || spec.className == null
                    || spec.className.isBlank()) {
                throw new IllegalArgumentException("Incomplete Spring registration " + spec);
            }
            List<String> urls = new ArrayList<>(spec.urls);
            urls.addAll(spec.indexedUrls.values());
            result.add(new Entry(spec.kind.equals("servlets") ? "servlet" : "filter",
                    spec.name, spec.className, urls, spec.initParams, spec.order));
        }
        return result;
    }

    private static InputStream openSpringProperties() throws IOException {
        InputStream resource = ServletRegistrationCharacterizationTests.class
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

    private static void applyPropertySetting(Spec spec, String setting, String value) {
        String normalized = setting.toLowerCase(Locale.ROOT).replace("-", "").replace("_", "");
        if (normalized.equals("name")) {
            spec.name = value;
        } else if (normalized.equals("classname")) {
            spec.className = value;
        } else if (normalized.equals("order")) {
            spec.order = Integer.parseInt(value);
        } else {
            Matcher mapping = MAPPING_SETTING.matcher(normalized);
            if (mapping.matches()) {
                spec.indexedUrls.put(Integer.parseInt(mapping.group(1)), value.trim());
                return;
            }
            if (normalized.equals("mappings") || normalized.equals("mapping")
                    || normalized.equals("urls") || normalized.equals("urlpatterns")) {
                spec.urls.addAll(List.of(value.trim().split("[,\\s]+")));
                return;
            }
            String lower = setting.toLowerCase(Locale.ROOT);
            for (String prefix : new String[] {
                    "init-parameters.", "init-params.", "initparams.", "initparam.", "init." }) {
                if (lower.startsWith(prefix)) {
                    spec.initParams.put(setting.substring(prefix.length()), value);
                    return;
                }
            }
        }
    }

    private static void assertNoDuplicateServletRoutes(List<Entry> entries) {
        Map<String, String> routes = new HashMap<>();
        for (Entry entry : entries) {
            if (!entry.type().equals("servlet") && !entry.type().equals("annotation")) {
                continue;
            }
            for (String url : entry.mappings()) {
                String previous = routes.putIfAbsent(url, entry.type() + " " + entry.name());
                if (previous != null) {
                    fail("Duplicate servlet route " + url + " registered by " + previous
                            + " and " + entry.type() + " " + entry.name());
                }
            }
        }
    }

    private static void assertFilterOrder(List<Entry> expected, List<Entry> actual,
            String source) {
        Set<String> names = actual.stream().filter(entry -> entry.type().equals("filter"))
                .map(Entry::name).collect(Collectors.toSet());
        List<String> expectedOrder = expected.stream()
                .filter(entry -> entry.type().equals("filter") && names.contains(entry.name()))
                .sorted(Comparator.comparingInt(Entry::order)).map(Entry::name)
                .collect(Collectors.toList());
        List<String> actualOrder = actual.stream()
                .filter(entry -> entry.type().equals("filter"))
                .sorted(Comparator.comparingInt(Entry::order)).map(Entry::name)
                .collect(Collectors.toList());
        assertEquals(expectedOrder, actualOrder, source + " filter order differs from the manifest");
    }

    private static List<Signature> canonical(List<Entry> entries) {
        List<Signature> result = new ArrayList<>();
        for (Entry entry : entries) {
            String type = entry.type().equals("annotation") ? "servlet" : entry.type();
            result.add(new Signature(type, entry.name(), entry.className(),
                    String.join(",", entry.mappings()), initParamSignature(entry.initParams())));
        }
        result.sort(Comparator.comparing(Signature::type).thenComparing(Signature::name)
                .thenComparing(Signature::className).thenComparing(Signature::mappings)
                .thenComparing(Signature::initParams));
        return result;
    }

    private static String initParamSignature(Map<String, String> params) {
        return params.entrySet().stream().sorted(Map.Entry.comparingByKey())
                .map(entry -> entry.getKey() + "=" + entry.getValue())
                .collect(Collectors.joining(";"));
    }

    private static int count(List<Entry> entries, String type) {
        return (int) entries.stream().filter(entry -> entry.type().equals(type)).count();
    }

    private static int mappingCount(List<Entry> entries, String type) {
        return entries.stream().filter(entry -> entry.type().equals(type))
                .mapToInt(entry -> entry.mappings().size()).sum();
    }

    private static List<String> parseList(String value) {
        return value.isEmpty() ? List.of() : List.of(value.split(",", -1));
    }

    private static Map<String, String> parseInitParams(String value) {
        Map<String, String> result = new LinkedHashMap<>();
        if (!value.isEmpty()) {
            for (String parameter : value.split(";")) {
                int equals = parameter.indexOf('=');
                if (equals < 1) {
                    throw new IllegalArgumentException("Invalid manifest init-param: " + parameter);
                }
                result.put(parameter.substring(0, equals), parameter.substring(equals + 1));
            }
        }
        return result;
    }

    private static List<Element> childElements(Element parent, String name) {
        List<Element> result = new ArrayList<>();
        NodeList children = parent.getChildNodes();
        for (int i = 0; i < children.getLength(); i++) {
            Node child = children.item(i);
            if (child.getNodeType() == Node.ELEMENT_NODE && name.equals(localName(child))) {
                result.add((Element) child);
            }
        }
        return result;
    }

    private static String childText(Element parent, String name) {
        List<Element> children = childElements(parent, name);
        return children.isEmpty() ? "" : children.get(0).getTextContent().trim();
    }

    private static List<String> urlPatterns(Element mapping) {
        return childElements(mapping, "url-pattern").stream()
                .map(element -> element.getTextContent().trim()).collect(Collectors.toList());
    }

    private static String localName(Node node) {
        String localName = node.getLocalName();
        if (localName != null) {
            return localName;
        }
        String nodeName = node.getNodeName();
        int colon = nodeName.indexOf(':');
        return colon < 0 ? nodeName : nodeName.substring(colon + 1);
    }

    private static Map<String, String> initParams(Element parent) {
        Map<String, String> result = new LinkedHashMap<>();
        for (Element parameter : childElements(parent, "init-param")) {
            result.put(childText(parameter, "param-name"),
                    childText(parameter, "param-value"));
        }
        return result;
    }

    private record Entry(String type, String name, String className, List<String> mappings,
                         Map<String, String> initParams, int order) { }

    private record Signature(String type, String name, String className,
                             String mappings, String initParams) { }

    private static final class Spec {
        private final String kind;
        private final int index;
        private String name;
        private String className;
        private int order;
        private final List<String> urls = new ArrayList<>();
        private final Map<Integer, String> indexedUrls = new TreeMap<>();
        private final Map<String, String> initParams = new TreeMap<>();

        private Spec(String kind, int index) {
            this.kind = kind;
            this.index = index;
        }

        @Override
        public String toString() {
            return kind + "[" + index + "] " + name;
        }
    }
}
