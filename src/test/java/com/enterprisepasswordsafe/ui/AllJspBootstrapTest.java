package com.enterprisepasswordsafe.ui;

import org.junit.jupiter.api.Test;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.List;
import java.util.stream.Collectors;
import static org.junit.jupiter.api.Assertions.assertTrue;

public class AllJspBootstrapTest {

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

    @Test
    public void allJspFilesIncludeBootstrapCss() throws Exception {
        List<Path> jspFiles = Files.walk(JSP_ROOT)
                .filter(p -> p.toString().endsWith(".jsp"))
                .collect(Collectors.toList());

        for (Path jsp : jspFiles) {
            String content = Files.readString(jsp);
            assertTrue(content.contains("bootstrap.min.css"),
                    jsp + " does not include bootstrap.min.css");
        }
    }
}