package com.enterprisepasswordsafe.ui;

import org.junit.jupiter.api.Test;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.List;
import static org.junit.jupiter.api.Assertions.assertTrue;

public class AllJspBootstrapTest {

    private static final Path JSP_ROOT = Paths.get("src/main/webapp");

    @Test
    public void allJspFilesIncludeBootstrapCss() throws Exception {
        List<Path> jspFiles = Files.walk(JSP_ROOT)
                .filter(p -> p.toString().endsWith(".jsp"))
                .toList();

        for (Path jsp : jspFiles) {
            String content = Files.readString(jsp);
            assertTrue(content.contains("bootstrap.min.css"),
                    jsp + " does not include bootstrap.min.css");
        }
    }
}
