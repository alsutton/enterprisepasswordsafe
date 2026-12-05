package com.enterprisepasswordsafe.ui;

import org.junit.jupiter.api.Test;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import static org.junit.jupiter.api.Assertions.assertTrue;

public class BootstrapUITest {

    /**
     * Locates the webapp source tree. Under Bazel, tests run with the runfiles
     * root as working directory, where main-repo sources live under
     * {@code _main/}; under Gradle or an IDE the working directory is the
     * project root.
     */
    private static final Path LOGIN_JSP = findLoginJsp();

    private static Path findLoginJsp() {
        for (Path candidate : new Path[] {
                Paths.get("src/main/webapp/login.jsp"),
                Paths.get("_main/src/main/webapp/login.jsp") }) {
            if (Files.isRegularFile(candidate)) {
                return candidate;
            }
        }
        return Paths.get("src/main/webapp/login.jsp");
    }

    @Test
    public void loginPageContainsBootstrapCss() throws Exception {
        String content = Files.readString(LOGIN_JSP);
        assertTrue(content.contains("bootstrap.min.css"),
            "login.jsp should include bootstrap.min.css");
    }
}