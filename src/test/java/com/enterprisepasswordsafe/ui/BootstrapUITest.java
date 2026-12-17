package com.enterprisepasswordsafe.ui;

import org.junit.jupiter.api.Test;
import java.nio.file.Files;
import java.nio.file.Path;
import static org.junit.jupiter.api.Assertions.assertTrue;

public class BootstrapUITest {

    /**
     * Locates the webapp source tree. Under Bazel, tests run with the runfiles
     * root as working directory, where main-repo sources live under
     * {@code _main/}; under an IDE the working directory is the
     * project root.
     */
    private static final Path LOGIN_JSP = findLoginJsp();

    private static Path findLoginJsp() {
        for (Path candidate : new Path[] {
                Path.of("src/main/webapp/login.jsp"),
                Path.of("_main/src/main/webapp/login.jsp") }) {
            if (Files.isRegularFile(candidate)) {
                return candidate;
            }
        }
        return Path.of("src/main/webapp/login.jsp");
    }

    @Test
    public void loginPageContainsBootstrapCss() throws Exception {
        String content = Files.readString(LOGIN_JSP);
        assertTrue(content.contains("bootstrap.min.css"),
            "login.jsp should include bootstrap.min.css");
    }
}