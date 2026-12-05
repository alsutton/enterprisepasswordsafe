package com.enterprisepasswordsafe.ui;

import org.junit.jupiter.api.Test;
import java.nio.file.Files;
import java.nio.file.Path;
import static org.junit.jupiter.api.Assertions.assertTrue;

public class BootstrapUITest {

    private static final String LOGIN_JSP = "src/main/webapp/login.jsp";

    @Test
    public void loginPageContainsBootstrapCss() throws Exception {
        String content = Files.readString(Path.of(LOGIN_JSP));
        assertTrue(content.contains("bootstrap.min.css"),
            "login.jsp should include bootstrap.min.css");
    }
}
