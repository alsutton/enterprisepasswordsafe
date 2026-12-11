package com.enterprisepasswordsafe.ui;

import org.junit.jupiter.api.Test;

import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.HashSet;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Pins the login form contract in {@code login.jsp}.
 *
 * <p>
 * The login form is the contract between the user interface and the rest of
 * the application: {@code VerifyLogin.doPost} reads the {@code username} and
 * {@code password} request parameters, and the HtmlUnit helper
 * {@code TestUtils.login} (used by the UI tests) locates the form by its
 * {@code logindetails} name. A Bootstrap 5 UI rewrite once changed the form to
 * POST {@code j_username}/{@code j_password} to {@code j_security_check} -- an
 * endpoint that has no mapping in {@code web.xml} and no {@code <login-config>}
 * -- which silently broke login in every deployment. These tests pin the form
 * wiring so a future change cannot break login again without being noticed.
 * </p>
 *
 * <p>
 * The checks are made against the JSP source (not a rendered page) so that
 * they run as plain unit tests without a deployed application or database.
 * </p>
 */
public class LoginFormTest {

    /**
     * Matches the opening {@code <form>} tag, including its attributes. The
     * action attribute holds an EL expression (no {@code >}), so this is safe.
     */
    private static final Pattern FORM_OPEN_TAG =
            Pattern.compile("<form\\b[^>]*>", Pattern.CASE_INSENSITIVE);

    /** Matches the whole {@code <form>...</form>} block (the login form). */
    private static final Pattern FORM_BLOCK =
            Pattern.compile("<form\\b[^>]*>.*?</form>",
                    Pattern.DOTALL | Pattern.CASE_INSENSITIVE);

    /** Matches an {@code <input>} tag. */
    private static final Pattern INPUT_TAG =
            Pattern.compile("<input\\b[^>]*>", Pattern.CASE_INSENSITIVE);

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

    /**
     * The form must POST the credentials to the {@code VerifyLogin} servlet and
     * be named {@code logindetails}. This is the exact wiring that the broken
     * Bootstrap 5 rewrite removed (it posted to the unmapped
     * {@code j_security_check} instead).
     */
    @Test
    public void loginFormPostsCredentialsToVerifyLoginServlet() throws Exception {
        String formTag = formOpeningTag();

        assertEquals("logindetails", attributeValue(formTag, "name"),
                "the login form must be named \"logindetails\" (TestUtils.login "
                        + "locates the form by that name)");

        String method = attributeValue(formTag, "method");
        assertTrue(method != null && method.equalsIgnoreCase("post"),
                "the login form must submit via POST (a GET would leak the password "
                        + "into the URL), but method=\"" + method + "\"");

        String action = attributeValue(formTag, "action");
        assertTrue(action != null && action.contains("VerifyLogin"),
                "the login form must post to the VerifyLogin servlet, but action=\""
                        + action + "\"");
    }

    /**
     * The form must collect the credentials under the parameter names that
     * {@code VerifyLogin.doPost} reads ({@code username} and {@code password}).
     */
    @Test
    public void loginFormCollectsUsernameAndPassword() throws Exception {
        Set<String> inputNames = inputNamesIn(loginFormBlock());

        assertTrue(inputNames.contains("username"),
                "the login form must have an input named \"username\" (VerifyLogin "
                        + "reads that parameter), but the form only has " + inputNames);
        assertTrue(inputNames.contains("password"),
                "the login form must have an input named \"password\" (VerifyLogin "
                        + "reads that parameter), but the form only has " + inputNames);
    }

    /** Returns the opening {@code <form>} tag from login.jsp. */
    private static String formOpeningTag() throws Exception {
        Matcher matcher = FORM_OPEN_TAG.matcher(Files.readString(LOGIN_JSP));
        assertTrue(matcher.find(), LOGIN_JSP + " should contain a <form> (the login form)");
        return matcher.group();
    }

    /** Returns the whole {@code <form>...</form>} block from login.jsp. */
    private static String loginFormBlock() throws Exception {
        Matcher matcher = FORM_BLOCK.matcher(Files.readString(LOGIN_JSP));
        assertTrue(matcher.find(), LOGIN_JSP + " should contain a <form> (the login form)");
        return matcher.group();
    }

    /** Collects the {@code name} attributes of all {@code <input>} elements. */
    private static Set<String> inputNamesIn(String html) {
        Set<String> names = new HashSet<>();
        Matcher inputs = INPUT_TAG.matcher(html);
        while (inputs.find()) {
            String name = attributeValue(inputs.group(), "name");
            if (name != null) {
                names.add(name);
            }
        }
        return names;
    }

    /**
     * Returns the value of the given attribute in an HTML fragment, or
     * {@code null} if the fragment does not carry the attribute.
     */
    private static String attributeValue(String html, String attributeName) {
        Matcher matcher = Pattern
                .compile(Pattern.quote(attributeName) + "\\s*=\\s*\"([^\"]*)\"",
                        Pattern.CASE_INSENSITIVE)
                .matcher(html);
        return matcher.find() ? matcher.group(1) : null;
    }
}