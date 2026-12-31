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

package com.enterprisepasswordsafe.engine.jaas;

import org.junit.jupiter.api.Test;
import org.mockito.MockedConstruction;
import org.mockito.Mockito;

import javax.naming.Context;
import javax.naming.NamingEnumeration;
import javax.naming.NamingException;
import javax.naming.directory.BasicAttribute;
import javax.naming.directory.BasicAttributes;
import javax.naming.directory.DirContext;
import javax.naming.directory.InitialDirContext;
import javax.naming.directory.SearchControls;
import javax.naming.directory.SearchResult;
import javax.security.auth.Subject;
import javax.security.auth.callback.Callback;
import javax.security.auth.callback.CallbackHandler;
import javax.security.auth.callback.NameCallback;
import javax.security.auth.callback.PasswordCallback;
import javax.security.auth.login.FailedLoginException;
import javax.security.auth.login.LoginException;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.Hashtable;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * Test cases for {@link ActiveDirectoryNonAnonymousLoginModule}.
 *
 * <p>Every directory interaction in the module happens through
 * {@code new InitialDirContext(environment)}, so the tests intercept those
 * constructions with Mockito's {@code mockConstruction} (the inline mock
 * maker is enabled for the whole test suite). That lets the login flow be
 * driven end-to-end without a directory server: the search context's
 * {@code search} call is stubbed to return crafted {@link SearchResult}s,
 * and rebind attempts fail or succeed by making {@code close()} throw on
 * the constructed context mock.</p>
 */
public class ActiveDirectoryNonAnonymousLoginModuleTests {

    private static final String FAILED_LOGIN_MESSAGE =
            "Your Active Directory Server did not authenticate you.";

    @Test
    public void login_requiresCallbackHandlerAndCredentials() throws Exception {
        List<DirContext> constructedContexts = new ArrayList<>();
        try (MockedConstruction<InitialDirContext> ignored = Mockito.mockConstruction(
                InitialDirContext.class,
                (mock, constructionContext) -> constructedContexts.add(mock))) {

            // A null callback handler is rejected before anything else happens.
            ActiveDirectoryNonAnonymousLoginModule noHandler = new ActiveDirectoryNonAnonymousLoginModule();
            noHandler.initialize(new Subject(), null, Map.of(), standardOptions());
            LoginException noHandlerFailure = assertThrows(LoginException.class, noHandler::login);
            assertEquals(LoginException.class, noHandlerFailure.getClass());
            assertEquals("Callback handler not defined.", noHandlerFailure.getMessage());
            assertTrue(constructedContexts.isEmpty());

            // A blank username is rejected with a FailedLoginException.
            ActiveDirectoryNonAnonymousLoginModule blankUsername = moduleWith(
                    usernamePasswordHandler("", "testpassword"), standardOptions());
            FailedLoginException blankUsernameFailure =
                    assertThrows(FailedLoginException.class, blankUsername::login);
            assertEquals("You must enter a username.", blankUsernameFailure.getMessage());
            assertTrue(constructedContexts.isEmpty());

            // A null username is rejected the same way.
            ActiveDirectoryNonAnonymousLoginModule nullUsername = moduleWith(
                    usernamePasswordHandler(null, "testpassword"), standardOptions());
            FailedLoginException nullUsernameFailure =
                    assertThrows(FailedLoginException.class, nullUsername::login);
            assertEquals("You must enter a username.", nullUsernameFailure.getMessage());
            assertTrue(constructedContexts.isEmpty());

            // A null password is rejected with a FailedLoginException.
            ActiveDirectoryNonAnonymousLoginModule nullPassword = moduleWith(
                    usernamePasswordHandler("testuser", null), standardOptions());
            FailedLoginException nullPasswordFailure =
                    assertThrows(FailedLoginException.class, nullPassword::login);
            assertEquals("You must enter a password.", nullPasswordFailure.getMessage());
            assertTrue(constructedContexts.isEmpty());

            // An empty password is rejected the same way.
            ActiveDirectoryNonAnonymousLoginModule emptyPassword = moduleWith(
                    usernamePasswordHandler("testuser", ""), standardOptions());
            FailedLoginException emptyPasswordFailure =
                    assertThrows(FailedLoginException.class, emptyPassword::login);
            assertEquals("You must enter a password.", emptyPasswordFailure.getMessage());

            // Credential validation happens before any directory access.
            assertTrue(constructedContexts.isEmpty());
        }
    }

    @Test
    public void addAuthenticationDetails_formatsBindPrincipal() throws Exception {
        // A bare bind user name is expanded into a full DN using the
        // configured users branch and domain components. With no matching
        // user in the directory the login still fails, but the environment
        // handed to the first (search) context pins what was configured.
        LoginRun bareUser = loginWithBindUser("EPS User");
        FailedLoginException bareUserFailure = assertInstanceOf(FailedLoginException.class, bareUser.thrown());
        assertEquals(FAILED_LOGIN_MESSAGE, bareUserFailure.getMessage());
        Hashtable<String, Object> env = bareUser.environments().get(0);
        assertEquals("simple", env.get(Context.SECURITY_AUTHENTICATION));
        assertEquals("cn=EPS User,CN=Users,dc=example,dc=com", env.get(Context.SECURITY_PRINCIPAL));
        assertEquals("bindpassword", env.get(Context.SECURITY_CREDENTIALS));
        assertEquals("ldap://dc1.example.com/", env.get(Context.PROVIDER_URL));
        assertEquals("com.sun.jndi.ldap.LdapCtxFactory", env.get(Context.INITIAL_CONTEXT_FACTORY));

        // A principal that already looks like a DN is used verbatim.
        LoginRun cnPrincipal = loginWithBindUser("cn=serviceaccount,ou=Service,dc=example,dc=com");
        assertInstanceOf(FailedLoginException.class, cnPrincipal.thrown());
        assertEquals("cn=serviceaccount,ou=Service,dc=example,dc=com",
                cnPrincipal.environments().get(0).get(Context.SECURITY_PRINCIPAL));

        // A DOMAIN\\user principal is used verbatim too.
        LoginRun downLevelPrincipal = loginWithBindUser("MYDOMAIN\\serviceaccount");
        assertInstanceOf(FailedLoginException.class, downLevelPrincipal.thrown());
        assertEquals("MYDOMAIN\\serviceaccount",
                downLevelPrincipal.environments().get(0).get(Context.SECURITY_PRINCIPAL));

        // Without the bind-user option the module cannot build an
        // environment at all. It reports the configuration error directly,
        // rather than hiding a NullPointerException behind a generic
        // authentication failure, and no directory context is created.
        LoginRun missingOption = loginWithBindUser(null);
        LoginException missingOptionFailure = assertInstanceOf(LoginException.class, missingOption.thrown());
        assertEquals(LoginException.class, missingOptionFailure.getClass());
        assertEquals("Missing required Active Directory configuration option: ad.user",
                missingOptionFailure.getMessage());
        assertTrue(missingOption.contexts().isEmpty());
        assertTrue(missingOption.environments().isEmpty());
    }

    @Test
    public void searchBaseAndUserDN_useDefaultAndCustomLocations() throws Exception {
        // Default location: users are searched for under CN=Users in the
        // domain, and the rebind DN is the candidate CN against the same
        // base.
        AtomicReference<String> defaultBase = new AtomicReference<>();
        LoginRun defaultRun = runLoginCapture(
                moduleWith(usernamePasswordHandler("testuser", "testpassword"), standardOptions()),
                recordingSearch(new String[] { "jdoe" }, defaultBase,
                        new AtomicReference<>(), new AtomicReference<>()));
        assertNull(defaultRun.thrown());
        assertTrue(defaultRun.loginResult());
        assertEquals("CN=Users,dc=example,dc=com", defaultBase.get());
        assertEquals("CN=jdoe,CN=Users,dc=example,dc=com",
                defaultRun.environments().get(1).get(Context.SECURITY_PRINCIPAL));
        assertEquals("testpassword",
                defaultRun.environments().get(1).get(Context.SECURITY_CREDENTIALS));

        // A configured OU replaces the default users branch.
        Map<String, Object> customOptions = standardOptions();
        customOptions.put(ActiveDirectoryNonAnonymousLoginModule.USERS_OU_LOCATION, "OU=Staff,OU=People");
        AtomicReference<String> customBase = new AtomicReference<>();
        LoginRun customRun = runLoginCapture(
                moduleWith(usernamePasswordHandler("testuser", "testpassword"), customOptions),
                recordingSearch(new String[] { "jdoe" }, customBase,
                        new AtomicReference<>(), new AtomicReference<>()));
        assertTrue(customRun.loginResult());
        assertEquals("OU=Staff,OU=People,dc=example,dc=com", customBase.get());
        assertEquals("CN=jdoe,OU=Staff,OU=People,dc=example,dc=com",
                customRun.environments().get(1).get(Context.SECURITY_PRINCIPAL));

        // A missing domain option produces no domain components and,
        // critically, no trailing comma after the users branch.
        Map<String, Object> noDomainOptions = standardOptions();
        noDomainOptions.remove(BaseActiveDirectoryLoginModule.DOMAIN_PARAMETERNAME);
        AtomicReference<String> noDomainBase = new AtomicReference<>();
        LoginRun noDomainRun = runLoginCapture(
                moduleWith(usernamePasswordHandler("testuser", "testpassword"), noDomainOptions),
                recordingSearch(new String[] { "jdoe" }, noDomainBase,
                        new AtomicReference<>(), new AtomicReference<>()));
        assertTrue(noDomainRun.loginResult());
        assertEquals("CN=Users", noDomainBase.get());
        assertEquals("CN=jdoe,CN=Users",
                noDomainRun.environments().get(1).get(Context.SECURITY_PRINCIPAL));

        // An empty domain behaves the same as a missing one.
        Map<String, Object> emptyDomainOptions = standardOptions();
        emptyDomainOptions.put(BaseActiveDirectoryLoginModule.DOMAIN_PARAMETERNAME, "");
        AtomicReference<String> emptyDomainBase = new AtomicReference<>();
        LoginRun emptyDomainRun = runLoginCapture(
                moduleWith(usernamePasswordHandler("testuser", "testpassword"), emptyDomainOptions),
                recordingSearch(new String[] { "jdoe" }, emptyDomainBase,
                        new AtomicReference<>(), new AtomicReference<>()));
        assertTrue(emptyDomainRun.loginResult());
        assertEquals("CN=Users", emptyDomainBase.get());
        assertEquals("CN=jdoe,CN=Users",
                emptyDomainRun.environments().get(1).get(Context.SECURITY_PRINCIPAL));
    }

    @Test
    public void candidateSearch_escapesUsernameAndHandlesNoMatches() throws Exception {
        // A username that tries to break out of the sAMAccountName
        // assertion is escaped per RFC 4515 before being embedded in the
        // filter, the search covers the whole subtree and only asks for
        // the cn attribute.
        AtomicReference<String> baseCapture = new AtomicReference<>();
        AtomicReference<String> filterCapture = new AtomicReference<>();
        AtomicReference<SearchControls> controlsCapture = new AtomicReference<>();
        ActiveDirectoryNonAnonymousLoginModule module = moduleWith(
                usernamePasswordHandler("user)(sAMAccountName=*", "testpassword"), standardOptions());

        LoginRun run = runLoginCapture(module,
                recordingSearch(new String[0], baseCapture, filterCapture, controlsCapture));

        assertEquals("(&(objectClass=user)(sAMAccountName=user\\29\\28sAMAccountName=\\2A))",
                filterCapture.get());
        assertEquals(SearchControls.SUBTREE_SCOPE, controlsCapture.get().getSearchScope());
        assertArrayEquals(new String[] { "cn" }, controlsCapture.get().getReturningAttributes());
        assertEquals("CN=Users,dc=example,dc=com", baseCapture.get());

        // With no candidates no rebind is attempted and the login fails
        // with the standard message; the search context is still closed.
        FailedLoginException failure = assertInstanceOf(FailedLoginException.class, run.thrown());
        assertEquals(FAILED_LOGIN_MESSAGE, failure.getMessage());
        assertEquals(1, run.contexts().size());
        verify(run.contexts().get(0)).close();
    }

    @Test
    public void bindAttempts_tryMultipleCNsAndCloseContext() throws Exception {
        // The first candidate's rebind is rejected by the directory but the
        // second succeeds, so the login succeeds overall.
        DirContextBehavior firstBindFails = (index, context) -> {
            if (index == 0) {
                when(context.search(anyString(), anyString(), any(SearchControls.class)))
                        .thenReturn(resultsOf(searchResult("first"), searchResult("second")));
            } else if (index == 1) {
                // Rejected credentials fail JNDI context construction.
                throw new NamingException("invalid credentials");
            }
            // Index 2 (the second rebind) gets the default no-op behaviour.
        };
        ActiveDirectoryNonAnonymousLoginModule retryModule = moduleWith(
                usernamePasswordHandler("testuser", "testpassword"), standardOptions());
        LoginRun retryRun = runLoginCapture(retryModule, firstBindFails);

        assertNull(retryRun.thrown());
        assertTrue(retryRun.loginResult());
        assertTrue(retryModule.loginOK);
        assertEquals(3, retryRun.contexts().size());
        assertEquals("CN=first,CN=Users,dc=example,dc=com",
                retryRun.environments().get(1).get(Context.SECURITY_PRINCIPAL));
        assertEquals("testpassword",
                retryRun.environments().get(1).get(Context.SECURITY_CREDENTIALS));
        assertEquals("CN=second,CN=Users,dc=example,dc=com",
                retryRun.environments().get(2).get(Context.SECURITY_PRINCIPAL));
        // The search and successful rebind contexts are closed; the refused
        // bind never produced a context that the module could close.
        verify(retryRun.contexts().get(0)).close();
        verify(retryRun.contexts().get(2)).close();

        // If every rebind fails the login fails with the standard message.
        DirContextBehavior allBindsFail = (index, context) -> {
            if (index == 0) {
                when(context.search(anyString(), anyString(), any(SearchControls.class)))
                        .thenReturn(resultsOf(searchResult("first"), searchResult("second")));
            } else {
                throw new NamingException("invalid credentials");
            }
        };
        ActiveDirectoryNonAnonymousLoginModule failModule = moduleWith(
                usernamePasswordHandler("testuser", "testpassword"), standardOptions());
        LoginRun failRun = runLoginCapture(failModule, allBindsFail);

        FailedLoginException allBindsFailure = assertInstanceOf(FailedLoginException.class, failRun.thrown());
        assertEquals(FAILED_LOGIN_MESSAGE, allBindsFailure.getMessage());
        assertEquals(3, failRun.contexts().size());
        assertFalse(failModule.loginOK);
        verify(failRun.contexts().get(0)).close();

        // A search failure is reported the same way, but the search context
        // is still closed and no rebind is ever attempted.
        DirContextBehavior searchFails = (index, context) -> {
            if (index == 0) {
                when(context.search(anyString(), anyString(), any(SearchControls.class)))
                        .thenThrow(new NamingException("search exploded"));
            }
        };
        ActiveDirectoryNonAnonymousLoginModule searchFailModule = moduleWith(
                usernamePasswordHandler("testuser", "testpassword"), standardOptions());
        LoginRun searchFailRun = runLoginCapture(searchFailModule, searchFails);

        FailedLoginException searchFailure = assertInstanceOf(FailedLoginException.class, searchFailRun.thrown());
        assertEquals(FAILED_LOGIN_MESSAGE, searchFailure.getMessage());
        assertEquals(1, searchFailRun.contexts().size());
        verify(searchFailRun.contexts().get(0)).close();
    }

    @Test
    public void candidateSearch_validDirectoryData_allowsSuccessfulBind() throws Exception {
        // A normal search result with a cn attribute still follows the
        // existing search-and-rebind flow.
        ActiveDirectoryNonAnonymousLoginModule module = moduleWith(
                usernamePasswordHandler("testuser", "testpassword"), standardOptions());
        LoginRun run = runLoginCapture(module,
                recordingSearch(new String[] { "jdoe" }, new AtomicReference<>(),
                        new AtomicReference<>(), new AtomicReference<>()));

        assertNull(run.thrown());
        assertTrue(run.loginResult());
        assertTrue(module.loginOK);
        assertEquals(2, run.contexts().size());
        assertEquals("CN=jdoe,CN=Users,dc=example,dc=com",
                run.environments().get(1).get(Context.SECURITY_PRINCIPAL));
        verify(run.contexts().get(0)).close();
        verify(run.contexts().get(1)).close();
    }

    @Test
    public void candidateSearch_handlesMissingCNAttribute() throws Exception {
        // A search result without a cn attribute is invalid directory data.
        // Report that directly instead of dereferencing null and hiding the
        // problem behind the standard authentication failure. No rebind is
        // attempted, the search context is closed, and login remains closed.
        ActiveDirectoryNonAnonymousLoginModule module = moduleWith(
                usernamePasswordHandler("testuser", "testpassword"), standardOptions());
        DirContextBehavior missingCN = (index, context) -> {
            if (index == 0) {
                when(context.search(anyString(), anyString(), any(SearchControls.class)))
                        .thenReturn(resultsOf(searchResult(null)));
            }
        };

        LoginRun run = runLoginCapture(module, missingCN);

        LoginException failure = assertInstanceOf(LoginException.class, run.thrown());
        assertEquals(LoginException.class, failure.getClass());
        assertEquals("Active Directory search result is missing required attribute: cn",
                failure.getMessage());
        assertEquals(1, run.contexts().size());
        verify(run.contexts().get(0)).close();
        assertFalse(module.loginOK);
    }

    // ------------------------------------------------------------------
    // Test harness helpers
    // ------------------------------------------------------------------

    /**
     * Per-construction behaviour applied to each mocked
     * {@link InitialDirContext}; the construction index counts search and
     * rebind contexts in creation order.
     */
    @FunctionalInterface
    private interface DirContextBehavior {
        void customize(int constructionIndex, DirContext context) throws NamingException;
    }

    /**
     * Outcome of one {@link ActiveDirectoryNonAnonymousLoginModule#login()}
     * invocation driven against the fake directory: either a boolean result
     * (when login() returned) or a thrown exception, plus every directory
     * context constructed during the call and a snapshot of the environment
     * each was constructed with.
     */
    private record LoginRun(Boolean loginResult, Throwable thrown,
            List<DirContext> contexts, List<Hashtable<String, Object>> environments) {
    }

    private LoginRun runLoginCapture(ActiveDirectoryNonAnonymousLoginModule module,
            DirContextBehavior behavior) throws Exception {
        List<DirContext> contexts = new ArrayList<>();
        List<Hashtable<String, Object>> environments = new ArrayList<>();
        try (MockedConstruction<InitialDirContext> ignored = Mockito.mockConstruction(
                InitialDirContext.class,
                (mock, constructionContext) -> {
                    int index = contexts.size();
                    contexts.add(mock);
                    @SuppressWarnings("unchecked")
                    Hashtable<String, Object> environment =
                            (Hashtable<String, Object>) constructionContext.arguments().get(0);
                    // The module reuses one environment hashtable across
                    // rebind attempts, so snapshot a copy per construction.
                    environments.add(new Hashtable<>(environment));
                    behavior.customize(index, mock);
                })) {
            return new LoginRun(module.login(), null, contexts, environments);
        } catch (Exception thrown) {
            return new LoginRun(null, thrown, contexts, environments);
        }
    }

    /**
     * Runs a login with the given bind user configured, searching for a
     * user that does not exist, so the login always ends in a failed
     * authentication regardless of the bind principal formatting.
     */
    private LoginRun loginWithBindUser(String bindUser) throws Exception {
        Map<String, Object> options = standardOptions();
        if (bindUser == null) {
            options.remove(ActiveDirectoryNonAnonymousLoginModule.DOMAIN_USER_PARAMETERNAME);
        } else {
            options.put(ActiveDirectoryNonAnonymousLoginModule.DOMAIN_USER_PARAMETERNAME, bindUser);
        }
        return runLoginCapture(moduleWith(usernamePasswordHandler("testuser", "testpassword"), options),
                recordingSearch(new String[0], new AtomicReference<>(),
                        new AtomicReference<>(), new AtomicReference<>()));
    }

    /**
     * Stubs the search context (construction index 0) to record the search
     * base, filter and controls it was called with and to return the given
     * candidate CNs as search results.
     */
    private static DirContextBehavior recordingSearch(String[] candidateCNs,
            AtomicReference<String> baseCapture,
            AtomicReference<String> filterCapture,
            AtomicReference<SearchControls> controlsCapture) {
        return (index, context) -> {
            if (index == 0) {
                when(context.search(anyString(), anyString(), any(SearchControls.class)))
                        .thenAnswer(invocation -> {
                            baseCapture.set(invocation.getArgument(0));
                            filterCapture.set(invocation.getArgument(1));
                            controlsCapture.set(invocation.getArgument(2));
                            SearchResult[] results = new SearchResult[candidateCNs.length];
                            for (int i = 0; i < candidateCNs.length; i++) {
                                results[i] = searchResult(candidateCNs[i]);
                            }
                            return resultsOf(results);
                        });
            }
        };
    }

    private static ActiveDirectoryNonAnonymousLoginModule moduleWith(
            CallbackHandler callbackHandler, Map<String, ?> options) {
        ActiveDirectoryNonAnonymousLoginModule module = new ActiveDirectoryNonAnonymousLoginModule();
        module.initialize(new Subject(), callbackHandler, Map.of(), options);
        return module;
    }

    private static CallbackHandler usernamePasswordHandler(String username, String password) {
        return callbacks -> {
            for (Callback callback : callbacks) {
                if (callback instanceof NameCallback nameCallback) {
                    nameCallback.setName(username);
                } else if (callback instanceof PasswordCallback passwordCallback) {
                    passwordCallback.setPassword(password == null ? null : password.toCharArray());
                }
            }
        };
    }

    private static Map<String, Object> standardOptions() {
        Map<String, Object> options = new HashMap<>();
        options.put(BaseActiveDirectoryLoginModule.DOMAIN_CONTROLLER_PARAMETERNAME, "dc1.example.com");
        options.put(BaseActiveDirectoryLoginModule.DOMAIN_PARAMETERNAME, "example.com");
        options.put(ActiveDirectoryNonAnonymousLoginModule.DOMAIN_USER_PARAMETERNAME, "binduser");
        options.put(ActiveDirectoryNonAnonymousLoginModule.DOMAIN_USER_PASS_PARAMETERNAME, "bindpassword");
        return options;
    }

    /**
     * Builds a search result carrying a cn attribute, or - when cn is
     * null - a result whose attribute set has no cn at all.
     */
    private static SearchResult searchResult(String cn) {
        BasicAttributes attributes = new BasicAttributes(true);
        if (cn != null) {
            attributes.put(new BasicAttribute("cn", cn));
        }
        return new SearchResult("CN=" + (cn == null ? "missing" : cn), null, attributes);
    }

    @SafeVarargs
    private static NamingEnumeration<SearchResult> resultsOf(SearchResult... results) {
        return new NamingEnumeration<>() {
            private int cursor = 0;

            @Override
            public boolean hasMore() {
                return cursor < results.length;
            }

            @Override
            public SearchResult next() {
                return results[cursor++];
            }

            @Override
            public boolean hasMoreElements() {
                return hasMore();
            }

            @Override
            public SearchResult nextElement() {
                return next();
            }

            @Override
            public void close() {
                // Nothing to release; the results are already in memory.
            }
        };
    }
}