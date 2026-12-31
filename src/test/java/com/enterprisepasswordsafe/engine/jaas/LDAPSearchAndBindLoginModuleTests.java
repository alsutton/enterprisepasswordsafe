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
import javax.naming.directory.BasicAttributes;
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
import java.util.HashSet;
import java.util.Hashtable;
import java.util.List;
import java.util.Map;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.when;

/**
 * Tests for {@link LDAPSearchAndBindLoginModule}: the module searches the
 * LDAP directory for the submitted username and then binds as each matching
 * entry until one bind succeeds.
 *
 * <p>There is no injectable seam around JNDI - the module calls
 * {@code new InitialDirContext(env)} directly - so the tests intercept every
 * construction with Mockito's inline mock-maker
 * ({@link Mockito#mockConstruction}) and drive the resulting mocks through
 * the {@link FakeDirectory} harness below. A construction whose environment
 * already carries a security principal is a bind attempt (made by
 * {@link BaseLDAPLoginModule#attemptBind}); anything else is the initial
 * search context created by {@code login()}.</p>
 */
public class LDAPSearchAndBindLoginModuleTests {

    private static final String PROVIDER_URL = "ldap://ldap.example.com:389";
    private static final String SEARCH_BASE = "dc=example,dc=com";
    private static final String SEARCH_ATTRIBUTE = "uid";
    private static final String SEARCH_CONTEXT_FACTORY = "com.sun.jndi.ldap.LdapCtxFactory";

    private static final String FAILED_LOGIN_MESSAGE =
            "Your LDAP Server did not authenticate you.";

    @Test
    public void login_validatesCallbackHandlerAndCredentials() {
        // A missing callback handler is reported before any JNDI work.
        LDAPSearchAndBindLoginModule module = moduleWithCallbackHandler(null);

        try (MockedConstruction<InitialDirContext> constructed =
                     Mockito.mockConstruction(InitialDirContext.class)) {
            LoginException missingHandler =
                    assertThrows(LoginException.class, module::login);
            assertEquals("Callback handler not defined.", missingHandler.getMessage());

            // A blank (or null) username is rejected without touching JNDI.
            LDAPSearchAndBindLoginModule blankName =
                    moduleWithCallbackHandler(callbackHandlerFor("", password()));
            FailedLoginException noName =
                    assertThrows(FailedLoginException.class, blankName::login);
            assertEquals("You must enter a username.", noName.getMessage());

            LDAPSearchAndBindLoginModule nullName =
                    moduleWithCallbackHandler(callbackHandlerFor(null, password()));
            FailedLoginException nullNameFailure =
                    assertThrows(FailedLoginException.class, nullName::login);
            assertEquals("You must enter a username.", nullNameFailure.getMessage());

            // A blank (or null) password is rejected without touching JNDI.
            LDAPSearchAndBindLoginModule blankPassword =
                    moduleWithCallbackHandler(callbackHandlerFor("testuser", new char[0]));
            FailedLoginException noPassword =
                    assertThrows(FailedLoginException.class, blankPassword::login);
            assertEquals("You must enter a password.", noPassword.getMessage());

            LDAPSearchAndBindLoginModule nullPassword =
                    moduleWithCallbackHandler(callbackHandlerFor("testuser", null));
            FailedLoginException nullPasswordFailure =
                    assertThrows(FailedLoginException.class, nullPassword::login);
            assertEquals("You must enter a password.", nullPasswordFailure.getMessage());

            assertTrue(constructed.constructed().isEmpty(),
                    "No JNDI context should be created when callback validation fails");
        }
    }

    @Test
    public void login_missingOrNullProviderUrlIsConfigurationError() {
        LDAPSearchAndBindLoginModule missingUrlModule = new LDAPSearchAndBindLoginModule();
        missingUrlModule.initialize(new Subject(), callbackHandlerFor("testuser", password()),
                Map.of(), Map.of(
                        LDAPSearchAndBindLoginModule.SEARCH_BASE_PARAMETERNAME, SEARCH_BASE,
                        LDAPSearchAndBindLoginModule.SEARCH_ATTRIBUTE_PARAMETERNAME,
                        SEARCH_ATTRIBUTE));
        LoginException missingUrl = assertThrows(LoginException.class, missingUrlModule::login);
        assertEquals("Missing required LDAP configuration option: jndi.url",
                missingUrl.getMessage());
        assertFalse(missingUrlModule.loginOK);

        Map<String, Object> nullUrlOptions = new HashMap<>();
        nullUrlOptions.put(LDAPSearchAndBindLoginModule.PROVIDER_URL_PARAMETERNAME, null);
        LDAPSearchAndBindLoginModule nullUrlModule = new LDAPSearchAndBindLoginModule();
        nullUrlModule.initialize(new Subject(), callbackHandlerFor("testuser", password()),
                Map.of(), nullUrlOptions);
        LoginException nullUrl = assertThrows(LoginException.class, nullUrlModule::login);
        assertEquals("Missing required LDAP configuration option: jndi.url",
                nullUrl.getMessage());
        assertFalse(nullUrlModule.loginOK);
    }

    @Test
    public void login_buildsEscapedSubtreeSearchAndBinds() throws Exception {
        FakeDirectory directory = new FakeDirectory();
        directory.matches.add(searchResult("uid=testuser,ou=people," + SEARCH_BASE));

        LDAPSearchAndBindLoginModule module =
                moduleWithCallbackHandler(callbackHandlerFor("bob*()", password()));

        try (MockedConstruction<InitialDirContext> ignored = Mockito.mockConstruction(
                InitialDirContext.class, directory::prepare)) {
            assertTrue(module.login());
        }

        // The search context is created against the configured provider URL.
        assertEquals(1, directory.searchContexts.size());
        Hashtable<?, ?> searchEnv = directory.searchEnvs.get(0);
        assertEquals(SEARCH_CONTEXT_FACTORY, searchEnv.get(Context.INITIAL_CONTEXT_FACTORY));
        assertEquals(PROVIDER_URL, searchEnv.get(Context.PROVIDER_URL));

        // The search uses the configured base and attribute, escapes the
        // username for the filter (RFC 4515) and searches the whole subtree.
        assertEquals(SEARCH_BASE, directory.searchedBase);
        assertEquals("(uid=bob\\2A\\28\\29)", directory.searchedFilter);
        assertEquals(SearchControls.SUBTREE_SCOPE, directory.searchedControls.getSearchScope());

        // The rebind authenticates as the matched entry's DN beneath the
        // search base, with simple authentication and the submitted password.
        assertEquals(1, directory.bindEnvs.size());
        Hashtable<?, ?> bindEnv = directory.bindEnvs.get(0);
        assertEquals("uid=testuser,ou=people," + SEARCH_BASE + ", " + SEARCH_BASE,
                bindEnv.get(Context.SECURITY_PRINCIPAL));
        assertEquals("s3cret", bindEnv.get(Context.SECURITY_CREDENTIALS));
        assertEquals("simple", bindEnv.get(Context.SECURITY_AUTHENTICATION));
        assertEquals(SEARCH_CONTEXT_FACTORY, bindEnv.get(Context.INITIAL_CONTEXT_FACTORY));
        assertEquals(PROVIDER_URL, bindEnv.get(Context.PROVIDER_URL));

        // The search context is closed and the module records a successful login.
        Mockito.verify(directory.searchContexts.get(0)).close();
        assertTrue(module.loginOK);
    }

    @Test
    public void login_failsWhenNoMatchOrAllBindsFail() throws Exception {
        // An empty result set: nothing to bind, so the login fails cleanly
        // and no bind attempt is made.
        FakeDirectory noMatches = new FakeDirectory();
        LDAPSearchAndBindLoginModule noMatchModule =
                moduleWithCallbackHandler(callbackHandlerFor("testuser", password()));

        FailedLoginException noMatchFailure;
        try (MockedConstruction<InitialDirContext> ignored = Mockito.mockConstruction(
                InitialDirContext.class, noMatches::prepare)) {
            noMatchFailure = assertThrows(FailedLoginException.class, noMatchModule::login);
        }
        assertEquals(FAILED_LOGIN_MESSAGE, noMatchFailure.getMessage());
        assertTrue(noMatches.bindEnvs.isEmpty(),
                "No bind attempt should be made when the search finds no matches");
        Mockito.verify(noMatches.searchContexts.get(0)).close();
        assertFalse(noMatchModule.loginOK);

        // A non-empty result set whose binds are all rejected also fails.
        FakeDirectory allBindsFail = new FakeDirectory();
        allBindsFail.matches.add(searchResult("uid=user1,ou=people," + SEARCH_BASE));
        allBindsFail.matches.add(searchResult("uid=user2,ou=people," + SEARCH_BASE));
        allBindsFail.failBindFor("uid=user1,ou=people," + SEARCH_BASE + ", " + SEARCH_BASE);
        allBindsFail.failBindFor("uid=user2,ou=people," + SEARCH_BASE + ", " + SEARCH_BASE);

        LDAPSearchAndBindLoginModule allBindsFailModule =
                moduleWithCallbackHandler(callbackHandlerFor("testuser", password()));

        FailedLoginException bindFailure;
        try (MockedConstruction<InitialDirContext> ignored = Mockito.mockConstruction(
                InitialDirContext.class, allBindsFail::prepare)) {
            bindFailure = assertThrows(FailedLoginException.class,
                    allBindsFailModule::login);
        }
        assertEquals(FAILED_LOGIN_MESSAGE, bindFailure.getMessage());
        assertEquals(2, allBindsFail.bindEnvs.size(),
                "Every match should be tried when none of the binds succeeds");
        assertEquals("uid=user1,ou=people," + SEARCH_BASE + ", " + SEARCH_BASE,
                allBindsFail.bindEnvs.get(0).get(Context.SECURITY_PRINCIPAL));
        assertEquals("uid=user2,ou=people," + SEARCH_BASE + ", " + SEARCH_BASE,
                allBindsFail.bindEnvs.get(1).get(Context.SECURITY_PRINCIPAL));
        Mockito.verify(allBindsFail.searchContexts.get(0)).close();
        assertFalse(allBindsFailModule.loginOK);
    }

    @Test
    public void login_triesMultipleMatchesUntilOneBindSucceeds() throws Exception {
        FakeDirectory directory = new FakeDirectory();
        directory.matches.add(searchResult("uid=user1,ou=people," + SEARCH_BASE));
        directory.matches.add(searchResult("uid=user2,ou=people," + SEARCH_BASE));
        directory.matches.add(searchResult("uid=user3,ou=people," + SEARCH_BASE));
        directory.failBindFor("uid=user1,ou=people," + SEARCH_BASE + ", " + SEARCH_BASE);

        LDAPSearchAndBindLoginModule module =
                moduleWithCallbackHandler(callbackHandlerFor("testuser", password()));

        try (MockedConstruction<InitialDirContext> ignored = Mockito.mockConstruction(
                InitialDirContext.class, directory::prepare)) {
            assertTrue(module.login());
        }

        // Iteration stops at the first successful bind: the third match is
        // never tried.
        assertEquals(2, directory.bindEnvs.size());
        assertEquals("uid=user1,ou=people," + SEARCH_BASE + ", " + SEARCH_BASE,
                directory.bindEnvs.get(0).get(Context.SECURITY_PRINCIPAL));
        assertEquals("uid=user2,ou=people," + SEARCH_BASE + ", " + SEARCH_BASE,
                directory.bindEnvs.get(1).get(Context.SECURITY_PRINCIPAL));
        assertTrue(module.loginOK);
        Mockito.verify(directory.searchContexts.get(0)).close();
    }

    @Test
    public void login_handlesJndiAndSearchFailures() throws Exception {
        // Creating the initial context fails: the login fails cleanly and
        // there is no context to close.
        FakeDirectory createContextFails = new FakeDirectory();
        createContextFails.contextCreationFailure =
                new NamingException("LDAP server unreachable");
        LDAPSearchAndBindLoginModule contextFailureModule =
                moduleWithCallbackHandler(callbackHandlerFor("testuser", password()));

        FailedLoginException contextFailure;
        try (MockedConstruction<InitialDirContext> ignored = Mockito.mockConstruction(
                InitialDirContext.class, createContextFails::prepare)) {
            contextFailure = assertThrows(FailedLoginException.class,
                    contextFailureModule::login);
        }
        assertEquals(FAILED_LOGIN_MESSAGE, contextFailure.getMessage());
        assertTrue(createContextFails.searchContexts.isEmpty(),
                "No search context exists when its creation fails");
        assertTrue(createContextFails.bindEnvs.isEmpty());
        assertFalse(contextFailureModule.loginOK);

        // The search itself fails: the created context must still be closed.
        FakeDirectory searchFails = new FakeDirectory();
        searchFails.searchFailure = new NamingException("search failed");
        LDAPSearchAndBindLoginModule searchFailureModule =
                moduleWithCallbackHandler(callbackHandlerFor("testuser", password()));

        FailedLoginException searchFailure;
        try (MockedConstruction<InitialDirContext> ignored = Mockito.mockConstruction(
                InitialDirContext.class, searchFails::prepare)) {
            searchFailure = assertThrows(FailedLoginException.class,
                    searchFailureModule::login);
        }
        assertEquals(FAILED_LOGIN_MESSAGE, searchFailure.getMessage());
        assertTrue(searchFails.bindEnvs.isEmpty());
        Mockito.verify(searchFails.searchContexts.get(0)).close();
        assertFalse(searchFailureModule.loginOK);

        // Closing the context fails without a successful bind: cleanup is
        // logged, and the login still fails with loginOK false.
        FakeDirectory closeFails = new FakeDirectory();
        closeFails.closeFailure = new NamingException("close failed");
        LDAPSearchAndBindLoginModule closeFailureModule =
                moduleWithCallbackHandler(callbackHandlerFor("testuser", password()));

        FailedLoginException closeFailure;
        try (MockedConstruction<InitialDirContext> ignored = Mockito.mockConstruction(
                InitialDirContext.class, closeFails::prepare)) {
            closeFailure = assertThrows(FailedLoginException.class,
                    closeFailureModule::login);
        }
        assertEquals(FAILED_LOGIN_MESSAGE, closeFailure.getMessage());
        Mockito.verify(closeFails.searchContexts.get(0)).close();
        assertFalse(closeFailureModule.loginOK);

        // A close failure after a successful bind is cleanup failure, not a
        // failed authentication. The successful JAAS result is preserved and
        // loginOK remains consistent with it.
        FakeDirectory closeFailsAfterBind = new FakeDirectory();
        closeFailsAfterBind.matches.add(searchResult("uid=user1,ou=people," + SEARCH_BASE));
        closeFailsAfterBind.closeFailure = new NamingException("close failed");
        LDAPSearchAndBindLoginModule closeAfterBindModule =
                moduleWithCallbackHandler(callbackHandlerFor("testuser", password()));

        try (MockedConstruction<InitialDirContext> ignored = Mockito.mockConstruction(
                InitialDirContext.class, closeFailsAfterBind::prepare)) {
            assertTrue(closeAfterBindModule.login());
        }
        assertTrue(closeAfterBindModule.loginOK);
        Mockito.verify(closeFailsAfterBind.searchContexts.get(0)).close();
    }

    /**
     * Builds a module initialised with the standard search-and-bind options
     * and the given callback handler.
     */
    private static LDAPSearchAndBindLoginModule moduleWithCallbackHandler(
            CallbackHandler callbackHandler) {
        LDAPSearchAndBindLoginModule module = new LDAPSearchAndBindLoginModule();
        module.initialize(new Subject(), callbackHandler, Map.of(),
                Map.of(
                        LDAPSearchAndBindLoginModule.PROVIDER_URL_PARAMETERNAME, PROVIDER_URL,
                        LDAPSearchAndBindLoginModule.SEARCH_BASE_PARAMETERNAME, SEARCH_BASE,
                        LDAPSearchAndBindLoginModule.SEARCH_ATTRIBUTE_PARAMETERNAME,
                        SEARCH_ATTRIBUTE));
        return module;
    }

    /**
     * A callback handler that supplies the given username and password.
     */
    private static CallbackHandler callbackHandlerFor(String username, char[] password) {
        return callbacks -> {
            for (Callback callback : callbacks) {
                if (callback instanceof NameCallback nameCallback) {
                    nameCallback.setName(username);
                } else if (callback instanceof PasswordCallback passwordCallback) {
                    passwordCallback.setPassword(password);
                }
            }
        };
    }

    private static char[] password() {
        return "s3cret".toCharArray();
    }

    /**
     * A search result whose distinguished name is the given string, as
     * returned by a real LDAP provider.
     */
    private static SearchResult searchResult(String dn) {
        return new SearchResult(dn, null, new BasicAttributes());
    }

    /**
     * Fake JNDI directory: scripts and records the behaviour of every
     * {@code new InitialDirContext(env)} created during a login.
     *
     * <p>Constructions whose environment already carries a security principal
     * are bind attempts (made by {@link BaseLDAPLoginModule#attemptBind});
     * anything else is the initial search context created by
     * {@code LDAPSearchAndBindLoginModule.login()}. The test sets the
     * scripting knobs before calling {@code login()} and inspects the
     * recorded observations afterwards.</p>
     */
    private static final class FakeDirectory {
        // Scripting knobs.
        private final List<SearchResult> matches = new ArrayList<>();
        private final Set<String> rejectedBindPrincipals = new HashSet<>();
        private NamingException contextCreationFailure;
        private NamingException searchFailure;
        private NamingException closeFailure;

        // Recorded observations.
        private final List<InitialDirContext> searchContexts = new ArrayList<>();
        private final List<Hashtable<?, ?>> searchEnvs = new ArrayList<>();
        private final List<Hashtable<?, ?>> bindEnvs = new ArrayList<>();
        private String searchedBase;
        private String searchedFilter;
        private SearchControls searchedControls;

        /** Makes the bind attempt for the given principal fail. */
        private void failBindFor(String principal) {
            rejectedBindPrincipals.add(principal);
        }

        /**
         * Mockito construction initializer: configures the freshly created
         * {@link InitialDirContext} mock according to the scripted scenario.
         * Throwing from here makes the {@code new InitialDirContext(env)}
         * call site fail with the same exception.
         */
        private void prepare(InitialDirContext mock, MockedConstruction.Context context)
                throws Throwable {
            Hashtable<?, ?> env = (Hashtable<?, ?>) context.arguments().get(0);
            if (env.containsKey(Context.SECURITY_PRINCIPAL)) {
                prepareBindAttempt(mock, env);
            } else {
                prepareSearchContext(mock, env);
            }
        }

        private void prepareBindAttempt(InitialDirContext mock, Hashtable<?, ?> env)
                throws Throwable {
            // Snapshot the environment: BaseLDAPLoginModule reuses a single
            // rebind environment across all bind attempts within one search,
            // overwriting the principal/credentials on each attempt.
            bindEnvs.add(new Hashtable<>(env));
            String principal = (String) env.get(Context.SECURITY_PRINCIPAL);
            if (rejectedBindPrincipals.contains(principal)) {
                throw new NamingException("Bind rejected for " + principal);
            }
        }

        private void prepareSearchContext(InitialDirContext mock, Hashtable<?, ?> env)
                throws Throwable {
            if (contextCreationFailure != null) {
                throw contextCreationFailure;
            }
            searchContexts.add(mock);
            searchEnvs.add(env);

            if (closeFailure != null) {
                doThrow(closeFailure).when(mock).close();
            }
            if (searchFailure != null) {
                when(mock.search(any(String.class), any(String.class),
                        any(SearchControls.class))).thenThrow(searchFailure);
            } else {
                when(mock.search(any(String.class), any(String.class),
                        any(SearchControls.class))).thenAnswer(invocation -> {
                    searchedBase = invocation.getArgument(0);
                    searchedFilter = invocation.getArgument(1);
                    searchedControls = invocation.getArgument(2);
                    return new ListNamingEnumeration(matches);
                });
            }
        }
    }

    /**
     * A {@link NamingEnumeration} over a fixed list, used to feed search
     * results back through the mocked {@code DirContext.search()}.
     */
    private static final class ListNamingEnumeration implements NamingEnumeration<SearchResult> {
        private final List<SearchResult> items;
        private int index;

        private ListNamingEnumeration(List<SearchResult> items) {
            this.items = items;
        }

        @Override
        public boolean hasMore() {
            return index < items.size();
        }

        @Override
        public boolean hasMoreElements() {
            return hasMore();
        }

        @Override
        public SearchResult next() {
            return items.get(index++);
        }

        @Override
        public SearchResult nextElement() {
            return next();
        }

        @Override
        public void close() {
            // Nothing to release.
        }
    }
}