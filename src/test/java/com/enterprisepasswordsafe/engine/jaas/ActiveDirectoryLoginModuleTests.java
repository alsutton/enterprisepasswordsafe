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

import javax.naming.AuthenticationException;
import javax.naming.CommunicationException;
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
import java.util.Arrays;
import java.util.HashSet;
import java.util.Hashtable;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.NoSuchElementException;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.any;
import static org.mockito.Mockito.anyString;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.mockConstruction;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * Test cases for {@link ActiveDirectoryLoginModule}.
 *
 * <p>The module authenticates a user against a single Active Directory
 * domain controller by (1) opening an anonymous JNDI context against the
 * controller, (2) searching for the user's {@code sAMAccountName} beneath
 * the configured users branch and (3) rebinding as each candidate DN until
 * one of the binds is accepted. All three steps talk to the network through
 * {@code new InitialDirContext(environment)}, so the tests replace every
 * construction of that class with a mock (Mockito's inline mock maker and
 * {@code mockConstruction()}) and assert on the environments, search bases,
 * search filters and close() calls the module produces.</p>
 */
public class ActiveDirectoryLoginModuleTests {

    private static final String DOMAIN_CONTROLLER = "dc01.mydomain.mycompany.com";

    private static final String DOMAIN = "mydomain.mycompany.com";

    private static final String DOMAIN_BASE = "dc=mydomain,dc=mycompany,dc=com";

    private static final String USERS_OU = "OU=Employees";

    private static final String SEARCH_BASE = USERS_OU + "," + DOMAIN_BASE;

    private static final String USERNAME = "jbloggs";

    private static final String PASSWORD = "s3cret";

    private static final String FAILED_LOGIN_MESSAGE =
            "Your Active Directory Server did not authenticate you.";

    // ----------------------------------------------------------------------
    // 1. Missing callback handler / missing credentials
    // ----------------------------------------------------------------------

    @Test
    public void login_requiresCallbackHandlerAndCredentials() {
        Map<String, String> options = standardOptions();

        // No callback handler at all: the module cannot ask for credentials.
        ActiveDirectoryLoginModule module = newModule(options, null);
        LoginException exception = assertThrows(LoginException.class, module::login);
        assertEquals(LoginException.class, exception.getClass());
        assertEquals("Callback handler not defined.", exception.getMessage());
        assertFalse(module.loginOK);

        // A username must be supplied.
        assertRejectedCredentials(null, PASSWORD, "You must enter a username.");
        assertRejectedCredentials("", PASSWORD, "You must enter a username.");

        // ... and so must a password.
        assertRejectedCredentials(USERNAME, null, "You must enter a password.");
        assertRejectedCredentials(USERNAME, "", "You must enter a password.");
    }

    private static void assertRejectedCredentials(String username, String password, String message) {
        ActiveDirectoryLoginModule module = newModule(standardOptions(), callbackHandler(username, password));
        FailedLoginException exception = assertThrows(FailedLoginException.class, module::login);
        assertEquals(message, exception.getMessage());
        assertFalse(module.loginOK);
    }

    @Test
    public void login_missingOrNullDomainControllerIsConfigurationError() {
        ActiveDirectoryLoginModule missingController = newModule(Map.of(),
                callbackHandler(USERNAME, PASSWORD));
        LoginException missing = assertThrows(LoginException.class, missingController::login);
        assertEquals("Missing required LDAP configuration option: ad.domaincontroller",
                missing.getMessage());
        assertFalse(missingController.loginOK);

        Map<String, String> nullControllerOptions = new LinkedHashMap<>(standardOptions());
        nullControllerOptions.put(BaseActiveDirectoryLoginModule.DOMAIN_CONTROLLER_PARAMETERNAME, null);
        ActiveDirectoryLoginModule nullController = newModule(nullControllerOptions,
                callbackHandler(USERNAME, PASSWORD));
        LoginException nullFailure = assertThrows(LoginException.class, nullController::login);
        assertEquals("Missing required LDAP configuration option: ad.domaincontroller",
                nullFailure.getMessage());
        assertFalse(nullController.loginOK);
    }

    // ----------------------------------------------------------------------
    // 2. Search base construction
    // ----------------------------------------------------------------------

    @Test
    public void constructSearchBase_usesDefaultsAndConfiguredOU() {
        assertEquals("CN=Users", ActiveDirectoryLoginModule.DEFAULT_USER_OU);
        assertEquals("ad.oulocation", ActiveDirectoryLoginModule.USERS_OU_LOCATION);

        // Neither a users OU nor a domain is configured: the default OU is
        // used on its own, with no domain components appended.
        assertEquals("CN=Users", searchBaseFor(Map.of(
                BaseActiveDirectoryLoginModule.DOMAIN_CONTROLLER_PARAMETERNAME, DOMAIN_CONTROLLER)));

        // The default OU plus a configured domain.
        assertEquals("CN=Users," + DOMAIN_BASE, searchBaseFor(Map.of(
                BaseActiveDirectoryLoginModule.DOMAIN_CONTROLLER_PARAMETERNAME, DOMAIN_CONTROLLER,
                BaseActiveDirectoryLoginModule.DOMAIN_PARAMETERNAME, DOMAIN)));

        // A configured OU is used verbatim, in front of the domain components.
        assertEquals(SEARCH_BASE, searchBaseFor(optionsWithUsersOu(USERS_OU)));
        assertEquals("OU=Special Users," + DOMAIN_BASE,
                searchBaseFor(optionsWithUsersOu("OU=Special Users")));

        // A missing or empty domain contributes no "dc=" components, and
        // importantly no stray trailing comma.
        assertEquals(USERS_OU, searchBaseFor(Map.of(
                BaseActiveDirectoryLoginModule.DOMAIN_CONTROLLER_PARAMETERNAME, DOMAIN_CONTROLLER,
                ActiveDirectoryLoginModule.USERS_OU_LOCATION, USERS_OU)));
        assertEquals(USERS_OU, searchBaseFor(withEmptyDomain(USERS_OU)));
        assertEquals("CN=Users", searchBaseFor(withEmptyDomain("CN=Users")));
    }

    /**
     * Runs a login against a directory holding a single bindable user and
     * returns the search base the module actually searched.
     */
    private static String searchBaseFor(Map<String, String> options) {
        FakeDirectory directory = new FakeDirectory().withMatches(user("cn=Someone," + SEARCH_BASE));
        LoginAttempt attempt = login(options, directory);

        assertNull(attempt.failure(), "expected the login to succeed");
        return directory.onlySearch().searchBase();
    }

    // ----------------------------------------------------------------------
    // 3. The happy path: search, then bind as the found user
    // ----------------------------------------------------------------------

    @Test
    public void login_successfullySearchesAndBinds() throws Exception {
        String userDn = "cn=Joe Bloggs," + SEARCH_BASE;
        FakeDirectory directory = new FakeDirectory().withMatches(user(userDn));

        LoginAttempt attempt = login(optionsWithUsersOu(USERS_OU), directory);

        assertNull(attempt.failure());
        assertTrue(attempt.module().loginOK);

        // One anonymous context for the search and one context for the bind.
        assertEquals(2, directory.contexts().size());

        SearchCall search = directory.onlySearch();
        assertEquals(SEARCH_BASE, search.searchBase());
        assertEquals("(&(objectClass=user)(sAMAccountName=" + USERNAME + "))", search.filter());
        assertEquals(SearchControls.SUBTREE_SCOPE, search.controls().getSearchScope());

        // The search context is anonymous and pointed straight at the
        // domain controller.
        Hashtable<String, Object> searchEnvironment = directory.environment(0);
        assertEquals("com.sun.jndi.ldap.LdapCtxFactory",
                searchEnvironment.get(Context.INITIAL_CONTEXT_FACTORY));
        assertEquals("ldap://" + DOMAIN_CONTROLLER + "/", searchEnvironment.get(Context.PROVIDER_URL));
        assertNull(searchEnvironment.get(Context.SECURITY_PRINCIPAL));
        assertNull(searchEnvironment.get(Context.SECURITY_CREDENTIALS));

        // The bind re-authenticates against the same controller as the DN
        // that was found, using the password from the callbacks.
        Hashtable<String, Object> bindEnvironment = directory.environment(1);
        assertEquals("com.sun.jndi.ldap.LdapCtxFactory",
                bindEnvironment.get(Context.INITIAL_CONTEXT_FACTORY));
        assertEquals("ldap://" + DOMAIN_CONTROLLER + "/", bindEnvironment.get(Context.PROVIDER_URL));
        assertEquals("simple", bindEnvironment.get(Context.SECURITY_AUTHENTICATION));
        assertEquals(userDn + ", " + SEARCH_BASE, bindEnvironment.get(Context.SECURITY_PRINCIPAL));
        assertEquals(PASSWORD, bindEnvironment.get(Context.SECURITY_CREDENTIALS));

        // Neither context is left open.
        verify(directory.context(0)).close();
        verify(directory.context(1)).close();
    }

    @Test
    public void login_escapesWildcardsInTheSearchFilter() {
        // Without escaping, a username of "*" would match every user in the
        // directory.
        FakeDirectory directory = new FakeDirectory();
        LoginAttempt attempt = login(Map.of(
                BaseActiveDirectoryLoginModule.DOMAIN_CONTROLLER_PARAMETERNAME, DOMAIN_CONTROLLER,
                ActiveDirectoryLoginModule.USERS_OU_LOCATION, USERS_OU),
                callbackHandlerForUsername("*)(sAMAccountName=*"), directory);

        assertRejected(attempt);
        assertEquals("(&(objectClass=user)(sAMAccountName=\\2A\\29\\28sAMAccountName=\\2A))",
                directory.onlySearch().filter());
    }

    // ----------------------------------------------------------------------
    // 4. Unsuccessful logins
    // ----------------------------------------------------------------------

    @Test
    public void login_triesAllMatchesAndFailsCleanly() throws Exception {
        Map<String, String> options = optionsWithUsersOu(USERS_OU);

        // (a) The search finds nothing at all, so no bind is ever attempted.
        FakeDirectory noMatches = new FakeDirectory();
        LoginAttempt attempt = login(options, noMatches);
        assertRejected(attempt);
        assertEquals(1, noMatches.contexts().size(), "no bind should be attempted");
        assertTrue(noMatches.bindsAttempted().isEmpty());
        verify(noMatches.context(0)).close();

        // (b) Several matches: the first bind is refused, the second is
        //     accepted, so the login succeeds.
        String firstUserDn = "cn=First User," + SEARCH_BASE;
        String secondUserDn = "cn=Second User," + SEARCH_BASE;
        FakeDirectory secondBinds = new FakeDirectory()
                .withMatches(user(firstUserDn), user(secondUserDn))
                .rejectBindFor(firstUserDn + ", " + SEARCH_BASE);
        attempt = login(options, secondBinds);
        assertNull(attempt.failure());
        assertTrue(attempt.module().loginOK);
        assertEquals(3, secondBinds.contexts().size());
        assertEquals(1, secondBinds.searches().size());
        // The first candidate was refused during construction, and the
        // second one was accepted and closed.
        assertEquals(List.of(firstUserDn + ", " + SEARCH_BASE, secondUserDn + ", " + SEARCH_BASE),
                secondBinds.bindsAttempted());
        verify(secondBinds.context(0)).close();
        verify(secondBinds.context(2)).close();

        // (c) Every candidate DN is refused: the login fails and the search
        //     context is closed; refused bind contexts were never created.
        FakeDirectory allRefused = new FakeDirectory()
                .withMatches(user(firstUserDn), user(secondUserDn))
                .rejectBindFor(firstUserDn + ", " + SEARCH_BASE)
                .rejectBindFor(secondUserDn + ", " + SEARCH_BASE);
        attempt = login(options, allRefused);
        assertRejected(attempt);
        assertEquals(3, allRefused.contexts().size());
        verify(allRefused.context(0)).close();

        // (d) A JNDI failure during the search is reported as a failed login
        //     rather than escaping as a NamingException.
        FakeDirectory searchFails = new FakeDirectory()
                .withMatches(user(firstUserDn))
                .failingSearch(new CommunicationException("the server is not responding"));
        attempt = login(options, searchFails);
        assertRejected(attempt);
        assertEquals(1, searchFails.contexts().size());
        verify(searchFails.context(0)).close();

        // (e) A failure while tearing down the search context without a
        //     successful bind is still a failed login, with loginOK false.
        FakeDirectory teardownFails = new FakeDirectory()
                .failSearchContextTeardown(new CommunicationException("cannot close the context"));
        attempt = login(options, teardownFails);
        assertRejected(attempt);
        assertEquals(1, teardownFails.contexts().size());

        // (f) A failure on every bind is treated as a refused bind, so all
        //     of the candidates are still tried before giving up.
        FakeDirectory bindContextFails = new FakeDirectory()
                .withMatches(user(firstUserDn), user(secondUserDn))
                .failEveryBind(new AuthenticationException("cannot open the bind context"));
        attempt = login(options, bindContextFails);
        assertRejected(attempt);
        assertEquals(3, bindContextFails.contexts().size());
    }

    @Test
    public void login_closeFailureAfterSuccessfulBindPreservesSuccess() throws Exception {
        String userDn = "cn=Joe Bloggs," + SEARCH_BASE;

        // Failure to close the bind context must not undo the successful bind.
        FakeDirectory bindTeardownFails = new FakeDirectory()
                .withMatches(user(userDn))
                .failBindContextTeardown(new CommunicationException("cannot close bind context"));
        LoginAttempt bindAttempt = login(optionsWithUsersOu(USERS_OU), bindTeardownFails);
        assertNull(bindAttempt.failure());
        assertTrue(bindAttempt.module().loginOK);
        verify(bindTeardownFails.context(1)).close();

        // The same rule applies to the anonymous search context's finally
        // block after a successful bind.
        FakeDirectory searchTeardownFails = new FakeDirectory()
                .withMatches(user(userDn))
                .failSearchContextTeardown(new CommunicationException("cannot close search context"));
        LoginAttempt searchAttempt = login(optionsWithUsersOu(USERS_OU), searchTeardownFails);
        assertNull(searchAttempt.failure());
        assertTrue(searchAttempt.module().loginOK);
        verify(searchTeardownFails.context(0)).close();
    }

    // ----------------------------------------------------------------------
    // 5. ldap:// versus ldaps://
    // ----------------------------------------------------------------------

    @Test
    public void login_usesConfiguredLDAPOrLDAPSProvider() throws Exception {
        String userDn = "cn=Joe Bloggs," + SEARCH_BASE;
        FakeDirectory directory = new FakeDirectory().withMatches(user(userDn));

        // The exact provider URLs built for each value of the SSL option.
        assertEquals("ldap://pdc01/", newModule(sslOptions(null), null).getBindUrl("pdc01"));
        assertEquals("ldap://pdc01/", newModule(sslOptions("N"), null).getBindUrl("pdc01"));
        assertEquals("ldaps://pdc01/", newModule(sslOptions("Y"), null).getBindUrl("pdc01"));

        // An unset SSL option is treated as "off".
        LoginAttempt attempt = login(sslOptions(null), directory);
        assertNull(attempt.failure());
        assertEquals("ldap://pdc01/", directory.environment(0).get(Context.PROVIDER_URL));
        assertEquals("ldap://pdc01/", directory.environment(1).get(Context.PROVIDER_URL));

        // "N" is likewise plain LDAP ...
        FakeDirectory plainDirectory = new FakeDirectory().withMatches(user(userDn));
        attempt = login(sslOptions("N"), plainDirectory);
        assertNull(attempt.failure());
        assertEquals("ldap://pdc01/", plainDirectory.environment(0).get(Context.PROVIDER_URL));
        assertEquals("ldap://pdc01/", plainDirectory.environment(1).get(Context.PROVIDER_URL));

        // ... while "Y" switches both the search and the bind context to
        // LDAPS.
        FakeDirectory secureDirectory = new FakeDirectory().withMatches(user(userDn));
        attempt = login(sslOptions("Y"), secureDirectory);
        assertNull(attempt.failure());
        assertEquals("ldaps://pdc01/", secureDirectory.environment(0).get(Context.PROVIDER_URL));
        assertEquals("ldaps://pdc01/", secureDirectory.environment(1).get(Context.PROVIDER_URL));
        verify(secureDirectory.context(0)).close();
        verify(secureDirectory.context(1)).close();
    }

    private static Map<String, String> sslOptions(String sslFlag) {
        Map<String, String> options = new LinkedHashMap<>();
        options.put(BaseActiveDirectoryLoginModule.DOMAIN_CONTROLLER_PARAMETERNAME, "pdc01");
        options.put(BaseActiveDirectoryLoginModule.DOMAIN_PARAMETERNAME, DOMAIN);
        options.put(ActiveDirectoryLoginModule.USERS_OU_LOCATION, USERS_OU);
        if (sslFlag != null) {
            options.put(BaseActiveDirectoryLoginModule.LDAPS_PARAMETERNAME, sslFlag);
        }
        return options;
    }

    // ----------------------------------------------------------------------
    // Helpers
    // ----------------------------------------------------------------------

    private static Map<String, String> standardOptions() {
        return Map.of(
                BaseActiveDirectoryLoginModule.DOMAIN_CONTROLLER_PARAMETERNAME, DOMAIN_CONTROLLER,
                BaseActiveDirectoryLoginModule.DOMAIN_PARAMETERNAME, DOMAIN,
                ActiveDirectoryLoginModule.USERS_OU_LOCATION, USERS_OU);
    }

    private static Map<String, String> optionsWithUsersOu(String usersOu) {
        return Map.of(
                BaseActiveDirectoryLoginModule.DOMAIN_CONTROLLER_PARAMETERNAME, DOMAIN_CONTROLLER,
                BaseActiveDirectoryLoginModule.DOMAIN_PARAMETERNAME, DOMAIN,
                ActiveDirectoryLoginModule.USERS_OU_LOCATION, usersOu);
    }

    private static Map<String, String> withEmptyDomain(String usersOu) {
        return Map.of(
                BaseActiveDirectoryLoginModule.DOMAIN_CONTROLLER_PARAMETERNAME, DOMAIN_CONTROLLER,
                BaseActiveDirectoryLoginModule.DOMAIN_PARAMETERNAME, "",
                ActiveDirectoryLoginModule.USERS_OU_LOCATION, usersOu);
    }

    private static ActiveDirectoryLoginModule newModule(Map<String, ?> options, CallbackHandler callbackHandler) {
        ActiveDirectoryLoginModule module = new ActiveDirectoryLoginModule();
        module.initialize(new Subject(), callbackHandler, Map.of(), options);
        return module;
    }

    private static CallbackHandler callbackHandler(String username, String password) {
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

    private static CallbackHandler callbackHandlerForUsername(String username) {
        return callbackHandler(username, PASSWORD);
    }

    private static SearchResult user(String dn) {
        // SearchResult(String name, Object obj, Attributes attrs): the module
        // only reads getName() back off the search result.
        return new SearchResult(dn, "user", new BasicAttributes());
    }

    private static void assertRejected(LoginAttempt attempt) {
        assertInstanceOf(FailedLoginException.class, attempt.failure());
        assertEquals(FAILED_LOGIN_MESSAGE, attempt.failure().getMessage());
        assertFalse(attempt.module().loginOK);
    }

    /**
     * Initialises and logs in a module, with every {@link InitialDirContext}
     * the module creates replaced by a mock backed by {@code directory}.
     */
    private static LoginAttempt login(Map<String, String> options, FakeDirectory directory) {
        return login(options, callbackHandler(USERNAME, PASSWORD), directory);
    }

    private static LoginAttempt login(Map<String, String> options,
                                      CallbackHandler callbackHandler,
                                      FakeDirectory directory) {
        ActiveDirectoryLoginModule module = newModule(options, callbackHandler);
        try (MockedConstruction<InitialDirContext> ignored = installDirectory(directory)) {
            try {
                module.login();
                return new LoginAttempt(module, null, directory);
            } catch (LoginException exception) {
                return new LoginAttempt(module, exception, directory);
            }
        }
    }

    /**
     * Replaces every {@code new InitialDirContext(environment)} with a mock
     * which records the environment and plays the part of the directory.
     */
    private static MockedConstruction<InitialDirContext> installDirectory(FakeDirectory directory) {
        return mockConstruction(InitialDirContext.class, (mock, constructionContext) -> {
            @SuppressWarnings("unchecked")
            Hashtable<String, Object> environment =
                    (Hashtable<String, Object>) constructionContext.arguments().get(0);
            directory.contexts.add(mock);
            directory.environments.add(environment);

            Object principal = environment.get(Context.SECURITY_PRINCIPAL);
            if (principal != null) {
                // attemptBind() sets the principal, so this context is a user
                // bind rather than the anonymous search context, so a
                // refused bind is modelled by construction failing - which is
                // how JNDI reports rejected LDAP credentials.
                directory.bindsAttempted.add(principal.toString());
                boolean refused = directory.bindFailure != null
                        || directory.rejectedPrincipals.contains(principal.toString());
                if (refused) {
                    // JNDI reports rejected credentials while constructing the
                    // context, not from a later close() call.
                    if (directory.bindFailure != null) {
                        throw directory.bindFailure;
                    }
                    throw new AuthenticationException("Invalid credentials");
                }
                if (directory.bindContextCloseFailure != null) {
                    doThrow(directory.bindContextCloseFailure).when(mock).close();
                }
                return;
            }

            when(mock.search(anyString(), anyString(), any(SearchControls.class)))
                    .thenAnswer(invocation -> directory.answerSearch(invocation.getArgument(0),
                            invocation.getArgument(1), invocation.getArgument(2)));
            if (directory.searchContextCloseFailure != null) {
                doThrow(directory.searchContextCloseFailure).when(mock).close();
            }
        });
    }

    /** The outcome of a single login attempt. */
    private record LoginAttempt(ActiveDirectoryLoginModule module,
                                Throwable failure,
                                FakeDirectory directory) {
    }

    /** The arguments of one {@code DirContext.search()} call. */
    private record SearchCall(String searchBase, String filter, SearchControls controls) {
    }

    /**
     * Stands in for the Active Directory server: it records every JNDI
     * context the login module opens, serves a fixed list of search results
     * and can be told to refuse particular binds.
     */
    private static final class FakeDirectory {

        private final List<SearchResult> matches = new ArrayList<>();
        private final Set<String> rejectedPrincipals = new HashSet<>();
        private final List<InitialDirContext> contexts = new ArrayList<>();
        private final List<Hashtable<String, Object>> environments = new ArrayList<>();
        private final List<String> bindsAttempted = new ArrayList<>();
        private final List<SearchCall> searches = new ArrayList<>();

        private NamingException searchFailure;
        private NamingException searchContextCloseFailure;
        private NamingException bindFailure;
        private NamingException bindContextCloseFailure;

        FakeDirectory withMatches(SearchResult... newMatches) {
            matches.addAll(Arrays.asList(newMatches));
            return this;
        }

        FakeDirectory rejectBindFor(String principal) {
            rejectedPrincipals.add(principal);
            return this;
        }

        FakeDirectory failingSearch(NamingException failure) {
            searchFailure = failure;
            return this;
        }

        FakeDirectory failSearchContextTeardown(NamingException failure) {
            searchContextCloseFailure = failure;
            return this;
        }

        FakeDirectory failEveryBind(NamingException failure) {
            bindFailure = failure;
            return this;
        }

        FakeDirectory failBindContextTeardown(NamingException failure) {
            bindContextCloseFailure = failure;
            return this;
        }

        List<InitialDirContext> contexts() {
            return contexts;
        }

        InitialDirContext context(int index) {
            return contexts.get(index);
        }

        Hashtable<String, Object> environment(int index) {
            return environments.get(index);
        }

        List<SearchCall> searches() {
            return searches;
        }

        /** The principals the module tried to bind as, in order. */
        List<String> bindsAttempted() {
            return bindsAttempted;
        }

        SearchCall onlySearch() {
            assertEquals(1, searches.size(), "expected exactly one search");
            return searches.get(0);
        }

        NamingEnumeration<SearchResult> answerSearch(String searchBase, String filter,
                                                     SearchControls controls) throws NamingException {
            searches.add(new SearchCall(searchBase, filter, controls));
            if (searchFailure != null) {
                throw searchFailure;
            }
            return new FakeMatches(matches.iterator());
        }
    }

    /** A read-only {@link NamingEnumeration} over a list of search results. */
    private static final class FakeMatches implements NamingEnumeration<SearchResult> {

        private final Iterator<SearchResult> iterator;

        FakeMatches(Iterator<SearchResult> iterator) {
            this.iterator = iterator;
        }

        @Override
        public boolean hasMore() {
            return iterator.hasNext();
        }

        @Override
        public SearchResult next() throws NamingException {
            if (!iterator.hasNext()) {
                throw new NoSuchElementException();
            }
            return iterator.next();
        }

        @Override
        public void close() {
            // Nothing to release.
        }

        @Override
        public boolean hasMoreElements() {
            return hasMore();
        }

        @Override
        public SearchResult nextElement() {
            try {
                return next();
            } catch (NamingException exception) {
                throw new NoSuchElementException(exception);
            }
        }
    }
}