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

import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.Test;
import org.mockito.MockedConstruction;
import org.mockito.MockedStatic;
import org.mockito.Mockito;
import org.mockito.exceptions.base.MockitoException;

import javax.naming.Context;
import javax.naming.NamingException;
import javax.naming.directory.InitialDirContext;
import javax.security.auth.Subject;
import javax.security.auth.callback.CallbackHandler;
import javax.security.auth.login.LoginException;
import java.util.ArrayList;
import java.util.Hashtable;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicReference;
import java.util.logging.Handler;
import java.util.logging.Level;
import java.util.logging.LogRecord;
import java.util.logging.Logger;

/**
 * Tests for {@link BaseLDAPLoginModule}, the shared JAAS plumbing used by
 * the LDAP/Active Directory login modules: option storage during
 * initialization, JNDI environment construction and the bind helpers.
 *
 * <p>The abstract module is exercised through a minimal concrete subclass.
 * JNDI access is intercepted with Mockito's {@code mockConstruction} on
 * {@link InitialDirContext}, so no directory server is required, and the
 * anonymous logger used for bind failures is captured with
 * {@code mockStatic(Logger.class)}.</p>
 */
public class BaseLDAPLoginModuleTests {

    private static final String LDAP_FACTORY = "com.sun.jndi.ldap.LdapCtxFactory";

    /**
     * Minimal concrete subclass: {@link BaseLDAPLoginModule} only leaves the
     * {@code LoginModule#login()} contract unimplemented, and none of the
     * behaviour under test dispatches through it.
     */
    private static final class TestLDAPLoginModule extends BaseLDAPLoginModule {
        @Override
        public boolean login() {
            return true;
        }
    }

    @Test
    public void initialize_resetsStateAndStoresOptions() {
        TestLDAPLoginModule module = new TestLDAPLoginModule();
        // Pre-dirty the inherited state so the reset performed by
        // initialize() is observable.
        module.loginOK = true;
        module.commitOK = true;

        Subject subject = new Subject();
        CallbackHandler callbackHandler = callbacks -> { };
        Map<String, Object> sharedState = Map.of("shared.state", "value");
        Map<String, ?> options = Map.of("url", "ldap://localhost:389/");

        module.initialize(subject, callbackHandler, sharedState, options);

        Assertions.assertFalse(module.loginOK,
                "initialize() must reset loginOK");
        Assertions.assertFalse(module.commitOK,
                "initialize() must reset commitOK");
        Assertions.assertSame(subject, module.subject);
        Assertions.assertSame(callbackHandler, module.callbackHandler);
        Assertions.assertSame(options, module.options);
        // Note: the shared state is accepted per the LoginModule contract,
        // but BaseLoginModule does not retain it, so there is no stored
        // value to assert on.
    }

    @Test
    public void getNoAuthEnvironment_setsFactoryAndProviderOnly() throws Exception {
        TestLDAPLoginModule module = new TestLDAPLoginModule();

        Hashtable<String, Object> env =
                module.getNoAuthEnvironment("ldap://localhost:389/");

        Assertions.assertEquals(LDAP_FACTORY,
                env.get(Context.INITIAL_CONTEXT_FACTORY));
        Assertions.assertEquals("ldap://localhost:389/",
                env.get(Context.PROVIDER_URL));
        Assertions.assertEquals(2, env.size(),
                "The no-auth environment must contain only the factory and the provider URL");
        Assertions.assertFalse(env.containsKey(Context.SECURITY_AUTHENTICATION),
                "No authentication method should be configured");
        Assertions.assertFalse(env.containsKey(Context.SECURITY_PRINCIPAL),
                "No principal should be configured");
        Assertions.assertFalse(env.containsKey(Context.SECURITY_CREDENTIALS),
                "No credentials should be configured");
    }

    @Test
    public void getSimpleAuthEnvironment_supportsConfiguredAndExplicitUrls() throws Exception {
        TestLDAPLoginModule module = new TestLDAPLoginModule();
        module.options = Map.of("url", "ldap://configured:389/");

        Hashtable<String, Object> configured = module.getSimpleAuthEnvironment();
        Assertions.assertEquals(LDAP_FACTORY,
                configured.get(Context.INITIAL_CONTEXT_FACTORY));
        Assertions.assertEquals("ldap://configured:389/",
                configured.get(Context.PROVIDER_URL));
        Assertions.assertEquals("simple",
                configured.get(Context.SECURITY_AUTHENTICATION));
        Assertions.assertFalse(configured.containsKey(Context.SECURITY_PRINCIPAL));
        Assertions.assertFalse(configured.containsKey(Context.SECURITY_CREDENTIALS));

        Hashtable<String, Object> explicit =
                module.getSimpleAuthEnvironment("ldap://explicit:636/");
        Assertions.assertEquals(LDAP_FACTORY,
                explicit.get(Context.INITIAL_CONTEXT_FACTORY));
        Assertions.assertEquals("ldap://explicit:636/",
                explicit.get(Context.PROVIDER_URL));
        Assertions.assertEquals("simple",
                explicit.get(Context.SECURITY_AUTHENTICATION));
        Assertions.assertFalse(explicit.containsKey(Context.SECURITY_PRINCIPAL));
        Assertions.assertFalse(explicit.containsKey(Context.SECURITY_CREDENTIALS));

        TestLDAPLoginModule missingUrlModule = new TestLDAPLoginModule();
        missingUrlModule.options = Map.of();
        LoginException missingUrl = Assertions.assertThrows(LoginException.class,
                missingUrlModule::getSimpleAuthEnvironment);
        Assertions.assertTrue(missingUrl.getMessage().contains("url"),
                "The configuration error must identify the missing option");

        LoginException nullUrl = Assertions.assertThrows(LoginException.class,
                () -> module.getSimpleAuthEnvironment((String) null));
        Assertions.assertTrue(nullUrl.getMessage().contains("url"));

        missingUrlModule.options = Map.of("url", " ");
        Assertions.assertThrows(LoginException.class,
                missingUrlModule::getSimpleAuthEnvironment,
                "A blank URL is also a configuration error");
    }

    @Test
    public void attemptBind_setsPrincipalCredentialsAndClosesContext()
            throws NamingException {
        TestLDAPLoginModule module = new TestLDAPLoginModule();
        Hashtable<String, Object> env = new Hashtable<>();
        AtomicReference<InitialDirContext> constructedContext = new AtomicReference<>();
        AtomicReference<List<?>> constructorArguments = new AtomicReference<>();

        try (MockedConstruction<InitialDirContext> mockedContexts =
                Mockito.mockConstruction(InitialDirContext.class,
                        (mock, context) -> {
                            constructedContext.set(mock);
                            constructorArguments.set(context.arguments());
                        })) {
            module.attemptBind(env, "cn=testuser,dc=example,dc=com", "s3cret");

            Assertions.assertEquals(1, mockedContexts.constructed().size());
            Assertions.assertSame(env, constructorArguments.get().get(0),
                    "The environment must be handed to InitialDirContext unchanged");
            Assertions.assertEquals("cn=testuser,dc=example,dc=com",
                    env.get(Context.SECURITY_PRINCIPAL));
            Assertions.assertEquals("s3cret",
                    env.get(Context.SECURITY_CREDENTIALS));
            Mockito.verify(constructedContext.get()).close();
        }
    }

    @Test
    public void attemptBind_propagatesBindFailure() {
        TestLDAPLoginModule module = new TestLDAPLoginModule();
        Hashtable<String, Object> env = new Hashtable<>();
        NamingException bindFailure = new NamingException("connection refused");

        try (MockedConstruction<InitialDirContext> mockedContexts =
                Mockito.mockConstruction(InitialDirContext.class,
                        (mock, context) -> {
                            throw bindFailure;
                        })) {
            // Mockito wraps exceptions thrown while preparing a mocked
            // construction; the original failure remains the cause.
            MockitoException thrown = Assertions.assertThrows(MockitoException.class,
                    () -> module.attemptBind(env, "cn=testuser", "s3cret"));
            Assertions.assertSame(bindFailure, thrown.getCause());

            Assertions.assertTrue(mockedContexts.constructed().isEmpty(),
                    "A failed construction must not leave a context behind");
            // The credentials are written into the environment before the
            // bind is attempted, even when the bind fails.
            Assertions.assertEquals("cn=testuser",
                    env.get(Context.SECURITY_PRINCIPAL));
            Assertions.assertEquals("s3cret",
                    env.get(Context.SECURITY_CREDENTIALS));
        }
    }

    @Test
    public void canBindToServer_closeFailureAfterSuccessfulBindKeepsSuccess() throws Exception {
        TestLDAPLoginModule module = new TestLDAPLoginModule();
        module.loginOK = false;
        Hashtable<String, Object> env = new Hashtable<>();

        try (MockedConstruction<InitialDirContext> mockedContexts =
                Mockito.mockConstruction(InitialDirContext.class,
                        (mock, context) -> Mockito.doThrow(new NamingException("close failed"))
                                .when(mock).close())) {
            boolean bound = module.canBindToServer(env, "dc=example,dc=com",
                    "cn=testuser", "s3cret");

            Assertions.assertTrue(bound, "A successful bind must survive context teardown failure");
            Assertions.assertTrue(module.loginOK,
                    "A successful bind must leave loginOK true when close fails");
            Assertions.assertEquals(1, mockedContexts.constructed().size());
        }
    }

    @Test
    public void canBindToServer_updatesLoginState() throws Exception {
        TestLDAPLoginModule module = new TestLDAPLoginModule();
        module.loginOK = false;
        Hashtable<String, Object> env = new Hashtable<>();
        AtomicReference<InitialDirContext> constructedContext = new AtomicReference<>();
        AtomicReference<List<?>> constructorArguments = new AtomicReference<>();

        try (MockedConstruction<InitialDirContext> mockedContexts =
                Mockito.mockConstruction(InitialDirContext.class,
                        (mock, context) -> {
                            constructedContext.set(mock);
                            constructorArguments.set(context.arguments());
                        })) {
            boolean bound = module.canBindToServer(env, "dc=example,dc=com",
                    "cn=testuser", "s3cret");

            Assertions.assertTrue(bound, "A successful bind must be reported");
            Assertions.assertTrue(module.loginOK,
                    "A successful bind must set loginOK");
            Assertions.assertEquals(1, mockedContexts.constructed().size());

            Hashtable<?, ?> passedEnvironment =
                    (Hashtable<?, ?>) constructorArguments.get().get(0);
            Assertions.assertSame(env, passedEnvironment);
            Assertions.assertEquals("cn=testuser, dc=example,dc=com",
                    passedEnvironment.get(Context.SECURITY_PRINCIPAL),
                    "The bind DN must be formatted as dn + \", \" + searchBase");
            Assertions.assertEquals("s3cret",
                    passedEnvironment.get(Context.SECURITY_CREDENTIALS));
            Mockito.verify(constructedContext.get()).close();
        }
    }

    @Test
    public void canBindToServer_returnsFalseAndLogsWhenBindFails() {
        TestLDAPLoginModule module = new TestLDAPLoginModule();
        module.loginOK = false;
        Hashtable<String, Object> env = new Hashtable<>();
        NamingException bindFailure = new NamingException("connection refused");

        List<LogRecord> loggedRecords = new ArrayList<>();
        Logger captureLogger = Logger.getLogger(
                "com.enterprisepasswordsafe.engine.jaas.BaseLDAPLoginModuleTests");
        captureLogger.setUseParentHandlers(false);
        Handler recordingHandler = new Handler() {
            @Override
            public void publish(LogRecord record) {
                loggedRecords.add(record);
            }

            @Override
            public void flush() {
            }

            @Override
            public void close() {
            }
        };
        captureLogger.addHandler(recordingHandler);

        try (MockedStatic<Logger> mockedLoggers = Mockito.mockStatic(Logger.class);
             MockedConstruction<InitialDirContext> mockedContexts =
                     Mockito.mockConstruction(InitialDirContext.class,
                             (mock, context) -> {
                                 throw bindFailure;
                             })) {
            // canBindToServer() logs through Logger.getAnonymousLogger(),
            // which returns a fresh logger on every call, so the static
            // factory is redirected at a logger this test observes.
            mockedLoggers.when(Logger::getAnonymousLogger).thenReturn(captureLogger);

            boolean bound = module.canBindToServer(env, "dc=example,dc=com",
                    "cn=testuser", "s3cret");

            Assertions.assertFalse(bound, "A failed bind must be reported");
            Assertions.assertFalse(module.loginOK,
                    "A failed bind must not set loginOK");

            Assertions.assertEquals(1, loggedRecords.size(),
                    "The bind failure must be logged exactly once");
            LogRecord record = loggedRecords.get(0);
            Assertions.assertEquals(Level.WARNING, record.getLevel());
            Assertions.assertEquals("Failed to bind with cn=testuser",
                    record.getMessage());
            Assertions.assertInstanceOf(MockitoException.class, record.getThrown());
            Assertions.assertSame(bindFailure, record.getThrown().getCause());
        } finally {
            captureLogger.removeHandler(recordingHandler);
        }
    }
}