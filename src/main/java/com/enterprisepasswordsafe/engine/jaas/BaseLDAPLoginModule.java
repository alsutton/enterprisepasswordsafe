package com.enterprisepasswordsafe.engine.jaas;

import javax.naming.Context;
import javax.naming.NamingException;
import javax.naming.directory.DirContext;
import javax.naming.directory.InitialDirContext;
import javax.security.auth.Subject;
import javax.security.auth.callback.CallbackHandler;
import javax.security.auth.login.LoginException;
import java.util.Hashtable;
import java.util.Map;
import java.util.logging.Level;
import java.util.logging.Logger;

abstract class BaseLDAPLoginModule extends BaseLoginModule{

    transient Map<String, ?> options;

    private static final char[] HEX_DIGITS = "0123456789ABCDEF".toCharArray();

    /**
     * Escapes a value so that it can safely be embedded in an LDAP search
     * filter (RFC 4515).
     *
     * <p>Without escaping, a value containing {@code *}, {@code (},
     * {@code )}, {@code \} or NUL can alter the logic of the filter it is
     * concatenated into (LDAP filter injection) - e.g. a username of
     * {@code *} would match every user in the directory, and
     * {@code })(sAMAccountName=} can change the query entirely.</p>
     *
     * @param value The value to escape.
     *
     * @return The escaped value, safe to embed in a search filter.
     */
    static String escapeLdapFilterValue(final String value) {
        StringBuilder escaped = new StringBuilder(value.length());
        for (int i = 0; i < value.length(); i++) {
            char currentChar = value.charAt(i);
            switch (currentChar) {
                case '\\':
                    escaped.append("\\5C");
                    break;
                case '*':
                    escaped.append("\\2A");
                    break;
                case '(':
                    escaped.append("\\28");
                    break;
                case ')':
                    escaped.append("\\29");
                    break;
                case '\0':
                    escaped.append("\\00");
                    break;
                default:
                    if (currentChar < 0x20 || currentChar == 0x7f) {
                        // Other non-printable characters are escaped as
                        // their two-digit hex representation.
                        escaped.append('\\');
                        escaped.append(HEX_DIGITS[(currentChar >> 4) & 0x0f]);
                        escaped.append(HEX_DIGITS[currentChar & 0x0f]);
                    } else {
                        escaped.append(currentChar);
                    }
                    break;
            }
        }
        return escaped.toString();
    }

    @Override
    public void initialize(final Subject newSubject,
                           final CallbackHandler newCallbackHandler,
                           final Map<String, ?> newSharedState, final Map<String, ?> newOptions) {
        subject = newSubject;
        callbackHandler = newCallbackHandler;
        loginOK = false;
        commitOK = false;
        options = newOptions;
    }

    boolean canBindToServer(final Hashtable<String, Object> rebindEnvironment, final String searchBase,
                          final String dn, final String password) {
        try {
            attemptBind(rebindEnvironment, dn + ", " +searchBase, password);
            loginOK = true;
            return true;
        } catch (Exception ex) {
            loginOK = false;
            Logger.getAnonymousLogger().log(Level.WARNING, "Failed to bind with " + dn, ex);
        }
        return false;
    }

    void attemptBind(final Hashtable<String,Object> env, final String dn, final String password)
            throws NamingException {
        env.put(Context.SECURITY_PRINCIPAL, dn);
        env.put(Context.SECURITY_CREDENTIALS, password);
        DirContext ctx = new InitialDirContext(env);
        closeContext(ctx);
    }

    /**
     * Closes a JNDI context without allowing cleanup to change the result of
     * authentication. A successfully constructed LDAP context has already
     * completed the bind; a failure while closing it must not turn that
     * successful bind into a failed JAAS login (or mask an earlier failure).
     */
    void closeContext(final DirContext context) {
        try {
            context.close();
        } catch (Exception ex) {
            Logger.getLogger(BaseLDAPLoginModule.class.getName())
                    .log(Level.WARNING, "Failed to close LDAP context", ex);
        }
    }

    Hashtable<String,Object> getNoAuthEnvironment(final Object url) throws LoginException {
        Hashtable<String,Object> env = new Hashtable<>();
        env.put(Context.INITIAL_CONTEXT_FACTORY,"com.sun.jndi.ldap.LdapCtxFactory");
        env.put(Context.PROVIDER_URL, requireProviderUrl(url, "url"));
        return env;
    }

    /**
     * Validates a required LDAP URL before it is put into a JNDI hashtable.
     * Hashtable rejects null values with an NPE, which is not useful to an
     * administrator diagnosing a login-module configuration problem.
     */
    String requireProviderUrl(final Object url, final String optionName) throws LoginException {
        if (url == null || url.toString().isBlank()) {
            throw new LoginException("Missing required LDAP configuration option: " + optionName);
        }
        return url.toString();
    }

    Hashtable<String,Object> getSimpleAuthEnvironment() throws LoginException {
        Object url = options == null ? null : options.get("url");
        return getSimpleAuthEnvironment(url);
    }


    Hashtable<String,Object> getSimpleAuthEnvironment(final Object url) throws LoginException {
        Hashtable<String,Object> env = getNoAuthEnvironment(url);
        env.put(Context.SECURITY_AUTHENTICATION, "simple");
        return env;
    }
}
