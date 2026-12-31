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

import javax.naming.Context;
import javax.naming.NamingEnumeration;
import javax.naming.NamingException;
import javax.naming.directory.Attribute;
import javax.naming.directory.Attributes;
import javax.naming.directory.DirContext;
import javax.naming.directory.InitialDirContext;
import javax.naming.directory.SearchControls;
import javax.naming.directory.SearchResult;
import javax.security.auth.login.FailedLoginException;
import javax.security.auth.login.LoginException;
import javax.security.auth.spi.LoginModule;
import java.util.*;
import java.util.logging.Level;
import java.util.logging.Logger;

/**
 * JAAS module for handling logging in a user.
 */
public final class ActiveDirectoryNonAnonymousLoginModule
    extends BaseActiveDirectoryLoginModule
	implements LoginModule, AuthenticationSourceModule {

    /**
     * The parameter name for the location of the OU relative to the domain information.
     */

    public static final String USERS_OU_LOCATION = "ad.useroulocation";

    /**
     * The default ou location if nothing is specified.
     */

    public static final String DEFAULT_USER_OU = "CN=Users";

	/**
	 * The attributes needed from the AD search to rebind as the user.
	 */

	private static final String[] NEEDED_ATTRIBUTES = { "cn" };

    /**
     * The parameter name in the options for the LDAP provider base.
     */

    public static final String DOMAIN_USER_PARAMETERNAME = "ad.user";

    /**
     * The parameter name in the options for the LDAP provider base.
     */

    public static final String DOMAIN_USER_PASS_PARAMETERNAME = "ad.userpass";

    @Override
	public boolean login() throws LoginException {
        loginOK = false;
        if (callbackHandler == null) {
            throw new LoginException("Callback handler not defined.");
        }

        UserDetails userDetails = getUserDetailsFromCallbacks();
        String providerUrl = getBindUrl(requireProviderUrl(
                options.get(DOMAIN_CONTROLLER_PARAMETERNAME), DOMAIN_CONTROLLER_PARAMETERNAME));
        try {
            if( attemptToBindWithCNs(userDetails, providerUrl, getCandidateUserCNs(providerUrl, userDetails)) ) {
                return true;
            }
        } catch (LoginException ex) {
            loginOK = false;
            throw ex;
        } catch (Exception ex) {
            loginOK = false;
            Logger.getLogger(ActiveDirectoryNonAnonymousLoginModule.class.getName()).
                    log(Level.WARNING, "Problem during authentication ", ex);
        }

        throw new FailedLoginException("Your Active Directory Server did not authenticate you.");
    }

    private boolean attemptToBindWithCNs(UserDetails userDetails, String providerUrl, List<String> userCNs)
            throws LoginException {
        if(userCNs.isEmpty()) {
            Logger.getLogger(ActiveDirectoryNonAnonymousLoginModule.class.getName()).
                    log(Level.WARNING,
                            "No matches for " + userDetails.username + " in " + constructLDAPSearchBase());
            return false;
        }
        Hashtable<String,Object> rebindEnv = getSimpleAuthEnvironment(providerUrl);
        for(String userCN : userCNs) {
            String bindDN = constructUserDN(userCN);
            try {
                attemptBind(rebindEnv, bindDN, userDetails.password);
                loginOK = true;
                return true;
            } catch (Exception ex) {
                loginOK = false;
                Logger.getLogger(ActiveDirectoryNonAnonymousLoginModule.class.getName()).
                        log(Level.WARNING, "Failed to bind with " + bindDN, ex);
            }
        }
        return false;
    }

    private void addAuthenticationDetails(Hashtable<String, Object> environment) throws LoginException {
        String bindUserFQDN = (String) options.get(DOMAIN_USER_PARAMETERNAME);
        if (bindUserFQDN == null || bindUserFQDN.isBlank()) {
            throw new LoginException(
                    "Missing required Active Directory configuration option: " + DOMAIN_USER_PARAMETERNAME);
        }
        if( !bindUserFQDN.startsWith("cn=") &&  !bindUserFQDN.contains("\\") ) {
            StringBuilder bindUser = new StringBuilder();
            bindUser.append("cn=").append(bindUserFQDN).append(',');
            constructUserLDAPBase(bindUser);
            bindUserFQDN = bindUser.toString();
        }

        environment.put(Context.SECURITY_AUTHENTICATION, "simple");
        environment.put(Context.SECURITY_PRINCIPAL, bindUserFQDN);
        environment.put(Context.SECURITY_CREDENTIALS, options.get(DOMAIN_USER_PASS_PARAMETERNAME).toString());
    }

    private String constructLDAPSearchBase() {
    	StringBuilder ldapBase = new StringBuilder();
    	constructUserLDAPBase(ldapBase);
        return ldapBase.toString();
    }

    private String constructUserDN(String userCN) {
        StringBuilder bindDNBuffer = new StringBuilder("CN=");
        bindDNBuffer.append(userCN);
        bindDNBuffer.append(',');
        constructUserLDAPBase(bindDNBuffer);
        return bindDNBuffer.toString();
    }

    private void constructUserLDAPBase(StringBuilder userLDAPBase) {
        // Construct the search base
        String userRelativePath = (String) options.get(USERS_OU_LOCATION);
        if( userRelativePath == null ) {
        	userRelativePath = DEFAULT_USER_OU;
        }

        userLDAPBase.append(userRelativePath);
        String domainBase = buildDomainBase(DOMAIN_PARAMETERNAME);
        if (!domainBase.isEmpty()) {
            userLDAPBase.append(',');
            userLDAPBase.append(domainBase);
        }
    }

    private List<String> getCandidateUserCNs(String providerUrl, UserDetails userDetails)
            throws NamingException, LoginException {
        Hashtable<String,Object> env = getNoAuthEnvironment(providerUrl);
        addAuthenticationDetails(env);

        List<String> userCNs = new ArrayList<>();
        DirContext context = new InitialDirContext(env);
        try {
            SearchControls searchControls = new SearchControls();
            searchControls.setReturningAttributes(NEEDED_ATTRIBUTES);
            searchControls.setSearchScope(SearchControls.SUBTREE_SCOPE);

            String searchFilter = "(&(objectClass=user)(sAMAccountName=" + escapeLdapFilterValue(userDetails.username) + "))";
            NamingEnumeration<SearchResult> matches = context.search(constructLDAPSearchBase(), searchFilter, searchControls);
            while (matches.hasMore() && !loginOK) {
                SearchResult thisResult = matches.next();
                Attributes attributes = thisResult.getAttributes();
                Attribute cnAttribute = attributes == null ? null : attributes.get("cn");
                Object cnValue = cnAttribute == null ? null : cnAttribute.get();
                if (cnValue == null || cnValue.toString().isBlank()) {
                    throw new LoginException(
                            "Active Directory search result is missing required attribute: cn");
                }
                userCNs.add(cnValue.toString());
            }
        } finally {
            closeContext(context);
        }
        return userCNs;
    }

	@Override
	public Set<AuthenticationSourceConfigurationOption> getConfigurationOptions() {
    	Set<AuthenticationSourceConfigurationOption> newConfigurationOptions = new TreeSet<>();

    	addDomainControllerOption(newConfigurationOptions);
    	newConfigurationOptions.add(
    			new AuthenticationSourceConfigurationOption(
    					2, "Location of users branch relative\nto the domain",
    					USERS_OU_LOCATION, AuthenticationSourceConfigurationOption.TEXT_INPUT_BOX,
    					null, "cn=Users"));
    	addDomainOption(newConfigurationOptions);
    	newConfigurationOptions.add(
    			new AuthenticationSourceConfigurationOption(4, "Name or LDAP FQDN of user to connect as",
    					DOMAIN_USER_PARAMETERNAME, AuthenticationSourceConfigurationOption.TEXT_INPUT_BOX,
    					null, "EPS User"));
    	newConfigurationOptions.add(
    			new AuthenticationSourceConfigurationOption( 5, "Password to connect with",
    					DOMAIN_USER_PASS_PARAMETERNAME, AuthenticationSourceConfigurationOption.PASSWORD_INPUT_BOX,
    					null, "null"));
        addSSLOption(newConfigurationOptions);
    	return newConfigurationOptions;
	}

	@Override
	public String getConfigurationNotes() {
		return LDAPS_WARNING;
	}
}
