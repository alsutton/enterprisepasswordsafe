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

import javax.naming.NamingEnumeration;
import javax.naming.NamingException;
import javax.naming.directory.DirContext;
import javax.naming.directory.InitialDirContext;
import javax.naming.directory.SearchControls;
import javax.naming.directory.SearchResult;
import javax.security.auth.login.FailedLoginException;
import javax.security.auth.login.LoginException;
import javax.security.auth.spi.LoginModule;
import java.util.Hashtable;
import java.util.Set;
import java.util.TreeSet;
import java.util.logging.Level;
import java.util.logging.Logger;

public final class ActiveDirectoryLoginModule
    extends BaseActiveDirectoryLoginModule
	implements LoginModule, AuthenticationSourceModule {

    public static final String USERS_OU_LOCATION = "ad.oulocation";

    public static final String DEFAULT_USER_OU = "CN=Users";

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
            if(canBind(providerUrl, userDetails)) {
                return true;
            }
        } catch (LoginException ex) {
            loginOK = false;
            throw ex;
        } catch (Exception ex) {
            loginOK = false;
            Logger.
                getLogger(ActiveDirectoryLoginModule.class.getName()).
                    log(Level.WARNING, "Problem during authentication ", ex);
        }

        throw new FailedLoginException("Your Active Directory Server did not authenticate you.");
    }

    private String constructSearchBase() {
        String userRelativePath = (String) options.get(USERS_OU_LOCATION);
        if( userRelativePath == null ) {
            userRelativePath = DEFAULT_USER_OU;
        }

        StringBuilder searchBaseBuffer = new StringBuilder(userRelativePath);
        String domainBase = buildDomainBase(DOMAIN_PARAMETERNAME);
        if (!domainBase.isEmpty()) {
            searchBaseBuffer.append(',');
            searchBaseBuffer.append(domainBase);
        }
        return searchBaseBuffer.toString();
    }

    private boolean canBind(String providerUrl, UserDetails userDetails)
            throws NamingException, LoginException {
        DirContext context = new InitialDirContext(getNoAuthEnvironment(providerUrl));
        try {
            return canBind(providerUrl, userDetails, context);
        } finally {
            closeContext(context);
        }
    }

    private boolean canBind(String providerUrl, UserDetails userDetails, DirContext context)
            throws NamingException, LoginException {
        String searchFilter = "(&(objectClass=user)(sAMAccountName=" + escapeLdapFilterValue(userDetails.username) + "))";
        Hashtable<String,Object> rebindEnv = getSimpleAuthEnvironment(providerUrl);

        String searchBase = constructSearchBase();
        SearchControls searchControls = new SearchControls();
        searchControls.setSearchScope(SearchControls.SUBTREE_SCOPE);
        NamingEnumeration<SearchResult> matches = context.search( searchBase, searchFilter, searchControls);

        while (matches.hasMore() && !loginOK) {
            SearchResult thisResult = matches.next();
            String dn = thisResult.getName();
            if(canBindToServer(rebindEnv, searchBase, dn, userDetails.password)) {
                return true;
            }
        }
        return false;
    }

	@Override
	public Set<AuthenticationSourceConfigurationOption> getConfigurationOptions() {
    	Set<AuthenticationSourceConfigurationOption> newConfigurationOptions = new TreeSet<>();

    	addDomainControllerOption(newConfigurationOptions);

    	newConfigurationOptions.add(new AuthenticationSourceConfigurationOption(2,
    					"Location of users branch relative to the domain", USERS_OU_LOCATION,
    					AuthenticationSourceConfigurationOption.TEXT_INPUT_BOX, null, "cn=Users"));

    	addDomainOption(newConfigurationOptions);

    	addSSLOption(newConfigurationOptions);
    	return newConfigurationOptions;
	}

	@Override
	public String getConfigurationNotes() {
		return LDAPS_WARNING + "\n\n" + """
				Please Note : In order to successfully authenticate users against Active Directory you must configure your Active Directory server to allow the Everyone group to perform the following operations;

				List Contents - on the user container for the domain you are authenticating against
				Read All Properties - on User objects
				Read All Properties - on Group objects""";
	}
}
