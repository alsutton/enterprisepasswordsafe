package com.enterprisepasswordsafe.engine.jaas;

import java.util.Set;
import java.util.StringTokenizer;
import java.util.TreeSet;

public abstract class BaseActiveDirectoryLoginModule extends BaseLDAPLoginModule {

    public static final String LDAPS_PARAMETERNAME = "ad.ldaps";

    /**
     * The parameter name for the domain controller server name(s).
     */

    public static final String DOMAIN_CONTROLLER_PARAMETERNAME = "ad.domaincontroller";

    /**
     * The parameter name for the domain to authenticate against.
     */

    public static final String DOMAIN_PARAMETERNAME = "ad.domain";

    /**
     * The warning displayed on the configuration page of every AD module
     * that supports the SSL (LDAPS) option.
     */

    static final String LDAPS_WARNING = "Warning: Connecting over SSL may not work if your Active Directory Server is using an SSL Certificate from a certificate authority which is not known by your Java Virtual Machine.";

    public boolean abort() {
        // If we didn't log in ignore this module
        if (!loginOK) {
            return false;
        }

        if (commitOK) {
            // If the login was OK, and the commit was OK we need to log out
            // again.
            logout();
        } else {
            // If the commit hasn't happened clear out any stored info
            loginOK = false;
        }

        return true;
    }

    String getBindUrl(String domainController) {
        return getLdapProtocol() + domainController + '/';
    }

    private String getLdapProtocol() {
        String sslFlag = (String) options.get(LDAPS_PARAMETERNAME);
        boolean sslOff = sslFlag == null || sslFlag.charAt(0) == 'N';
        return sslOff ? "ldap://" : "ldaps://";
    }

    void addSSLOption(Set<AuthenticationSourceConfigurationOption> configurationOption) {
        Set<AuthenticationSourceConfigurationOptionValue> yesNoOptions = new TreeSet<>();
        yesNoOptions.add(new AuthenticationSourceConfigurationOptionValue("Yes", "Y"));
        yesNoOptions.add(new AuthenticationSourceConfigurationOptionValue("No", "N"));
        configurationOption.add(
                new AuthenticationSourceConfigurationOption( 6, "Connect using SSL",
                        LDAPS_PARAMETERNAME, AuthenticationSourceConfigurationOption.RADIO_BOX,
                        yesNoOptions, "N"));


    }

    /**
     * Add the domain controller server name option shared by the AD
     * modules which authenticate against a single domain controller.
     */

    void addDomainControllerOption(Set<AuthenticationSourceConfigurationOption> configurationOption) {
        configurationOption.add(
                new AuthenticationSourceConfigurationOption( 1, "Domain Controller Server Name",
                        DOMAIN_CONTROLLER_PARAMETERNAME, AuthenticationSourceConfigurationOption.TEXT_INPUT_BOX,
                        null, "pdc01"));
    }

    /**
     * Add the domain option shared by the AD modules which authenticate
     * against a single domain.
     */

    void addDomainOption(Set<AuthenticationSourceConfigurationOption> configurationOption) {
        configurationOption.add(
                new AuthenticationSourceConfigurationOption( 3, "Domain to authenticate",
                        DOMAIN_PARAMETERNAME, AuthenticationSourceConfigurationOption.TEXT_INPUT_BOX,
                        null, "mydomain.mycompany.com"));
    }

    /**
     * Build the comma-separated LDAP domain component list for the domain
     * configured under the given option key, e.g. "mydomain.mycompany.com"
     * becomes "dc=mydomain,dc=mycompany,dc=com". Returns an empty string if
     * the option is not set or contains no components, so that callers can
     * decide how to handle a missing domain.
     */

    String buildDomainBase(final String domainOptionKey) {
        return buildDomainComponentList((String) options.get(domainOptionKey));
    }

    /**
     * Build a comma-separated list of LDAP domain components from a dotted
     * domain name. Empty tokens (e.g. from a trailing dot) are skipped.
     */

    static String buildDomainComponentList(final String domain) {
        StringBuilder domainBase = new StringBuilder();
        if (domain != null) {
            StringTokenizer tokenizer = new StringTokenizer(domain, ".");
            while (tokenizer.hasMoreTokens()) {
                if (domainBase.length() > 0) {
                    domainBase.append(',');
                }
                domainBase.append("dc=").append(tokenizer.nextToken());
            }
        }
        return domainBase.toString();
    }
}
