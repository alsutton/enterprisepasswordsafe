package com.enterprisepasswordsafe.engine.passwords;

import com.enterprisepasswordsafe.database.ConfigurationDAO;
import com.enterprisepasswordsafe.database.ConfigurationOption;
import com.enterprisepasswordsafe.database.Password;
import com.enterprisepasswordsafe.engine.accesscontrol.AccessControl;
import com.enterprisepasswordsafe.engine.utils.PasswordUtils;

import java.io.IOException;
import java.security.GeneralSecurityException;
import java.sql.SQLException;
import java.util.Properties;

public class PasswordPropertiesSerializer {
    private static final String AUDIT_PARAMETER = "_audit";
    private static final String HISTORY_RECORDING_PARAMETER = "_historyrecording";
    private static final String RESTRICTION_PARAMETER = "_restriction";
    private static final String RESTRICTED_ACCESS_PARAMETER = "_ra";
    private static final String TYPE_PARAMETER = "_type";

    /**
     * Decrypts a password's stored properties and applies them to it.
     *
     * <p>
     * The {@code passwords} table columns are the source of truth for the
     * audit level, history recording, restriction and restricted-access
     * settings: the columns were added in SCHEMA_201112 without a
     * migration from the encrypted blob, and
     * {@link PasswordUtils#encrypt} has never written the {@code _}-prefixed
     * properties below. The blob decodes are therefore applied <em>only
     * when the blob actually carries the property</em> - the legacy
     * fallback - so that loading a password can never clobber the
     * column-backed values with empty blob properties (which the next save
     * would then persist, destroying the settings). The {@code _type}
     * property has always been applied this way.
     * </p>
     */
    public void decryptPasswordProperties(final Password password, final byte[] encryptedPasswordProperties,
                                          final AccessControl ac)
            throws IOException, GeneralSecurityException, SQLException {
        Properties props = new Properties();
        PasswordUtils.decrypt(password, ac, encryptedPasswordProperties, props);

        applyAuditLevel(password, props);

        Boolean historyStored = decodeStringBoolean(props, HISTORY_RECORDING_PARAMETER);
        if (historyStored != null) {
            password.setHistoryStored(historyStored);
        }

        String restrictionId = props.getProperty(RESTRICTION_PARAMETER);
        if (restrictionId != null) {
            password.setRestrictionId(restrictionId);
        }

        applyRestrictedAccessSettings(password, props);

        String passwordTypeString = props.getProperty(TYPE_PARAMETER);
        if(passwordTypeString != null) {
            password.setPasswordType(Integer.parseInt(passwordTypeString));
        }
    }


    private void applyAuditLevel(final Password password, final Properties props)
            throws SQLException {
        String systemAuditState = ConfigurationDAO.getValue( ConfigurationOption.PASSWORD_AUDIT_LEVEL );
        AuditingLevel systemLevel = AuditingLevel.fromRepresentation(systemAuditState);
        if (systemLevel != null && systemLevel != AuditingLevel.CREATOR_CHOOSE) {
            password.setAuditLevel(systemLevel);
            return;
        }

        String passwordAuditingLevel = props.getProperty(AUDIT_PARAMETER);
        if (passwordAuditingLevel != null) {
            AuditingLevel blobLevel = AuditingLevel.fromRepresentation(passwordAuditingLevel);
            if (blobLevel != null) {
                password.setAuditLevel(blobLevel);
                return;
            }
        }

        if (password.getAuditLevel() == null) {
            // Rows written before the audited column existed: keep the
            // historical FULL default rather than leaving the level null
            // (the next save would fail on it).
            password.setAuditLevel(AuditingLevel.FULL);
        }
    }

    private void applyRestrictedAccessSettings(final Password password, final Properties properties) {
        Boolean raEnabled = decodeStringBoolean(properties, RESTRICTED_ACCESS_PARAMETER);
        if (raEnabled == null) {
            return;
        }

        password.setRaEnabled(raEnabled);
        if(!raEnabled) {
            return;
        }

        String approvers = properties.getProperty(RESTRICTED_ACCESS_PARAMETER+"_a");
        if (approvers != null) {
            password.setRaApprovers(Integer.parseInt(approvers));
        }
        String blockers = properties.getProperty(RESTRICTED_ACCESS_PARAMETER+"_b");
        if (blockers != null) {
            password.setRaBlockers(Integer.parseInt(blockers));
        }
    }

    /**
     * Decodes a {@code Y}-style boolean flag, returning null when the blob
     * does not carry the property at all (an empty value counts as absent)
     * so that callers can leave the column-backed value untouched.
     */
    private Boolean decodeStringBoolean(Properties properties, String propertyName) {
        String booleanFlag = properties.getProperty(propertyName);
        if (booleanFlag == null || booleanFlag.isEmpty()) {
            return null;
        }
        return booleanFlag.charAt(0) == 'Y';
    }
}