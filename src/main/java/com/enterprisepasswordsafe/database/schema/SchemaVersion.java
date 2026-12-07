/*
 * Copyright (c) 2017 Carbon Security Ltd. <opensource@carbonsecurity.co.uk>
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

package com.enterprisepasswordsafe.database.schema;

import com.enterprisepasswordsafe.database.*;
import com.enterprisepasswordsafe.engine.Repositories;

import java.io.UnsupportedEncodingException;
import java.security.GeneralSecurityException;
import java.sql.SQLException;

/**
 * Schema version numbers
 */
public class SchemaVersion {

	/**
	 * The EPS 1.58.15 schema.
	 *
	 * <p>Releases up to and including EPS 1.58.15 used date-based schema
	 * version numbers (e.g. 20041114). These are numerically greater than
	 * the current version numbers (e.g. 201212), so they are normalised
	 * before being used to determine which upgrades to apply.
	 */

	public static final long SCHEMA_20041114 = 20041114;

	/**
	 * Schema version numbers of seven or more digits are date-based and
	 * therefore come from a release older than the first numbered schema.
	 */

	private static final long DATE_BASED_SCHEMA_THRESHOLD = 10000000L;

	/**
	 * Sentinel schema version representing any pre-{@link #SCHEMA_201112}
	 * schema. Normalising legacy date-based version numbers to this value
	 * ensures that all upgrade steps are applied.
	 */

	static final long LEGACY_SCHEMA = 0L;

	/**
	 * The first post EPS 1.58 schema
	 */

	public static final long SCHEMA_201112 = 201112;

    /**
     * The second post EPS 1.58 schema
     */

    public static final long SCHEMA_201212 = 201212;

    /**
	 * The current schema
	 */

	public static final long CURRENT_SCHEMA = SCHEMA_201212;


	private final ConfigurationDAO configurationDAO;

	public SchemaVersion() {
		configurationDAO = ConfigurationDAO.getInstance();
	}

	SchemaVersion(ConfigurationDAO configurationDAO) {
		this.configurationDAO = configurationDAO;
	}

	void create()
		throws SQLException, UnsupportedEncodingException, GeneralSecurityException {
		AuthenticationSourcesTable.getInstance().create();
		ConfigurationTable.getInstance().create();
		EventLogTable.getInstance().create();
		GroupAccessControlTable.getInstance().create();
		GroupAccessRolesTable.getInstance().create();
		GroupsTable.getInstance().create();
		HierarchyAccessControlTable.getInstance().create();
		HierarchyGroupAccessControlTable.getInstance().create();
		HierarchyPasswordDefaultsTable.getInstance().create();
		HierarchyTable.getInstance().create();
		IntegrationModulesConfigurationTable.getInstance().create();
		IntegrationModulesScriptsTable.getInstance().create();
		IntegrationModulesTable.getInstance().create();
		IPZonesTable.getInstance().create();
		LocationsTable.getInstance().create();
		MembershipTable.getInstance().create();
		PasswordHistoryTable.getInstance().create();
		PasswordRestrictionsTable.getInstance().create();
		PasswordsTable.getInstance().create();
		RestrictedAccessApproversTable.getInstance().create();
		RestrictedAccessRequestsTable.getInstance().create();
		UserAccessControl.getInstance().create();
		UserAccessRoles.getInstance().create();
		UserIPZones.getInstance().create();
		UsersTable.getInstance().create();

		GroupDAO gDAO = GroupDAO.getInstance();

		Group epsAdminGroup = new Group(Group.ADMIN_GROUP_ID, "Password Safe Administrators", true);
		gDAO.write(epsAdminGroup);

		gDAO.write(new Group(Group.SUBADMIN_GROUP_ID, "Password Administrators", true));

		Group allGroup = new Group(Group.ALL_USERS_GROUP_ID, "All Users", true);
		gDAO.write(allGroup);

        gDAO.write(new Group(Group.NON_VIEWING_GROUP_ID, "Non-viewing Users", true));

        User adminUser = new User("admin", "admin", "EPS Administrator", "unknown");
		UserDAO.getInstance().write(adminUser, epsAdminGroup, "admin");

		MembershipDAO mDAO = MembershipDAO.getInstance();
		mDAO.create(adminUser, epsAdminGroup);
		mDAO.create(adminUser, allGroup);

		ConfigurationDAO.getInstance().set(ConfigurationOption.SCHEMA_VERSION, Long.toString(CURRENT_SCHEMA));
	}

	public void update()
			throws SQLException, UnsupportedEncodingException, GeneralSecurityException {
		synchronized(SchemaVersion.class) {
			Long currentSchema = getCurrentSchemaVersion();
			if (currentSchema == null) {
				create();
				return;
			}
			long normalizedSchema = normalizeSchemaVersion(currentSchema);
			if (isSchemaCurrent(normalizedSchema)) {
				return;
			}

			AuthenticationSourcesTable.getInstance().updateSchema(normalizedSchema);
			ConfigurationTable.getInstance().updateSchema(normalizedSchema);
			EventLogTable.getInstance().updateSchema(normalizedSchema);
			GroupsTable.getInstance().updateSchema(normalizedSchema);
			GroupAccessControlTable.getInstance().updateSchema(normalizedSchema);
			GroupAccessRolesTable.getInstance().updateSchema(normalizedSchema);
			HierarchyPasswordDefaultsTable.getInstance().updateSchema(normalizedSchema);
			HierarchyTable.getInstance().updateSchema(normalizedSchema);
			LocationsTable.getInstance().updateSchema(normalizedSchema);
			MembershipTable.getInstance().updateSchema(normalizedSchema);
			PasswordRestrictionsTable.getInstance().updateSchema(normalizedSchema);
			PasswordsTable.getInstance().updateSchema(normalizedSchema);
			RestrictedAccessApproversTable.getInstance().updateSchema(normalizedSchema);
			RestrictedAccessRequestsTable.getInstance().updateSchema(normalizedSchema);
			UserAccessControl.getInstance().updateSchema(normalizedSchema);
			UserAccessRoles.getInstance().updateSchema(normalizedSchema);
			UserIPZones.getInstance().updateSchema(normalizedSchema);
			UsersTable.getInstance().updateSchema(normalizedSchema);

			ConfigurationDAO.getInstance().set(ConfigurationOption.SCHEMA_VERSION, Long.toString(CURRENT_SCHEMA));
		}
	}

	/**
	 * Normalise a schema version read from the database.
	 *
	 * <p>Releases up to and including EPS 1.58.15 used date-based schema
	 * version numbers (e.g. 20041114), which are numerically greater than
	 * the current version numbers (e.g. 201212). Without normalisation,
	 * such databases would appear to be up to date and no upgrades would
	 * be applied. Legacy versions are mapped to a sentinel value older
	 * than any known schema so that all upgrade steps are applied.
	 *
	 * @param schemaVersion The schema version stored in the database.
	 *
	 * @return The version to use when determining which upgrades to apply.
	 */

	static long normalizeSchemaVersion(final long schemaVersion) {
		return schemaVersion >= DATE_BASED_SCHEMA_THRESHOLD
			?	LEGACY_SCHEMA
			:	schemaVersion;
	}

	public boolean isSchemaCurrent() {
		Long currentSchema = getCurrentSchemaVersion();
		return currentSchema != null && isSchemaCurrent(currentSchema);
	}

	private Long getCurrentSchemaVersion() {
		if(!Repositories.databasePoolFactory.isConfigured()) {
			return null;
		}

		return configurationDAO.getLongValue(ConfigurationOption.SCHEMA_VERSION);
	}

	private boolean isSchemaCurrent(final Long currentSchema) {
		return currentSchema != null
			&& normalizeSchemaVersion(currentSchema) >= SchemaVersion.CURRENT_SCHEMA;
	}
}
