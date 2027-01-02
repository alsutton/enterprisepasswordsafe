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

package com.enterprisepasswordsafe.database;

import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

public final class ConfigurationDAO
        extends JDBCBase {

    private static final String GET_SQL =
            "SELECT property_value FROM configuration WHERE property_name = ?";

    private static final String UPDATE_SQL =
            "UPDATE configuration SET property_value = ? WHERE property_name = ?";

    private static final String INSERT_SQL =
            "INSERT INTO configuration(property_value, property_name) VALUES (?, ?)";

    private static final String DELETE_SQL =
            "DELETE FROM configuration WHERE property_name = ?";

    /**
     * Answers already read, keyed by property name, each valid for
     * {@link CachedValue#CACHE_LIFETIME}. An entry with no value is an answer
     * too — the name is not in the table — because an option nobody has set is
     * read far more often than it is ever set.
     *
     * <p>The lifetime is also how long a change made by another node of a
     * deployment takes to appear here, and that was already true of values
     * before their absence was remembered; a node's own writes are seen at once,
     * because {@code set} and {@code delete} update this map.</p>
     */
	private static final Map<String,CachedValue> cache = new HashMap<>();

	private ConfigurationDAO() {
		super();
	}

    public String get(final ConfigurationOption configurationOption)
        throws SQLException {
        if (configurationOption == null) {
            return null;
        }

        return get(configurationOption.getPropertyName(), configurationOption.getDefaultValue());
    }

    public String get(final String name, final String defaultValue)
            throws SQLException {
        if (name == null) {
            return null;
        }

        CachedValue cached = getValueFromCache(name);
        if (cached != null) {
            return cached.hasValue() ? cached.getValue() : defaultValue;
        }

        try(PreparedStatement ps = BOMFactory.getCurrentConntection().prepareStatement(GET_SQL)) {
            ps.setString(1, name);
            ps.setMaxRows(1);

            try(ResultSet rs = ps.executeQuery()) {
                String value = rs.next() ? rs.getString(1) : null;
                if (value != null && rs.wasNull()) {
                    value = null;
                }

                // An option nobody has set is read on nearly every request —
                // the login asks for its access default, every failed login
                // asks for the attempt limit — so the absence of a row is
                // worth remembering for exactly as long as the presence of
                // one already is.
                putValueInCache(name, value);

                return value != null ? value : defaultValue;
            }
        }
    }

    private boolean exists(final String name)
            throws SQLException {
        if (name == null) {
            return false;
        }
        return exists(GET_SQL, name);
    }

    public void delete(final ConfigurationOption configurationOption)
        throws SQLException {
        if (configurationOption == null) {
            return;
        }

        delete(configurationOption.getPropertyName());
    }

    public void delete(final String name)
            throws SQLException {
        if (name == null) {
            return;
        }

        try(PreparedStatement ps = BOMFactory.getCurrentConntection().prepareStatement(DELETE_SQL)) {
            ps.setString(1, name);
            ps.executeUpdate();
        }

        synchronized (cache) {
            cache.remove(name);
        }
    }

    public void set(final ConfigurationOption configurationOption, final String value)
            throws SQLException {
        set(configurationOption.getPropertyName(), value);
    }

    public void set(final String name, final String value)
        throws SQLException {
        String sqlStatement = exists(name) ? UPDATE_SQL : INSERT_SQL;

        try(PreparedStatement ps = BOMFactory.getCurrentConntection().prepareStatement(sqlStatement)) {
            ps.setString(1, value);
            ps.setString(2, name);
            ps.executeUpdate();
        }

        putValueInCache(name, value);

        final List<ConfigurationListenersDAO.ConfigurationListener> listeners =
        	ConfigurationListenersDAO.getListenersForProperty(name);
        if( listeners != null )
        {
        	for(ConfigurationListenersDAO.ConfigurationListener thisListener: listeners) {
	        	thisListener.configurationChange(name, value);
	        }
        }
    }

    private void putValueInCache(final String name, final String value) {
        synchronized(cache) {
            // A null is remembered rather than dropped: it is a name with no
            // answer, which the reader resolves with its own default. Only a
            // delete forgets, so that a row put there behind this DAO's back
            // is still found again.
            cache.put(name, new CachedValue(value));
        }
    }

    /**
     * The cached entry for a name, or null if there is none. An entry with no
     * value means the database has no answer for the name, which is not the
     * same as not knowing.
     */

    private CachedValue getValueFromCache(final String name) {
        synchronized(cache) {
            CachedValue cachedValue = cache.get(name);
            if( cachedValue != null ) {
                if( cachedValue.hasExpired() ) {
                    cache.remove(name);
                } else {
                    return cachedValue;
                }
            }
        }

        return null;
    }



    /**
     * Class holding a cached configuration value.
     */

    private static class CachedValue {
    	/**
    	 * The maximum life of a cached entry.
    	 */

    	private static final long CACHE_LIFETIME = 30 * 1000;	// 30s

    	/**
    	 * The time the record was inserted into the cache.
    	 */

    	private final long insertTime;

    	/**
    	 * The value.
    	 */

    	private final String value;

    	/**
    	 * Constructor. Stores data.
    	 *
    	 * @param newValue The value to be cached.
    	 */
    	private CachedValue( String newValue ) {
    		insertTime = System.currentTimeMillis();
    		value = newValue;
    	}

    	/**
    	 * Check to see if this entry has expired.
    	 */

    	boolean hasExpired() {
    		return System.currentTimeMillis() > (insertTime + CACHE_LIFETIME);
    	}

    	/**
    	 * Whether this entry holds a value, as opposed to having established
    	 * that there isn't one.
    	 */

    	boolean hasValue() {
    		return value != null;
    	}

    	/**
    	 * Gets the value.
    	 */

    	String getValue() {
    		return value;
    	}
    }

    public static String getValue(final ConfigurationOption configurationOption)
            throws SQLException {
    	return getInstance().get(configurationOption);
    }

    public static String getValue(final String propertyName, final String defaultValue)
            throws SQLException {
        return getInstance().get(propertyName, defaultValue);
    }

    public static Long getLongValue(final ConfigurationOption configurationOption) {
        try {
            String value = getValue(configurationOption);
            return parseLongValue(value);
        } catch(SQLException | NumberFormatException e) {
            try {
                return parseLongValue(configurationOption.getDefaultValue());
            } catch (NumberFormatException nfe) {
                return null;
            }
        }
    }

    private static Long parseLongValue(String value)
        throws NumberFormatException {
        if(value == null) {
            return null;
        }

        return Long.parseLong(value);
    }

    //------------------------

    private static final class InstanceHolder {
    	static final ConfigurationDAO INSTANCE = new ConfigurationDAO();
    }

    public static ConfigurationDAO getInstance() {
    	return InstanceHolder.INSTANCE;
   }
}
