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

package com.enterprisepasswordsafe.engine.configuration;

/**
 * The JDBC connection information EPS is configured with, typically
 * seeded from the EPS_DATABASE_* environment variables.
 *
 * <p>This used to be a mutable POJO with a family of defects:
 * <ul>
 *   <li>{@code equals(GenericJDBCConnectionInformation)} was an overload
 *       rather than an override, so {@code Object.equals} stayed identity
 *       based and equality checks through the
 *       {@link JDBCConnectionInformation} interface (e.g.
 *       {@code DatabasePool.isUsingConfiguration}) silently compared by
 *       reference;</li>
 *   <li>{@code hashCode()} OR-combined the component hashes, which is
 *       weak and inconsistent with equals;</li>
 *   <li>{@code toString()} printed the database password in clear text,
 *       so any log line mentioning the object leaked the credential.</li>
 * </ul>
 *
 * <p>As a record it is immutable and gets value-based equals/hashCode
 * from the language; the password is masked in {@link #toString()}.
 */
public record GenericJDBCConnectionInformation(String dbType, String driver, String url,
                                               String username, String password)
        implements JDBCConnectionInformation {

    /**
     * @return true if every component is present. Partial configurations
     *         (e.g. a null environment variable) are not valid.
     */
    @Override
    public boolean isValid() {
        return dbType != null && driver != null && url != null && username != null && password != null;
    }

    /**
     * Record-style toString with the password masked, so that logging
     * this object (connection information is logged during pool setup)
     * cannot leak the database credential.
     */
    @Override
    public String toString() {
        return "GenericJDBCConnectionInformation[dbType=" + dbType
                + ", driver=" + driver
                + ", url=" + url
                + ", username=" + username
                + ", password=****]";
    }

    // JDBCConnectionInformation accessors, delegating to the record
    // components.

    @Override
    public String getDbType() {
        return dbType;
    }

    @Override
    public String getDriver() {
        return driver;
    }

    @Override
    public String getUrl() {
        return url;
    }

    @Override
    public String getUsername() {
        return username;
    }

    @Override
    public String getPassword() {
        return password;
    }
}