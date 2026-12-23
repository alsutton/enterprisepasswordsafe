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

package com.enterprisepasswordsafe.database.vendorspecific;

import com.enterprisepasswordsafe.database.vendorspecific.implementations.*;

public enum SupportedDatabase {
    APACHE_DERBY ("Apache Derby", ApacheDerbyDAL.class),
    DB2("DB2", Db2DAL.class),
    HSQLDB("HSQLDB", HsqldbDAL.class),
    MYSQL("MySQL", MysqlDAL.class),
    ORACLE("Oracle", OracleDAL.class),
    POSTGRESQL("PostgreSQL", PostgresqlDAL.class),
    SQLSERVER("SQL Server", SqlserverDAL.class),
    SQLSERVER_2000("SQL Server 2000", SqlserverDAL.class),
    SQLSERVER_2005("SQL Server 2005", SqlserverDAL.class),
    OTHER("Other", GenericDAL.class);

    private final String mType;
    private final Class<? extends DALInterface> mDalClass;

    SupportedDatabase(final String type, final Class<? extends DALInterface> dalClass) {
        mType = type;
        mDalClass = dalClass;
    }

    public String getType() {
        return mType;
    }

    public Class<? extends DALInterface> getDALClass() {
        return mDalClass;
    }

}
