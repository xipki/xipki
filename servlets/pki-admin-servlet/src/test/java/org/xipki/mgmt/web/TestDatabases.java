// Copyright (c) 2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.mgmt.web;

import org.xipki.datasource.DataSourceFactory;
import org.xipki.datasource.DataSourceWrapper;
import org.xipki.datasource.DatabaseType;
import org.xipki.datasource.ScriptRunner;
import org.xipki.util.conf.ConfigurableProperties;

import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.Connection;
import java.sql.ResultSet;

/**
 * Datasources for the PKI Admin tests.
 *
 * @author palos.chen@trustasia.com
 */
public final class TestDatabases {

  /** The folder of the SQL scripts in the setup assembly. */
  public static final Path SQL_DIR = Path.of(
      "../../assemblies/xipki-setup/src/assembly/unfiltered/shared/xipki-mgmt-cli/xipki/sql");

  /**
   * Returns a pool for the H2 in-memory test database {@code name}, initialized with the SQL
   * script of H2 if it has no tables.
   */
  public static DataSourceWrapper open(String name) throws Exception {
    return open("jdbc:h2:mem:" + name + ";DB_CLOSE_DELAY=-1", "sa", "sa");
  }

  /** The SQL script that creates the PKI Admin database in MariaDB and MySQL. */
  public static final Path INIT_SQL = initSql("mysql");

  /** Returns the SQL script that creates the PKI Admin database of the given type. */
  public static Path initSql(String type) {
    return SQL_DIR.resolve(type).resolve("pki-admin-init." + type + ".sql");
  }

  private TestDatabases() {
  }

  private static DataSourceWrapper open(String url, String user, String password)
      throws Exception {
    ConfigurableProperties conf = conf(url);
    conf.setProperty("dataSource.user", user);
    conf.setProperty("dataSource.password", password);
    DataSourceWrapper source = new DataSourceFactory().createDataSource("pki-admin-test", conf);
    boolean empty;
    try (Connection connection = source.getConnection();
        ResultSet tables = connection.getMetaData().getTables(
            connection.getCatalog(), connection.getSchema(), "%", new String[] {"TABLE",
                "BASE TABLE"})) {
      empty = !tables.next();
    }
    if (empty) {
      Path logs = Files.createTempDirectory("pki-admin-init");
      ScriptRunner.runScript(source, initSql(typeName(source.databaseType())).toString(),
          logs.resolve("create_db.log"), logs.resolve("create_db_error.log"));
    }
    return source;
  }

  /** The name of the folder of the SQL scripts, as the command sql of xipki-mgmt-cli. */
  private static String typeName(DatabaseType type) {
    switch (type) {
      case MARIADB:
      case MYSQL:
        return "mysql";
      case POSTGRES:
        return "postgresql";
      default:
        return type.name().toLowerCase(java.util.Locale.ROOT);
    }
  }

  /**
   * Returns a pool whose connections always fail (nothing listens on port 1): for tests that
   * must not access the database.
   */
  public static DataSourceWrapper unreachable() throws Exception {
    ConfigurableProperties conf = conf("jdbc:h2:tcp://127.0.0.1:1/mem:none");
    conf.setProperty("dataSource.user", "none");
    conf.setProperty("dataSource.password", "none");
    conf.setProperty("initializationFailTimeout", "-1");
    conf.setProperty("connectionTimeout", "250");
    return new DataSourceFactory().createDataSource("pki-admin-unreachable", conf);
  }

  private static ConfigurableProperties conf(String url) {
    ConfigurableProperties conf = new ConfigurableProperties();
    conf.setProperty("dataSourceClassName", "org.h2.jdbcx.JdbcDataSource");
    conf.setProperty("dataSource.url", url);
    conf.setProperty("autoCommit", "true");
    conf.setProperty("maximumPoolSize", "10");
    conf.setProperty("minimumIdle", "0");
    return conf;
  }
}
