// Copyright (c) 2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.mgmt.web.db;

import org.xipki.datasource.DataSourceWrapper;
import org.xipki.mgmt.web.core.Password;
import org.xipki.mgmt.web.security.BuiltinRoles;
import org.xipki.mgmt.web.security.PermissionCatalog;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.util.HashSet;
import java.util.Locale;
import java.util.Set;

/**
 * Validates the PKI Admin database schema, created with the SQL script
 * {@code xipki/sql/pki-admin-init.sql}, and creates the first administrator.
 *
 * @author palos.chen@trustasia.com
 */
public class WebSchemaInitializer {
  private static final String INIT_HINT = "initialize it in xipki-mgmt-cli with"
      + " 'source xipki/ca-setup/initdb-pki-admin.script <pki-admin-db.properties>'";

  private final DataSourceWrapper dataSource;
  private final String username;
  private final String password;

  public WebSchemaInitializer(DataSourceWrapper dataSource, String username, String password) {
    this.dataSource = dataSource;
    this.username = username;
    this.password = password;
  }

  /**
   * Validates the schema, the permissions and the built-in roles, and creates the
   * administrator if the database has no user. The schema is never created or changed here.
   */
  public void ensureCurrent() {
    try (Connection connection = dataSource.getConnection()) {
      connection.setAutoCommit(false);
      ensureCurrent(connection);
    } catch (Exception ex) {
      throw new IllegalStateException("Web database initialization failed", ex);
    }
  }

  /**
   * Validates the schema and creates the administrator in one transaction, which locks the row of
   * web_authorization_lock against concurrent starts.
   */
  private void ensureCurrent(Connection connection) throws Exception {
    try {
      Set<String> tables = tables(connection);
      if (!tables.equals(WebDatabaseHealth.TABLES)) {
        throw new IllegalStateException(tables.isEmpty()
            ? "The PKI Admin database is not initialized, " + INIT_HINT
            : "Unknown or incomplete PKI Admin database schema, " + INIT_HINT);
      }
      try (PreparedStatement lock = connection.prepareStatement(
              "SELECT id FROM web_authorization_lock WHERE id=1 FOR UPDATE");
          ResultSet result = lock.executeQuery()) {
        if (!result.next()) {
          throw new IllegalStateException(
              "The PKI Admin database has no authorization lock row, " + INIT_HINT);
        }
      }
      WebDatabaseHealth.verify(connection);
      verifyCatalog(connection);
      if (count(connection, "SELECT COUNT(*) FROM web_user") == 0) {
        createAdministrator(connection);
      }
      connection.commit();
    } catch (Exception ex) {
      connection.rollback();
      throw ex;
    }
  }

  /** Verifies that the permissions and built-in roles of the database match the application. */
  private static void verifyCatalog(Connection connection) throws Exception {
    Set<String> permissions = strings(connection, "SELECT code FROM web_permission");
    if (!permissions.equals(PermissionCatalog.codes())) {
      throw new IllegalStateException(
          "The permissions of the PKI Admin database do not match the application, " + INIT_HINT);
    }
    Set<String> roles = strings(connection, "SELECT name FROM web_role WHERE builtin = TRUE");
    if (!roles.equals(BuiltinRoles.roles().keySet())) {
      throw new IllegalStateException(
          "The built-in roles of the PKI Admin database do not match the application, "
              + INIT_HINT);
    }
  }

  /** Creates the forced-change administrator with the role SUPER_ADMIN. */
  private void createAdministrator(Connection connection) throws Exception {
    Password encoder = new Password();
    execute(
        connection,
        "INSERT INTO web_user(username,password_hash,display_name,password_change_required)"
            + " VALUES (?,?,?,TRUE)",
        username, encoder.encode(password), username);
    execute(
        connection,
        "INSERT INTO web_role_binding(user_id,role_name,scope_type) SELECT id,'SUPER_ADMIN',"
            + " 'PLATFORM' FROM web_user WHERE username=?",
        username);
  }

  private static long count(Connection connection, String sql) throws Exception {
    try (PreparedStatement statement = connection.prepareStatement(sql);
        ResultSet result = statement.executeQuery()) {
      return result.next() ? result.getLong(1) : 0;
    }
  }

  private static Set<String> strings(Connection connection, String sql) throws Exception {
    Set<String> values = new HashSet<>();
    try (PreparedStatement statement = connection.prepareStatement(sql);
        ResultSet result = statement.executeQuery()) {
      while (result.next()) {
        values.add(result.getString(1));
      }
    }
    return values;
  }

  /** Returns the tables in the active catalog and schema. */
  private static Set<String> tables(Connection connection) throws Exception {
    Set<String> tables = new HashSet<>();
    try (ResultSet result =
        connection
            .getMetaData()
            .getTables(
                connection.getCatalog(), connection.getSchema(), "%",
                new String[] {"TABLE", "BASE TABLE", "VIEW"})) {
      while (result.next()) {
        tables.add(result.getString("TABLE_NAME").toLowerCase(Locale.ROOT));
      }
    }
    return tables;
  }

  /** Executes one reviewed schema or seed statement with positional parameters. */
  private static void execute(Connection connection, String sql, Object... args) throws Exception {
    try (PreparedStatement statement = connection.prepareStatement(sql)) {
      if (args != null) {
        for (int i = 0; i < args.length; i++) {
          statement.setObject(i + 1, args[i]);
        }
      }
      statement.executeUpdate();
    }
  }
}
