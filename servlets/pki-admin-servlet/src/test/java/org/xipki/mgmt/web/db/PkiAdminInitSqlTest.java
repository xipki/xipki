// Copyright (c) 2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.mgmt.web.db;

import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.xipki.mgmt.web.TestDatabases;
import org.xipki.mgmt.web.security.BuiltinRoles;
import org.xipki.mgmt.web.security.PermissionCatalog;

import java.nio.file.Files;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import static org.junit.jupiter.api.Assertions.assertEquals;

/**
 * The SQL scripts pki-admin-init.*.sql of the setup assembly match the application: tables,
 * permissions and built-in roles; the columns of each database type match those of MariaDB.
 *
 * @author palos.chen@trustasia.com
 */
class PkiAdminInitSqlTest {

  private static final Pattern CREATE =
      Pattern.compile("CREATE TABLE (\\w+) \\((.*?)\\n\\)", Pattern.DOTALL);
  private static final Pattern COLUMN = Pattern.compile("^\\s*(\\w+) ", Pattern.MULTILINE);
  private static final Set<String> NOT_COLUMNS =
      Set.of("PRIMARY", "CONSTRAINT", "INDEX", "UNIQUE", "KEY");
  private static final Pattern PERMISSION = Pattern.compile(
      "INSERT INTO web_permission \\(code, description\\) VALUES \\('(\\w+)'");
  private static final Pattern ROLE = Pattern.compile(
      "INSERT INTO web_role \\(name, display_name, description, role_type, builtin\\)"
          + " VALUES \\('(\\w+)', '\\w+', '\\w+', '(\\w+)', (?:TRUE|1)\\)");
  private static final Pattern ROLE_PERMISSION = Pattern.compile(
      "WHERE r\\.name = '(\\w+)' AND p\\.code IN \\(([^)]*)\\)");

  @ParameterizedTest
  @ValueSource(strings = {"mysql", "h2", "hsqldb", "postgresql", "oracle", "db2"})
  void scriptMatchesApplication(String type) throws Exception {
    String sql = Files.readString(TestDatabases.initSql(type));

    Map<String, Set<String>> columns = columns(sql);
    assertEquals(WebDatabaseHealth.TABLES, columns.keySet());
    assertEquals(columns(Files.readString(TestDatabases.INIT_SQL)), columns);

    Set<String> permissions = new HashSet<>();
    Matcher m = PERMISSION.matcher(sql);
    while (m.find()) {
      permissions.add(m.group(1));
    }
    assertEquals(PermissionCatalog.codes(), permissions);

    Map<String, String> roleTypes = new LinkedHashMap<>();
    m = ROLE.matcher(sql);
    while (m.find()) {
      roleTypes.put(m.group(1), m.group(2));
    }
    assertEquals(BuiltinRoles.roles().keySet(), roleTypes.keySet());
    roleTypes.forEach((role, roleType) -> assertEquals(
        BuiltinRoles.PLATFORM_ROLES.contains(role) ? "PLATFORM" : "CA", roleType, role));

    Map<String, Set<String>> rolePermissions = new HashMap<>();
    m = ROLE_PERMISSION.matcher(sql);
    while (m.find()) {
      Set<String> codes = new HashSet<>();
      for (String code : m.group(2).split(",")) {
        codes.add(code.strip().replace("'", ""));
      }
      rolePermissions.put(m.group(1), codes);
    }
    assertEquals(BuiltinRoles.roles(), rolePermissions);
  }

  /** Returns the columns of each table created by the script. */
  private static Map<String, Set<String>> columns(String sql) {
    Map<String, Set<String>> tables = new HashMap<>();
    Matcher table = CREATE.matcher(sql);
    while (table.find()) {
      Set<String> columns = new HashSet<>();
      Matcher column = COLUMN.matcher(table.group(2));
      while (column.find()) {
        if (!NOT_COLUMNS.contains(column.group(1))) {
          columns.add(column.group(1));
        }
      }
      tables.put(table.group(1), columns);
    }
    return tables;
  }
}
