// Copyright (c) 2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.mgmt.web.core;

import org.xipki.datasource.DataSourceWrapper;
import org.xipki.datasource.DatabaseType;

import java.sql.Connection;
import java.sql.ParameterMetaData;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.ResultSetMetaData;
import java.sql.SQLException;
import java.sql.Savepoint;
import java.sql.Statement;
import java.sql.Timestamp;
import java.sql.Types;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;

/**
 * Parameterized JDBC operations; connections join the current local transaction.
 * The SQL is portable across the databases of XiPKI (DB2, H2, HSQLDB, MariaDB, MySQL, Oracle,
 * PostgreSQL); the few differences are handled here.
 *
 * @author palos.chen@trustasia.com
 */
public final class Jdbc {
  @FunctionalInterface
  public interface RowMapper<T> {
    T mapRow(ResultSet result, int row) throws SQLException;
  }

  @FunctionalInterface
  public interface ConnectionWork<T> {
    T run(Connection connection) throws SQLException;
  }

  static final class Transaction {
    final Connection connection;
    boolean rollbackOnly;

    Transaction(Connection connection) {
      this.connection = connection;
    }
  }

  final ThreadLocal<Transaction> current = new ThreadLocal<>();
  private final DataSourceWrapper source;
  private final DatabaseType type;

  public Jdbc(DataSourceWrapper source) {
    this.source = Objects.requireNonNull(source);
    this.type = source.databaseType();
  }

  /**
   * Appends the row limit to a query: {@code LIMIT} where supported, else the SQL standard
   * {@code OFFSET ... ROWS FETCH NEXT ... ROWS ONLY} (DB2, Oracle).
   * @param sql the query ending with its ORDER BY clause.
   * @param rows the maximal number of rows.
   * @param offset the number of rows to skip.
   * @return the query with the row limit.
   */
  public String limit(String sql, int rows, long offset) {
    if (rows < 1 || offset < 0) {
      throw new IllegalArgumentException("Invalid row limit");
    }
    switch (type) {
      case DB2:
      case ORACLE:
        return sql + " OFFSET " + offset + " ROWS FETCH NEXT " + rows + " ROWS ONLY";
      default:
        return sql + " LIMIT " + rows + (offset == 0 ? "" : " OFFSET " + offset);
    }
  }

  public String limit(String sql, int rows) {
    return limit(sql, rows, 0);
  }

  /** Borrows a connection from the pool; closing it returns the connection. */
  Connection getConnection() throws SQLException {
    try {
      return source.getConnection();
    } catch (org.xipki.datasource.DataAccessException ex) {
      throw new SQLException(ex.getMessage(), ex);
    }
  }

  public <T> T connection(ConnectionWork<T> work) {
    Transaction tx = current.get();
    if (tx != null) {
      try {
        return work.run(tx.connection);
      } catch (SQLException ex) {
        tx.rollbackOnly = true;
        throw failure(ex);
      }
    }
    try (Connection connection = getConnection()) {
      return work.run(connection);
    } catch (SQLException ex) {
      throw failure(ex);
    }
  }

  public int update(String sql, Object... args) {
    return connection(
        c -> {
          try (PreparedStatement statement = prepare(c, sql, args)) {
            return statement.executeUpdate();
          }
        });
  }

  /**
   * Inserts a row only when its key is absent. In a transaction a duplicate key rolls back to a
   * savepoint, since some databases (PostgreSQL) abort the transaction on any error.
   */
  public int insertIfAbsent(String sql, Object... args) {
    return connection(
        c -> {
          Savepoint savepoint = c.getAutoCommit() ? null : c.setSavepoint();
          try (PreparedStatement statement = prepare(c, sql, args)) {
            int count = statement.executeUpdate();
            if (savepoint != null) {
              c.releaseSavepoint(savepoint);
            }
            return count;
          } catch (SQLException ex) {
            if (!(failure(ex) instanceof DuplicateKeyException)) {
              throw ex;
            }
            if (savepoint != null) {
              c.rollback(savepoint);
            }
            return 0;
          }
        });
  }

  /** Inserts a row and returns the generated key of its column id. */
  public long insert(String sql, Object... args) {
    return connection(
        c -> {
          // Oracle returns the ROWID unless the key column is named; PostgreSQL every column.
          try (PreparedStatement statement =
              type == DatabaseType.ORACLE ? c.prepareStatement(sql, new String[] {"ID"})
                  : type == DatabaseType.POSTGRES ? c.prepareStatement(sql, new String[] {"id"})
                  : c.prepareStatement(sql, Statement.RETURN_GENERATED_KEYS)) {
            bind(statement, args);
            statement.executeUpdate();
            try (ResultSet keys = statement.getGeneratedKeys()) {
              if (!keys.next()) {
                throw new SQLException("No generated key");
              }
              return keys.getLong(1);
            }
          }
        });
  }

  public void execute(String sql) {
    connection(
        c -> {
          try (Statement statement = c.createStatement()) {
            statement.setQueryTimeout(5);
            statement.execute(sql);
            return null;
          }
        });
  }

  public <T> List<T> query(String sql, RowMapper<T> mapper, Object... args) {
    return connection(
        c -> {
          try (PreparedStatement statement = prepare(c, sql, args);
              ResultSet rows = statement.executeQuery()) {
            List<T> result = new ArrayList<>();
            int index = 0;
            while (rows.next()) {
              result.add(mapper.mapRow(rows, index++));
            }
            return result;
          }
        });
  }

  public <T> T queryForObject(String sql, Class<T> type, Object... args) {
    List<T> values = queryForList(sql, type, args);
    if (values.size() != 1) {
      throw new DataAccessException("Expected a single database row", null);
    }
    return values.get(0);
  }

  public <T> List<T> queryForList(String sql, Class<T> type, Object... args) {
    return query(sql, (result, row) -> scalar(value(result, 1), type), args);
  }

  /** Returns the rows with lower-case column labels and the values of {@link #value}. */
  public List<Map<String, Object>> queryForList(String sql, Object... args) {
    return query(
        sql,
        (result, row) -> {
          Map<String, Object> values = new LinkedHashMap<>();
          ResultSetMetaData metadata = result.getMetaData();
          for (int i = 1; i <= metadata.getColumnCount(); i++) {
            values.put(metadata.getColumnLabel(i).toLowerCase(Locale.ROOT), value(result, i));
          }
          return values;
        },
        args);
  }

  /**
   * Returns a column value in the same Java type for every database: Boolean, Integer, Long,
   * String (also for CLOB) or Timestamp; else the driver's object.
   */
  private static Object value(ResultSet result, int column) throws SQLException {
    ResultSetMetaData metadata = result.getMetaData();
    Object value;
    switch (metadata.getColumnType(column)) {
      case Types.BOOLEAN:
      case Types.BIT:
        value = result.getBoolean(column);
        break;
      case Types.TINYINT:
      case Types.SMALLINT:
      case Types.INTEGER:
        value = result.getInt(column);
        break;
      case Types.BIGINT:
        value = result.getLong(column);
        break;
      case Types.NUMERIC:
      case Types.DECIMAL:
        value = metadata.getScale(column) != 0
        ? result.getBigDecimal(column)
        : metadata.getPrecision(column) <= 9 ? (Object) result.getInt(column)
        : (Object) result.getLong(column);
        break;
      case Types.CHAR:
      case Types.VARCHAR:
      case Types.LONGVARCHAR:
      case Types.CLOB:
      case Types.NCHAR:
      case Types.NVARCHAR:
      case Types.LONGNVARCHAR:
      case Types.NCLOB:
        value = result.getString(column);
        break;
      case Types.TIMESTAMP:
      case Types.TIMESTAMP_WITH_TIMEZONE:
        value = result.getTimestamp(column);
        break;
      default:
        value = result.getObject(column);
        break;
    }
    return result.wasNull() ? null : value;
  }

  private PreparedStatement prepare(Connection connection, String sql, Object[] args)
      throws SQLException {
    PreparedStatement statement = connection.prepareStatement(sql);
    try {
      bind(statement, args);
      return statement;
    } catch (SQLException | RuntimeException ex) {
      statement.close();
      throw ex;
    }
  }

  private void bind(PreparedStatement statement, Object[] args) throws SQLException {
    statement.setQueryTimeout(5);
    for (int i = 0; i < args.length; i++) {
      Object value = args[i];
      if (value == null) {
        statement.setNull(i + 1, nullType(statement, i + 1));
        continue;
      }
      if (value instanceof Instant) {
        Instant instant = (Instant) value;
        value = Timestamp.from(instant);
      }
      statement.setObject(i + 1, value);
    }
  }

  /** DB2 and Oracle need the SQL type of a NULL parameter. */
  private int nullType(PreparedStatement statement, int index) {
    if (type != DatabaseType.DB2 && type != DatabaseType.ORACLE) {
      return Types.NULL;
    }
    try {
      ParameterMetaData metadata = statement.getParameterMetaData();
      return metadata.getParameterType(index);
    } catch (SQLException ex) {
      return Types.VARCHAR;
    }
  }

  private static <T> T scalar(Object value, Class<T> type) {
    if (value == null) {
      return null;
    }
    if (type.isInstance(value)) {
      return type.cast(value);
    }
    Object converted;
    if (type == String.class) {
      converted = value.toString();
    } else if (value instanceof Number && type == Long.class) {
      converted = ((Number) value).longValue();
    } else if (value instanceof Number && type == Integer.class) {
      converted = Math.toIntExact(((Number) value).longValue());
    } else if (value instanceof Boolean && type == Integer.class) {
      converted = (Boolean) value ? 1 : 0;
    } else if (value instanceof Number && type == Boolean.class) {
      converted = ((Number) value).longValue() != 0;
    } else {
      throw new DataAccessException("Unsupported database scalar type", null);
    }
    return type.cast(converted);
  }

  /** Translates the exception with the error codes of the database (XiPKI datasource). */
  DataAccessException failure(SQLException ex) {
    return source.translate(null, ex).reason()
        == org.xipki.datasource.DataAccessException.Reason.DuplicateKey
        ? new DuplicateKeyException(ex)
        : new DataAccessException("Database operation failed", ex);
  }

  public static class DataAccessException extends RuntimeException {
    public DataAccessException(String message, Throwable cause) {
      super(message, cause);
    }
  }

  public static final class DuplicateKeyException extends DataAccessException {
    public DuplicateKeyException(SQLException cause) {
      super("Duplicate database key", cause);
    }
  }
}
