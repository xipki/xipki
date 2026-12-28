// Copyright (c) 2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.mgmt.web.core;

import org.xipki.mgmt.web.core.Jdbc.DataAccessException;
import org.xipki.mgmt.web.core.Jdbc.Transaction;

import java.sql.Connection;
import java.sql.SQLException;
import java.util.function.Consumer;
import java.util.function.Function;

/**
 * One transaction per thread; nested operations participate and cannot hide a rollback.
 *
 * @author palos.chen@trustasia.com
 */
public final class Transactions {
  private final Jdbc jdbc;

  public Transactions(Jdbc jdbc) {
    this.jdbc = jdbc;
  }

  public static final class Status {
    private final Transaction transaction;

    private Status(Transaction transaction) {
      this.transaction = transaction;
    }

    public void setRollbackOnly() {
      transaction.rollbackOnly = true;
    }
  }

  public <T> T execute(Function<Status, T> work) {
    Transaction existing = jdbc.current.get();
    if (existing != null) {
      try {
        return work.apply(new Status(existing));
      } catch (RuntimeException | Error ex) {
        existing.rollbackOnly = true;
        throw ex;
      }
    }
    try (Connection connection = jdbc.getConnection()) {
      boolean autoCommit = connection.getAutoCommit();
      connection.setAutoCommit(false);
      Transaction transaction = new Transaction(connection);
      jdbc.current.set(transaction);
      try {
        T result = work.apply(new Status(transaction));
        if (transaction.rollbackOnly) {
          throw new DataAccessException("Transaction marked for rollback", null);
        }
        connection.commit();
        return result;
      } catch (RuntimeException | Error | SQLException ex) {
        try {
          connection.rollback();
        } catch (SQLException rollback) {
          ex.addSuppressed(rollback);
        }
        if (ex instanceof SQLException) {
          SQLException sql = (SQLException) ex;
          throw jdbc.failure(sql);
        }
        throw ex;
      } finally {
        jdbc.current.remove();
        try {
          connection.setAutoCommit(autoCommit);
        } catch (SQLException ignored) {
          /* Connection is closed immediately. */
        }
      }
    } catch (SQLException ex) {
      throw jdbc.failure(ex);
    }
  }

  public void executeWithoutResult(Consumer<Status> work) {
    execute(
        status -> {
          work.accept(status);
          return null;
        });
  }
}
