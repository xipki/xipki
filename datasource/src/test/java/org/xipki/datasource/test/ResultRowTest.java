// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.datasource.test;

import org.junit.Assert;
import org.junit.Test;
import org.xipki.datasource.DataAccessException;
import org.xipki.datasource.DataSourceFactory;
import org.xipki.datasource.DataSourceWrapper;
import org.xipki.datasource.QueryExecutor;
import org.xipki.datasource.ResultRow;
import org.xipki.util.conf.ConfigurableProperties;

import java.io.StringReader;
import java.util.UUID;

/**
 * Tests {@link ResultRow} with integers in columns of the type NUMERIC, as all numbers of an
 * Oracle database (type NUMBER) are.
 *
 * @author Lijun Liao (xipki)
 */
public class ResultRowTest {

  private static class Executor extends QueryExecutor {

    Executor(DataSourceWrapper datasource) {
      super(datasource);
    }

    ResultRow row(String sql) throws DataAccessException {
      return execQueryStmt(sql).get(0);
    }

  }

  @Test
  public void numericColumns() throws Exception {
    ConfigurableProperties props = new ConfigurableProperties();
    props.load(new StringReader("dataSourceClassName = org.h2.jdbcx.JdbcDataSource\n"
        + "dataSource.url = jdbc:h2:mem:row-" + UUID.randomUUID() + "\n"
        + "dataSource.user = sa\n"
        + "dataSource.password = \n"));
    try (DataSourceWrapper datasource = new DataSourceFactory().createDataSource("row", props)) {
      Executor executor = new Executor(datasource);
      for (String type : new String[] {"BIGINT", "NUMERIC(38, 0)"}) {
        ResultRow row = executor.row("SELECT CAST(5 AS " + type + ") AS A, "
            + "CAST(0 AS " + type + ") AS B, CAST(1234567890123 AS " + type + ") AS C, "
            + "CAST(NULL AS " + type + ") AS D");
        Assert.assertEquals(type, 5, row.getInt("A"));
        Assert.assertEquals(type, 5L, row.getLong("A"));
        Assert.assertTrue(type, row.getBoolean("A"));
        Assert.assertFalse(type, row.getBoolean("B"));
        Assert.assertEquals(type, 1234567890123L, row.getLong("C"));
        Assert.assertEquals(type, 0, row.getInt("D"));
        Assert.assertEquals(type, 0L, row.getLong("D"));
        Assert.assertEquals(type, "5", row.getString("A"));
      }
    }
  }

}
