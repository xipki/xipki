// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.ca.mgmt.db.test;

import org.xipki.ca.mgmt.db.DbWorker;
import org.xipki.datasource.DataSourceFactory;
import org.xipki.datasource.DataSourceWrapper;
import org.xipki.util.conf.ConfigurableProperties;

import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.Connection;
import java.sql.ResultSet;
import java.sql.Statement;
import java.util.ArrayList;
import java.util.List;

/**
 * Helpers for the tests of the database tools.
 *
 * @author Lijun Liao (xipki)
 */
class DbTestUtil {

  static final char[] PASSWORD = "CHANGEIT".toCharArray();

  static final DataSourceFactory FACTORY = new DataSourceFactory();

  private DbTestUtil() {
  }

  static void run(DbWorker worker) throws Exception {
    worker.run();
    if (worker.exception() != null) {
      throw worker.exception();
    }
  }

  static DataSourceWrapper datasource(Path conf) throws Exception {
    ConfigurableProperties props = new ConfigurableProperties();
    try (InputStream in = Files.newInputStream(conf)) {
      props.load(in);
    }
    return FACTORY.createDataSource("test", props);
  }

  static void execute(Path db, String... sqls) throws Exception {
    try (DataSourceWrapper ds = datasource(db); Connection conn = ds.getConnection();
         Statement stmt = conn.createStatement()) {
      for (String sql : sqls) {
        stmt.execute(sql);
      }
    }
  }

  /** All rows of the query, each as its columns joined with |. */
  static List<String> rows(Path db, String sql) throws Exception {
    try (DataSourceWrapper ds = datasource(db); Connection conn = ds.getConnection();
         Statement stmt = conn.createStatement(); ResultSet rs = stmt.executeQuery(sql)) {
      int n = rs.getMetaData().getColumnCount();
      List<String> rows = new ArrayList<>();
      while (rs.next()) {
        StringBuilder sb = new StringBuilder();
        for (int i = 1; i <= n; i++) {
          sb.append(i == 1 ? "" : "|").append(rs.getString(i));
        }
        rows.add(sb.toString());
      }
      return rows;
    }
  }

}
