// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.ca.server.db;

import org.junit.Assert;
import org.junit.Test;

import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.ResultSet;
import java.sql.Statement;
import java.util.UUID;

/**
 * Tests {@link ResultRow} with integers in columns of the type NUMERIC, as all numbers of an
 * Oracle database (type NUMBER) are.
 *
 * @author Lijun Liao (xipki)
 */
public class ResultRowTest {

  @Test
  public void numericColumns() throws Exception {
    try (Connection conn = DriverManager.getConnection(
            "jdbc:h2:mem:row-" + UUID.randomUUID(), "sa", "");
        Statement stmt = conn.createStatement()) {
      for (String type : new String[] {"BIGINT", "NUMERIC(38, 0)"}) {
        ResultRow row;
        try (ResultSet rs = stmt.executeQuery("SELECT CAST(5 AS " + type + ") AS A, "
            + "CAST(0 AS " + type + ") AS B, CAST(1234567890123 AS " + type + ") AS C, "
            + "CAST(NULL AS " + type + ") AS D")) {
          Assert.assertTrue(rs.next());
          row = new ResultRow(rs);
        }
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
