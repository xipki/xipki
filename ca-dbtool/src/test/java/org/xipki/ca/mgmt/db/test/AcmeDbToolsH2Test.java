// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.ca.mgmt.db.test;

import org.junit.AfterClass;
import org.junit.Assert;
import org.junit.BeforeClass;
import org.junit.Test;
import org.xipki.ca.mgmt.db.port.DbPortWorker;
import org.xipki.ca.server.test.CaH2TestEnv;
import org.xipki.datasource.DataSourceWrapper;

import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.Types;
import java.util.Random;

/**
 * Export and import of the ACME database.
 *
 * @author Lijun Liao (xipki)
 */
public class AcmeDbToolsH2Test {

  private static final String SCRIPT = "acme-init.h2.sql";

  private static final String ACCOUNTS = "SELECT * FROM ACCOUNT ORDER BY ID";

  private static final String ORDERS = "SELECT * FROM ORDER2 ORDER BY ID";

  private static final long[] ACCOUNT_IDS = {Long.MIN_VALUE, -5, -1, 0, 7, Long.MAX_VALUE};

  private static CaH2TestEnv env;

  private static Path source;

  @BeforeClass
  public static void init() throws Exception {
    env = new CaH2TestEnv();
    source = env.newDatabase("acme", SCRIPT);
    Random rnd = new Random(1);
    try (DataSourceWrapper ds = DbTestUtil.datasource(source); Connection conn = ds.getConnection();
         PreparedStatement account = conn.prepareStatement("INSERT INTO ACCOUNT "
             + "(ID,LUPDATE,STATUS,JWK_SHA256,EAB_KID,DATA) VALUES (?,?,?,?,?,?)");
         PreparedStatement order = conn.prepareStatement("INSERT INTO ORDER2 "
             + "(ID,LUPDATE,ACCOUNT_ID,STATUS,EXPIRES,CERT_NAFTER,CERT_SHA256,AUTHZS,"
             + "CERTREQ_META,CSR,CERT) VALUES (?,?,?,?,?,?,?,?,?,?,?)")) {
      for (int i = 0; i < ACCOUNT_IDS.length; i++) {
        account.setLong(1, ACCOUNT_IDS[i]);
        account.setLong(2, 1000 + i);
        account.setInt(3, i % 3);
        account.setString(4, String.format("%043d", i));
        account.setString(5, i % 2 == 0 ? null : "kid" + i);
        // characters with a meaning in JSON, line breaks and non-ASCII characters
        account.setString(6, "{\"contact\":[\"mailto:a" + i + "@example.org\"],\n\"x\":\"\\\\"
            + "\u00e4\u4e2d\t\"}");
        account.addBatch();
      }
      account.executeBatch();

      for (int i = 0; i < 23; i++) {
        boolean finished = i % 2 == 0;
        order.setLong(1, rnd.nextLong());
        order.setLong(2, 2000 + i);
        order.setLong(3, ACCOUNT_IDS[i % ACCOUNT_IDS.length]);
        order.setInt(4, i % 5);
        order.setLong(5, 5_000_000_000L + i);
        // small ones, and ones of orders with many DNS names
        order.setString(8, i % 3 == 0 ? "[\"" + "A".repeat(60_000 + i) + "\"]" : "[]");
        if (finished) {
          order.setLong(6, 6_000_000_000L + i);
          order.setString(7, String.format("%043d", i));
          order.setString(9, "{}");
          order.setString(10, "C".repeat(5000 + i));
          order.setString(11, "D".repeat(9000 + i));
        } else {
          order.setNull(6, Types.BIGINT);
          order.setString(7, null);
          order.setString(9, null);
          order.setString(10, null);
          order.setString(11, null);
        }
        order.addBatch();
      }
      order.executeBatch();
    }
  }

  @AfterClass
  public static void shutdown() {
    if (env != null) {
      env.close();
    }
  }

  @Test
  public void exportAndImport() throws Exception {
    // the table size is a multiple of the page size, of the bundle size, and none of both
    int[][] sizes = {{1, 1}, {2, 3}, {5, 2}, {6, 6}, {100, 100}};
    for (int[] size : sizes) {
      String name = "sizes-" + size[0] + "-" + size[1];
      Path dir = env.workDir().resolve(name);
      DbTestUtil.run(exporter(source, dir, false, size[0], size[1]));
      Path db = env.newDatabase(name, SCRIPT);
      DbTestUtil.run(importer(db, dir, false, 4));
      assertSameContent(db);
    }
  }

  @Test
  public void emptyDatabase() throws Exception {
    Path dir = env.workDir().resolve("empty");
    DbTestUtil.run(exporter(env.newDatabase("empty", SCRIPT), dir, false, 5, 5));
    Path db = env.newDatabase("empty-import", SCRIPT);
    DbTestUtil.run(importer(db, dir, false, 5));
    Assert.assertTrue(DbTestUtil.rows(db, ACCOUNTS).isEmpty());
  }

  @Test
  public void otherCertFormat() throws Exception {
    Path dir = env.workDir().resolve("format");
    DbTestUtil.run(exporter(source, dir, false, 5, 5));
    Path db = env.newDatabase("format", SCRIPT);
    DbTestUtil.execute(db, "INSERT INTO DBSCHEMA (NAME,VALUE2) VALUES ('CERTFORMAT','C509')");
    assertFails("certificate format mismatch", importer(db, dir, false, 5));
    Assert.assertTrue(DbTestUtil.rows(db, ACCOUNTS).isEmpty());

    // C509 to C509
    Path c509Dir = env.workDir().resolve("format-c509");
    DbTestUtil.run(exporter(db, c509Dir, false, 5, 5));
    Path target = env.newDatabase("format-c509", SCRIPT);
    assertFails("certificate format mismatch", importer(target, c509Dir, false, 5));
    DbTestUtil.execute(target, "INSERT INTO DBSCHEMA (NAME,VALUE2) VALUES ('CERTFORMAT','C509')");
    DbTestUtil.run(importer(target, c509Dir, false, 5));
  }

  @Test
  public void wrongPasswordAndNonEmptyTarget() throws Exception {
    Path dir = env.workDir().resolve("password");
    DbTestUtil.run(exporter(source, dir, false, 5, 5));
    assertFails("MAC", new DbPortWorker.ImportAcmeDb(DbTestUtil.FACTORY,
        env.newDatabase("password", SCRIPT).toString(), false, dir.toString(), 5,
        "wrong".toCharArray()));
    assertFails("is not empty", importer(source, dir, false, 5));
    // the export of another database
    assertFails("not an export of the MTC database", new DbPortWorker.ImportMtcDb(
        DbTestUtil.FACTORY, env.newDatabase("kind", "mtc-init.h2.sql").toString(), false,
        dir.toString(), 5, false, DbTestUtil.PASSWORD));
  }

  /** A database created with an earlier build has too short columns. */
  @Test
  public void tooShortColumns() throws Exception {
    Path dir = env.workDir().resolve("short");
    DbTestUtil.run(exporter(source, dir, false, 5, 5));
    String[][] columns = {{"ACCOUNT", "DATA"}, {"ORDER2", "AUTHZS"}};
    for (String[] column : columns) {
      Path db = env.newDatabase("short-" + column[1].toLowerCase(), SCRIPT);
      DbTestUtil.execute(db, "ALTER TABLE " + column[0] + " ALTER COLUMN " + column[1]
          + " VARCHAR(2000) NOT NULL");
      assertFails(column[0] + "." + column[1], importer(db, dir, false, 5));
      Assert.assertTrue(DbTestUtil.rows(db, ACCOUNTS).isEmpty());
    }
  }

  @Test
  public void resume() throws Exception {
    Path dir = env.workDir().resolve("resume");
    // interrupted in the table ORDER2
    DbTestUtil.execute(source, "ALTER TABLE ORDER2 ALTER COLUMN CSR RENAME TO CSR_X");
    try {
      assertFails("CSR", exporter(source, dir, false, 2, 1));
    } finally {
      DbTestUtil.execute(source, "ALTER TABLE ORDER2 ALTER COLUMN CSR_X RENAME TO CSR");
    }
    DbTestUtil.run(exporter(source, dir, true, 2, 1));

    Path db = env.newDatabase("resume", SCRIPT);
    // the orders with a positive ID are not accepted
    DbTestUtil.execute(db, "ALTER TABLE ORDER2 ADD CONSTRAINT STOP CHECK (ID<0)");
    assertFails("STOP", importer(db, dir, false, 2));
    Assert.assertTrue(Files.exists(dir));
    Assert.assertFalse(DbTestUtil.rows(db, ORDERS).isEmpty());
    DbTestUtil.execute(db, "ALTER TABLE ORDER2 DROP CONSTRAINT STOP");
    DbTestUtil.run(importer(db, dir, true, 2));
    Assert.assertFalse(Files.exists(dir));
    assertSameContent(db);
  }

  private static void assertSameContent(Path db) throws Exception {
    Assert.assertEquals(DbTestUtil.rows(source, ACCOUNTS), DbTestUtil.rows(db, ACCOUNTS));
    Assert.assertEquals(DbTestUtil.rows(source, ORDERS), DbTestUtil.rows(db, ORDERS));
    Assert.assertEquals(23, DbTestUtil.rows(db, ORDERS).size());
  }

  private static void assertFails(String message, DbPortWorker worker) {
    worker.run();
    Assert.assertNotNull(message, worker.exception());
    Assert.assertTrue(worker.exception().getMessage(),
        worker.exception().getMessage().contains(message));
  }

  private static DbPortWorker exporter(Path db, Path dir, boolean resume, int numRowsInBundle,
                                       int numRowsPerSelect) throws Exception {
    return new DbPortWorker.ExportAcmeDb(DbTestUtil.FACTORY, db.toString(), dir.toString(),
        resume, numRowsInBundle, numRowsPerSelect, DbTestUtil.PASSWORD);
  }

  private static DbPortWorker importer(Path db, Path dir, boolean resume, int numRowsPerCommit)
      throws Exception {
    return new DbPortWorker.ImportAcmeDb(DbTestUtil.FACTORY, db.toString(), resume,
        dir.toString(), numRowsPerCommit, DbTestUtil.PASSWORD);
  }

}
