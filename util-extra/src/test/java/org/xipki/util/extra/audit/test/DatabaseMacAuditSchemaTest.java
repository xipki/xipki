// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.util.extra.audit.test;

import org.junit.Assert;
import org.junit.Test;
import org.xipki.util.conf.ConfPairs;
import org.xipki.util.extra.audit.AuditEvent;
import org.xipki.util.extra.audit.AuditLevel;
import org.xipki.util.extra.audit.AuditStatus;
import org.xipki.util.extra.audit.services.DatabaseMacAuditService;
import org.xipki.util.extra.audit.services.MacAuditService;

import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.ResultSet;
import java.sql.Statement;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;

/**
 * Tests {@link DatabaseMacAuditService} with the database schema of 6.7.1 or older and with the
 * one since 6.7.2.
 *
 * @author Lijun Liao (xipki)
 */
public class DatabaseMacAuditSchemaTest {

  private static final String DBSCHEMA =
      "CREATE TABLE DBSCHEMA (NAME VARCHAR(45) NOT NULL, VALUE2 VARCHAR(100) NOT NULL, "
          + "CONSTRAINT PK_DBSCHEMA PRIMARY KEY (NAME));"
      + "INSERT INTO DBSCHEMA (NAME, VALUE2) VALUES ('VENDOR', 'XIPKI');"
      + "INSERT INTO DBSCHEMA (NAME, VALUE2) VALUES ('VERSION', '1');"
      + "INSERT INTO DBSCHEMA (NAME, VALUE2) VALUES ('MAX_MESSAGE_LEN', '1000');";

  private static final String AUDIT_COLUMNS = "SHARD_ID SMALLINT NOT NULL, ID BIGINT NOT NULL, "
      + "TIME CHAR(%d) NOT NULL, LEVEL VARCHAR(5) NOT NULL, EVENT_TYPE SMALLINT NOT NULL, "
      + "PREVIOUS_ID BIGINT NOT NULL, MESSAGE VARCHAR(1000) NOT NULL, TAG VARCHAR(100) NOT NULL";

  private static final String OLD_INTEGRITY =
      "CREATE TABLE INTEGRITY (ID SMALLINT NOT NULL, TEXT VARCHAR(1000) NOT NULL);"
      + "INSERT INTO INTEGRITY (ID, TEXT) VALUES ('1', '');";

  /** As audit-init.h2.sql of 6.7.1, with AUDIT.TIME CHAR(23). */
  private static final String OLD_SCHEMA = DBSCHEMA
      + "CREATE TABLE AUDIT (" + String.format(AUDIT_COLUMNS, 23) + ");" + OLD_INTEGRITY;

  /** As audit-init.h2.sql of 6.7.1, after AUDIT.TIME has been changed to CHAR(24). */
  private static final String OLD_SCHEMA_TIME24 = DBSCHEMA
      + "CREATE TABLE AUDIT (" + String.format(AUDIT_COLUMNS, 24) + ");" + OLD_INTEGRITY;

  /** As audit-init.h2.sql. */
  private static final String NEW_SCHEMA = DBSCHEMA
      + "CREATE TABLE AUDIT (" + String.format(AUDIT_COLUMNS, 24)
          + ", CONSTRAINT PK_AUDIT PRIMARY KEY (SHARD_ID, ID));"
      + "CREATE TABLE INTEGRITY (ID SMALLINT NOT NULL, TEXT VARCHAR(1000) NOT NULL, "
          + "CONSTRAINT PK_INTEGRITY PRIMARY KEY (ID));";

  private final List<MacAuditService> services = new ArrayList<>();

  @Test
  public void newSchema() throws Exception {
    Db db = new Db(NEW_SCHEMA);
    restartAndLog(db, 0, 3);
    restartAndLog(db, 0, 2);
    Assert.assertEquals(24, db.timeLength(0));
    Assert.assertEquals(1, db.count("SELECT COUNT(*) FROM INTEGRITY WHERE ID=0"));
  }

  /** A database created with 6.7.1, without audit entries, AUDIT.TIME changed to CHAR(24). */
  @Test
  public void oldSchemaWithoutEntries() throws Exception {
    Db db = new Db(OLD_SCHEMA_TIME24);
    restartAndLog(db, 0, 3);
    restartAndLog(db, 0, 2);
    Assert.assertEquals(24, db.timeLength(0));
    Assert.assertEquals(1, db.count("SELECT COUNT(*) FROM INTEGRITY WHERE ID=0"));
  }

  /** AUDIT.TIME CHAR(23) of 6.7.1: a clear error at the start. */
  @Test
  public void oldTimeColumnRejected() throws Exception {
    Db db = new Db(OLD_SCHEMA);
    IllegalStateException ex = Assert.assertThrows(IllegalStateException.class,
        () -> restartAndLog(db, 0, 0));
    Assert.assertTrue(ex.getMessage(), ex.getMessage().contains("AUDIT.TIME has 23"));
  }

  /** A database written by 6.7.1: the integrity text is in the row with ID=1. */
  @Test
  public void oldSchemaWrittenBy671() throws Exception {
    Db db = new Db(OLD_SCHEMA_TIME24);
    restartAndLog(db, 0, 3);
    // the state of 6.7.1: the integrity text of the shard 0 in the row with ID=1
    db.execute("DELETE FROM INTEGRITY WHERE ID=1");
    db.execute("UPDATE INTEGRITY SET ID=1 WHERE ID=0");

    // another shard without entries starts, the row stays for the shard 0
    restartAndLog(db, 2, 0);
    Assert.assertEquals(1, db.count("SELECT COUNT(*) FROM INTEGRITY WHERE ID=1"));

    // the shard 0 takes over the row
    restartAndLog(db, 0, 2);
    Assert.assertEquals(0, db.count("SELECT COUNT(*) FROM INTEGRITY WHERE ID=1"));
    Assert.assertEquals(1, db.count("SELECT COUNT(*) FROM INTEGRITY WHERE ID=0"));
    Assert.assertEquals(5, db.count("SELECT COUNT(*) FROM AUDIT WHERE SHARD_ID=0"));
    restartAndLog(db, 0, 1);
  }

  /** The shard 1 uses another key: its integrity text cannot be decrypted by the shard 2. */
  @Test
  public void shardsWithDifferentKeys() throws Exception {
    Db db = new Db(NEW_SCHEMA);
    restartAndLog(db, 1, "k1", 3);
    restartAndLog(db, 2, "k2", 2);
    restartAndLog(db, 1, "k1", 1);
    restartAndLog(db, 2, "k2", 1);
    Assert.assertEquals(2, db.count("SELECT COUNT(*) FROM INTEGRITY"));
  }

  /** The table is not available for a while: healthy again without a further entry. */
  @Test
  public void healthyAgainAfterOutage() throws Exception {
    for (int numEntries : new int[] {0, 1}) {
      Db db = new Db(NEW_SCHEMA);
      DatabaseMacAuditService service = start(db, 0, "k1", false);
      log(service, numEntries);
      db.execute("ALTER TABLE AUDIT RENAME TO AUDIT2");
      log(service, 1);
      Assert.assertFalse(service.healthy());
      db.execute("ALTER TABLE AUDIT2 RENAME TO AUDIT");
      Assert.assertTrue(service.healthy());
      service.close();
      services.remove(service);
      restartAndLog(db, 0, 1);
      Assert.assertEquals(numEntries + 1, db.count("SELECT COUNT(*) FROM AUDIT"));
    }
  }

  /** Deleted integrity text: detected as before. */
  @Test
  public void oldSchemaDeletedIntegrityText() throws Exception {
    Db db = new Db(OLD_SCHEMA_TIME24);
    restartAndLog(db, 0, 3);
    db.execute("DELETE FROM INTEGRITY");
    IllegalStateException ex = Assert.assertThrows(IllegalStateException.class,
        () -> restartAndLog(db, 0, 0));
    Assert.assertTrue(ex.getMessage(), ex.getMessage().contains("integrityText deleted"));
  }

  @org.junit.After
  public void closeServices() throws Exception {
    for (MacAuditService service : services) {
      service.close();
    }
  }

  private void restartAndLog(Db db, int shardId, int numEntries) throws Exception {
    restartAndLog(db, shardId, "k1", numEntries);
  }

  private void restartAndLog(Db db, int shardId, String keyId, int numEntries)
      throws Exception {
    DatabaseMacAuditService service = start(db, shardId, keyId, true);
    log(service, numEntries);
    Assert.assertTrue(service.healthy());
    service.close();
    services.remove(service);
  }

  private DatabaseMacAuditService start(Db db, int shardId, String keyId,
                                        boolean failOnStoreError) throws Exception {
    DatabaseMacAuditService service = new DatabaseMacAuditService();
    services.add(service);
    service.init(new ConfPairs()
        .putPair(MacAuditService.KEY_SHARD_ID, Integer.toString(shardId))
        .putPair(MacAuditService.KEY_KEYID, keyId)
        .putPair(MacAuditService.KEY_PASSWORD, "audit-secret-" + keyId)
        .putPair(MacAuditService.KEY_FAIL_ON_STORE_ERROR, Boolean.toString(failOnStoreError))
        .putPair(DatabaseMacAuditService.KEY_DATASOURCE, db.confFile.toString()));
    return service;
  }

  private static void log(MacAuditService service, int numEntries) {
    for (int i = 0; i < numEntries; i++) {
      AuditEvent event = new AuditEvent("test");
      event.setLevel(AuditLevel.INFO);
      event.setStatus(AuditStatus.SUCCESSFUL);
      event.addEventData("msg", "m" + i);
      service.logEvent(event);
    }
  }

  private static class Db {

    private final String url;

    private final Path confFile;

    // keeps the in-memory database open
    private final Connection conn;

    Db(String schema) throws Exception {
      url = "jdbc:h2:mem:audit_" + UUID.randomUUID().toString().replace("-", "")
          + ";DB_CLOSE_DELAY=-1";
      conn = DriverManager.getConnection(url, "sa", "");
      try (Statement stmt = conn.createStatement()) {
        for (String sql : schema.split(";")) {
          stmt.execute(sql);
        }
      }

      confFile = Files.createTempFile("audit-db", ".properties");
      confFile.toFile().deleteOnExit();
      Files.writeString(confFile, "dataSourceClassName = org.h2.jdbcx.JdbcDataSource\n"
          + "dataSource.url = " + url + "\n"
          + "dataSource.user = sa\n"
          + "dataSource.password = \n"
          + "autoCommit = true\n"
          + "maximumPoolSize = 2\n"
          + "minimumIdle = 1\n");
    }

    void execute(String sql) throws Exception {
      try (Statement stmt = conn.createStatement()) {
        stmt.execute(sql);
      }
    }

    long count(String sql) throws Exception {
      try (Statement stmt = conn.createStatement(); ResultSet rs = stmt.executeQuery(sql)) {
        rs.next();
        return rs.getLong(1);
      }
    }

    int timeLength(int shardId) throws Exception {
      try (Statement stmt = conn.createStatement();
           ResultSet rs = stmt.executeQuery(
               "SELECT TIME FROM AUDIT WHERE SHARD_ID=" + shardId + " ORDER BY ID DESC")) {
        Assert.assertTrue(rs.next());
        return rs.getString(1).trim().length();
      }
    }

  }

}
