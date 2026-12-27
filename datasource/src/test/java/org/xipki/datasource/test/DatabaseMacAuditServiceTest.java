// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.datasource.test;

import org.junit.Assert;
import org.junit.Before;
import org.junit.Test;
import org.xipki.codec.util.ConfPairs;
import org.xipki.datasource.DatabaseMacAuditService;
import org.xipki.util.audit.AuditEvent;
import org.xipki.util.audit.AuditStatus;
import org.xipki.util.audit.services.MacAuditService;

import javax.crypto.Mac;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;
import javax.crypto.spec.SecretKeySpec;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.ResultSet;
import java.sql.Statement;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.UUID;

/**
 * Tests {@link DatabaseMacAuditService} with an in-memory H2 database: the MAC chain of the
 * stored entries, the continuation after a restart, the detection of deleted and modified
 * entries, and the rotation of the key.
 *
 * @author Lijun Liao (xipki)
 */
public class DatabaseMacAuditServiceTest {

  private static final String PASSWORD = "audit-secret";

  private String jdbcUrl;

  private Path dsFile;

  @Before
  public void setUp() throws Exception {
    // the database is kept until the JVM ends, so that the service can be restarted
    jdbcUrl = "jdbc:h2:mem:audit-" + UUID.randomUUID() + ";DB_CLOSE_DELAY=-1";
    String schema;
    try (InputStream is = getClass().getResourceAsStream("/audit-init.h2.sql")) {
      schema = new String(is.readAllBytes(), StandardCharsets.UTF_8);
    }
    try (Connection conn = DriverManager.getConnection(jdbcUrl, "sa", "");
         Statement stmt = conn.createStatement()) {
      for (String sql : schema.split(";")) {
        if (!sql.isBlank()) {
          stmt.execute(sql);
        }
      }
    }

    Path dir = Files.createTempDirectory("xipki-db-audit-");
    dsFile = dir.resolve("audit-db.properties");
    Files.writeString(dsFile, "dataSourceClassName = org.h2.jdbcx.JdbcDataSource\n"
        + "dataSource.url = " + jdbcUrl + "\n"
        + "dataSource.user = sa\n"
        + "dataSource.password = \n"
        + "autoCommit = true\n"
        + "maximumPoolSize = 2\n");
  }

  @Test
  public void macChainAndRestart() throws Exception {
    log(conf(), "a", "b", "c");
    List<String[]> rows = rows();
    Assert.assertEquals(3, rows.size());
    assertMacChain(rows, PASSWORD, "k1");

    // restart: the chain is continued
    log(conf(), "d");
    rows = rows();
    Assert.assertEquals(4, rows.size());
    Assert.assertEquals("4", rows.get(3)[4]);
    assertMacChain(rows, PASSWORD, "k1");
  }

  @Test
  public void longMessageKeepsMacChainVerifiable() throws Exception {
    // longer than MAX_MESSAGE_LEN (1000)
    log(conf(), "a", "x".repeat(2000), "b");
    assertMacChain(rows(), PASSWORD, "k1");
  }

  @Test
  public void lineBreakInMessage() throws Exception {
    log(conf(), "a\nforged", "b");
    List<String[]> rows = rows();
    Assert.assertFalse(rows.get(0)[7], rows.get(0)[7].contains("\n"));
    assertMacChain(rows, PASSWORD, "k1");
    log(conf(), "c");
  }

  @Test
  public void deletedLastEntryDetected() throws Exception {
    log(conf(), "a", "b");
    sql("DELETE FROM AUDIT WHERE ID=2");
    assertRestartFails("last entry deleted", conf());
  }

  @Test
  public void modifiedTagDetected() throws Exception {
    log(conf(), "a", "b");
    sql("UPDATE AUDIT SET TAG=(SELECT TAG FROM AUDIT WHERE ID=1) WHERE ID=2");
    assertRestartFails("tag modified", conf());
  }

  @Test
  public void deletedIntegrityDetected() throws Exception {
    log(conf(), "a");
    sql("UPDATE INTEGRITY SET TEXT='' WHERE SHARD_ID=0");
    assertRestartFails("integrity text deleted", conf());
  }

  /** The row of the shard is inserted with its first integrity text, deleting it is detected. */
  @Test
  public void deletedIntegrityRowDetected() throws Exception {
    log(conf(), "a");
    sql("DELETE FROM INTEGRITY WHERE SHARD_ID=0");
    assertRestartFails("integrity row deleted", conf());
  }

  @Test
  public void deletedAllEntriesDetected() throws Exception {
    log(conf(), "a");
    sql("DELETE FROM AUDIT");
    assertRestartFails("all entries deleted", conf());
  }

  @Test
  public void wrongPasswordDetected() throws Exception {
    log(conf(), "a");
    assertRestartFails("wrong password",
        conf().putPair(MacAuditService.KEY_PASSWORD, "wrong"));
  }

  @Test
  public void keyRotation() throws Exception {
    log(conf(), "a");
    ConfPairs rotated = conf()
        .putPair(MacAuditService.KEY_KEYID, "k2")
        .putPair(MacAuditService.KEY_PASSWORD, "new-secret")
        .putPair(MacAuditService.KEY_OLD_KEYID, "k1")
        .putPair(MacAuditService.KEY_OLD_PASSWORD, PASSWORD);
    log(rotated, "b");
    List<String[]> rows = rows();
    Assert.assertTrue(rows.get(1)[6], rows.get(1)[6].startsWith("v1:1:k2:"));
    // the new key alone works now
    log(conf().putPair(MacAuditService.KEY_KEYID, "k2")
        .putPair(MacAuditService.KEY_PASSWORD, "new-secret"), "c");
    Assert.assertEquals(3, rows().size());
  }

  @Test
  public void shardsAreIndependent() throws Exception {
    log(conf().putPair(MacAuditService.KEY_SHARD_ID, "1"), "a", "b");
    log(conf().putPair(MacAuditService.KEY_SHARD_ID, "2"), "c");
    // shard 2 starts with ID 1
    List<String[]> rows = rows();
    Assert.assertEquals(3, rows.size());
  }

  // ---------------- helpers ----------------

  private ConfPairs conf() {
    return new ConfPairs()
        .putPair(DatabaseMacAuditService.KEY_DATASOURCE, dsFile.toString())
        .putPair(MacAuditService.KEY_KEYID, "k1")
        .putPair(MacAuditService.KEY_PASSWORD, PASSWORD);
  }

  private static void log(ConfPairs conf, String... messages) throws Exception {
    DatabaseMacAuditService service = new DatabaseMacAuditService();
    service.init(conf, null);
    for (String m : messages) {
      AuditEvent event = new AuditEvent("test");
      event.setStatus(AuditStatus.SUCCESSFUL);
      event.addEventData("msg", m);
      service.logEvent(event);
    }
    service.close();
  }

  private static void assertRestartFails(String name, ConfPairs conf) {
    DatabaseMacAuditService service = new DatabaseMacAuditService();
    try {
      service.init(conf, null);
      Assert.fail(name + ": not detected");
    } catch (IllegalStateException ex) {
      // expected
    } catch (Exception ex) {
      throw new AssertionError(name + ": unexpected " + ex, ex);
    }
  }

  private void sql(String sql) throws Exception {
    try (Connection conn = DriverManager.getConnection(jdbcUrl, "sa", "");
         Statement stmt = conn.createStatement()) {
      stmt.executeUpdate(sql);
    }
  }

  /** time, level, eventType, shardId, id, previousId, tag, message; ordered by shard and id. */
  private List<String[]> rows() throws Exception {
    List<String[]> rows = new ArrayList<>();
    try (Connection conn = DriverManager.getConnection(jdbcUrl, "sa", "");
         Statement stmt = conn.createStatement();
         ResultSet rs = stmt.executeQuery("SELECT TIME,LEVEL,EVENT_TYPE,SHARD_ID,ID,"
             + "PREVIOUS_ID,TAG,MESSAGE FROM AUDIT ORDER BY SHARD_ID,ID")) {
      while (rs.next()) {
        String[] row = new String[8];
        for (int i = 0; i < 8; i++) {
          row[i] = rs.getString(i + 1);
        }
        rows.add(row);
      }
    }
    return rows;
  }

  /** Recomputes the MAC of each entry, which covers the tag of the previous entry. */
  private static void assertMacChain(List<String[]> rows, String password, String keyId)
      throws Exception {
    SecretKeyFactory factory = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256");
    byte[] macKey = factory.generateSecret(new PBEKeySpec(password.toCharArray(),
        "MAC".getBytes(StandardCharsets.UTF_8), 10000, 256)).getEncoded();
    Mac mac = Mac.getInstance("HmacSHA256");
    mac.init(new SecretKeySpec(macKey, "HmacSHA256"));

    String tagPrefix = "v1:1:" + keyId + ":";
    String previousTag = "";
    for (int i = 0; i < rows.size(); i++) {
      String[] f = rows.get(i);
      String payload = f[0] + ";" + f[1] + ";" + f[2] + ";" + f[3] + ";" + f[4] + ";" + f[5]
          + ":" + previousTag + ";" + f[7];
      mac.reset();
      mac.update(tagPrefix.getBytes(StandardCharsets.UTF_8));
      byte[] expected = mac.doFinal(payload.getBytes(StandardCharsets.UTF_8));
      Assert.assertEquals("tag of entry " + (i + 1),
          tagPrefix + Base64.getEncoder().encodeToString(expected), f[6]);
      previousTag = f[6];
    }
  }

}
