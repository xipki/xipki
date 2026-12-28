// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.ca.mgmt.db.test;

import org.junit.Assert;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.junit.runners.Parameterized;
import org.xipki.ca.api.mgmt.MtcControl;
import org.xipki.ca.api.mgmt.entry.CaEntry;
import org.xipki.ca.mgmt.db.port.DbPortWorker;
import org.xipki.ca.server.mgmt.CaManagerImpl;
import org.xipki.ca.server.test.CaH2TestEnv;
import org.xipki.codec.Base64;
import org.xipki.crypto.core.CertFormat;
import org.xipki.datasource.DataSourceWrapper;
import org.xipki.pkix.mtc.MerkleLog;
import org.xipki.pkix.mtc.MerkleTree;
import org.xipki.pkix.util.CertUtil;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.Statement;
import java.util.ArrayList;
import java.util.List;

/**
 * Export and import of the MTC database.
 *
 * @author Lijun Liao (xipki)
 */
@RunWith(Parameterized.class)
public class MtcDbToolsH2Test {

  @Parameterized.Parameter
  public CertFormat format;

  private static final String SCRIPT = "mtc-init.h2.sql";

  private static final String[] QUERIES = {
      "SELECT * FROM MTC_LOG ORDER BY ID", "SELECT * FROM MTC_ENTRY ORDER BY LOG_ID,IDX",
      "SELECT * FROM MTC_TILE ORDER BY LOG_ID,TLEVEL,TIDX",
      "SELECT * FROM MTC_PENDING ORDER BY LOG_ID,IDX",
      "SELECT * FROM MTC_SUBTREE ORDER BY LOG_ID,START2,END2",
      "SELECT * FROM MTC_LANDMARK ORDER BY LOG_ID,LM_NO"};

  private static CaH2TestEnv env;

  /** Database of the logs of two CAs, one with two logs. The CA system is stopped. */
  private static Path source;

  @Parameterized.Parameters(name = "{0}")
  public static CertFormat[] formats() {
    return CertFormat.values();
  }

  @Parameterized.BeforeParam
  public static void init(CertFormat certFormat) throws Exception {
    env = new CaH2TestEnv(certFormat, "mtc");
    source = env.extraDbConf("mtc");
    CaManagerImpl caManager = env.caManager();
    newMtcCa(caManager, certFormat, "mtc1", "32473.1");
    newMtcCa(caManager, certFormat, "mtc2", "32473.2");
    for (int i = 0; i < 4; i++) {
      issue(caManager, "mtc1");
    }
    Assert.assertEquals(2, caManager.startNewMtcLog("mtc1"));
    issue(caManager, "mtc1");
    issue(caManager, "mtc2");

    // a running CA holds the lease
    DbPortWorker export = exporter(source, env.workDir().resolve("export-running"), false, 5);
    export.run();
    Assert.assertNotNull("export with a running CA", export.exception());
    Assert.assertTrue(export.exception().getMessage(),
        export.exception().getMessage().contains("is running"));
    caManager.close();
  }

  @Parameterized.AfterParam
  public static void shutdown() {
    if (env != null) {
      env.close();
    }
  }

  @Test
  public void exportImportAndContinue() throws Exception {
    Path db = copyOf(source, "continue", false);
    assertSameContent(source, db);

    // the CA system continues with the imported logs: move them to the database it uses
    execute(source, "DELETE FROM MTC_LOG", "DELETE FROM MTC_ENTRY", "DELETE FROM MTC_TILE",
        "DELETE FROM MTC_PENDING", "DELETE FROM MTC_SUBTREE", "DELETE FROM MTC_LANDMARK");
    copy(db, source, "continue-back", false);

    long before = longValue(source, "SELECT COUNT(*) FROM MTC_ENTRY");
    CaManagerImpl caManager = env.newMasterCaManager();
    try {
      for (String ca : List.of("mtc1", "mtc2")) {
        Assert.assertTrue(ca, caManager.getSuccessfulCaNames().contains(ca));
        issue(caManager, ca);
        String result = caManager.checkMtcLog(ca, false);
        Assert.assertTrue(result, result.startsWith("OK"));
      }
    } finally {
      caManager.close();
    }
    Assert.assertEquals(before + 2, longValue(source, "SELECT COUNT(*) FROM MTC_ENTRY"));
    Assert.assertEquals("no additional log", 3, longValue(source, "SELECT COUNT(*) FROM MTC_LOG"));
  }

  @Test
  public void importWithNewLog() throws Exception {
    Path db = copyOf(source, "new-log", true);
    Assert.assertEquals(List.of("32473.1|1|0", "32473.1|2|0", "32473.1|3|1", "32473.2|1|0",
        "32473.2|2|1"), rows(db, "SELECT CA_TAID,LOG_NO,ACTIVE FROM MTC_LOG "
        + "ORDER BY CA_TAID,LOG_NO"));
    Assert.assertEquals(0, longValue(db, "SELECT SUM(TREE_SIZE) FROM MTC_LOG WHERE ACTIVE=1"));
    for (int i = 1; i < QUERIES.length; i++) {
      Assert.assertEquals(rows(source, QUERIES[i]), rows(db, QUERIES[i]));
    }
  }

  @Test
  public void largeLog() throws Exception {
    // three levels of tiles, checkpoint in the middle of a page, entries after the checkpoint
    int size = 66_000;
    int checkpoint = 65_700;
    Path db = env.newDatabase("large", SCRIPT);
    List<byte[]> hashes = new ArrayList<>(size);
    try (DataSourceWrapper ds = DbTestUtil.datasource(db); Connection conn = ds.getConnection();
         PreparedStatement ps = conn.prepareStatement("INSERT INTO MTC_ENTRY "
             + "(LOG_ID,IDX,ETYPE,LHASH,ENTRY) VALUES (7,?,1,?,?)")) {
      for (int i = 0; i < size; i++) {
        byte[] entry = ("entry" + i).getBytes(StandardCharsets.UTF_8);
        hashes.add(MerkleTree.leafHash(entry));
        ps.setLong(1, i);
        ps.setString(2, Base64.encodeToString(hashes.get(i)));
        ps.setString(3, Base64.encodeToString(entry));
        ps.addBatch();
      }
      ps.executeBatch();
    }
    execute(db, "INSERT INTO MTC_LOG (ID,CA_TAID,LOG_NO,ACTIVE,TREE_SIZE,CP_TIME,CP_HASH) VALUES "
        + "(7,'32473.9',1,1," + checkpoint + ",1,'"
        + Base64.encodeToString(MerkleTree.hash(hashes, 0, checkpoint)) + "')");

    Path exportDir = env.workDir().resolve("export-large");
    run(new DbPortWorker.ExportMtcDb(DbTestUtil.FACTORY, db.toString(), exportDir.toString(),
        false, 10000, 1000, DbTestUtil.PASSWORD));
    Path target = env.newDatabase("large-import", SCRIPT);
    run(new DbPortWorker.ImportMtcDb(DbTestUtil.FACTORY, target.toString(), false,
        exportDir.toString(), 1000, false, DbTestUtil.PASSWORD));

    // the tiles lead to the hash which is computed from all leaf hashes
    MerkleLog tree = MerkleLog.restore(size, (s, e) -> hashes.subList((int) s, (int) e),
        (level, index) -> {
          try {
            List<String> tile = rows(target, "SELECT HASHES FROM MTC_TILE WHERE LOG_ID=7 "
                + "AND TLEVEL=" + level + " AND TIDX=" + index);
            return tile.isEmpty() ? null
                : MerkleLog.Tile.decodeHashes(Base64.decode(tile.get(0)));
          } catch (Exception ex) {
            throw new IllegalStateException(ex);
          }
        });
    Assert.assertNotNull(tree);
    Assert.assertArrayEquals(MerkleTree.hash(hashes, 0, size), tree.rootHash());
    // level 1: a complete tile and one with the 257th hash, level 2: one hash
    Assert.assertEquals(List.of("1|2", "2|1"),
        rows(target, "SELECT TLEVEL,COUNT(*) FROM MTC_TILE GROUP BY TLEVEL ORDER BY TLEVEL"));
  }

  @Test
  public void damagedLogsAreDetected() throws Exception {
    String log = "LOG_ID=(SELECT MIN(ID) FROM MTC_LOG)";
    assertDamaged("wrong leaf hash of entry 2", "leafhash", "UPDATE MTC_ENTRY SET ENTRY="
        + "(SELECT ENTRY FROM MTC_ENTRY WHERE IDX=1 AND " + log + ") WHERE IDX=2 AND " + log);
    assertDamaged("entry 2 is missing", "gap", "DELETE FROM MTC_ENTRY WHERE IDX=2 AND " + log);
    assertDamaged("not consistent with the checkpoint", "root", "UPDATE MTC_LOG SET CP_HASH='"
        + Base64.encodeToString(new byte[32]) + "'");
    assertDamaged("has only", "size", "UPDATE MTC_LOG SET TREE_SIZE=TREE_SIZE+10");
  }

  private void assertDamaged(String message, String name, String sql) throws Exception {
    Path db = copyOf(source, "damaged-" + name, false);
    execute(db, sql);
    Path exportDir = env.workDir().resolve("export-damaged-" + name);
    run(exporter(db, exportDir, false, 5));
    DbPortWorker worker = importer(env.newDatabase("target-" + name, SCRIPT), exportDir, false,
        false);
    worker.run();
    Assert.assertNotNull(name, worker.exception());
    Assert.assertTrue(worker.exception().getMessage(),
        worker.exception().getMessage().contains(message));
  }

  @Test
  public void invalidTargets() throws Exception {
    Path exportDir = env.workDir().resolve("export-targets");
    run(exporter(source, exportDir, false, 5));

    assertImportFails("is not empty", copyOf(source, "not-empty", false), exportDir);
    assertImportFails("not an initialized MTC database",
        env.newDatabase("no-mtc", "acme-init.h2.sql"), exportDir);

    Path running = env.newDatabase("running", SCRIPT);
    execute(running, "INSERT INTO MTC_LEASE (CA_TAID,OWNER,EXPIRY) VALUES ('32473.1','me',"
        + (System.currentTimeMillis() + 60_000) + ")");
    assertImportFails("is running", running, exportDir);
    // expired
    execute(running, "UPDATE MTC_LEASE SET EXPIRY=1");
    run(importer(running, exportDir, false, false));
    assertSameContent(source, running);
  }

  private static void assertImportFails(String message, Path target, Path exportDir) {
    DbPortWorker worker = importer(target, exportDir, false, false);
    worker.run();
    Assert.assertNotNull(message, worker.exception());
    Assert.assertTrue(worker.exception().getMessage(),
        worker.exception().getMessage().contains(message));
    Assert.assertFalse("nothing to resume, the decrypted export is deleted",
        Files.exists(exportDir));
  }

  @Test
  public void resumeExport() throws Exception {
    Path exportDir = env.workDir().resolve("export-resume");
    // interrupted in the second table
    execute(source, "ALTER TABLE MTC_SUBTREE ALTER COLUMN SIG RENAME TO SIG_X");
    try {
      DbPortWorker worker = exporter(source, exportDir, false, 2);
      worker.run();
      Assert.assertNotNull(worker.exception());
      Assert.assertTrue(Files.exists(exportDir.resolve("export.process")));
    } finally {
      execute(source, "ALTER TABLE MTC_SUBTREE ALTER COLUMN SIG_X RENAME TO SIG");
    }
    run(exporter(source, exportDir, true, 2));

    Path db = env.newDatabase("export-resumed", SCRIPT);
    run(importer(db, exportDir, false, false));
    assertSameContent(source, db);
  }

  @Test
  public void changedLogsAreNotExported() throws Exception {
    Path db = copyOf(source, "changed", false);
    Path exportDir = env.workDir().resolve("export-changed");
    execute(db, "ALTER TABLE MTC_SUBTREE ALTER COLUMN SIG RENAME TO SIG_X");
    DbPortWorker worker = exporter(db, exportDir, false, 2);
    worker.run();
    Assert.assertNotNull(worker.exception());
    execute(db, "ALTER TABLE MTC_SUBTREE ALTER COLUMN SIG_X RENAME TO SIG",
        "UPDATE MTC_LOG SET CP_TIME=CP_TIME+1");
    worker = exporter(db, exportDir, true, 2);
    worker.run();
    Assert.assertNotNull(worker.exception());
    Assert.assertTrue(worker.exception().getMessage(),
        worker.exception().getMessage().contains("has been changed"));
  }

  @Test
  public void resumeImport() throws Exception {
    Path exportDir = env.workDir().resolve("import-resume");
    run(exporter(source, exportDir, false, 3));
    Path db = env.newDatabase("import-resumed", SCRIPT);
    long total = longValue(source, "SELECT COUNT(*) FROM MTC_ENTRY");

    // the entries of the last log cannot be stored, those of the other logs are committed
    execute(db, "ALTER TABLE MTC_ENTRY ADD CONSTRAINT STOP CHECK (LOG_ID<3)");
    DbPortWorker worker = importer(db, exportDir, false, true);
    worker.run();
    Assert.assertNotNull(worker.exception());
    Assert.assertTrue("decrypted export is kept", Files.exists(exportDir));
    long imported = longValue(db, "SELECT COUNT(*) FROM MTC_ENTRY");
    Assert.assertTrue("imported " + imported, imported > 0 && imported < total);

    // without --resume
    worker = importer(db, exportDir, false, false);
    worker.run();
    Assert.assertNotNull(worker.exception());
    Assert.assertTrue(worker.exception().getMessage().contains("--resume"));

    // the state after a crash between the commit and the update of the process file
    execute(db, "ALTER TABLE MTC_ENTRY DROP CONSTRAINT STOP",
        "INSERT INTO MTC_ENTRY (LOG_ID,IDX,ETYPE,LHASH,ENTRY) VALUES (3,0,0,'x','x')");
    run(importer(db, exportDir, true, false));
    Assert.assertFalse("decrypted export is deleted", Files.exists(exportDir));
    for (int i = 1; i < QUERIES.length; i++) {
      Assert.assertEquals(rows(source, QUERIES[i]), rows(db, QUERIES[i]));
    }
    Assert.assertEquals("--new-log is kept", 5, longValue(db, "SELECT COUNT(*) FROM MTC_LOG"));
  }

  // ---------------------------------------------------------------- helpers

  private static void newMtcCa(CaManagerImpl caManager, CertFormat format, String name,
                               String caId) throws Exception {
    CaEntry entry = CaH2TestEnv.newCaEntry(name, format);
    entry.base().setMtcControl(new MtcControl("caid=" + caId
        + ",batch.interval=50ms,max.cert.lifetime=1d,landmark.interval=1h"));
    caManager.generateRootCa(entry, "rootca", "trustAnchorID=" + caId, null, "1", null, null);
    caManager.addCertprofileToCa(CaH2TestEnv.PROFILE_TLS, name);
  }

  private static void issue(CaManagerImpl caManager, String ca) throws Exception {
    Assert.assertNotNull(CertUtil.parseCert(caManager.generateKeyCert(ca,
        CaH2TestEnv.PROFILE_TLS, "CN=mtc.example.org,O=myorg,C=DE", null, null).cert()));
  }

  private static DbPortWorker exporter(Path db, Path dir, boolean resume, int numRows)
      throws Exception {
    return new DbPortWorker.ExportMtcDb(DbTestUtil.FACTORY, db.toString(), dir.toString(),
        resume, numRows, 1, DbTestUtil.PASSWORD);
  }

  private static DbPortWorker importer(Path db, Path dir, boolean resume, boolean newLog) {
    try {
      return new DbPortWorker.ImportMtcDb(DbTestUtil.FACTORY, db.toString(), resume,
          dir.toString(), 2, newLog, DbTestUtil.PASSWORD);
    } catch (Exception ex) {
      throw new IllegalStateException(ex);
    }
  }

  private static Path copyOf(Path from, String name, boolean newLog) throws Exception {
    Path to = env.newDatabase("copy-" + name, SCRIPT);
    copy(from, to, name, newLog);
    return to;
  }

  private static void copy(Path from, Path to, String name, boolean newLog) throws Exception {
    Path exportDir = env.workDir().resolve("export-copy-" + name);
    run(exporter(from, exportDir, false, 3));
    Assert.assertFalse("only the encrypted export is kept", Files.exists(exportDir));
    run(importer(to, exportDir, false, newLog));
  }

  private static void assertSameContent(Path expected, Path actual) throws Exception {
    for (String query : QUERIES) {
      Assert.assertEquals(query, rows(expected, query), rows(actual, query));
    }
  }

  private static void run(DbPortWorker worker) throws Exception {
    DbTestUtil.run(worker);
  }

  private static void execute(Path db, String... sqls) throws Exception {
    DbTestUtil.execute(db, sqls);
  }

  private static List<String> rows(Path db, String sql) throws Exception {
    return DbTestUtil.rows(db, sql);
  }

  private static long longValue(Path db, String sql) throws Exception {
    try (DataSourceWrapper ds = DbTestUtil.datasource(db); Connection conn = ds.getConnection();
         Statement stmt = conn.createStatement(); ResultSet rs = stmt.executeQuery(sql)) {
      Assert.assertTrue(rs.next());
      return rs.getLong(1);
    }
  }

}
