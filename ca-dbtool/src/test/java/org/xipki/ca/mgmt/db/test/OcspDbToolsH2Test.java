// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.ca.mgmt.db.test;

import org.junit.Assert;
import org.junit.Assume;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.junit.runners.Parameterized;
import org.xipki.ca.api.mgmt.entry.PublisherEntry;
import org.xipki.ca.mgmt.db.DbWorker;
import org.xipki.ca.mgmt.db.diffdb.DigestDiffWorker;
import org.xipki.ca.mgmt.db.port.DbPortWorker;
import org.xipki.ca.server.mgmt.CaManagerImpl;
import org.xipki.ca.server.test.CaH2TestEnv;
import org.xipki.codec.util.IoUtil;
import org.xipki.crypto.core.CertFormat;
import org.xipki.datasource.DataSourceFactory;
import org.xipki.datasource.DataSourceWrapper;
import org.xipki.pkix.cert.CrlReason;
import org.xipki.pkix.util.CertUtil;
import org.xipki.util.conf.ConfigurableProperties;
import org.xipki.util.misc.NameId;

import java.io.IOException;
import java.io.InputStream;
import java.math.BigInteger;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.sql.Connection;
import java.sql.ResultSet;
import java.sql.Statement;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.stream.Stream;

/**
 * The tools for the OCSP database: export and import ({@code ExportOcspDb},
 * {@code ImportOcspDb}), import from an export of the CA database ({@code ImportOcspFromCaDb}),
 * and the digest diff of the CA database against the OCSP database. The reference is the OCSP
 * database filled by the OCSP publisher of the CA.
 *
 * @author Lijun Liao (xipki)
 */
@RunWith(Parameterized.class)
public class OcspDbToolsH2Test {

  @Parameterized.Parameter
  public CertFormat format;

  private static final String CA = CaH2TestEnv.CA_NAME;

  private static final String PUBLISHER = "ocsp-publisher";

  private static final char[] PASSWORD = "CHANGEIT".toCharArray();

  private static final int NUM_CERTS = 5;

  private static CaH2TestEnv env;

  private static DataSourceFactory datasourceFactory;

  @Parameterized.Parameters(name = "{0}")
  public static CertFormat[] formats() {
    return CertFormat.values();
  }

  @Parameterized.BeforeParam
  public static void init(CertFormat certFormat) throws Exception {
    env = new CaH2TestEnv(certFormat, "ocsp");
    datasourceFactory = new DataSourceFactory();
    CaManagerImpl caManager = env.caManager();
    caManager.addPublisher(new PublisherEntry(new NameId(null, PUBLISHER), "ocsp",
        "datasource=ocsp,publish.goodcerts=true"));
    caManager.addPublisherToCa(PUBLISHER, CA);

    List<BigInteger> serials = new ArrayList<>();
    for (int i = 0; i < NUM_CERTS; i++) {
      serials.add(CertUtil.parseCert(caManager.generateKeyCert(CA, CaH2TestEnv.PROFILE_TLS,
          "CN=ocspdb" + i + ".example.org,O=myorg,C=DE", null, null).cert()).serialNumber());
    }
    caManager.revokeCertificate(CA, serials.get(0), CrlReason.KEY_COMPROMISE, null);
    caManager.revokeCertificate(CA, serials.get(1), CrlReason.CERTIFICATE_HOLD, null);

    // the publisher has filled the OCSP database
    try (DataSourceWrapper ocsp = datasource(env.ocspDbConf())) {
      Assert.assertEquals(NUM_CERTS, ocsp.getCount(null, "CERT"));
    }
  }

  @Parameterized.AfterParam
  public static void shutdown() {
    if (env != null) {
      env.close();
    }
  }

  @Test
  public void exportAndImportOcspDatabase() throws Exception {
    Path exportDir = env.workDir().resolve("ocsp-export");
    // 2 certificates per bundle, 1 per SELECT: several bundles and batches
    run(new DbPortWorker.ExportOcspDb(datasourceFactory, env.ocspDbConf().toString(),
        exportDir.toString(), false, 2, 1, PASSWORD));

    Path target = env.newDatabase("ocsp-import", "ocsp-init.h2.sql");
    run(new DbPortWorker.ImportOcspDb(datasourceFactory, target.toString(), false,
        exportDir.toString(), 2, PASSWORD));

    assertSameOcspContent(env.ocspDbConf(), target);
  }

  @Test
  public void importOcspDatabaseFromCaExport() throws Exception {
    Path exportDir = env.workDir().resolve("ca-export-for-ocsp");
    run(new DbPortWorker.ExportCaDb(datasourceFactory, env.caconfDbConf().toString(),
        env.caDbConf().toString(), exportDir.toString(), false, 2, 1, PASSWORD));

    Path target = env.newDatabase("ocsp-from-ca", "ocsp-init.h2.sql");
    run(new DbPortWorker.ImportOcspFromCaDb(datasourceFactory, target.toString(), PUBLISHER,
        false, exportDir.toString(), 2, PASSWORD));

    // the same content as published by the CA
    assertSameOcspContent(env.ocspDbConf(), target);
  }

  @Test
  public void digestDiffOfCaAgainstOcspDatabase() throws Exception {
    assertNoDiff(env.caDbConf(), env.ocspDbConf(), "diff-ca-ocsp");
  }

  @Test
  public void digestDiffOfOcspAgainstCaDatabase() throws Exception {
    assertNoDiff(env.ocspDbConf(), env.caDbConf(), "diff-ocsp-ca");
  }

  @Test
  public void digestDiffReportsDifferences() throws Exception {
    Path exportDir = env.workDir().resolve("ocsp-export-diff");
    run(new DbPortWorker.ExportOcspDb(datasourceFactory, env.ocspDbConf().toString(),
        exportDir.toString(), false, 2, 1, PASSWORD));
    Path target = env.newDatabase("ocsp-import-diff", "ocsp-init.h2.sql");
    run(new DbPortWorker.ImportOcspDb(datasourceFactory, target.toString(), false,
        exportDir.toString(), 2, PASSWORD));

    // one good certificate is revoked in the target only
    try (DataSourceWrapper datasource = datasource(target);
         Connection conn = datasource.getConnection();
         Statement stmt = conn.createStatement()) {
      Assert.assertEquals(1, stmt.executeUpdate("UPDATE CERT SET REV=1, RR=1, RT=1 "
          + "WHERE ID=(SELECT MIN(ID) FROM CERT WHERE REV=0)"));
    }

    Path reportDir = env.workDir().resolve("diff-ocsp-changed");
    run(new DigestDiffWorker(datasourceFactory, false, env.ocspDbConf().toString(),
        target.toString(), reportDir.toString(), 2, 1, null));
    Assert.assertEquals("lines in diff", 1, lines(reportDir, "diff"));
    Assert.assertEquals("lines in error", 0, lines(reportDir, "error"));
  }

  /** The target contains only the revoked certificates: the good ones are not missing. */
  @Test
  public void digestDiffRevokedOnly() throws Exception {
    Path target = copyOfOcspDatabase("revoked-only");
    DbTestUtil.execute(target, "DELETE FROM CERT WHERE REV=0");

    Path reportDir = env.workDir().resolve("diff-revoked-only");
    run(new DigestDiffWorker(datasourceFactory, true, env.caDbConf().toString(),
        target.toString(), reportDir.toString(), 2, 1, null));
    Assert.assertEquals("lines in good", 2, lines(reportDir, "good"));
    for (String file : List.of("diff", "missing", "unexpected", "error")) {
      Assert.assertEquals("lines in " + file, 0, lines(reportDir, file));
    }

    // a missing revoked certificate and unexpected good certificates are reported
    target = copyOfOcspDatabase("revoked-only-2");
    DbTestUtil.execute(target, "DELETE FROM CERT WHERE ID=(SELECT MIN(ID) FROM CERT WHERE REV=1)");
    reportDir = env.workDir().resolve("diff-revoked-only-2");
    run(new DigestDiffWorker(datasourceFactory, true, env.caDbConf().toString(),
        target.toString(), reportDir.toString(), 2, 1, null));
    Assert.assertEquals("lines in good", 1, lines(reportDir, "good"));
    Assert.assertEquals("lines in missing", 1, lines(reportDir, "missing"));
    Assert.assertEquals("lines in unexpected", NUM_CERTS - 2, lines(reportDir, "unexpected"));
  }

  /** An error before the first row of a block is read must be reported, and end all threads. */
  @Test(timeout = 60000)
  public void digestDiffReportsErrorOfReference() throws Exception {
    Path reference = copyOfOcspDatabase("broken-reference");
    DbTestUtil.execute(reference,
        "UPDATE CERT SET SN='no-hex' WHERE ID=(SELECT MIN(ID) FROM CERT)");

    Path reportDir = env.workDir().resolve("diff-broken-reference");
    run(new DigestDiffWorker(datasourceFactory, false, reference.toString(),
        env.ocspDbConf().toString(), reportDir.toString(), 2, 3, null));
    Assert.assertEquals("lines in error", 1, lines(reportDir, "error"));
  }

  /** The comparison fails while the reader waits for a free place in its queue. */
  @Test(timeout = 60000)
  public void failedDigestDiffStopsReader() throws Exception {
    Path target = copyOfOcspDatabase("broken-target");
    DbTestUtil.execute(target, "ALTER TABLE CERT DROP COLUMN HASH");

    Path reportDir = env.workDir().resolve("diff-broken-target");
    run(new DigestDiffWorker(datasourceFactory, false, env.caDbConf().toString(),
        target.toString(), reportDir.toString(), 1, 1, null));
    // the message contains the SQL statement in several lines
    Assert.assertTrue("error is reported", lines(reportDir, "error") > 0);

    boolean running = Thread.getAllStackTraces().values().stream().flatMap(Stream::of)
        .anyMatch(e -> e.getClassName().contains("RefDigestReader"));
    Assert.assertFalse("the reader is still running", running);
  }

  /** The folder in the home directory: the encrypted export must contain the database. */
  @Test
  public void exportToFolderInHomeDirectory() throws Exception {
    Path exportDir = env.workDir().toRealPath().resolve("ocsp-export-home");
    // "~/../..", such that nothing is written to the home directory
    String folder = "~/" + Paths.get(IoUtil.USER_HOME).toRealPath().relativize(exportDir);
    run(new DbPortWorker.ExportOcspDb(datasourceFactory, env.ocspDbConf().toString(),
        folder, false, 2, 1, PASSWORD));
    Assert.assertFalse("decrypted export", Files.exists(exportDir));
    Assert.assertTrue("encrypted export",
        Files.exists(exportDir.resolveSibling("ocsp-export-home.zip.enc")));

    Path target = env.newDatabase("ocsp-import-home", "ocsp-init.h2.sql");
    run(new DbPortWorker.ImportOcspDb(datasourceFactory, target.toString(), false,
        exportDir.toString(), 2, PASSWORD));
    assertSameOcspContent(env.ocspDbConf(), target);
  }

  /** The path of the folder contains "..", as e.g. ../export. */
  @Test
  public void importFromFolderWithDots() throws Exception {
    Files.createDirectories(env.workDir().resolve("sub"));
    Path exportDir = env.workDir().resolve("sub").resolve("..").resolve("ocsp-export-dots");
    run(new DbPortWorker.ExportOcspDb(datasourceFactory, env.ocspDbConf().toString(),
        exportDir.toString(), false, 2, 1, PASSWORD));

    Path target = env.newDatabase("ocsp-import-dots", "ocsp-init.h2.sql");
    run(new DbPortWorker.ImportOcspDb(datasourceFactory, target.toString(), false,
        exportDir.toString(), 2, PASSWORD));
    assertSameOcspContent(env.ocspDbConf(), target);
  }

  /** The decrypted ZIP file must not remain if it cannot be unpacked. */
  @Test
  public void failedImportDeletesDecryptedZipFile() throws Exception {
    Path exportDir = env.workDir().resolve("ocsp-export-readonly");
    run(new DbPortWorker.ExportOcspDb(datasourceFactory, env.ocspDbConf().toString(),
        exportDir.toString(), false, 2, 1, PASSWORD));

    Files.createDirectories(exportDir);
    Assume.assumeTrue("read-only folder",
        exportDir.toFile().setWritable(false) && !Files.isWritable(exportDir));
    try {
      Path target = env.newDatabase("ocsp-import-readonly", "ocsp-init.h2.sql");
      DbWorker worker = new DbPortWorker.ImportOcspDb(datasourceFactory, target.toString(), false,
          exportDir.toString(), 2, PASSWORD);
      worker.run();
      Assert.assertNotNull("import from a read-only folder", worker.exception());
      Assert.assertFalse("decrypted ZIP file",
          Files.exists(env.workDir().resolve("ocsp-export-readonly.zip")));
    } finally {
      exportDir.toFile().setWritable(true);
    }
  }

  /** Only the specified CAs are compared. */
  @Test
  public void digestDiffOfSpecifiedCas() throws Exception {
    byte[] caCert = env.caCertVariant().getEncoded();
    byte[] otherCaCert = caCert.clone();
    otherCaCert[otherCaCert.length - 1] ^= 1;

    Path reportDir = env.workDir().resolve("diff-other-ca");
    run(new DigestDiffWorker(datasourceFactory, false, env.caDbConf().toString(),
        env.ocspDbConf().toString(), reportDir.toString(), 2, 1, Set.of(otherCaCert)));
    Assert.assertEquals("lines in good", 0, lines(reportDir, "good"));

    reportDir = env.workDir().resolve("diff-specified-ca");
    run(new DigestDiffWorker(datasourceFactory, false, env.caDbConf().toString(),
        env.ocspDbConf().toString(), reportDir.toString(), 2, 1, Set.of(otherCaCert, caCert)));
    Assert.assertEquals("lines in good", NUM_CERTS, lines(reportDir, "good"));
  }

  // ---------------------------------------------------------------- helpers

  /** Exports the OCSP database and imports it into a new database. */
  private static Path copyOfOcspDatabase(String name) throws Exception {
    Path exportDir = env.workDir().resolve("ocsp-export-" + name);
    run(new DbPortWorker.ExportOcspDb(datasourceFactory, env.ocspDbConf().toString(),
        exportDir.toString(), false, 2, 1, PASSWORD));
    Path copy = env.newDatabase("ocsp-copy-" + name, "ocsp-init.h2.sql");
    run(new DbPortWorker.ImportOcspDb(datasourceFactory, copy.toString(), false,
        exportDir.toString(), 2, PASSWORD));
    return copy;
  }

  private static void assertNoDiff(Path ref, Path target, String reportName) throws Exception {
    Path reportDir = env.workDir().resolve(reportName);
    run(new DigestDiffWorker(datasourceFactory, false, ref.toString(), target.toString(),
        reportDir.toString(), 2, 1, null));
    Assert.assertEquals("certificates compared", NUM_CERTS, sum(reportDir));
    for (String file : List.of("diff", "missing", "unexpected", "error")) {
      Assert.assertEquals("lines in " + file, 0, lines(reportDir, file));
    }
  }

  /** The number of compared certificates ("sum" in overview.txt). */
  private static int sum(Path reportDir) throws IOException {
    try (Stream<Path> files = Files.walk(reportDir)) {
      int sum = 0;
      for (Path f : (Iterable<Path>) files.filter(
          p -> p.getFileName().toString().equals("overview.txt"))::iterator) {
        for (String line : Files.readAllLines(f)) {
          if (line.trim().startsWith("sum")) {
            sum += Integer.parseInt(line.substring(line.indexOf(':') + 1).trim());
          }
        }
      }
      return sum;
    }
  }

  private static void assertSameOcspContent(Path expected, Path actual) throws Exception {
    try (DataSourceWrapper source = datasource(expected);
         DataSourceWrapper target = datasource(actual)) {
      Assert.assertEquals("issuers", rows(source,
              "SELECT SUBJECT, S1C, REV_INFO, CERT FROM ISSUER ORDER BY SUBJECT"),
          rows(target, "SELECT SUBJECT, S1C, REV_INFO, CERT FROM ISSUER ORDER BY SUBJECT"));
      String certs = "SELECT SN, NBEFORE, NAFTER, REV, RR, RT, RIT, HASH FROM CERT ORDER BY SN";
      List<String> expectedCerts = rows(source, certs);
      Assert.assertEquals(NUM_CERTS, expectedCerts.size());
      Assert.assertEquals("certificates", expectedCerts, rows(target, certs));
    }
  }

  /** All rows of the query, each as its columns joined with |. */
  private static List<String> rows(DataSourceWrapper datasource, String sql) throws Exception {
    List<String> rows = new ArrayList<>();
    try (Connection conn = datasource.getConnection();
         Statement stmt = conn.createStatement();
         ResultSet rs = stmt.executeQuery(sql)) {
      int n = rs.getMetaData().getColumnCount();
      while (rs.next()) {
        StringBuilder sb = new StringBuilder();
        for (int i = 1; i <= n; i++) {
          sb.append(i == 1 ? "" : "|").append(rs.getString(i));
        }
        rows.add(sb.toString());
      }
    }
    return rows;
  }

  private static void run(DbWorker worker) throws Exception {
    worker.run();
    if (worker.exception() != null) {
      throw worker.exception();
    }
  }

  private static DataSourceWrapper datasource(Path conf) throws Exception {
    ConfigurableProperties props = new ConfigurableProperties();
    try (InputStream in = Files.newInputStream(conf)) {
      props.load(in);
    }
    return datasourceFactory.createDataSource("test", props);
  }

  /** Number of non-blank lines in the report files with the given name. */
  private static int lines(Path reportDir, String fileName) throws IOException {
    if (!Files.exists(reportDir)) {
      return 0;
    }
    try (Stream<Path> files = Files.walk(reportDir)) {
      int sum = 0;
      for (Path f : (Iterable<Path>) files.filter(
          p -> p.getFileName().toString().equals(fileName))::iterator) {
        try (Stream<String> lines = Files.lines(f)) {
          sum += (int) lines.filter(l -> !l.isBlank()).count();
        }
      }
      return sum;
    }
  }

}
