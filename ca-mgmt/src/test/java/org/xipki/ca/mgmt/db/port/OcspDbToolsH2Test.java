// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.ca.mgmt.db.port;

import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.junit.AfterClass;
import org.junit.Assert;
import org.junit.Assume;
import org.junit.BeforeClass;
import org.junit.Test;
import org.xipki.ca.mgmt.db.DbWorker;
import org.xipki.ca.mgmt.db.diffdb.DigestDiffWorker;
import org.xipki.security.HashAlgo;
import org.xipki.util.codec.Base64;
import org.xipki.util.conf.ConfigurableProperties;
import org.xipki.util.datasource.DataSourceFactory;
import org.xipki.util.datasource.DataSourceWrapper;
import org.xipki.util.datasource.ScriptRunner;
import org.xipki.util.io.IoUtil;

import java.io.IOException;
import java.io.StringReader;
import java.math.BigInteger;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Security;
import java.security.spec.ECGenParameterSpec;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.Statement;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.Date;
import java.util.List;
import java.util.Set;
import java.util.UUID;
import java.util.stream.Stream;

/**
 * The folders of the export and import of the databases, and the digest diff of two OCSP
 * databases, on in-memory H2 databases.
 *
 * @author Lijun Liao (xipki)
 */
public class OcspDbToolsH2Test {

  private static final String SQL_SCRIPT = "../assemblies/xipki-setup/src/assembly/unfiltered/"
      + "xipki-mgmt-cli/xipki/sql/h2/ocsp-init.h2.sql";

  private static final String CERTS =
      "SELECT ID,IID,SN,NBEFORE,NAFTER,REV,RR,RT,RIT,HASH,SUBJECT FROM CERT ORDER BY ID";

  private static final char[] PASSWORD = "CHANGEIT".toCharArray();

  private static final int NUM_CERTS = 5;

  private static final DataSourceFactory FACTORY = new DataSourceFactory();

  private static Path workDir;

  /** The OCSP database with one issuer and 5 certificates, the first two are revoked. */
  private static Path source;

  @BeforeClass
  public static void init() throws Exception {
    if (Security.getProvider("BC") == null) {
      Security.addProvider(new BouncyCastleProvider());
    }

    workDir = Files.createTempDirectory("xipki-ocsp-dbtools-test").toRealPath();
    source = newDatabase("source");

    byte[] cert = newCert();
    try (DataSourceWrapper datasource = datasource(source);
        Connection conn = datasource.getConnection();
        PreparedStatement psIssuer = conn.prepareStatement("INSERT INTO ISSUER "
            + "(ID,SUBJECT,NBEFORE,NAFTER,S1C,CERT) VALUES (1,'CN=myca',1,2000000000,?,?)");
        PreparedStatement psCert = conn.prepareStatement("INSERT INTO CERT "
            + "(ID,IID,SN,LUPDATE,NBEFORE,NAFTER,REV,RR,RT,HASH,SUBJECT) "
            + "VALUES (?,1,?,1,1,2000000000,?,?,?,?,?)")) {
      psIssuer.setString(1, HashAlgo.SHA1.base64Hash(cert));
      psIssuer.setString(2, Base64.encodeToString(cert));
      psIssuer.executeUpdate();

      for (int i = 1; i <= NUM_CERTS; i++) {
        boolean revoked = i <= 2;
        psCert.setLong(1, i);
        psCert.setString(2, Integer.toHexString(0x1000 + i));
        psCert.setInt(3, revoked ? 1 : 0);
        psCert.setObject(4, revoked ? 1 : null);
        psCert.setObject(5, revoked ? 1000L : null);
        psCert.setString(6, HashAlgo.SHA256.base64Hash(new byte[] {(byte) i}));
        psCert.setString(7, "CN=cert" + i);
        psCert.executeUpdate();
      }
    }
  }

  @AfterClass
  public static void cleanup() {
    IoUtil.deleteDir(workDir.toFile());
  }

  @Test
  public void exportAndImport() throws Exception {
    Assert.assertEquals(query(source, CERTS), query(copyOfSource("copy"), CERTS));
  }

  /** The folder in the home directory: the encrypted export must contain the database. */
  @Test
  public void exportToFolderInHomeDirectory() throws Exception {
    Path exportDir = workDir.resolve("export-home");
    // "~/../..", such that nothing is written to the home directory
    String folder = "~/" + Paths.get(System.getProperty("user.home")).toRealPath()
        .relativize(exportDir);
    run(new DbPortWorker.ExportOcspDb(FACTORY, source.toString(), folder, false, 2, 1, PASSWORD));
    Assert.assertFalse("decrypted export", Files.exists(exportDir));
    Assert.assertTrue("encrypted export", Files.exists(workDir.resolve("export-home.zip.enc")));

    Path target = newDatabase("home");
    run(new DbPortWorker.ImportOcspDb(FACTORY, target.toString(), false, exportDir.toString(), 2,
        PASSWORD));
    Assert.assertEquals(query(source, CERTS), query(target, CERTS));
  }

  /** The import must not delete a folder which it has not created. */
  @Test
  public void folderWithOtherContentIsKept() throws Exception {
    // with an encrypted export for this folder
    Path dir = workDir.resolve("export-foreign");
    run(new DbPortWorker.ExportOcspDb(FACTORY, source.toString(), dir.toString(), false, 2, 1,
        PASSWORD));
    assertFolderIsKept(dir);

    // without
    assertFolderIsKept(workDir.resolve("foreign"));

    // an empty folder may be used
    Files.delete(dir.resolve("important.txt"));
    Path target = newDatabase("after-foreign");
    run(new DbPortWorker.ImportOcspDb(FACTORY, target.toString(), false, dir.toString(), 2,
        PASSWORD));
    Assert.assertEquals(query(source, CERTS), query(target, CERTS));
  }

  private static void assertFolderIsKept(Path dir) throws Exception {
    Files.createDirectories(dir);
    Path file = dir.resolve("important.txt");
    Files.writeString(file, "important");
    String folder = dir.toString();
    String db = newDatabase("foreign").toString();

    for (boolean resume : new boolean[] {false, true}) {
      List<DbPortWorker> workers = List.of(
          new DbPortWorker.ImportCaDb(FACTORY, db, db, resume, folder, 10, PASSWORD),
          new DbPortWorker.ImportCaCertStoreDb(FACTORY, db, resume, folder, 10, PASSWORD),
          new DbPortWorker.ImportOcspDb(FACTORY, db, resume, folder, 10, PASSWORD),
          new DbPortWorker.ImportOcspFromCaDb(FACTORY, db, "ocsp", resume, folder, 10,
              PASSWORD));
      for (DbPortWorker worker : workers) {
        String name = worker.getClass().getSimpleName() + ", resume=" + resume;
        worker.run();
        Assert.assertNotNull(name, worker.exception());
        Assert.assertTrue(name + ": " + worker.exception().getMessage(),
            worker.exception().getMessage().contains(resume ? "--resume" : "not an empty folder"));
        Assert.assertEquals(name, "important", Files.readString(file));
        try (Stream<Path> files = Files.list(dir)) {
          Assert.assertEquals(name + ": number of files", 1, files.count());
        }
      }
    }
  }

  /** The target contains only the revoked certificates: the good ones are not missing. */
  @Test
  public void digestDiffRevokedOnly() throws Exception {
    Path target = copyOfSource("revoked-only");
    execute(target, "DELETE FROM CERT WHERE REV=0");
    Path reportDir = diff(true, source, target, 1);
    Assert.assertEquals("lines in good", 2, lines(reportDir, "good"));
    for (String file : List.of("diff", "missing", "unexpected", "error")) {
      Assert.assertEquals("lines in " + file, 0, lines(reportDir, file));
    }

    // a missing revoked certificate and unexpected good certificates are reported
    target = copyOfSource("revoked-only-2");
    execute(target, "DELETE FROM CERT WHERE ID=1");
    reportDir = diff(true, source, target, 1);
    Assert.assertEquals("lines in good", 1, lines(reportDir, "good"));
    Assert.assertEquals("lines in missing", 1, lines(reportDir, "missing"));
    Assert.assertEquals("lines in unexpected", NUM_CERTS - 2, lines(reportDir, "unexpected"));
  }

  /** An error before the first row of a block is read must be reported, and end all threads. */
  @Test(timeout = 60000)
  public void digestDiffReportsErrorOfReference() throws Exception {
    Path reference = copyOfSource("broken-reference");
    execute(reference, "UPDATE CERT SET SN='no-hex' WHERE ID=1");
    Path reportDir = diff(false, reference, source, 3);
    Assert.assertEquals("lines in error", 1, lines(reportDir, "error"));
  }

  /** The comparison fails while the reader waits for a free place in its queue. */
  @Test(timeout = 60000)
  public void failedDigestDiffStopsReader() throws Exception {
    Path target = copyOfSource("broken-target");
    try (DataSourceWrapper datasource = datasource(target);
        Connection conn = datasource.getConnection();
        Statement stmt = conn.createStatement()) {
      stmt.execute("ALTER TABLE CERT DROP COLUMN HASH");
    }

    Path reportDir = workDir.resolve("diff-broken-target");
    run(new DigestDiffWorker(FACTORY, false, source.toString(), target.toString(),
        reportDir.toString(), 1, 1, null));
    // the message contains the SQL statement in several lines
    Assert.assertTrue("error is reported", lines(reportDir, "error") > 0);

    boolean running = Thread.getAllStackTraces().values().stream().flatMap(Stream::of)
        .anyMatch(e -> e.getClassName().contains("RefDigestReader"));
    Assert.assertFalse("the reader is still running", running);
  }

  /** The path of the folder contains "..", as e.g. ../export. */
  @Test
  public void importFromFolderWithDots() throws Exception {
    Files.createDirectories(workDir.resolve("sub"));
    Path exportDir = workDir.resolve("sub").resolve("..").resolve("export-dots");
    run(new DbPortWorker.ExportOcspDb(FACTORY, source.toString(), exportDir.toString(), false,
        2, 1, PASSWORD));

    Path target = newDatabase("dots");
    run(new DbPortWorker.ImportOcspDb(FACTORY, target.toString(), false, exportDir.toString(), 2,
        PASSWORD));
    Assert.assertEquals(query(source, CERTS), query(target, CERTS));
  }

  /** The decrypted ZIP file must not remain if it cannot be unpacked. */
  @Test
  public void failedImportDeletesDecryptedZipFile() throws Exception {
    Path exportDir = workDir.resolve("export-readonly");
    run(new DbPortWorker.ExportOcspDb(FACTORY, source.toString(), exportDir.toString(), false,
        2, 1, PASSWORD));

    Files.createDirectories(exportDir);
    Assume.assumeTrue("read-only folder",
        exportDir.toFile().setWritable(false) && !Files.isWritable(exportDir));
    try {
      DbWorker worker = new DbPortWorker.ImportOcspDb(FACTORY, newDatabase("readonly").toString(),
          false, exportDir.toString(), 2, PASSWORD);
      worker.run();
      Assert.assertNotNull("import from a read-only folder", worker.exception());
      Assert.assertFalse("decrypted ZIP file",
          Files.exists(workDir.resolve("export-readonly.zip")));
    } finally {
      exportDir.toFile().setWritable(true);
    }
  }

  /** Only the specified CAs are compared. */
  @Test
  public void digestDiffOfSpecifiedCas() throws Exception {
    byte[] caCert;
    try (DataSourceWrapper datasource = datasource(source);
        Connection conn = datasource.getConnection();
        Statement stmt = conn.createStatement();
        ResultSet rs = stmt.executeQuery("SELECT CERT FROM ISSUER")) {
      Assert.assertTrue(rs.next());
      caCert = Base64.decode(rs.getString(1));
    }
    byte[] otherCaCert = newCert();
    Path target = copyOfSource("specified-ca");

    Path reportDir = diff(false, source, target, 1, Set.of(otherCaCert));
    Assert.assertEquals("lines in good", 0, lines(reportDir, "good"));

    reportDir = diff(false, source, target, 1, Set.of(otherCaCert, caCert));
    Assert.assertEquals("lines in good", NUM_CERTS, lines(reportDir, "good"));
  }

  // ---------------------------------------------------------------- helpers

  private static Path diff(boolean revokedOnly, Path reference, Path target, int numThreads)
      throws Exception {
    return diff(revokedOnly, reference, target, numThreads, null);
  }

  private static Path diff(boolean revokedOnly, Path reference, Path target, int numThreads,
                           Set<byte[]> caCerts) throws Exception {
    Path reportDir = Files.createTempDirectory(workDir, "report");
    run(new DigestDiffWorker(FACTORY, revokedOnly, reference.toString(), target.toString(),
        reportDir.toString(), 2, numThreads, caCerts));
    return reportDir;
  }

  /** Exports the source database and imports it into a new database. */
  private static Path copyOfSource(String name) throws Exception {
    Path exportDir = workDir.resolve("export-" + name);
    run(new DbPortWorker.ExportOcspDb(FACTORY, source.toString(), exportDir.toString(), false,
        2, 1, PASSWORD));
    Path copy = newDatabase(name);
    run(new DbPortWorker.ImportOcspDb(FACTORY, copy.toString(), false, exportDir.toString(), 2,
        PASSWORD));
    return copy;
  }

  private static void run(DbWorker worker) throws Exception {
    worker.run();
    if (worker.exception() != null) {
      throw worker.exception();
    }
  }

  /** Number of non-blank lines in the report files with the given name. */
  private static int lines(Path reportDir, String fileName) throws IOException {
    int sum = 0;
    try (Stream<Path> files = Files.walk(reportDir)) {
      for (Path f : (Iterable<Path>) files.filter(
          p -> p.getFileName().toString().equals(fileName))::iterator) {
        for (String line : Files.readAllLines(f)) {
          sum += line.isBlank() ? 0 : 1;
        }
      }
    }
    return sum;
  }

  private static void execute(Path db, String sql) throws Exception {
    try (DataSourceWrapper datasource = datasource(db);
        Connection conn = datasource.getConnection();
        Statement stmt = conn.createStatement()) {
      Assert.assertTrue(sql, stmt.executeUpdate(sql) > 0);
    }
  }

  /** Returns the rows, the columns are separated by comma. */
  private static List<String> query(Path db, String sql) throws Exception {
    List<String> rows = new ArrayList<>();
    try (DataSourceWrapper datasource = datasource(db);
        Connection conn = datasource.getConnection();
        Statement stmt = conn.createStatement();
        ResultSet rs = stmt.executeQuery(sql)) {
      int num = rs.getMetaData().getColumnCount();
      while (rs.next()) {
        StringBuilder sb = new StringBuilder();
        for (int i = 1; i <= num; i++) {
          sb.append(i == 1 ? "" : ",").append(rs.getString(i));
        }
        rows.add(sb.toString());
      }
    }
    Assert.assertEquals(NUM_CERTS, rows.size());
    return rows;
  }

  private static byte[] newCert() throws Exception {
    KeyPairGenerator kpGen = KeyPairGenerator.getInstance("EC");
    kpGen.initialize(new ECGenParameterSpec("secp256r1"));
    KeyPair keyPair = kpGen.generateKeyPair();
    X500Name name = new X500Name("CN=myca");
    Instant now = Instant.now();
    return new JcaX509v3CertificateBuilder(name, BigInteger.ONE, Date.from(now),
        Date.from(now.plus(1, ChronoUnit.DAYS)), name, keyPair.getPublic())
        .build(new JcaContentSignerBuilder("SHA256withECDSA").build(keyPair.getPrivate()))
        .getEncoded();
  }

  private static DataSourceWrapper datasource(Path conf) throws Exception {
    ConfigurableProperties props = new ConfigurableProperties();
    props.load(new StringReader(Files.readString(conf)));
    return FACTORY.createDataSource("test", props);
  }

  /** Creates an empty OCSP database and returns its configuration file. */
  private static Path newDatabase(String name) throws Exception {
    String id = name + "_" + UUID.randomUUID().toString().replace("-", "");
    Path conf = workDir.resolve(id + ".properties");
    Files.writeString(conf, "dataSourceClassName = org.h2.jdbcx.JdbcDataSource\n"
        + "dataSource.url = jdbc:h2:mem:" + id + ";DB_CLOSE_DELAY=-1\n"
        + "dataSource.user = sa\n"
        + "dataSource.password = \n"
        + "autoCommit = true\n"
        + "maximumPoolSize = 5\n"
        + "minimumIdle = 1\n");
    try (DataSourceWrapper datasource = datasource(conf)) {
      ScriptRunner.runScript(datasource, Paths.get(SQL_SCRIPT).toAbsolutePath().toString(),
          workDir.resolve(id + ".log"), workDir.resolve(id + ".error.log"));
    }
    return conf;
  }

}
