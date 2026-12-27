// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.ca.mgmt.db.port;

import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.BasicConstraints;
import org.bouncycastle.asn1.x509.CRLNumber;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.cert.X509v2CRLBuilder;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.operator.ContentSigner;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.junit.AfterClass;
import org.junit.Assert;
import org.junit.BeforeClass;
import org.junit.Test;
import org.xipki.ca.api.mgmt.PermissionConstants;
import org.xipki.ca.api.mgmt.Permissions;
import org.xipki.ca.api.mgmt.entry.CaConfColumn;
import org.xipki.ca.api.profile.ctrl.ValidityMode;
import org.xipki.ca.mgmt.db.DbWorker;
import org.xipki.security.HashAlgo;
import org.xipki.util.codec.Base64;
import org.xipki.util.conf.ConfigurableProperties;
import org.xipki.util.datasource.DataSourceFactory;
import org.xipki.util.datasource.DataSourceWrapper;
import org.xipki.util.datasource.ScriptRunner;
import org.xipki.util.extra.type.Validity;
import org.xipki.util.io.IoUtil;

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
import java.util.UUID;

/**
 * Option --resume of the imports of the CA and OCSP databases, on in-memory H2 databases.
 *
 * @author Lijun Liao (xipki)
 */
public class ResumeImportH2Test {

  /** Creates the import worker. */
  private interface Importer {

    DbPortWorker create(boolean resume) throws Exception;

  }

  private static final String SQL_DIR = "../assemblies/xipki-setup/src/assembly/unfiltered/"
      + "xipki-mgmt-cli/xipki/sql/h2/";

  /** The columns which are in the CA database and in the OCSP database. */
  private static final String CERTS =
      "SELECT ID,SN,REV,RR,RT,NBEFORE,NAFTER,SUBJECT FROM CERT ORDER BY ID";

  private static final char[] PASSWORD = "CHANGEIT".toCharArray();

  private static final int NUM_CERTS = 7;

  private static final DataSourceFactory FACTORY = new DataSourceFactory();

  private static Path workDir;

  private static Path caconfDb;

  private static Path caDb;

  @BeforeClass
  public static void init() throws Exception {
    if (Security.getProvider("BC") == null) {
      Security.addProvider(new BouncyCastleProvider());
    }

    // the path contains '-', as the names of the exported files
    workDir = Files.createTempDirectory("xipki-resume-test").toRealPath();
    caconfDb = newDatabase("caconf");
    caDb = newDatabase("ca");

    KeyPairGenerator kpGen = KeyPairGenerator.getInstance("EC");
    kpGen.initialize(new ECGenParameterSpec("secp256r1"));
    KeyPair keyPair = kpGen.generateKeyPair();
    ContentSigner signer =
        new JcaContentSignerBuilder("SHA256withECDSA").build(keyPair.getPrivate());
    Instant notBefore = Instant.now().truncatedTo(ChronoUnit.SECONDS);
    Instant notAfter = notBefore.plus(1, ChronoUnit.DAYS);

    byte[] caCert = newCert(keyPair, signer, 0, "CN=myca", notBefore, notAfter);
    fillCaconf(caCert);

    X500Name issuer = new X500Name("CN=myca");
    byte[] crl = new X509v2CRLBuilder(issuer, Date.from(notBefore))
        .addExtension(Extension.cRLNumber, false, new CRLNumber(BigInteger.ONE))
        .build(signer).getEncoded();

    try (DataSourceWrapper datasource = datasource(caDb);
        Connection conn = datasource.getConnection();
        Statement stmt = conn.createStatement();
        PreparedStatement psCa = conn.prepareStatement(
            "INSERT INTO CA (ID,NAME,SUBJECT,CERT) VALUES (1,'myca','CN=myca',?)");
        PreparedStatement psCrl = conn.prepareStatement("INSERT INTO CRL "
            + "(ID,CA_ID,CRL_SCOPE,CRL_NO,THISUPDATE,DELTACRL,SHA1,CRL) "
            + "VALUES (1,1,0,1,?,0,?,?)");
        PreparedStatement psCert = conn.prepareStatement("INSERT INTO CERT "
            + "(ID,CA_ID,SN,PID,RID,FP_S,LUPDATE,NBEFORE,NAFTER,REV,RR,RT,EE,SUBJECT,CRL_SCOPE,"
            + "SHA1,CERT) VALUES (?,1,?,1,1,1,1,?,?,?,?,?,1,?,0,?,?)")) {
      stmt.executeUpdate("INSERT INTO PROFILE (ID,NAME) VALUES (1,'p1')");
      stmt.executeUpdate("INSERT INTO REQUESTOR (ID,NAME) VALUES (1,'r1')");
      psCa.setString(1, Base64.encodeToString(caCert));
      psCa.executeUpdate();

      psCrl.setLong(1, notBefore.getEpochSecond());
      psCrl.setString(2, HashAlgo.SHA1.base64Hash(crl));
      psCrl.setString(3, Base64.encodeToString(crl));
      psCrl.executeUpdate();

      for (int i = 1; i <= NUM_CERTS; i++) {
        boolean revoked = i <= 2;
        String subject = "CN=cert" + i;
        byte[] cert = newCert(keyPair, signer, 0x1000 + i, subject, notBefore, notAfter);
        psCert.setLong(1, i);
        psCert.setString(2, Integer.toHexString(0x1000 + i));
        psCert.setLong(3, notBefore.getEpochSecond());
        psCert.setLong(4, notAfter.getEpochSecond());
        psCert.setInt(5, revoked ? 1 : 0);
        psCert.setObject(6, revoked ? 1 : null);
        psCert.setObject(7, revoked ? 1000L : null);
        psCert.setString(8, subject);
        psCert.setString(9, HashAlgo.SHA1.base64Hash(cert));
        psCert.setString(10, Base64.encodeToString(cert));
        psCert.executeUpdate();
      }
    }
  }

  private static void fillCaconf(byte[] caCert) throws Exception {
    CaConfColumn conf = new CaConfColumn();
    conf.setMaxValidity(Validity.getInstance("10y"));
    conf.setSnSize(20);
    conf.setNumCrls(30);
    conf.setExpirationPeriod(365);
    conf.setPermissions(new Permissions(PermissionConstants.ALL));
    conf.setKeypairGenNames(List.of("software"));
    conf.setValidityMode(ValidityMode.CUTOFF);

    try (DataSourceWrapper datasource = datasource(caconfDb);
        Connection conn = datasource.getConnection();
        PreparedStatement ps = conn.prepareStatement("INSERT INTO CA (ID,NAME,STATUS,NEXT_CRLNO,"
            + "SUBJECT,SIGNER_TYPE,CERT,SIGNER_CONF,CONF) "
            + "VALUES (1,'myca','active',2,'CN=myca','pkcs12',?,'dummy=1',?)");
        Statement stmt = conn.createStatement()) {
      ps.setString(1, Base64.encodeToString(caCert));
      ps.setString(2, conf.encode());
      ps.executeUpdate();
      stmt.executeUpdate("INSERT INTO PUBLISHER (ID,NAME,TYPE,CONF) "
          + "VALUES (1,'ocsp-publisher','ocsp','publish.goodcerts=true')");
      stmt.executeUpdate("INSERT INTO CA_HAS_PUBLISHER (CA_ID,PUBLISHER_ID) VALUES (1,1)");
    }
  }

  @AfterClass
  public static void cleanup() {
    IoUtil.deleteDir(workDir.toFile());
  }

  @Test
  public void importCa() throws Exception {
    Path dir = exportCa("ca");
    Path caconf = newDatabase("caconf");
    Path ca = newDatabase("ca");
    interruptAndResume(dir, ca, 5, resume -> new DbPortWorker.ImportCaDb(FACTORY,
        caconf.toString(), ca.toString(), resume, dir.toString(), 1, PASSWORD));
    assertCaDb(ca);
    Assert.assertEquals(List.of("1,myca"), query(caconf, "SELECT ID,NAME FROM CA"));
  }

  @Test
  public void importCaCertStore() throws Exception {
    Path dir = workDir.resolve("export-certstore");
    run(new DbPortWorker.ExportCaCertStoreDb(FACTORY, caDb.toString(), dir.toString(), false,
        2, 1, PASSWORD));
    Path ca = newDatabase("ca");
    interruptAndResume(dir, ca, 5, resume -> new DbPortWorker.ImportCaCertStoreDb(FACTORY,
        ca.toString(), resume, dir.toString(), 1, PASSWORD));
    assertCaDb(ca);
  }

  /**
   * The certificates of the bundles before are also kept if the first certificate of a bundle
   * fails.
   */
  @Test
  public void importOcsp() throws Exception {
    // the OCSP database with the certificates of the CA
    Path caExport = exportCa("for-ocsp");
    Path source = newDatabase("ocsp");
    run(new DbPortWorker.ImportOcspFromCaDb(FACTORY, source.toString(), "ocsp-publisher", false,
        caExport.toString(), 1, PASSWORD));

    for (int numAccepted : new int[] {5, 4}) {
      Path dir = workDir.resolve("export-ocsp-" + numAccepted);
      run(new DbPortWorker.ExportOcspDb(FACTORY, source.toString(), dir.toString(), false, 2, 1,
          PASSWORD));
      Path ocsp = newDatabase("ocsp");
      interruptAndResume(dir, ocsp, numAccepted, resume -> new DbPortWorker.ImportOcspDb(FACTORY,
          ocsp.toString(), resume, dir.toString(), 1, PASSWORD));
    }
  }

  @Test
  public void importOcspFromCa() throws Exception {
    Path dir = exportCa("ocspfromca");
    Path ocsp = newDatabase("ocsp");
    interruptAndResume(dir, ocsp, 5, resume -> new DbPortWorker.ImportOcspFromCaDb(FACTORY,
        ocsp.toString(), "ocsp-publisher", resume, dir.toString(), 1, PASSWORD));
  }

  @Test
  public void resumeOfExportNeedsProcessFile() {
    Path dir = workDir.resolve("export-nothing-to-resume");
    Assert.assertThrows(Exception.class, () -> new DbPortWorker.ExportOcspDb(FACTORY,
        caDb.toString(), dir.toString(), true, 2, 1, PASSWORD));
  }

  // ---------------------------------------------------------------- helpers

  private static void assertCaDb(Path ca) throws Exception {
    for (String sql : new String[] {"SELECT ID,NAME FROM PROFILE",
        "SELECT ID,NAME FROM REQUESTOR", "SELECT ID,NAME FROM CA", "SELECT ID,SHA1 FROM CRL",
        "SELECT ID,SHA1 FROM CERT ORDER BY ID"}) {
      Assert.assertEquals(query(caDb, sql), query(ca, sql));
    }
  }

  private static Path exportCa(String name) throws Exception {
    Path dir = workDir.resolve("export-" + name);
    run(new DbPortWorker.ExportCaDb(FACTORY, caconfDb.toString(), caDb.toString(),
        dir.toString(), false, 2, 1, PASSWORD));
    return dir;
  }

  /** The certificate after numAccepted certificates is not accepted by the target. */
  private static void interruptAndResume(Path dir, Path target, int numAccepted,
                                         Importer importer) throws Exception {
    execute(target, "ALTER TABLE CERT ADD CONSTRAINT STOP CHECK (ID<=" + numAccepted + ")");

    DbPortWorker worker = importer.create(false);
    worker.run();
    Assert.assertNotNull("import is interrupted", worker.exception());
    Assert.assertEquals(numAccepted, query(target, CERTS).size());
    Assert.assertTrue("the folder is kept", Files.exists(dir));

    execute(target, "ALTER TABLE CERT DROP CONSTRAINT STOP");
    run(importer.create(true));
    Assert.assertFalse("the folder is deleted", Files.exists(dir));
    Assert.assertEquals(NUM_CERTS, query(target, CERTS).size());
    Assert.assertEquals(query(caDb, CERTS), query(target, CERTS));

    // nothing to resume any more
    worker = importer.create(true);
    worker.run();
    Assert.assertNotNull(worker.exception());
  }

  private static void run(DbWorker worker) throws Exception {
    worker.run();
    if (worker.exception() != null) {
      throw worker.exception();
    }
  }

  private static byte[] newCert(KeyPair keyPair, ContentSigner signer, int serial, String subject,
                                Instant notBefore, Instant notAfter) throws Exception {
    JcaX509v3CertificateBuilder builder = new JcaX509v3CertificateBuilder(
        new X500Name("CN=myca"), BigInteger.valueOf(serial),
        Date.from(notBefore), Date.from(notAfter), new X500Name(subject), keyPair.getPublic());
    // one certificate without extensions
    if (serial != 0x1003) {
      builder.addExtension(Extension.basicConstraints, true, new BasicConstraints(serial == 0));
    }
    return builder.build(signer).getEncoded();
  }

  private static void execute(Path db, String sql) throws Exception {
    try (DataSourceWrapper datasource = datasource(db);
        Connection conn = datasource.getConnection();
        Statement stmt = conn.createStatement()) {
      stmt.execute(sql);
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
    return rows;
  }

  private static DataSourceWrapper datasource(Path conf) throws Exception {
    ConfigurableProperties props = new ConfigurableProperties();
    props.load(new StringReader(Files.readString(conf)));
    return FACTORY.createDataSource("test", props);
  }

  /**
   * Creates an empty database and returns its configuration file.
   *
   * @param type caconf, ca or ocsp.
   */
  private static Path newDatabase(String type) throws Exception {
    String id = type + "_" + UUID.randomUUID().toString().replace("-", "");
    Path conf = workDir.resolve(id + ".properties");
    Files.writeString(conf, "dataSourceClassName = org.h2.jdbcx.JdbcDataSource\n"
        + "dataSource.url = jdbc:h2:mem:" + id + ";DB_CLOSE_DELAY=-1\n"
        + "dataSource.user = sa\n"
        + "dataSource.password = \n"
        + "autoCommit = true\n"
        + "maximumPoolSize = 5\n"
        + "minimumIdle = 1\n");
    try (DataSourceWrapper datasource = datasource(conf)) {
      ScriptRunner.runScript(datasource,
          Paths.get(SQL_DIR + type + "-init.h2.sql").toAbsolutePath().toString(),
          workDir.resolve(id + ".log"), workDir.resolve(id + ".error.log"));
    }
    return conf;
  }

}
