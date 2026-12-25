// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.ca.mgmt.db.port;

import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.junit.Assert;
import org.junit.Test;
import org.xipki.ca.api.mgmt.PermissionConstants;
import org.xipki.ca.api.mgmt.Permissions;
import org.xipki.ca.api.mgmt.entry.CaConfColumn;
import org.xipki.ca.api.profile.ctrl.ValidityMode;
import org.xipki.util.codec.Base64;
import org.xipki.util.conf.ConfigurableProperties;
import org.xipki.util.datasource.DataSourceFactory;
import org.xipki.util.datasource.DataSourceWrapper;
import org.xipki.util.datasource.ScriptRunner;
import org.xipki.util.extra.type.Validity;

import java.io.StringReader;
import java.math.BigInteger;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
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
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * Export of the CA configuration and import into an empty database, on in-memory H2 databases.
 *
 * @author Lijun Liao (xipki)
 */
public class CaconfDbPortH2Test {

  private static final String SQL_SCRIPT = "../assemblies/xipki-setup/src/assembly/unfiltered/"
      + "xipki-mgmt-cli/xipki/sql/h2/caconf-init.h2.sql";

  /** The aliases of the CA, the validity mode, and the profiles with and without aliases. */
  @Test
  public void exportAndImport() throws Exception {
    Path workDir = Files.createTempDirectory("xipki-caconf-port-test");
    Path exportDir = Files.createDirectory(workDir.resolve("export"));
    AtomicBoolean stopMe = new AtomicBoolean(false);

    try (DataSourceWrapper source = newDatabase(workDir, "source");
        DataSourceWrapper target = newDatabase(workDir, "target")) {
      fill(source);

      try (CaconfDbExporter exporter =
               new CaconfDbExporter(source, exportDir.toString(), stopMe)) {
        exporter.export();
      }
      try (CaconfDbImporter importer =
               new CaconfDbImporter(target, exportDir.toString(), stopMe)) {
        importer.importToDb();
      }

      Assert.assertEquals("aliases of the CA", List.of("alias1,1", "alias2,1"),
          query(target, "SELECT NAME,CA_ID FROM CAALIAS ORDER BY NAME"));
      Assert.assertEquals("validity mode", ValidityMode.CUTOFF, CaConfColumn.decode(
          query(target, "SELECT CONF FROM CA").get(0)).validityMode());

      List<String> profiles =
          query(target, "SELECT PROFILE_ID,ALIASES FROM CA_HAS_PROFILE ORDER BY PROFILE_ID");
      Assert.assertEquals(2, profiles.size());
      Assert.assertEquals("profile with aliases", "1,p1a,p1b", profiles.get(0));
      Assert.assertTrue("profile without aliases: " + profiles.get(1),
          List.of("2,", "2,null").contains(profiles.get(1)));
      Assert.assertEquals("alias 'null'", List.of(), query(target,
          "SELECT PROFILE_ID FROM CA_HAS_PROFILE WHERE ALIASES='null'"));
    }
  }

  private static void fill(DataSourceWrapper datasource) throws Exception {
    CaConfColumn conf = new CaConfColumn();
    conf.setMaxValidity(Validity.getInstance("10y"));
    conf.setSnSize(20);
    conf.setNumCrls(30);
    conf.setExpirationPeriod(365);
    conf.setPermissions(new Permissions(PermissionConstants.ALL));
    conf.setKeypairGenNames(List.of("software"));
    conf.setValidityMode(ValidityMode.CUTOFF);

    try (Connection conn = datasource.getConnection();
        PreparedStatement ps = conn.prepareStatement("INSERT INTO CA (ID,NAME,STATUS,NEXT_CRLNO,"
            + "SUBJECT,SIGNER_TYPE,CERT,SIGNER_CONF,CONF) "
            + "VALUES (1,'myca','active',1,'CN=myca','pkcs12',?,'dummy=1',?)");
        Statement stmt = conn.createStatement()) {
      ps.setString(1, Base64.encodeToString(newCert()));
      ps.setString(2, conf.encode());
      ps.executeUpdate();

      stmt.executeUpdate("INSERT INTO CAALIAS (NAME,CA_ID) VALUES ('alias1',1),('alias2',1)");
      stmt.executeUpdate("INSERT INTO PROFILE (ID,NAME,TYPE,CONF) "
          + "VALUES (1,'p1','xijson','{}'),(2,'p2','xijson','{}')");
      stmt.executeUpdate("INSERT INTO CA_HAS_PROFILE (CA_ID,PROFILE_ID,ALIASES) "
          + "VALUES (1,1,'p1a,p1b'),(1,2,NULL)");
    }
  }

  /** Returns the rows, the columns are separated by comma. */
  private static List<String> query(DataSourceWrapper datasource, String sql) throws Exception {
    List<String> rows = new ArrayList<>();
    try (Connection conn = datasource.getConnection();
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

  private static DataSourceWrapper newDatabase(Path workDir, String name) throws Exception {
    ConfigurableProperties props = new ConfigurableProperties();
    props.load(new StringReader("dataSourceClassName = org.h2.jdbcx.JdbcDataSource\n"
        + "dataSource.url = jdbc:h2:mem:" + name + "_"
        + UUID.randomUUID().toString().replace("-", "") + ";DB_CLOSE_DELAY=-1\n"
        + "dataSource.user = sa\n"
        + "dataSource.password = \n"
        + "autoCommit = true\n"
        + "maximumPoolSize = 5\n"
        + "minimumIdle = 1\n"));
    DataSourceWrapper datasource = new DataSourceFactory().createDataSource(name, props);
    ScriptRunner.runScript(datasource, Paths.get(SQL_SCRIPT).toAbsolutePath().toString(),
        workDir.resolve(name + ".log"), workDir.resolve(name + ".error.log"));
    return datasource;
  }

}
