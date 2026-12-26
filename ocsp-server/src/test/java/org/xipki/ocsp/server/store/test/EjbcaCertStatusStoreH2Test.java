// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.ocsp.server.store.test;

import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.Certificate;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.junit.Assert;
import org.junit.BeforeClass;
import org.junit.Test;
import org.xipki.ocsp.api.RequestIssuer;
import org.xipki.ocsp.server.store.EjbcaCertStatusStore;
import org.xipki.security.HashAlgo;
import org.xipki.util.codec.Base64;
import org.xipki.util.codec.json.JsonMap;
import org.xipki.util.conf.ConfigurableProperties;
import org.xipki.util.datasource.DataSourceFactory;
import org.xipki.util.datasource.DataSourceWrapper;

import java.io.ByteArrayOutputStream;
import java.io.StringReader;
import java.math.BigInteger;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Security;
import java.security.spec.ECGenParameterSpec;
import java.sql.Connection;
import java.sql.Statement;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Date;
import java.util.UUID;

/**
 * The EJBCA store after errors of the database, and with included and excluded CAs.
 *
 * @author Lijun Liao (xipki)
 */
public class EjbcaCertStatusStoreH2Test {

  private static class Store extends EjbcaCertStatusStore {

    void update() {
      getScheduledServices().get(0).run();
    }

  }

  @BeforeClass
  public static void addProvider() {
    if (Security.getProvider("BC") == null) {
      Security.addProvider(new BouncyCastleProvider());
    }
  }

  /** The store works again after an error of the database, also if the issuers are unchanged. */
  @Test
  public void recoversAfterDatabaseError() throws Exception {
    for (boolean withCa : new boolean[] {true, false}) {
      for (boolean errorAtStart : new boolean[] {false, true}) {
        String msg = "withCa=" + withCa + ", errorAtStart=" + errorAtStart;
        // closed by the store
        DataSourceWrapper datasource = newDatabase();
        Store store = new Store();
        store.setName("ejbca");
        try {
          execute(datasource, "CREATE TABLE CAData (cAId INT PRIMARY KEY, data TEXT NOT NULL)");
          if (withCa) {
            execute(datasource, "INSERT INTO CAData VALUES (1,'" + caData(newCaCert()) + "')");
          }

          if (!errorAtStart) {
            store.init(null, datasource);
            Assert.assertTrue(msg, store.isHealthy());
          }

          execute(datasource, "ALTER TABLE CAData RENAME TO CADataX");
          if (errorAtStart) {
            store.init(null, datasource);
          } else {
            store.update();
          }
          execute(datasource, "ALTER TABLE CADataX RENAME TO CAData");
          Assert.assertFalse(msg, store.isHealthy());

          store.update();
          Assert.assertTrue(msg, store.isHealthy());
        } finally {
          store.close();
        }
      }
    }
  }

  /** The store considers only the CAs specified with caCerts. */
  @Test
  public void includedAndExcludedCas() throws Exception {
    byte[] ca1 = newCaCert();
    byte[] ca2 = newCaCert();
    Path ca1File = Files.createTempFile("xipki-ejbca-ca1-", ".crt");
    try {
      Files.write(ca1File, ca1);
      for (String filter : new String[] {"includes", "excludes"}) {
        // closed by the store
        DataSourceWrapper datasource = newDatabase();
        Store store = new Store();
        store.setName("ejbca");
        try {
          execute(datasource, "CREATE TABLE CAData (cAId INT PRIMARY KEY, data TEXT NOT NULL)");
          execute(datasource, "INSERT INTO CAData VALUES (1,'" + caData(ca1) + "')");
          execute(datasource, "INSERT INTO CAData VALUES (2,'" + caData(ca2) + "')");
          store.init(new JsonMap().put("caCerts",
              new JsonMap().put(filter, new String[] {ca1File.toString()})), datasource);

          boolean include = filter.equals("includes");
          Assert.assertEquals(filter, include, store.knowsIssuer(requestIssuer(ca1)));
          Assert.assertEquals(filter, !include, store.knowsIssuer(requestIssuer(ca2)));
        } finally {
          store.close();
        }
      }
    } finally {
      Files.delete(ca1File);
    }
  }

  private static DataSourceWrapper newDatabase() throws Exception {
    ConfigurableProperties props = new ConfigurableProperties();
    props.load(new StringReader("dataSourceClassName = org.h2.jdbcx.JdbcDataSource\n"
        + "dataSource.url = jdbc:h2:mem:ejbca-" + UUID.randomUUID() + ";DB_CLOSE_DELAY=-1\n"
        + "dataSource.user = sa\n"
        + "dataSource.password = \n"));
    return new DataSourceFactory().createDataSource("ejbca", props);
  }

  private static void execute(DataSourceWrapper datasource, String sql) throws Exception {
    try (Connection conn = datasource.getConnection(); Statement stmt = conn.createStatement()) {
      stmt.execute(sql);
    }
  }

  private static RequestIssuer requestIssuer(byte[] caCert) throws Exception {
    Certificate cert = Certificate.getInstance(caCert);
    // DER-encoded nameHash and keyHash
    ByteArrayOutputStream hashes = new ByteArrayOutputStream();
    hashes.write(new byte[] {0x04, 20});
    hashes.write(HashAlgo.SHA1.hash(cert.getSubject().getEncoded("DER")));
    hashes.write(new byte[] {0x04, 20});
    hashes.write(HashAlgo.SHA1.hash(cert.getSubjectPublicKeyInfo().getPublicKeyData().getBytes()));
    return new RequestIssuer(HashAlgo.SHA1, hashes.toByteArray());
  }

  private static byte[] newCaCert() throws Exception {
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

  /** The used elements of the CA data, as written by java.beans.XMLEncoder. */
  private static String caData(byte[] cert) {
    return "<void method=\"put\"><string>catype</string><int>1</int></void>"
        + "<void method=\"put\"><string>certificatechain</string><string>"
        + Base64.encodeToString(cert) + "</string></void>"
        + "<void method=\"put\"><string>revokationreason</string><int>-1</int></void>";
  }

}
