// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.ocsp.server.store;

import org.junit.Assert;
import org.junit.Test;
import org.xipki.ca.server.mgmt.CaManagerImpl;
import org.xipki.ca.server.test.CaH2TestEnv;
import org.xipki.crypto.core.CertFormat;
import org.xipki.datasource.DataSourceFactory;
import org.xipki.datasource.DataSourceWrapper;
import org.xipki.pkix.cert.CertRevocationInfo;
import org.xipki.pkix.cert.CertVariant;
import org.xipki.pkix.cert.CrlReason;
import org.xipki.pkix.util.CertUtil;
import org.xipki.util.conf.ConfigurableProperties;

import java.io.InputStream;
import java.math.BigInteger;
import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.Connection;
import java.sql.ResultSet;
import java.sql.Statement;
import java.time.Instant;
import java.util.Map;
import java.util.TreeMap;

/**
 * Test of {@link ImportCrl} with the certificates and serial numbers in the folder
 * {@code certs}, and of {@link SimpleIssuerEntry}.
 *
 * @author Lijun Liao (xipki)
 */
public class ImportCrlH2Test {

  private static final String CA = CaH2TestEnv.CA_NAME;

  @Test
  public void importCertsX509() throws Exception {
    importCerts(CertFormat.X509);
  }

  @Test
  public void importCertsC509() throws Exception {
    importCerts(CertFormat.C509);
  }

  private static void importCerts(CertFormat certFormat) throws Exception {
    try (CaH2TestEnv env = new CaH2TestEnv(new CaH2TestEnv.Options().certFormat(certFormat))) {
      CertVariant good = issue(env, "good.example.org");
      CertVariant revoked = issue(env, "revoked.example.org");
      CertVariant revoked2 = issue(env, "revoked2.example.org");
      for (CertVariant cert : new CertVariant[]{revoked, revoked2}) {
        env.caManager().revokeCertificate(CA, cert.serialNumber(), CrlReason.KEY_COMPROMISE);
      }
      BigInteger otherSerial = new BigInteger("123456789abcdef", 16);

      Path crlsDir = env.workDir().resolve("crls");
      Path crlDir = crlsDir.resolve("crl-" + CA);
      Path certsDir = Files.createDirectories(crlDir.resolve("certs"));
      Files.write(crlDir.resolve("ca.crt"), env.caCertVariant().getEncoded());
      Files.write(crlDir.resolve("ca.crl"),
          env.caManager().generateCrlOnDemand(CA).getEncoded());
      Files.write(certsDir.resolve("good.der"), good.getEncoded());
      Files.write(certsDir.resolve("revoked.pem"), revoked.pemEncode());
      Files.writeString(certsDir.resolve("list.serials"),
          otherSerial.toString(16) + "\n" + revoked2.serialNumber().toString(16) + "\n");

      // serial number -> revoked
      Map<String, Boolean> expected = new TreeMap<>();
      expected.put(good.serialNumber().toString(16), false);
      expected.put(otherSerial.toString(16), false);
      expected.put(revoked.serialNumber().toString(16), true);
      expected.put(revoked2.serialNumber().toString(16), true);

      ConfigurableProperties props = new ConfigurableProperties();
      try (InputStream in = Files.newInputStream(
          env.newDatabase("ocsp-crl", "ocsp-init.h2.sql"))) {
        props.load(in);
      }
      try (DataSourceWrapper ds = new DataSourceFactory().createDataSource("ocsp-crl", props)) {
        // the second import updates the existing entries
        for (int i = 0; i < 2; i++) {
          Files.createFile(crlDir.resolve("UPDATEME"));
          new ImportCrl(ds, crlsDir.toString(), 1000, true).importCrlToOcspDb();
          Assert.assertTrue("import succeeded",
              Files.exists(crlDir.resolve(".generated").resolve("UPDATEME.SUCC")));
          Assert.assertEquals(expected, revokedBySerial(ds));
        }

        try (Connection conn = ds.getConnection(); Statement stmt = conn.createStatement();
             ResultSet rs = stmt.executeQuery("SELECT NBEFORE,NAFTER FROM CERT WHERE SN='"
                 + good.serialNumber().toString(16) + "'")) {
          Assert.assertTrue(rs.next());
          Assert.assertEquals(good.notBefore().getEpochSecond(), rs.getLong("NBEFORE"));
          Assert.assertEquals(good.notAfter().getEpochSecond(), rs.getLong("NAFTER"));
        }
      }

      // SimpleIssuerEntry: equal revocation times are not the same Instant object
      IssuerEntry issuer = new IssuerEntry(1, env.caCertVariant());
      Instant revTime = Instant.ofEpochSecond(1_700_000_000L);
      CertRevocationInfo revInfo = revInfo(revTime);
      Assert.assertFalse(new SimpleIssuerEntry(1, revInfo).match(issuer));
      issuer.setRevocationInfo(revInfo);
      Assert.assertTrue(
          new SimpleIssuerEntry(1, revInfo(Instant.ofEpochSecond(1_700_000_000L))).match(issuer));
      Assert.assertFalse(new SimpleIssuerEntry(1, revInfo(revTime.plusSeconds(1))).match(issuer));
      Assert.assertFalse(new SimpleIssuerEntry(1, null).match(issuer));
      // the invalidity time is used in C509 responses
      Assert.assertFalse(new SimpleIssuerEntry(1, new CertRevocationInfo(
          CrlReason.UNSPECIFIED, revTime, revTime.minusSeconds(1))).match(issuer));
    }
  }

  private static CertRevocationInfo revInfo(Instant revocationTime) {
    return new CertRevocationInfo(CrlReason.UNSPECIFIED, revocationTime, null);
  }

  private static Map<String, Boolean> revokedBySerial(DataSourceWrapper ds) throws Exception {
    Map<String, Boolean> map = new TreeMap<>();
    try (Connection conn = ds.getConnection(); Statement stmt = conn.createStatement();
         ResultSet rs = stmt.executeQuery("SELECT SN,REV FROM CERT")) {
      while (rs.next()) {
        map.put(rs.getString("SN"), rs.getBoolean("REV"));
      }
    }
    return map;
  }

  private static CertVariant issue(CaH2TestEnv env, String commonName) throws Exception {
    CaManagerImpl caManager = env.caManager();
    return CertUtil.parseCert(caManager.generateKeyCert(CA, CaH2TestEnv.PROFILE_TLS,
        "CN=" + commonName + ",O=myorg,C=DE", null, null).cert());
  }

}
