// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.ca.server.test;

import org.junit.AfterClass;
import org.junit.Assert;
import org.junit.BeforeClass;
import org.junit.Test;
import org.xipki.ca.api.mgmt.CaMgmtException;
import org.xipki.ca.api.mgmt.CaSystemStatus;
import org.xipki.ca.api.mgmt.entry.CertprofileEntry;
import org.xipki.ca.api.mgmt.entry.PublisherEntry;
import org.xipki.ca.server.CaServerConf;
import org.xipki.ca.server.CaUtil;
import org.xipki.ca.server.CertPublisherFactoryRegister;
import org.xipki.ca.server.CertprofileFactoryRegister;
import org.xipki.ca.server.mgmt.CaManagerImpl;
import org.xipki.codec.exception.InvalidConfException;
import org.xipki.codec.json.JsonParser;
import org.xipki.codec.util.StringUtil;
import org.xipki.crypto.core.CertFormat;
import org.xipki.datasource.DataSourceFactory;
import org.xipki.datasource.DataSourceWrapper;
import org.xipki.util.conf.ConfigurableProperties;
import org.xipki.util.misc.NameId;

import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.Connection;
import java.sql.Statement;
import java.util.Collections;
import java.util.List;
import java.util.Map;

/**
 * The CA accepts only databases with its own certificate format (DBSCHEMA entry CERTFORMAT).
 *
 * @author Lijun Liao (xipki)
 */
public class CertFormatCheckH2Test {

  /** The certificate format of this CA. */
  private static final CertFormat X509_FORMAT = CertFormat.X509;

  private static final CertFormat C509_FORMAT = CertFormat.C509;

  private static CaH2TestEnv env;

  private static final DataSourceFactory datasourceFactory = new DataSourceFactory();

  @BeforeClass
  public static void init() throws Exception {
    env = new CaH2TestEnv();
  }

  @AfterClass
  public static void shutdown() {
    if (env != null) {
      env.close();
    }
  }

  @Test
  public void checkCertFormat() throws Exception {
    Assert.assertEquals(X509_FORMAT,
        CaUtil.checkCertFormat(Map.of("CERTFORMAT", X509_FORMAT.name()), "db"));

    // absent: X509
    CertFormat absent = CaUtil.checkCertFormat(Map.of(), "db");
    Assert.assertEquals(X509_FORMAT, absent);

    CertFormat other = CaUtil.checkCertFormat(Map.of("CERTFORMAT", C509_FORMAT.name()), "db");
    Assert.assertEquals(C509_FORMAT, other);
  }

  @Test
  public void configuredCertFormat() throws Exception {
    // absent: X509
    Assert.assertEquals(X509_FORMAT, parseConf("").certFormat());
    Assert.assertEquals(X509_FORMAT, parseConf("\"certFormat\": \"X509\", ").certFormat());
    Assert.assertEquals(C509_FORMAT, parseConf("\"certFormat\": \"C509\", ").certFormat());
    Assert.assertEquals(C509_FORMAT, parseConf("\"certFormat\": \"c509\", ").certFormat());
    Assert.assertThrows(InvalidConfException.class,
        () -> parseConf("\"certFormat\": \"X.509\", "));
  }

  @Test
  public void otherFormatThanConfiguredStopsStart() throws Exception {
    Assert.assertEquals(X509_FORMAT, env.caManager().getCertFormat());

    // the databases have the format X509
    Path caconf = env.newDatabase("caconf-c509", true);
    CaManagerImpl caManager = new CaManagerImpl(env.workDir().toString());
    try {
      caManager.setSecurityFactory(env.securities().securityFactory());
      caManager.setCertprofileFactoryRegister(new CertprofileFactoryRegister());
      caManager.setCertPublisherFactoryRegister(new CertPublisherFactoryRegister());
      caManager.setKeyPairGeneratorFactories(Collections.emptySet());
      caManager.setCaServerConf(conf("\"certFormat\": \"C509\", \"noLock\": true, ",
          "{\"name\": \"ca\", \"conf\": {\"file\": \"" + env.caDbConf().toAbsolutePath() + "\"}},"
          + "{\"name\": \"caconf\", \"conf\": {\"file\": \"" + caconf.toAbsolutePath() + "\"}}"));
      caManager.startCaSystem();
      Assert.assertEquals(CaSystemStatus.ERROR, caManager.getCaSystemStatus());
    } finally {
      caManager.close();
    }
  }

  @Test
  public void publisherRejectsOcspDatabaseOfOtherFormat() throws Exception {
    CaH2TestEnv ocspEnv = new CaH2TestEnv("ocsp");
    try {
      ConfigurableProperties props = new ConfigurableProperties();
      try (InputStream in = Files.newInputStream(ocspEnv.ocspDbConf())) {
        props.load(in);
      }

      try (DataSourceWrapper ds = datasourceFactory.createDataSource("ocsp-format", props);
           Connection conn = ds.getConnection(); Statement stmt = conn.createStatement()) {
        stmt.executeUpdate("INSERT INTO DBSCHEMA (NAME, VALUE2) VALUES ('CERTFORMAT', 'C509')");
      }

      CaMgmtException ex = Assert.assertThrows(CaMgmtException.class,
          () -> ocspEnv.caManager().addPublisher(new PublisherEntry(
              new NameId(null, "ocsp-publisher"), "ocsp", "datasource=ocsp")));
      String message = ex.getCause().getMessage();
      Assert.assertTrue(message, message.contains("has the certificate format C509"));
    } finally {
      ocspEnv.close();
    }
  }

  @Test
  public void c509SizeIsCheckedBeforeSigning() throws Exception {
    CaH2TestEnv c509Env = new CaH2TestEnv(new CaH2TestEnv.Options().certFormat(C509_FORMAT));
    try {
      CaManagerImpl caManager = c509Env.caManager();
      String ca = CaH2TestEnv.CA_NAME;
      int size = caManager.generateKeyCert(ca, CaH2TestEnv.PROFILE_TLS,
          "CN=size1.example.org,O=myorg,C=DE", null, null).cert().length;

      String tls;
      try (InputStream in = CertFormatCheckH2Test.class.getResourceAsStream(
          "/certprofile/certprofile-" + CaH2TestEnv.PROFILE_TLS + ".json")) {
        tls = new String(in.readAllBytes(), StandardCharsets.UTF_8);
      }
      Assert.assertTrue(tls.contains("\"maxSize\": 8400"));

      // the estimation exceeds the real size at most by the variation of the signature size
      caManager.addCertprofile(new CertprofileEntry(new NameId(null, "tls-fits"), "xijson",
          tls.replace("\"maxSize\": 8400", "\"maxSize\": " + (size + 8))));
      caManager.addCertprofileToCa("tls-fits", ca);
      caManager.generateKeyCert(ca, "tls-fits", "CN=size2.example.org,O=myorg,C=DE", null, null);

      caManager.addCertprofile(new CertprofileEntry(new NameId(null, "tls-too-small"), "xijson",
          tls.replace("\"maxSize\": 8400", "\"maxSize\": " + (size - 1))));
      caManager.addCertprofileToCa("tls-too-small", ca);
      CaMgmtException ex = Assert.assertThrows(CaMgmtException.class,
          () -> caManager.generateKeyCert(ca, "tls-too-small",
              "CN=size3.example.org,O=myorg,C=DE", null, null));
      Assert.assertTrue(ex.getMessage(), ex.getMessage().contains("would exceed"));
    } finally {
      c509Env.close();
    }
  }

  @Test
  public void certFormatIsReservedDbSchema() throws Exception {
    CaH2TestEnv c509Env = new CaH2TestEnv(new CaH2TestEnv.Options().certFormat(C509_FORMAT));
    try {
      CaManagerImpl caManager = c509Env.caManager();
      Assert.assertFalse(caManager.getDbSchemas(false).containsKey("CERTFORMAT"));
      Assert.assertTrue(caManager.getDbSchemas(true).containsKey("CERTFORMAT"));
      for (String name : new String[]{"CERTFORMAT", "certformat"}) {
        Assert.assertThrows(CaMgmtException.class, () -> caManager.addDbSchema(name, "X509"));
        Assert.assertThrows(CaMgmtException.class, () -> caManager.changeDbSchema(name, "X509"));
        Assert.assertThrows(CaMgmtException.class, () -> caManager.removeDbSchema(name));
      }

      // The exported configuration contains the format, and can be loaded only by a CA with the
      // same format.
      byte[] conf;
      try (InputStream is = caManager.exportConf(List.of(CaH2TestEnv.CA_NAME))) {
        conf = is.readAllBytes();
      }
      // same format: rejected only because the CA exists already
      CaMgmtException ex = Assert.assertThrows(CaMgmtException.class,
          () -> caManager.loadConf(conf));
      Assert.assertTrue(ex.getMessage(),
          ex.getMessage().contains("CA " + CaH2TestEnv.CA_NAME + " existed"));

      ex = Assert.assertThrows(CaMgmtException.class,
          () -> env.caManager().loadConf(conf));
      Assert.assertTrue(ex.getMessage(), ex.getMessage().contains("certificate format C509"));
    } finally {
      c509Env.close();
    }
  }

  private static CaServerConf parseConf(String extra) throws Exception {
    return conf(extra, "{\"name\": \"caconf\", \"conf\": {\"file\": \"dummy\"}}");
  }

  private static CaServerConf conf(String extra, String datasources) throws Exception {
    return CaServerConf.parse(JsonParser.parseMap(StringUtil.toUtf8Bytes(
        "{" + extra + "\"datasources\": [" + datasources + "]}"), true));
  }

}
