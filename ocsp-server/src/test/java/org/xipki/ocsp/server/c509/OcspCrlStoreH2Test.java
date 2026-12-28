// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.ocsp.server.c509;

import org.junit.AfterClass;
import org.junit.Assert;
import org.junit.BeforeClass;
import org.junit.Test;
import org.xipki.c509.ocsp.C509CertStatus;
import org.xipki.ca.server.mgmt.CaManagerImpl;
import org.xipki.ca.server.test.CaH2TestEnv;
import org.xipki.crypto.core.CertFormat;
import org.xipki.ocsp.server.OcspServer;
import org.xipki.ocsp.server.Responder;
import org.xipki.pkix.cert.C509Cert;
import org.xipki.pkix.cert.CrlReason;
import org.xipki.pkix.util.C509Util;

import java.math.BigInteger;
import java.nio.file.Files;
import java.nio.file.Path;

/**
 * The OCSP server with the store type {@code crl}: the CRL of the CA, provided in the folder
 * {@code crl-<name>} with {@code ca.crt}, {@code ca.crl} and {@code UPDATEME}, is imported
 * into the OCSP database of the store.
 *
 * @author Lijun Liao (xipki)
 */
public class OcspCrlStoreH2Test {

  private static final String CA = CaH2TestEnv.CA_NAME;

  private static CaH2TestEnv env;

  private static OcspServer server;

  private static Responder responder;

  private static C509Cert caCert;

  private static BigInteger good;

  private static BigInteger revoked;

  private static BigInteger onHold;

  @BeforeClass
  public static void init() throws Exception {
    env = new CaH2TestEnv(new CaH2TestEnv.Options().certFormat(CertFormat.C509));
    CaManagerImpl caManager = env.caManager();
    caCert = env.c509CaCert();

    good = issue(caManager, "crl-good.example.org");
    revoked = issue(caManager, "crl-revoked.example.org");
    onHold = issue(caManager, "crl-hold.example.org");
    caManager.revokeCertificate(CA, revoked, CrlReason.KEY_COMPROMISE);
    caManager.revokeCertificate(CA, onHold, CrlReason.CERTIFICATE_HOLD);

    Path crlsDir = env.workDir().resolve("crls");
    Path crlDir = crlsDir.resolve("crl-" + CA);
    Files.createDirectories(crlDir);
    Files.write(crlDir.resolve("ca.crt"), caCert.getEncoded());
    Files.write(crlDir.resolve("ca.crl"), caManager.generateCrlOnDemand(CA).getEncoded());
    Files.createFile(crlDir.resolve("UPDATEME"));

    Path ocspDb = env.newDatabase("ocsp-crl", "ocsp-init.h2.sql");
    String dir = crlsDir.toAbsolutePath().toString().replace("\\", "/");
    server = new OcspServer(env.workDir().toString());
    server.setSecurityFactory(env.securities().securityFactory());
    server.setConfFile(OcspTestUtil.writeResponderConf(env.workDir(), ocspDb,
        "{\"datasource\": \"ocspdb\", \"type\": \"crl\", \"conf\": {\"dir\": \"" + dir
            + "\", \"startupDelay\": 0}}",
        "good", "").toString());
    server.init(true);
    responder = server.getResponder("responder1");
    Assert.assertNotNull("responder1", responder);

    // the CRL is imported in the background after the startup delay
    Path updateMe = crlDir.resolve("UPDATEME");
    long deadline = System.currentTimeMillis() + 30_000;
    while (Files.exists(updateMe) && System.currentTimeMillis() < deadline) {
      Thread.sleep(100);
    }
    Assert.assertFalse("CRL imported (UPDATEME removed)", Files.exists(updateMe));
  }

  @AfterClass
  public static void shutdown() {
    if (server != null) {
      server.close();
    }
    if (env != null) {
      env.close();
    }
  }

  @Test
  public void revokedCertificate() throws Exception {
    C509CertStatus status = status(revoked);
    Assert.assertEquals(C509CertStatus.Kind.REVOKED, status.kind());
    Assert.assertEquals(CrlReason.KEY_COMPROMISE.code(), status.reason());
  }

  @Test
  public void certificateOnHold() throws Exception {
    Assert.assertEquals(CrlReason.CERTIFICATE_HOLD.code(), status(onHold).reason());
  }

  @Test
  public void certificateNotInCrlIsGood() throws Exception {
    // a CRL lists only revoked certificates: unknownCertBehaviour good, as shipped
    Assert.assertEquals(C509CertStatus.Kind.GOOD, status(good).kind());
  }

  private static C509CertStatus status(BigInteger serial) throws Exception {
    return OcspTestUtil.status(server, responder, caCert, serial);
  }

  private static BigInteger issue(CaManagerImpl caManager, String commonName) throws Exception {
    return C509Util.parseCert(caManager.generateKeyCert(CA, CaH2TestEnv.PROFILE_TLS,
        "CN=" + commonName + ",O=myorg,C=DE", null, null).cert()).serialNumber();
  }

}
