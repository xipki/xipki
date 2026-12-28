// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.ca.server.test;

import org.junit.Assert;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.junit.runners.Parameterized;
import org.xipki.ca.api.mgmt.CaMgmtException;
import org.xipki.ca.api.mgmt.CaSystemStatus;
import org.xipki.ca.api.mgmt.CertWithRevocationInfo;
import org.xipki.ca.api.mgmt.entry.CaEntry;
import org.xipki.ca.server.mgmt.CaManagerImpl;
import org.xipki.codec.util.ConfPairs;
import org.xipki.crypto.core.CertFormat;
import org.xipki.crypto.core.SignAlgo;
import org.xipki.pkix.cert.CertVariant;
import org.xipki.pkix.cert.CrlReason;
import org.xipki.pkix.cert.KeyCertBytesPair;
import org.xipki.pkix.util.CertUtil;

import java.math.BigInteger;

/**
 * Integration test of {@link CaManagerImpl} on in-memory H2 databases: CA setup, certificate
 * issuance and the certificate life cycle.
 *
 * @author Lijun Liao (xipki)
 */
@RunWith(Parameterized.class)
public class CaManagerH2Test {

  @Parameterized.Parameter
  public CertFormat format;

  private static CaH2TestEnv env;

  private static CaManagerImpl caManager;

  @Parameterized.Parameters(name = "{0}")
  public static CertFormat[] formats() {
    return CertFormat.values();
  }

  @Parameterized.BeforeParam
  public static void init(CertFormat certFormat) throws Exception {
    env = new CaH2TestEnv(certFormat);
    caManager = env.caManager();
  }

  @Parameterized.AfterParam
  public static void shutdown() {
    if (env != null) {
      env.close();
    }
  }

  @Test
  public void rootCaWithoutAlgoGetsTheDefaultSignatureAlgorithmOfItsKey() throws Exception {
    String caName = "noalgo-" + format.name().toLowerCase();
    CaEntry entry = CaH2TestEnv.newCaEntry(caName, format);
    String conf = entry.signerConf();
    Assert.assertTrue(conf.startsWith("algo=" + CaH2TestEnv.SIG_ALGO + ","));
    entry.setSignerConf(conf.substring(("algo=" + CaH2TestEnv.SIG_ALGO + ",").length()));

    caManager.generateRootCa(entry, "rootca", "CN=" + caName + ",O=myorg,C=DE",
        null, null, null, null);
    Assert.assertEquals(SignAlgo.ofName(CaH2TestEnv.SIG_ALGO),
        SignAlgo.ofName(new ConfPairs(caManager.getCa(caName).signerConf()).value("algo")));
    Assert.assertTrue(caManager.getSuccessfulCaNames().contains(caName));
  }

  @Test
  public void caSystemIsStarted() {
    Assert.assertEquals(CaSystemStatus.STARTED_AS_MASTER, caManager.getCaSystemStatus());
    Assert.assertTrue(caManager.getSuccessfulCaNames().contains(CaH2TestEnv.CA_NAME));
    Assert.assertTrue(caManager.getFailedCaNames().isEmpty());
  }

  @Test
  public void rootCaIsSelfSigned() throws Exception {
    CertVariant caCert = env.caCertVariant();
    Assert.assertEquals(caCert.subject(), caCert.issuer());
    caCert.verify(caCert.publicKey());
    Assert.assertEquals(caCert,
        caManager.getCaCerts(CaH2TestEnv.CA_NAME).get(0));
  }

  @Test
  public void issueCertificate() throws Exception {
    CertVariant cert = issue("issue.example.org");
    Assert.assertEquals(env.caCertVariant().subject(), cert.issuer());
    cert.verify(env.caCertVariant().publicKey());

    CertWithRevocationInfo stored = caManager.getCert(CaH2TestEnv.CA_NAME, cert.serialNumber());
    Assert.assertNotNull(stored);
    Assert.assertFalse(stored.isRevoked());
    Assert.assertEquals(cert, stored.cert().cert());
    Assert.assertEquals(CaH2TestEnv.PROFILE_TLS, stored.certprofile());
  }

  @Test
  public void revokeAndUnsuspend() throws Exception {
    BigInteger serial = issue("hold.example.org").serialNumber();

    caManager.revokeCertificate(CaH2TestEnv.CA_NAME, serial, CrlReason.CERTIFICATE_HOLD, null);
    CertWithRevocationInfo info = caManager.getCert(CaH2TestEnv.CA_NAME, serial);
    Assert.assertTrue(info.isRevoked());
    Assert.assertEquals(CrlReason.CERTIFICATE_HOLD, info.revInfo().reason());

    caManager.unsuspendCertificate(CaH2TestEnv.CA_NAME, serial);
    Assert.assertFalse(caManager.getCert(CaH2TestEnv.CA_NAME, serial).isRevoked());

    caManager.revokeCertificate(CaH2TestEnv.CA_NAME, serial, CrlReason.KEY_COMPROMISE, null);
    info = caManager.getCert(CaH2TestEnv.CA_NAME, serial);
    Assert.assertTrue(info.isRevoked());
    Assert.assertEquals(CrlReason.KEY_COMPROMISE, info.revInfo().reason());

    // a permanently revoked certificate cannot be unsuspended
    Assert.assertThrows(CaMgmtException.class,
        () -> caManager.unsuspendCertificate(CaH2TestEnv.CA_NAME, serial));
  }

  @Test
  public void removeCertificate() throws Exception {
    BigInteger serial = issue("remove.example.org").serialNumber();
    caManager.removeCertificate(CaH2TestEnv.CA_NAME, serial);
    Assert.assertNull(caManager.getCert(CaH2TestEnv.CA_NAME, serial));
  }

  @Test
  public void unknownProfileIsRejected() {
    Assert.assertThrows(CaMgmtException.class, () -> caManager.generateKeyCert(
        CaH2TestEnv.CA_NAME, "unknown", "CN=x.example.org", null, null));
  }

  private static CertVariant issue(String commonName) throws Exception {
    KeyCertBytesPair keyCert = caManager.generateKeyCert(CaH2TestEnv.CA_NAME,
        CaH2TestEnv.PROFILE_TLS, "CN=" + commonName + ",O=myorg,C=DE", null, null);
    return CertUtil.parseCert(keyCert.cert());
  }

}
