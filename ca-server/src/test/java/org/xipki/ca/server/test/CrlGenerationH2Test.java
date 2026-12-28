// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.ca.server.test;

import org.junit.Assert;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.junit.runners.Parameterized;
import org.xipki.c509.registry.ConstExtensionId;
import org.xipki.ca.api.mgmt.CaMgmtException;
import org.xipki.ca.api.mgmt.CrlControl;
import org.xipki.ca.api.mgmt.entry.ChangeCaEntry;
import org.xipki.ca.api.profile.ctrl.CaUris;
import org.xipki.ca.server.mgmt.CaManagerImpl;
import org.xipki.asn1.x509.id.ExtensionOIDs;
import org.xipki.crypto.core.CertFormat;
import org.xipki.pkix.cert.CrlReason;
import org.xipki.pkix.cert.CrlVariant;
import org.xipki.pkix.cert.KeyCertBytesPair;
import org.xipki.pkix.cert.RevokedCertificates;
import org.xipki.pkix.util.CertUtil;
import org.xipki.util.misc.NameId;

import java.math.BigInteger;
import java.util.List;
import java.util.RandomAccess;
import java.util.Set;

/**
 * Integration test of the CRL generation on in-memory H2 databases.
 *
 * @author Lijun Liao (xipki)
 */
@RunWith(Parameterized.class)
public class CrlGenerationH2Test {

  @Parameterized.Parameter
  public CertFormat format;

  private static final String CA = CaH2TestEnv.CA_NAME;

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
  public void crlIsSignedByCa() throws Exception {
    CrlVariant crl = caManager.generateCrlOnDemand(CA);
    Assert.assertEquals(format == CertFormat.C509, crl.hasC509());
    Assert.assertEquals(env.caCertVariant().subject(), CertFormatTests.crlIssuer(crl));
    Assert.assertTrue(crl.thisUpdate().isBefore(crl.nextUpdate()));

    Assert.assertTrue("CRL signature", CertFormatTests.isSignatureValid(crl,
        env.securities().securityFactory().getContentVerifierFactory(env.caCertVariant())));
  }

  @Test
  public void crlContainsExactlyTheRevokedCertificates() throws Exception {
    BigInteger good = issue("good.example.org");
    BigInteger revoked = issue("revoked.example.org");
    BigInteger onHold = issue("onhold.example.org");
    caManager.revokeCertificate(CA, revoked, CrlReason.KEY_COMPROMISE, null);
    caManager.revokeCertificate(CA, onHold, CrlReason.CERTIFICATE_HOLD, null);

    CrlVariant crl = caManager.generateCrlOnDemand(CA);
    for (RevokedCertificates group : crl.getRevokedCertificatesList()) {
      // the entries are read by index: this must be fast for large CRLs
      Assert.assertTrue((group.hasX509() ? group.x509() : group.c509()) instanceof RandomAccess);
    }

    Set<BigInteger> serials = CertFormatTests.revokedSerials(crl);
    Assert.assertTrue(serials.contains(revoked));
    Assert.assertTrue(serials.contains(onHold));
    Assert.assertFalse(serials.contains(good));

    // an unsuspended certificate is no longer in the next full CRL
    caManager.unsuspendCertificate(CA, onHold);
    serials = CertFormatTests.revokedSerials(caManager.generateCrlOnDemand(CA));
    Assert.assertTrue(serials.contains(revoked));
    Assert.assertFalse(serials.contains(onHold));
  }

  @Test
  public void crlNumberIncreasesAndCrlsAreStored() throws Exception {
    CrlVariant crl1 = caManager.generateCrlOnDemand(CA);
    CrlVariant crl2 = caManager.generateCrlOnDemand(CA);
    Assert.assertTrue("CRL number must increase",
        crl2.crlNumber().compareTo(crl1.crlNumber()) > 0);

    Assert.assertArrayEquals(crl2.getEncoded(), caManager.getCurrentCrl(CA).getEncoded());
    Assert.assertArrayEquals(crl1.getEncoded(),
        caManager.getCrl(CA, crl1.crlNumber().longValueExact()).getEncoded());
  }

  @Test
  public void freshestCrl() throws Exception {
    CaH2TestEnv env2 = new CaH2TestEnv(format);
    try {
      CaManagerImpl caManager2 = env2.caManager();
      // URI of the delta CRL, but no delta CRL
      ChangeCaEntry change = new ChangeCaEntry(new NameId(null, CA));
      change.setCaUris(new CaUris(List.of("http://example.org/ca.der"), null,
          List.of("http://example.org/ca.crl"), List.of("http://example.org/ca-delta.crl")));
      caManager2.changeCa(change);
      Assert.assertFalse(hasFreshestCrl(caManager2.generateCrlOnDemand(CA)));

      change = new ChangeCaEntry(new NameId(null, CA));
      change.setCrlControl("interval.hours=24,fullcrl.intervals=7,deltacrl.intervals=1,"
          + "overlap=90d,interval.time=02:00");
      caManager2.changeCa(change);
      Assert.assertTrue(hasFreshestCrl(caManager2.generateCrlOnDemand(CA)));
    } finally {
      env2.close();
    }
  }

  private boolean hasFreshestCrl(CrlVariant crl) throws Exception {
    return format == CertFormat.C509
        ? crl.c509().getExtension(ConstExtensionId.freshestCRL) != null
        : crl.x509().getExtension(ExtensionOIDs.freshestCRL) != null;
  }

  @Test
  public void requiredInvalidityDate() throws Exception {
    ChangeCaEntry change = new ChangeCaEntry(new NameId(null, CA));
    change.setCrlControl("interval.hours=24,fullcrl.intervals=7,overlap=90d,"
        + "interval.time=02:00," + CrlControl.KEY_INVALIDITY_DATE + "=required");
    if (format == CertFormat.X509) {
      caManager.changeCa(change);
    } else {
      // a C509 CRL has no invalidity date
      CaMgmtException ex = Assert.assertThrows(CaMgmtException.class,
          () -> caManager.changeCa(change));
      Assert.assertTrue(ex.getMessage(), ex.getMessage().contains("invalidity date"));
    }
  }

  private static BigInteger issue(String commonName) throws Exception {
    KeyCertBytesPair keyCert = caManager.generateKeyCert(CA, CaH2TestEnv.PROFILE_TLS,
        "CN=" + commonName + ",O=myorg,C=DE", null, null);
    return CertUtil.parseCert(keyCert.cert()).serialNumber();
  }

}
