// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.ca.server;

import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.junit.Assert;
import org.junit.BeforeClass;
import org.junit.Test;
import org.xipki.ca.api.CertWithDbId;
import org.xipki.ca.api.CertificateInfo;
import org.xipki.ca.api.NameId;
import org.xipki.security.HashAlgo;
import org.xipki.security.pkix.X509Cert;

import java.math.BigInteger;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Security;
import java.time.Clock;
import java.time.Instant;
import java.util.Date;

/**
 * Test of {@link PendingCertificatePool}: the certHash in certConf is computed with the hash
 * algorithm of the certificate signature or with the hash algorithm in hashAlg,
 * see RFC 9810, section 5.3.18.
 *
 * @author Lijun Liao (xipki)
 */
public class PendingCertificatePoolTest {

  private static final String TID = "tid-1";

  private static final BigInteger CERT_REQ_ID = BigInteger.ONE;

  @BeforeClass
  public static void init() {
    if (Security.getProvider("BC") == null) {
      Security.addProvider(new BouncyCastleProvider());
    }
  }

  @Test
  public void testSha256WithRsa() throws Exception {
    CertificateInfo certInfo = createCertInfo("RSA", "SHA256withRSA");
    byte[] encoded = certInfo.cert().cert().getEncoded();

    // certHash with SHA-1 does not match, the certificate remains pending.
    assertNotRemoved(certInfo, HashAlgo.SHA1.hash(encoded), null);
    // certHash with SHA-256 matches.
    assertRemoved(certInfo, HashAlgo.SHA256.hash(encoded), null);
  }

  @Test
  public void testEd25519() throws Exception {
    CertificateInfo certInfo = createCertInfo("Ed25519", "Ed25519");
    byte[] encoded = certInfo.cert().cert().getEncoded();

    assertNotRemoved(certInfo, HashAlgo.SHA256.hash(encoded), null);
    // RFC 9481, section 3.3: SHA-512 for Ed25519
    assertRemoved(certInfo, HashAlgo.SHA512.hash(encoded), null);
  }

  @Test
  public void testMldsa44() throws Exception {
    CertificateInfo certInfo = createCertInfo("ML-DSA-44", "ML-DSA-44");
    byte[] encoded = certInfo.cert().cert().getEncoded();
    byte[] shake256Hash = HashAlgo.SHAKE256.hash(encoded);
    byte[] sha512Hash = HashAlgo.SHA512.hash(encoded);

    // no hash algorithm is defined for ML-DSA, hashAlg is required.
    assertNotRemoved(certInfo, shake256Hash, null);
    assertNotRemoved(certInfo, sha512Hash, null);

    // hashAlg present
    assertRemoved(certInfo, shake256Hash, HashAlgo.SHAKE256);
    assertRemoved(certInfo, sha512Hash, HashAlgo.SHA512);
    // hashAlg does not match certHash.
    assertNotRemoved(certInfo, sha512Hash, HashAlgo.SHAKE256);
  }

  @Test
  public void testUnknownCertReqId() throws Exception {
    CertificateInfo certInfo = createCertInfo("RSA", "SHA256withRSA");
    byte[] certHash = HashAlgo.SHA256.hash(certInfo.cert().cert().getEncoded());

    PendingCertificatePool pool = newPool(certInfo);
    Assert.assertSame(PendingCertificatePool.RemoveResult.NOT_FOUND,
        pool.removeCertificate(TID, BigInteger.TWO, certHash, null));
    Assert.assertSame(PendingCertificatePool.RemoveResult.NOT_FOUND,
        pool.removeCertificate("tid-2", CERT_REQ_ID, certHash, null));
    Assert.assertEquals(1, pool.removeCertificates(TID).size());
  }

  private static void assertRemoved(
      CertificateInfo certInfo, byte[] certHash, HashAlgo hashAlgo) {
    PendingCertificatePool pool = newPool(certInfo);
    Assert.assertSame(certInfo,
        pool.removeCertificate(TID, CERT_REQ_ID, certHash, hashAlgo).certInfo());
    Assert.assertNull("certificate still pending", pool.removeCertificates(TID));
  }

  private static void assertNotRemoved(
      CertificateInfo certInfo, byte[] certHash, HashAlgo hashAlgo) {
    PendingCertificatePool pool = newPool(certInfo);
    Assert.assertSame(PendingCertificatePool.RemoveResult.HASH_MISMATCH,
        pool.removeCertificate(TID, CERT_REQ_ID, certHash, hashAlgo));
    // the certificate remains pending and will be revoked.
    Assert.assertEquals(1, pool.removeCertificates(TID).size());
  }

  private static PendingCertificatePool newPool(CertificateInfo certInfo) {
    PendingCertificatePool pool = new PendingCertificatePool();
    pool.addCertificate(TID, CERT_REQ_ID, certInfo,
        Clock.systemUTC().millis() + 60_000);
    return pool;
  }

  private static CertificateInfo createCertInfo(String keyAlgo, String sigAlgo)
      throws Exception {
    KeyPairGenerator kpGen = KeyPairGenerator.getInstance(keyAlgo, "BC");
    KeyPair kp = kpGen.generateKeyPair();

    X500Name name = new X500Name("CN=test");
    Instant now = Instant.now();
    JcaX509v3CertificateBuilder builder = new JcaX509v3CertificateBuilder(name,
        BigInteger.valueOf(now.toEpochMilli()), Date.from(now),
        Date.from(now.plusSeconds(3600)), name, kp.getPublic());

    X509CertificateHolder certHolder = builder.build(
        new JcaContentSignerBuilder(sigAlgo).setProvider("BC").build(kp.getPrivate()));

    NameId nameId = new NameId(1, "test");
    X509Cert cert = new X509Cert(certHolder);
    return new CertificateInfo(new CertWithDbId(cert), null, nameId, cert, nameId, nameId);
  }

}
