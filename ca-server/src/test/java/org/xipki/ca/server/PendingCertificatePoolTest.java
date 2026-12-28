// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.ca.server;

import org.junit.Assert;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.junit.runners.Parameterized;
import org.xipki.ca.api.CertWithDbId;
import org.xipki.ca.api.ExtendedCertInfo;
import org.xipki.crypto.core.CertFormat;
import org.xipki.crypto.core.HashAlgo;
import org.xipki.crypto.core.KeySpec;
import org.xipki.pkix.cert.CertVariant;
import org.xipki.pkix.pkcs12.KeypairWithCert;
import org.xipki.pkix.pkcs12.KeystoreGenerationParameters;
import org.xipki.pkix.util.KeyUtil;
import org.xipki.util.misc.NameId;

import java.io.ByteArrayInputStream;
import java.math.BigInteger;
import java.util.Set;

/**
 * Unit test of {@link PendingCertificatePool}.
 *
 * @author Lijun Liao (xipki)
 */
@RunWith(Parameterized.class)
public class PendingCertificatePoolTest {

  @Parameterized.Parameter
  public CertFormat format;

  private static final char[] PASSWORD = "CHANGEIT".toCharArray();

  private static CertVariant cert1;

  private static CertVariant cert2;

  @Parameterized.Parameters(name = "{0}")
  public static CertFormat[] formats() {
    return CertFormat.values();
  }

  @Parameterized.BeforeParam
  public static void init(CertFormat certFormat) throws Exception {
    cert1 = newCert(certFormat, KeySpec.P256);
    cert2 = newCert(certFormat, KeySpec.P256);
  }

  @Test
  public void confirmWithMatchingHash() {
    PendingCertificatePool pool = new PendingCertificatePool();
    ExtendedCertInfo info = certInfo(cert1);
    pool.addCertificate("tid1", BigInteger.ONE, info, future());

    Assert.assertSame(info, remove(pool, "tid1", BigInteger.ONE, certHash(cert1)).certInfo());
    // already removed
    Assert.assertSame(PendingCertificatePool.RemoveResult.NOT_FOUND,
        remove(pool, "tid1", BigInteger.ONE, certHash(cert1)));
    Assert.assertNull(pool.removeCertificates("tid1"));
  }

  @Test
  public void sha1HashDoesNotMatchSha256Signature() {
    // the certificate is signed with ECDSA-SHA256, the certHash must be computed with SHA-256.
    assertNotRemoved(cert1, HashAlgo.SHA1.hash(cert1.getEncoded()), null);
    assertRemoved(cert1, HashAlgo.SHA256.hash(cert1.getEncoded()), null);
  }

  @Test
  public void ed25519() throws Exception {
    CertVariant cert = newCert(format, KeySpec.ED25519);
    byte[] encoded = cert.getEncoded();

    assertNotRemoved(cert, HashAlgo.SHA256.hash(encoded), null);
    // RFC 9481, section 3.3: SHA-512 for Ed25519
    assertRemoved(cert, HashAlgo.SHA512.hash(encoded), null);
  }

  @Test
  public void mldsa44() throws Exception {
    CertVariant cert = newCert(format, KeySpec.MLDSA44);
    byte[] encoded = cert.getEncoded();
    byte[] shake256Hash = HashAlgo.SHAKE256.hash(encoded);
    byte[] sha512Hash = HashAlgo.SHA512.hash(encoded);

    // no hash algorithm is defined for ML-DSA, hashAlg is required.
    assertNotRemoved(cert, shake256Hash, null);
    assertNotRemoved(cert, sha512Hash, null);

    // hashAlg present
    assertRemoved(cert, shake256Hash, HashAlgo.SHAKE256);
    assertRemoved(cert, sha512Hash, HashAlgo.SHA512);
    // hashAlg does not match certHash.
    assertNotRemoved(cert, sha512Hash, HashAlgo.SHAKE256);
  }

  @Test
  public void hashMismatchDoesNotRemove() {
    PendingCertificatePool pool = new PendingCertificatePool();
    ExtendedCertInfo info = certInfo(cert1);
    pool.addCertificate("tid1", BigInteger.ONE, info, future());

    // the entry stays in the pool since the hash does not match
    Assert.assertSame(PendingCertificatePool.RemoveResult.HASH_MISMATCH,
        remove(pool, "tid1", BigInteger.ONE, certHash(cert2)));
    Assert.assertSame(info, remove(pool, "tid1", BigInteger.ONE, certHash(cert1)).certInfo());
  }

  @Test
  public void unknownTransactionOrRequestId() {
    PendingCertificatePool pool = new PendingCertificatePool();
    pool.addCertificate("tid1", BigInteger.ONE, certInfo(cert1), future());

    Assert.assertSame(PendingCertificatePool.RemoveResult.NOT_FOUND,
        remove(pool, "tid2", BigInteger.ONE, certHash(cert1)));
    Assert.assertSame(PendingCertificatePool.RemoveResult.NOT_FOUND,
        remove(pool, "tid1", BigInteger.TWO, certHash(cert1)));
    Assert.assertNull(pool.removeCertificates("tid2"));
  }

  @Test
  public void removeAllOfATransaction() {
    PendingCertificatePool pool = new PendingCertificatePool();
    ExtendedCertInfo info1 = certInfo(cert1);
    ExtendedCertInfo info2 = certInfo(cert2);
    ExtendedCertInfo other = certInfo(cert1);
    pool.addCertificate("tid1", BigInteger.ONE, info1, future());
    pool.addCertificate("tid1", BigInteger.TWO, info2, future());
    pool.addCertificate("tid2", BigInteger.ONE, other, future());

    Set<ExtendedCertInfo> removed = pool.removeCertificates("tid1");
    Assert.assertEquals(Set.of(info1, info2), removed);
    Assert.assertNull(pool.removeCertificates("tid1"));
    Assert.assertSame(other, remove(pool, "tid2", BigInteger.ONE, certHash(cert1)).certInfo());
  }

  @Test
  public void alreadyIssuedCertificatesAreNotPooled() {
    PendingCertificatePool pool = new PendingCertificatePool();
    ExtendedCertInfo info = certInfo(cert1);
    info.setAlreadyIssued(true);
    pool.addCertificate("tid1", BigInteger.ONE, info, future());
    Assert.assertNull(pool.removeCertificates("tid1"));
  }

  @Test
  public void timeoutedCertificatesAreRemoved() {
    PendingCertificatePool pool = new PendingCertificatePool();
    Assert.assertNull("empty pool", pool.removeConfirmTimeoutedCertificates());

    ExtendedCertInfo expired1 = certInfo(cert1);
    ExtendedCertInfo expired2 = certInfo(cert2);
    ExtendedCertInfo pending = certInfo(cert2);
    long past = System.currentTimeMillis() - 1000;
    pool.addCertificate("tid1", BigInteger.ONE, expired1, past);
    pool.addCertificate("tid1", BigInteger.TWO, pending, future());
    pool.addCertificate("tid2", BigInteger.ONE, expired2, past);

    Assert.assertEquals(Set.of(expired1, expired2), pool.removeConfirmTimeoutedCertificates());
    // tid2 has no more entries, tid1 keeps the pending one
    Assert.assertNull(pool.removeCertificates("tid2"));
    Assert.assertEquals(Set.of(pending), pool.removeCertificates("tid1"));
    Assert.assertNull("empty pool", pool.removeConfirmTimeoutedCertificates());
  }

  @Test
  public void invalidArguments() {
    PendingCertificatePool pool = new PendingCertificatePool();
    Assert.assertThrows(RuntimeException.class,
        () -> pool.addCertificate(null, BigInteger.ONE, certInfo(cert1), future()));
    Assert.assertThrows(RuntimeException.class,
        () -> pool.addCertificate("tid", null, certInfo(cert1), future()));
    Assert.assertThrows(RuntimeException.class,
        () -> pool.removeCertificate("", BigInteger.ONE, new byte[20], null));
  }

  private static void assertRemoved(CertVariant cert, byte[] certHash, HashAlgo hashAlgo) {
    PendingCertificatePool pool = new PendingCertificatePool();
    ExtendedCertInfo info = certInfo(cert);
    pool.addCertificate("tid1", BigInteger.ONE, info, future());
    Assert.assertSame(info,
        pool.removeCertificate("tid1", BigInteger.ONE, certHash, hashAlgo).certInfo());
    Assert.assertNull("certificate still pending", pool.removeCertificates("tid1"));
  }

  private static void assertNotRemoved(CertVariant cert, byte[] certHash, HashAlgo hashAlgo) {
    PendingCertificatePool pool = new PendingCertificatePool();
    pool.addCertificate("tid1", BigInteger.ONE, certInfo(cert), future());
    Assert.assertSame(PendingCertificatePool.RemoveResult.HASH_MISMATCH,
        pool.removeCertificate("tid1", BigInteger.ONE, certHash, hashAlgo));
    // the certificate remains pending and will be revoked.
    Assert.assertEquals(1, pool.removeCertificates("tid1").size());
  }

  private static PendingCertificatePool.RemoveResult remove(
      PendingCertificatePool pool, String tid, BigInteger certReqId, byte[] certHash) {
    return pool.removeCertificate(tid, certReqId, certHash, null);
  }

  private static long future() {
    return System.currentTimeMillis() + 60_000;
  }

  /** certHash with the hash algorithm of the certificate signature. */
  private static byte[] certHash(CertVariant cert) {
    return PendingCertificatePool.getCertHashAlgo(cert).hash(cert.getEncoded());
  }

  private static ExtendedCertInfo certInfo(CertVariant cert) {
    return new ExtendedCertInfo(new CertWithDbId(cert), null, new NameId(1, "ca"), cert,
        new NameId(2, "profile"), new NameId(3, "requestor"));
  }

  private static CertVariant newCert(CertFormat format, KeySpec keySpec) throws Exception {
    KeystoreGenerationParameters params = new KeystoreGenerationParameters(PASSWORD);
    byte[] keystore = (format == CertFormat.X509)
        ? KeyUtil.generateX509KeyPair3(keySpec, params).keystore()
        : KeyUtil.generateC509KeyPair3(keySpec, params).keystore();
    return KeypairWithCert.fromPKCS12Keystore(
        new ByteArrayInputStream(keystore), PASSWORD, null, PASSWORD, (CertVariant) null)
        .certChain()[0];
  }

}
