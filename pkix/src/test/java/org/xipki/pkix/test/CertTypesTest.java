// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.pkix.test;

import org.bouncycastle.asn1.nist.NISTObjectIdentifiers;
import org.bouncycastle.asn1.oiw.OIWObjectIdentifiers;
import org.bouncycastle.asn1.x509.BasicConstraints;
import org.bouncycastle.asn1.x509.CRLNumber;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.KeyPurposeId;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.cert.X509v2CRLBuilder;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.cert.ocsp.CertificateID;
import org.bouncycastle.operator.DigestCalculatorProvider;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.bouncycastle.operator.jcajce.JcaDigestCalculatorProviderBuilder;
import org.junit.Assert;
import org.junit.BeforeClass;
import org.junit.Test;
import org.xipki.asn1.x509.X509Certificate;
import org.xipki.asn1.x509.X509CertificateList;
import org.xipki.c509.cert.C509Certificate;
import org.xipki.c509.crl.C509CRLBuilder;
import org.xipki.c509.crl.C509CertificateList;
import org.xipki.codec.json.JsonBuilder;
import org.xipki.codec.json.JsonParser;
import org.xipki.crypto.core.HashAlgo;
import org.xipki.pkix.cert.C509Cert;
import org.xipki.pkix.cert.C509Crl;
import org.xipki.pkix.cert.CertRevocationInfo;
import org.xipki.pkix.cert.CrlReason;
import org.xipki.pkix.cert.JceX509Certificate;
import org.xipki.pkix.cert.KeyUsage;
import org.xipki.pkix.cert.X509Cert;
import org.xipki.pkix.cert.X509Crl;
import org.xipki.pkix.cert.X509IssuerHash;
import org.xipki.pkix.util.KeyUtil;

import java.io.ByteArrayInputStream;
import java.io.InputStream;
import java.math.BigInteger;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Signature;
import java.security.SignatureException;
import java.security.cert.CertificateExpiredException;
import java.security.cert.CertificateFactory;
import java.security.cert.CertificateNotYetValidException;
import java.security.spec.ECGenParameterSpec;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Date;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

/**
 * Tests the certificate types of {@code org.xipki.pkix.cert}: {@link JceX509Certificate} against
 * the JDK implementation, {@link X509IssuerHash} against BouncyCastle, and
 * {@link CertRevocationInfo}, {@link CrlReason}, {@link KeyUsage} and {@link X509Crl}.
 *
 * @author Lijun Liao (xipki)
 */
public class CertTypesTest {

  private static final String[] VECTORS = {"cert-ca-ec.der", "cert-ee-rsa.der",
      "cert-ee-rsapss.der", "cert-ee-ed25519.der", "cert-ee-ec-sha384.der"};

  private static KeyPair caKey;

  private static java.security.cert.X509Certificate caCert;

  private static KeyPair eeKey;

  /** Signed by caCert, with critical and non-critical extensions. */
  private static java.security.cert.X509Certificate eeCert;

  @BeforeClass
  public static void init() throws Exception {
    KeyPairGenerator ecGen = KeyPairGenerator.getInstance("EC");
    ecGen.initialize(new ECGenParameterSpec("secp256r1"));
    caKey = ecGen.generateKeyPair();
    eeKey = ecGen.generateKeyPair();

    org.bouncycastle.asn1.x500.X500Name caName =
        new org.bouncycastle.asn1.x500.X500Name("CN=Test CA, O=xipki, C=DE");
    Date notBefore = new Date(System.currentTimeMillis() - 60_000);
    Date notAfter = new Date(System.currentTimeMillis() + 86_400_000);

    JcaX509v3CertificateBuilder caBuilder = new JcaX509v3CertificateBuilder(caName,
        BigInteger.ONE, notBefore, notAfter, caName, caKey.getPublic());
    caBuilder.addExtension(Extension.basicConstraints, true, new BasicConstraints(0));
    caBuilder.addExtension(Extension.keyUsage, true, new org.bouncycastle.asn1.x509.KeyUsage(
        org.bouncycastle.asn1.x509.KeyUsage.keyCertSign
            | org.bouncycastle.asn1.x509.KeyUsage.cRLSign));
    caCert = toJce(caBuilder.build(signer(caKey)));

    JcaX509v3CertificateBuilder eeBuilder = new JcaX509v3CertificateBuilder(caName,
        new BigInteger("123456789abcdef", 16), notBefore, notAfter,
        new org.bouncycastle.asn1.x500.X500Name("CN=ee.example.com"), eeKey.getPublic());
    eeBuilder.addExtension(Extension.basicConstraints, false, new BasicConstraints(false));
    // only digitalSignature: the bit string is shorter than 9 bits
    eeBuilder.addExtension(Extension.keyUsage, true, new org.bouncycastle.asn1.x509.KeyUsage(
        org.bouncycastle.asn1.x509.KeyUsage.digitalSignature));
    eeBuilder.addExtension(Extension.extendedKeyUsage, false,
        new org.bouncycastle.asn1.x509.ExtendedKeyUsage(KeyPurposeId.id_kp_serverAuth));
    eeCert = toJce(eeBuilder.build(signer(caKey)));
  }

  // ---------------- JceX509Certificate ----------------

  @Test
  public void jceCertificateMatchesJdk() throws Exception {
    List<byte[]> certs = new ArrayList<>();
    for (String v : VECTORS) {
      certs.add(read(v));
    }
    certs.add(caCert.getEncoded());
    certs.add(eeCert.getEncoded());

    CertificateFactory cf = CertificateFactory.getInstance("X.509");
    StringBuilder diffs = new StringBuilder();
    for (byte[] encoded : certs) {
      java.security.cert.X509Certificate jdk = (java.security.cert.X509Certificate) cf.generateCertificate(
          new ByteArrayInputStream(encoded));
      JceX509Certificate ours = new JceX509Certificate(X509Certificate.fromEncoded(encoded));
      String n = jdk.getSubjectX500Principal().getName();

      diff(diffs, n, "version", jdk.getVersion(), ours.getVersion());
      diff(diffs, n, "serialNumber", jdk.getSerialNumber(), ours.getSerialNumber());
      diff(diffs, n, "issuer", jdk.getIssuerX500Principal(), ours.getIssuerX500Principal());
      diff(diffs, n, "subject", jdk.getSubjectX500Principal(), ours.getSubjectX500Principal());
      diff(diffs, n, "notBefore", jdk.getNotBefore(), ours.getNotBefore());
      diff(diffs, n, "notAfter", jdk.getNotAfter(), ours.getNotAfter());
      diff(diffs, n, "tbsCertificate", jdk.getTBSCertificate(), ours.getTBSCertificate());
      diff(diffs, n, "signature", jdk.getSignature(), ours.getSignature());
      diff(diffs, n, "sigAlgOID", jdk.getSigAlgOID(), ours.getSigAlgOID());
      diff(diffs, n, "sigAlgParams", jdk.getSigAlgParams(), ours.getSigAlgParams());
      diff(diffs, n, "keyUsage", jdk.getKeyUsage(), ours.getKeyUsage());
      diff(diffs, n, "basicConstraints", jdk.getBasicConstraints(), ours.getBasicConstraints());
      diff(diffs, n, "criticalExtensionOIDs", nullToEmpty(jdk.getCriticalExtensionOIDs()),
          ours.getCriticalExtensionOIDs());
      diff(diffs, n, "nonCriticalExtensionOIDs", nullToEmpty(jdk.getNonCriticalExtensionOIDs()),
          ours.getNonCriticalExtensionOIDs());
      for (String oid : ours.getNonCriticalExtensionOIDs()) {
        diff(diffs, n, "extensionValue " + oid, jdk.getExtensionValue(oid),
            ours.getExtensionValue(oid));
      }
      diff(diffs, n, "extensionValue 1.2.3.4", null, ours.getExtensionValue("1.2.3.4"));
      diff(diffs, n, "publicKey", jdk.getPublicKey().getEncoded(),
          ours.getPublicKey().getEncoded());
      diff(diffs, n, "encoded", encoded, ours.getEncoded());
      // the JDK names the algorithms differently, e.g. RSASSA-PSS
      Assert.assertFalse(n, ours.getSigAlgName().isEmpty());
    }
    Assert.assertEquals("differences to the JDK", "", diffs.toString());
  }

  private static void diff(StringBuilder diffs, String cert, String field, Object jdk,
                           Object ours) {
    boolean equal = (jdk instanceof byte[] && ours instanceof byte[])
        ? Arrays.equals((byte[]) jdk, (byte[]) ours)
        : (jdk instanceof boolean[] && ours instanceof boolean[])
        ? Arrays.equals((boolean[]) jdk, (boolean[]) ours)
        : java.util.Objects.equals(jdk, ours);
    if (!equal) {
      diffs.append("\n").append(cert).append(": ").append(field).append(": JDK ")
          .append(str(jdk)).append(", ours ").append(str(ours));
    }
  }

  private static String str(Object o) {
    return o instanceof boolean[] ? Arrays.toString((boolean[]) o)
        : o instanceof byte[] ? org.xipki.codec.Hex.encode((byte[]) o) : String.valueOf(o);
  }

  @Test
  public void jceCertificateVerify() throws Exception {
    JceX509Certificate ee = new JceX509Certificate(X509Certificate.fromEncoded(eeCert.getEncoded()));
    String provider = Signature.getInstance("SHA256withECDSA").getProvider().getName();

    // signed by the CA
    ee.verify(caKey.getPublic());
    ee.verify(caKey.getPublic(), provider);

    // not signed by the EE key itself
    Assert.assertThrows(SignatureException.class, () -> ee.verify(eeKey.getPublic()));
    Assert.assertThrows("verify(key, provider) must use the given key",
        SignatureException.class, () -> ee.verify(eeKey.getPublic(), provider));

    // a self-signed certificate is not verified with another key
    JceX509Certificate ca = new JceX509Certificate(X509Certificate.fromEncoded(caCert.getEncoded()));
    Assert.assertThrows(SignatureException.class, () -> ca.verify(eeKey.getPublic()));
    Assert.assertThrows("verify(key, provider) must use the given key",
        SignatureException.class, () -> ca.verify(eeKey.getPublic(), provider));
  }

  @Test
  public void jceCertificateValidity() throws Exception {
    JceX509Certificate ee = new JceX509Certificate(X509Certificate.fromEncoded(eeCert.getEncoded()));
    ee.checkValidity();
    ee.checkValidity(ee.getNotBefore());
    ee.checkValidity(ee.getNotAfter());
    Assert.assertThrows(CertificateNotYetValidException.class,
        () -> ee.checkValidity(new Date(ee.getNotBefore().getTime() - 1000)));
    Assert.assertThrows(CertificateExpiredException.class,
        () -> ee.checkValidity(new Date(ee.getNotAfter().getTime() + 1000)));
  }

  // ---------------- X509IssuerHash ----------------

  @Test
  public void issuerHashMatchesBouncyCastle() throws Exception {
    X509Cert issuer = new X509Cert(null, caCert.getEncoded());
    DigestCalculatorProvider dcp = new JcaDigestCalculatorProviderBuilder().build();
    Object[][] algs = {
        {HashAlgo.SHA1, new org.bouncycastle.asn1.x509.AlgorithmIdentifier(
            OIWObjectIdentifiers.idSHA1)},
        {HashAlgo.SHA256, new org.bouncycastle.asn1.x509.AlgorithmIdentifier(
            NISTObjectIdentifiers.id_sha256)}};

    for (Object[] alg : algs) {
      HashAlgo hashAlgo = (HashAlgo) alg[0];
      CertificateID bc = new CertificateID(
          dcp.get((org.bouncycastle.asn1.x509.AlgorithmIdentifier) alg[1]),
          new X509CertificateHolder(caCert.getEncoded()), BigInteger.ONE);

      X509IssuerHash hash = new X509IssuerHash(hashAlgo, issuer);
      Assert.assertArrayEquals(hashAlgo.name(), bc.getIssuerNameHash(), hash.issuerNameHash());
      Assert.assertArrayEquals(hashAlgo.name(), bc.getIssuerKeyHash(), hash.issuerKeyHash());
      Assert.assertTrue(hash.match(hashAlgo, bc.getIssuerNameHash(), bc.getIssuerKeyHash()));
      Assert.assertFalse(hash.match(hashAlgo, bc.getIssuerKeyHash(), bc.getIssuerNameHash()));
      Assert.assertFalse(hash.match(hashAlgo == HashAlgo.SHA1 ? HashAlgo.SHA256 : HashAlgo.SHA1,
          bc.getIssuerNameHash(), bc.getIssuerKeyHash()));

      X509IssuerHash copy = new X509IssuerHash(hashAlgo, hash.issuerNameHash(),
          hash.issuerKeyHash());
      Assert.assertTrue(copy.match(hashAlgo, hash.issuerNameHash(), hash.issuerKeyHash()));
    }

    // wrong hash length
    Assert.assertThrows(IllegalArgumentException.class,
        () -> new X509IssuerHash(HashAlgo.SHA256, new byte[20], new byte[32]));
  }

  // ---------------- CertRevocationInfo, CrlReason, KeyUsage ----------------

  @Test
  public void revocationInfoEncoding() throws Exception {
    Instant revocation = Instant.parse("2026-01-02T03:04:05Z");
    Instant invalidity = Instant.parse("2025-12-31T00:00:00Z");
    for (CrlReason reason : CrlReason.values()) {
      CertRevocationInfo info = new CertRevocationInfo(reason, revocation, invalidity);
      Assert.assertEquals(reason.name(), info, CertRevocationInfo.fromEncoded(info.encode()));
      // JSON text round trip
      Assert.assertEquals(reason.name(), info, CertRevocationInfo.parse(
          JsonParser.parseMap(JsonBuilder.toJson(info.toCodec()), false)));
      Assert.assertEquals(info.hashCode(),
          CertRevocationInfo.fromEncoded(info.encode()).hashCode());

      CertRevocationInfo noInvalidity = new CertRevocationInfo(reason.code(), revocation);
      Assert.assertEquals(reason, noInvalidity.reason());
      Assert.assertEquals(noInvalidity,
          CertRevocationInfo.fromEncoded(noInvalidity.encode()));
      Assert.assertNotEquals(info, noInvalidity);
    }

    Assert.assertThrows(IllegalArgumentException.class, () -> new CertRevocationInfo(7));
    Assert.assertThrows(IllegalArgumentException.class, () -> new CertRevocationInfo(11));
  }

  @Test
  public void crlReason() {
    for (CrlReason r : CrlReason.values()) {
      Assert.assertSame(r, CrlReason.forReasonCode(r.code()));
      Assert.assertSame(r, CrlReason.forReason(r.asn1()));
      Assert.assertSame(r, CrlReason.forNameOrText(r.name()));
      Assert.assertSame(r, CrlReason.forNameOrText(r.description()));
      Assert.assertSame(r, CrlReason.forNameOrText(r.description().toUpperCase()));
      Assert.assertSame(r, CrlReason.forNameOrText(Integer.toString(r.code())));
      Assert.assertEquals(r != CrlReason.REMOVE_FROM_CRL,
          CrlReason.isC509RevocationCode(r.code()));
    }
    Assert.assertFalse(CrlReason.isC509RevocationCode(7));
    Assert.assertThrows(IllegalArgumentException.class, () -> CrlReason.forNameOrText("foo"));
    Assert.assertThrows(IllegalArgumentException.class, () -> CrlReason.forReasonCode(7));
    // a client may not request CA_COMPROMISE
    Assert.assertFalse(CrlReason.PERMITTED_CLIENT_CRLREASONS.contains(CrlReason.CA_COMPROMISE));
  }

  @Test
  public void keyUsage() {
    for (KeyUsage ku : KeyUsage.values()) {
      Assert.assertSame(ku, KeyUsage.getKeyUsage(ku.getName()));
      Assert.assertSame(ku, KeyUsage.getKeyUsage(" " + ku.getName().toUpperCase() + " "));
    }
    // alias
    Assert.assertSame(KeyUsage.contentCommitment, KeyUsage.getKeyUsage("nonRepudiation"));
    Assert.assertThrows(IllegalArgumentException.class, () -> KeyUsage.getKeyUsage("sign"));
  }

  // ---------------- X509Crl ----------------

  @Test
  public void crl() throws Exception {
    Date thisUpdate = new Date((System.currentTimeMillis() / 1000) * 1000);
    Date nextUpdate = new Date(thisUpdate.getTime() + 86_400_000);
    X509v2CRLBuilder b = new X509v2CRLBuilder(
        new X509CertificateHolder(caCert.getEncoded()).getSubject(), thisUpdate);
    b.setNextUpdate(nextUpdate);
    b.addExtension(Extension.cRLNumber, false, new CRLNumber(BigInteger.valueOf(42)));
    b.addExtension(Extension.deltaCRLIndicator, true, new CRLNumber(BigInteger.valueOf(40)));
    b.addCRLEntry(BigInteger.TEN, thisUpdate, 1);
    byte[] encoded = b.build(signer(caKey)).getEncoded();

    X509Crl crl = new X509Crl(X509CertificateList.fromEncoded(encoded));
    Assert.assertEquals(BigInteger.valueOf(42), crl.crlNumber());
    Assert.assertEquals(BigInteger.valueOf(40), crl.baseCrlNumber());
    Assert.assertEquals(thisUpdate.toInstant(), crl.thisUpdate());
    Assert.assertEquals(nextUpdate.toInstant(), crl.nextUpdate());
    Assert.assertEquals(new X509Cert(null, caCert.getEncoded()).subject(), crl.issuer());
    Assert.assertArrayEquals(encoded, crl.getEncoded());

    X509Crl same = new X509Crl(X509CertificateList.fromEncoded(encoded), encoded);
    Assert.assertEquals(crl, same);
    Assert.assertEquals(crl.hashCode(), same.hashCode());
    Assert.assertNotNull(crl.toString());

    // without CRL number and delta indicator
    X509v2CRLBuilder b2 = new X509v2CRLBuilder(
        new X509CertificateHolder(caCert.getEncoded()).getSubject(), thisUpdate);
    X509Crl plain = new X509Crl(X509CertificateList.fromEncoded(
        b2.build(signer(caKey)).getEncoded()));
    Assert.assertNull(plain.crlNumber());
    Assert.assertNull(plain.baseCrlNumber());
    Assert.assertNull(plain.nextUpdate());
    Assert.assertNotEquals(crl, plain);
  }

  // ---------------- C509Crl ----------------

  @Test
  public void c509Crl() throws Exception {
    C509Certificate c509CaCert = C509TestUtil.selfSigned("CN=Test CA,O=xipki,C=DE", caKey);
    Instant thisUpdate = Instant.now().truncatedTo(ChronoUnit.SECONDS);
    Instant nextUpdate = thisUpdate.plus(1, ChronoUnit.DAYS);
    org.xipki.codec.crypto.ContentSigner c509Signer =
        KeyUtil.getSigner(caKey.getPrivate(), caKey.getPublic()).contentSigner();

    C509CRLBuilder b = new C509CRLBuilder(42, c509CaCert, thisUpdate, nextUpdate).deltaOf(40);
    b.group(true, true, true).revoked(BigInteger.TEN, thisUpdate, 1);
    byte[] encoded = b.build(c509Signer).getEncoded();

    C509Crl crl = new C509Crl(C509CertificateList.parse(encoded));
    Assert.assertEquals(BigInteger.valueOf(42), crl.crlNumber());
    Assert.assertEquals(BigInteger.valueOf(40), crl.baseCrlNumber());
    Assert.assertEquals(thisUpdate, crl.thisUpdate());
    Assert.assertEquals(nextUpdate, crl.nextUpdate());
    Assert.assertEquals(new C509Cert(c509CaCert).subject(), crl.issuer().c509Name());
    Assert.assertArrayEquals(encoded, crl.getEncoded());

    C509Crl same = new C509Crl(C509CertificateList.parse(encoded), encoded);
    Assert.assertEquals(crl, same);
    Assert.assertEquals(crl.hashCode(), same.hashCode());
    Assert.assertNotNull(crl.toString());

    // without delta indicator; the CRL number and nextUpdate are mandatory
    C509Crl plain = new C509Crl(C509CertificateList.parse(
        new C509CRLBuilder(43, c509CaCert, thisUpdate, nextUpdate).build(c509Signer)
            .getEncoded()));
    Assert.assertEquals(BigInteger.valueOf(43), plain.crlNumber());
    Assert.assertNull(plain.baseCrlNumber());
    Assert.assertEquals(nextUpdate, plain.nextUpdate());
    Assert.assertNotEquals(crl, plain);
  }

  // ---------------- helpers ----------------

  private static Set<String> nullToEmpty(Set<String> set) {
    return set == null ? new HashSet<>() : set;
  }

  private static byte[] read(String name) throws Exception {
    try (InputStream is = CertTypesTest.class.getResourceAsStream("/certs/" + name)) {
      return is.readAllBytes();
    }
  }

  private static org.bouncycastle.operator.ContentSigner signer(KeyPair kp) throws Exception {
    return new JcaContentSignerBuilder("SHA256withECDSA").build(kp.getPrivate());
  }

  private static java.security.cert.X509Certificate toJce(X509CertificateHolder holder) throws Exception {
    return new JcaX509CertificateConverter().getCertificate(holder);
  }

}
