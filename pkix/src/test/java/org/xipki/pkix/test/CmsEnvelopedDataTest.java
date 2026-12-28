// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.pkix.test;

import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.cms.CMSAlgorithm;
import org.bouncycastle.cms.CMSEnvelopedData;
import org.bouncycastle.cms.CMSEnvelopedDataGenerator;
import org.bouncycastle.cms.CMSProcessableByteArray;
import org.bouncycastle.cms.PasswordRecipientInformation;
import org.bouncycastle.cms.RecipientInformation;
import org.bouncycastle.cms.jcajce.JceCMSContentEncryptorBuilder;
import org.bouncycastle.cms.jcajce.JceKeyAgreeEnvelopedRecipient;
import org.bouncycastle.cms.jcajce.JceKeyAgreeRecipientInfoGenerator;
import org.bouncycastle.cms.jcajce.JceKeyTransEnvelopedRecipient;
import org.bouncycastle.cms.jcajce.JceKeyTransRecipientInfoGenerator;
import org.bouncycastle.cms.jcajce.JcePasswordEnvelopedRecipient;
import org.bouncycastle.cms.jcajce.JcePasswordRecipientInfoGenerator;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.junit.Assert;
import org.junit.BeforeClass;
import org.junit.Test;
import org.xipki.asn1.x509.X509Certificate;
import org.xipki.codec.asn1.Asn1OctetString;
import org.xipki.codec.asn1.Asn1Oid;
import org.xipki.codec.x509.AlgorithmIdentifier;
import org.xipki.codec.x509.RSAESOAEPParams;
import org.xipki.pkix.cms.CmsAlgorithm;
import org.xipki.pkix.cms.CmsEnvelopedData;
import org.xipki.pkix.cms.CmsRecipient;
import org.xipki.util.exception.PkixException;

import java.io.InputStream;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Provider;
import java.security.spec.ECGenParameterSpec;
import java.util.Date;

/**
 * Tests {@link CmsEnvelopedData}: the content encryption algorithms, the key transport, key
 * agreement and password recipients, wrong keys and passwords, tampered content, and the
 * interoperability with BouncyCastle and OpenSSL.
 *
 * @author Lijun Liao (xipki)
 */
public class CmsEnvelopedDataTest {

  private static final byte[] CONTENT = "hello CMS enveloped data".getBytes(StandardCharsets.UTF_8);

  private static final char[] PASSWORD = "secret".toCharArray();

  private static final AlgorithmIdentifier HMAC_SHA256 =
      AlgorithmIdentifier.ofNullParams(new Asn1Oid("1.2.840.113549.2.9"));

  private static final Provider BC = new BouncyCastleProvider();

  private static KeyPair rsaKey;

  private static java.security.cert.X509Certificate rsaJceCert;

  private static X509Certificate rsaCert;

  private static KeyPair ecKey;

  private static java.security.cert.X509Certificate ecJceCert;

  private static X509Certificate ecCert;

  private static KeyPair otherRsaKey;

  @BeforeClass
  public static void init() throws Exception {
    KeyPairGenerator rsaGen = KeyPairGenerator.getInstance("RSA");
    rsaGen.initialize(2048);
    rsaKey = rsaGen.generateKeyPair();
    otherRsaKey = rsaGen.generateKeyPair();
    rsaJceCert = selfSigned("CN=rsa", rsaKey, "SHA256withRSA");
    rsaCert = X509Certificate.fromEncoded(rsaJceCert.getEncoded());

    ecKey = ecKeyPair();
    ecJceCert = selfSigned("CN=ec", ecKey, "SHA256withECDSA");
    ecCert = X509Certificate.fromEncoded(ecJceCert.getEncoded());
  }

  // ---------------- content encryption ----------------

  @Test
  public void allContentEncryptionAlgorithms() throws Exception {
    Asn1Oid[] algs = {CmsAlgorithm.AES128_CBC, CmsAlgorithm.AES192_CBC, CmsAlgorithm.AES256_CBC,
        CmsAlgorithm.AES128_GCM, CmsAlgorithm.AES192_GCM, CmsAlgorithm.AES256_GCM,
        CmsAlgorithm.DES_EDE3_CBC};
    for (Asn1Oid alg : algs) {
      CmsEnvelopedData ed = new CmsEnvelopedData.Builder()
          .addKeyTransRecipient(rsaCert).build(alg, CONTENT);
      Assert.assertEquals(alg.getId(), alg, ed.getContentEncryptionAlgorithm().getAlgorithm());
      CmsEnvelopedData decoded = new CmsEnvelopedData(ed.getEncoded());
      Assert.assertArrayEquals(alg.getId(), CONTENT,
          decoded.getRecipient(rsaCert).decrypt(rsaKey.getPrivate()));
    }
  }

  @Test
  public void emptyAndLargeContent() throws Exception {
    byte[] large = new byte[100_000];
    for (int i = 0; i < large.length; i++) {
      large[i] = (byte) i;
    }
    for (byte[] content : new byte[][]{new byte[0], large}) {
      for (Asn1Oid alg : new Asn1Oid[]{CmsAlgorithm.AES256_CBC, CmsAlgorithm.AES256_GCM}) {
        CmsEnvelopedData ed = new CmsEnvelopedData.Builder()
            .addKeyTransRecipient(rsaCert).build(alg, content);
        Assert.assertArrayEquals(content, new CmsEnvelopedData(ed.getEncoded())
            .getRecipient(rsaCert).decrypt(rsaKey.getPrivate()));
      }
    }
  }

  @Test
  public void unsupportedContentEncryptionAlgorithm() {
    Assert.assertThrows(PkixException.class, () -> new CmsEnvelopedData.Builder()
        .addKeyTransRecipient(rsaCert).build(new Asn1Oid("1.2.3.4"), CONTENT));
    Assert.assertThrows(PkixException.class,
        () -> new CmsEnvelopedData.Builder().build(CmsAlgorithm.AES256_CBC, CONTENT));
  }

  // ---------------- recipients ----------------

  @Test
  public void keyTransOaep() throws Exception {
    // default parameters (SHA-1) and SHA-256
    // RFC 4055: the parameters are present, the empty SEQUENCE for the default values
    AlgorithmIdentifier oaepDefault = new AlgorithmIdentifier(CmsAlgorithm.RSA_OAEP,
        new RSAESOAEPParams().toAsn1Primitive());
    AlgorithmIdentifier sha256 =
        AlgorithmIdentifier.ofNullParams(new Asn1Oid("2.16.840.1.101.3.4.2.1"));
    AlgorithmIdentifier oaepSha256 = new AlgorithmIdentifier(CmsAlgorithm.RSA_OAEP,
        new RSAESOAEPParams(sha256, new AlgorithmIdentifier(new Asn1Oid("1.2.840.113549.1.1.8"),
            sha256.toAsn1Primitive()),
            // pSourceFunc: id-pSpecified with the empty label
            new AlgorithmIdentifier(new Asn1Oid("1.2.840.113549.1.1.9"),
                new Asn1OctetString(new byte[0]))).toAsn1Primitive());

    for (AlgorithmIdentifier alg : new AlgorithmIdentifier[]{oaepDefault, oaepSha256}) {
      CmsEnvelopedData ed = new CmsEnvelopedData.Builder()
          .addKeyTransRecipient(rsaCert, alg).build(CmsAlgorithm.AES256_GCM, CONTENT);
      Assert.assertArrayEquals(CONTENT, new CmsEnvelopedData(ed.getEncoded())
          .getRecipient(rsaCert).decrypt(rsaKey.getPrivate()));
      // BouncyCastle decrypts it as well
      Assert.assertArrayEquals(CONTENT, bcDecryptKeyTrans(ed.getEncoded()));
    }
  }

  @Test
  public void keyAgree() throws Exception {
    Asn1Oid[][] algs = {
        {CmsAlgorithm.ECDH_SHA256KDF, CmsAlgorithm.AES128_WRAP},
        {CmsAlgorithm.ECDH_SHA256KDF, CmsAlgorithm.AES256_WRAP},
        {CmsAlgorithm.ECDH_SHA384KDF, CmsAlgorithm.AES256_WRAP},
        {CmsAlgorithm.ECDH_SHA1KDF, CmsAlgorithm.AES128_WRAP}};
    for (Asn1Oid[] alg : algs) {
      String name = alg[0].getId() + "/" + alg[1].getId();
      CmsEnvelopedData ed = new CmsEnvelopedData.Builder()
          .addKeyAgreeRecipient(ecCert, alg[0], alg[1], ecKeyPair())
          .build(CmsAlgorithm.AES256_CBC, CONTENT);
      CmsRecipient recipient = new CmsEnvelopedData(ed.getEncoded()).getRecipient(ecCert);
      Assert.assertEquals(name, CmsRecipient.Type.KEY_AGREE, recipient.getType());
      Assert.assertArrayEquals(name, CONTENT, recipient.decrypt(ecKey.getPrivate()));
      // BouncyCastle decrypts it as well
      Assert.assertArrayEquals(name, CONTENT, bcDecryptKeyAgree(ed.getEncoded()));
    }

    Assert.assertThrows(IllegalArgumentException.class, () -> new CmsEnvelopedData.Builder()
        .addKeyAgreeRecipient(ecCert, new Asn1Oid("1.2.3.4"), CmsAlgorithm.AES128_WRAP,
            ecKeyPair()));
  }

  @Test
  public void passwordRecipient() throws Exception {
    Asn1Oid[] kekAlgs = {CmsAlgorithm.AES128_CBC, CmsAlgorithm.AES192_CBC,
        CmsAlgorithm.AES256_CBC, CmsAlgorithm.DES_EDE3_CBC};
    for (Asn1Oid kekAlg : kekAlgs) {
      CmsEnvelopedData ed = new CmsEnvelopedData.Builder()
          .addPasswordRecipient(PASSWORD, kekAlg, HMAC_SHA256, new byte[16], 1000)
          .build(CmsAlgorithm.AES256_CBC, CONTENT);
      CmsRecipient recipient = new CmsEnvelopedData(ed.getEncoded()).getRecipients().get(0);
      Assert.assertEquals(CmsRecipient.Type.PASSWORD, recipient.getType());
      Assert.assertArrayEquals(kekAlg.getId(), CONTENT, recipient.decrypt(PASSWORD));
      // BouncyCastle decrypts it as well
      Assert.assertArrayEquals(kekAlg.getId(), CONTENT, bcDecryptPassword(ed.getEncoded()));
    }

    // GCM is no RFC 3211 key encryption algorithm
    Assert.assertThrows(IllegalArgumentException.class, () -> new CmsEnvelopedData.Builder()
        .addPasswordRecipient(PASSWORD, CmsAlgorithm.AES256_GCM, HMAC_SHA256, new byte[16], 1));
  }

  @Test
  public void multipleRecipients() throws Exception {
    CmsEnvelopedData ed = new CmsEnvelopedData.Builder()
        .addKeyTransRecipient(rsaCert)
        .addKeyAgreeRecipient(ecCert, CmsAlgorithm.ECDH_SHA256KDF, CmsAlgorithm.AES256_WRAP,
            ecKeyPair())
        .addPasswordRecipient(PASSWORD, CmsAlgorithm.AES256_CBC, HMAC_SHA256, new byte[8], 100)
        .build(CmsAlgorithm.AES128_GCM, CONTENT);

    CmsEnvelopedData decoded = new CmsEnvelopedData(ed.getEncoded());
    Assert.assertEquals(3, decoded.getRecipients().size());
    Assert.assertEquals(CmsRecipient.Type.KEY_TRANS, decoded.getRecipient(rsaCert).getType());
    Assert.assertArrayEquals(CONTENT, decoded.getRecipient(rsaCert).decrypt(rsaKey.getPrivate()));
    Assert.assertArrayEquals(CONTENT, decoded.getRecipient(ecCert).decrypt(ecKey.getPrivate()));
    Assert.assertArrayEquals(CONTENT, decoded.getRecipients().get(2).decrypt(PASSWORD));

    // not a recipient
    X509Certificate other = X509Certificate.fromEncoded(
        selfSigned("CN=other", otherRsaKey, "SHA256withRSA").getEncoded());
    Assert.assertNull(decoded.getRecipient(other));
  }

  // ---------------- wrong keys, wrong passwords, tampering ----------------

  @Test
  public void wrongKeyOrPasswordRejected() throws Exception {
    CmsEnvelopedData ed = new CmsEnvelopedData(new CmsEnvelopedData.Builder()
        .addKeyTransRecipient(rsaCert)
        .addPasswordRecipient(PASSWORD, CmsAlgorithm.AES256_CBC, HMAC_SHA256, new byte[8], 100)
        .build(CmsAlgorithm.AES256_GCM, CONTENT).getEncoded());

    CmsRecipient ktri = ed.getRecipient(rsaCert);
    CmsRecipient pwri = ed.getRecipients().get(1);
    Assert.assertThrows(PkixException.class, () -> ktri.decrypt(otherRsaKey.getPrivate()));
    Assert.assertThrows(PkixException.class, () -> pwri.decrypt("wrong".toCharArray()));
    // the recipient type and the decryption method do not match
    Assert.assertThrows(PkixException.class, () -> ktri.decrypt(PASSWORD));
    Assert.assertThrows(PkixException.class, () -> pwri.decrypt(rsaKey.getPrivate()));
  }

  /**
   * The encrypted key is not less than the modulus of the wrong key: the RSA cipher may throw a
   * RuntimeException.
   */
  @Test
  public void wrongKeyWithSmallerModulusRejected() throws Exception {
    KeyPairGenerator rsaGen = KeyPairGenerator.getInstance("RSA");
    rsaGen.initialize(1024);
    KeyPair smallRsaKey = rsaGen.generateKeyPair();
    CmsRecipient recipient = new CmsEnvelopedData(new CmsEnvelopedData.Builder()
        .addKeyTransRecipient(rsaCert).build(CmsAlgorithm.AES256_GCM, CONTENT).getEncoded())
        .getRecipient(rsaCert);
    Assert.assertThrows(PkixException.class, () -> recipient.decrypt(smallRsaKey.getPrivate()));
  }

  @Test
  public void tamperedContentRejected() throws Exception {
    for (Asn1Oid alg : new Asn1Oid[]{CmsAlgorithm.AES256_GCM, CmsAlgorithm.AES256_CBC}) {
      byte[] encoded = new CmsEnvelopedData.Builder()
          .addKeyTransRecipient(rsaCert).build(alg, CONTENT).getEncoded();
      // the encrypted content is at the end: flip a bit in the last byte
      encoded[encoded.length - 1] ^= 0x01;
      CmsRecipient recipient = new CmsEnvelopedData(encoded).getRecipient(rsaCert);
      if (alg.equals(CmsAlgorithm.AES256_GCM)) {
        // authenticated encryption: tampering is detected
        Assert.assertThrows(alg.getId(), PkixException.class,
            () -> recipient.decrypt(rsaKey.getPrivate()));
      } else {
        // CBC: the padding check fails, or the content is different
        try {
          Assert.assertFalse(alg.getId(), java.util.Arrays.equals(CONTENT,
              recipient.decrypt(rsaKey.getPrivate())));
        } catch (PkixException e) {
          // expected as well
        }
      }
    }
  }

  @Test
  public void malformedInputRejected() {
    Assert.assertThrows(PkixException.class, () -> new CmsEnvelopedData(new byte[]{0x30, 0x00}));
    Assert.assertThrows(PkixException.class, () -> new CmsEnvelopedData(new byte[]{1, 2, 3}));
  }

  // ---------------- interoperability ----------------

  @Test
  public void decryptBouncyCastleEnvelopedData() throws Exception {
    CMSEnvelopedDataGenerator gen = new CMSEnvelopedDataGenerator();
    gen.addRecipientInfoGenerator(new JceKeyTransRecipientInfoGenerator(rsaJceCert)
        .setProvider(BC));
    JceKeyAgreeRecipientInfoGenerator kari = new JceKeyAgreeRecipientInfoGenerator(
        CMSAlgorithm.ECDH_SHA256KDF, ecKey.getPrivate(), ecKey.getPublic(),
        CMSAlgorithm.AES256_WRAP).setProvider(BC);
    kari.addRecipient(ecJceCert);
    gen.addRecipientInfoGenerator(kari);
    JcePasswordRecipientInfoGenerator pwriGen = new JcePasswordRecipientInfoGenerator(
        CMSAlgorithm.AES256_CBC, PASSWORD).setProvider(BC);
    pwriGen.setSaltAndIterationCount(new byte[16], 1000);
    gen.addRecipientInfoGenerator(pwriGen);
    byte[] encoded = gen.generate(new CMSProcessableByteArray(CONTENT),
        new JceCMSContentEncryptorBuilder(CMSAlgorithm.AES256_CBC).setProvider(BC).build())
        .getEncoded();

    CmsEnvelopedData ed = new CmsEnvelopedData(encoded);
    Assert.assertArrayEquals("ktri", CONTENT,
        ed.getRecipient(rsaCert).decrypt(rsaKey.getPrivate()));
    Assert.assertArrayEquals("kari", CONTENT,
        ed.getRecipient(ecCert).decrypt(ecKey.getPrivate()));
    CmsRecipient pwri = null;
    for (CmsRecipient r : ed.getRecipients()) {
      if (r.getType() == CmsRecipient.Type.PASSWORD) {
        pwri = r;
      }
    }
    Assert.assertNotNull("pwri", pwri);
    Assert.assertArrayEquals("pwri", CONTENT, pwri.decrypt(PASSWORD));
  }

  @Test
  public void decryptOpenSslPasswordEnvelopedData() throws Exception {
    // openssl cms -encrypt -in data.txt -aes-256-cbc -pwri_password secret
    byte[] encoded;
    try (InputStream is = getClass().getResourceAsStream(
        "/cms/openssl-enveloped-pwri-secret.der")) {
      encoded = is.readAllBytes();
    }
    CmsRecipient pwri = new CmsEnvelopedData(encoded).getRecipients().get(0);
    Assert.assertEquals(CmsRecipient.Type.PASSWORD, pwri.getType());
    Assert.assertEquals("hello cms\n", new String(pwri.decrypt(PASSWORD), StandardCharsets.UTF_8));
  }

  // ---------------- helpers ----------------

  private static byte[] bcDecryptKeyTrans(byte[] encoded) throws Exception {
    RecipientInformation ri = new CMSEnvelopedData(encoded).getRecipientInfos()
        .getRecipients().iterator().next();
    return ri.getContent(new JceKeyTransEnvelopedRecipient(rsaKey.getPrivate()).setProvider(BC));
  }

  private static byte[] bcDecryptKeyAgree(byte[] encoded) throws Exception {
    RecipientInformation ri = new CMSEnvelopedData(encoded).getRecipientInfos()
        .getRecipients().iterator().next();
    return ri.getContent(new JceKeyAgreeEnvelopedRecipient(ecKey.getPrivate()).setProvider(BC));
  }

  private static byte[] bcDecryptPassword(byte[] encoded) throws Exception {
    PasswordRecipientInformation ri = (PasswordRecipientInformation) new CMSEnvelopedData(encoded)
        .getRecipientInfos().getRecipients().iterator().next();
    return ri.getContent(new JcePasswordEnvelopedRecipient(PASSWORD).setProvider(BC));
  }

  private static KeyPair ecKeyPair() throws Exception {
    KeyPairGenerator ecGen = KeyPairGenerator.getInstance("EC");
    ecGen.initialize(new ECGenParameterSpec("secp256r1"));
    return ecGen.generateKeyPair();
  }

  private static java.security.cert.X509Certificate selfSigned(String subject, KeyPair keyPair, String sigAlg)
      throws Exception {
    org.bouncycastle.asn1.x500.X500Name name = new org.bouncycastle.asn1.x500.X500Name(subject);
    Date notBefore = new Date(System.currentTimeMillis() - 60_000);
    Date notAfter = new Date(System.currentTimeMillis() + 86_400_000);
    X509CertificateHolder holder = new JcaX509v3CertificateBuilder(name,
        BigInteger.valueOf(System.nanoTime()), notBefore, notAfter, name, keyPair.getPublic())
        .build(new JcaContentSignerBuilder(sigAlg).build(keyPair.getPrivate()));
    return new JcaX509CertificateConverter().getCertificate(holder);
  }

}
