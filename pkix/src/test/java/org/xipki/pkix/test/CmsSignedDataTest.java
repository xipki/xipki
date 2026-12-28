// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.pkix.test;

import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.cert.jcajce.JcaCertStore;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.cms.CMSProcessableByteArray;
import org.bouncycastle.cms.CMSSignedData;
import org.bouncycastle.cms.CMSSignedDataGenerator;
import org.bouncycastle.cms.SignerInformation;
import org.bouncycastle.cms.jcajce.JcaSignerInfoGeneratorBuilder;
import org.bouncycastle.cms.jcajce.JcaSimpleSignerInfoVerifierBuilder;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.bouncycastle.operator.jcajce.JcaDigestCalculatorProviderBuilder;
import org.junit.Assert;
import org.junit.BeforeClass;
import org.junit.Test;
import org.xipki.asn1.cms.Attributes;
import org.xipki.asn1.cms.CMSAlgorithmProtection;
import org.xipki.asn1.x509.Attribute;
import org.xipki.asn1.x509.X509Certificate;
import org.xipki.codec.asn1.Asn1Oid;
import org.xipki.codec.crypto.ContentSigner;
import org.xipki.codec.x509.AlgorithmIdentifier;
import org.xipki.crypto.core.HashAlgo;
import org.xipki.crypto.core.KeyInfoUtil;
import org.xipki.crypto.core.SignAlgo;
import org.xipki.pkix.cms.CmsSignedData;
import org.xipki.pkix.cms.CmsSigner;
import org.xipki.pkix.sign.SignatureSigner;
import org.xipki.pkix.util.KeyUtil;
import org.xipki.util.exception.PkixException;

import java.io.InputStream;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.spec.ECGenParameterSpec;
import java.util.Collections;
import java.util.Date;

/**
 * Tests {@link CmsSignedData} and {@link CmsSigner}: signing with several algorithms and
 * signers, the verification of the signature and the signed attributes (RFC 5652, RFC 6211),
 * tampering, and the interoperability with BouncyCastle and OpenSSL.
 *
 * @author Lijun Liao (xipki)
 */
public class CmsSignedDataTest {

  private static final byte[] CONTENT = "hello CMS signed data".getBytes(StandardCharsets.UTF_8);

  private static final Asn1Oid ID_DATA = new Asn1Oid("1.2.840.113549.1.7.1");

  private static final AlgorithmIdentifier SHA256 = HashAlgo.SHA256.algorithmIdentifier();

  private static final AlgorithmIdentifier SHA512 = HashAlgo.SHA512.algorithmIdentifier();

  private static KeyPair ecKey;

  private static java.security.cert.X509Certificate ecJceCert;

  private static X509Certificate ecCert;

  private static KeyPair rsaKey;

  private static X509Certificate rsaCert;

  private static KeyPair edKey;

  private static X509Certificate edCert;

  @BeforeClass
  public static void init() throws Exception {
    KeyPairGenerator ecGen = KeyPairGenerator.getInstance("EC");
    ecGen.initialize(new ECGenParameterSpec("secp256r1"));
    ecKey = ecGen.generateKeyPair();
    ecJceCert = selfSigned("CN=ec", ecKey, "SHA256withECDSA");
    ecCert = X509Certificate.fromEncoded(ecJceCert.getEncoded());

    KeyPairGenerator rsaGen = KeyPairGenerator.getInstance("RSA");
    rsaGen.initialize(2048);
    rsaKey = rsaGen.generateKeyPair();
    rsaCert = X509Certificate.fromEncoded(selfSigned("CN=rsa", rsaKey, "SHA256withRSA").getEncoded());

    edKey = KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
    edCert = X509Certificate.fromEncoded(selfSigned("CN=ed", edKey, "Ed25519").getEncoded());
  }

  @Test
  public void signAndVerifyEachAlgorithm() throws Exception {
    Object[][] cases = {
        {SignAlgo.ECDSA_SHA256, ecKey, ecCert, SHA256},
        {SignAlgo.RSA_SHA256, rsaKey, rsaCert, SHA256},
        {SignAlgo.RSAPSS_SHA256, rsaKey, rsaCert, SHA256},
        {SignAlgo.ED25519, edKey, edCert, SHA512}};
    for (Object[] c : cases) {
      SignAlgo algo = (SignAlgo) c[0];
      KeyPair kp = (KeyPair) c[1];
      X509Certificate cert = (X509Certificate) c[2];

      CmsSignedData sd = new CmsSignedData.Builder()
          .setContent(ID_DATA, CONTENT, true)
          .addCertificate(cert)
          .addSigner(signer(algo, kp), cert, (AlgorithmIdentifier) c[3], null, null)
          .build();

      CmsSignedData decoded = new CmsSignedData(sd.getEncoded());
      Assert.assertArrayEquals(algo.name(), CONTENT, decoded.getContent());
      Assert.assertEquals(ID_DATA, decoded.getContentType());
      Assert.assertEquals(1, decoded.getCertificates().size());
      Assert.assertEquals(1, decoded.getSigners().size());

      CmsSigner signer = decoded.getSigners().get(0);
      Assert.assertTrue(algo.name(), signer.matches(cert));
      Assert.assertFalse(algo.name(), signer.matches(cert == ecCert ? rsaCert : ecCert));
      Assert.assertTrue(algo.name(), signer.verify(KeyUtil.getContentVerifierFactory(
          kp.getPublic())));

      // the default signed attributes
      Attributes attrs = signer.getSignedAttributes();
      for (String oid : new String[]{"1.2.840.113549.1.9.3", "1.2.840.113549.1.9.4",
          "1.2.840.113549.1.9.5", "1.2.840.113549.1.9.52"}) {
        Assert.assertTrue(algo.name() + ": " + oid, attrs.hasAttribute(new Asn1Oid(oid)));
      }

      // BouncyCastle verifies it as well
      Assert.assertTrue(algo.name(), bcVerify(sd.getEncoded(), kp));
    }
  }

  @Test
  public void multipleSigners() throws Exception {
    CmsSignedData sd = new CmsSignedData(new CmsSignedData.Builder()
        .setContent(ID_DATA, CONTENT, true)
        .addSigner(signer(SignAlgo.ECDSA_SHA256, ecKey), ecCert, SHA256, null, null)
        .addSigner(signer(SignAlgo.ED25519, edKey), edCert, SHA512, null, null)
        .build().getEncoded());

    Assert.assertEquals(2, sd.getSigners().size());
    Assert.assertEquals("digest algorithms", 2,
        sd.getSignedData().getDigestAlgorithms().size());
    Assert.assertTrue(sd.getSigners().get(0)
        .verify(KeyUtil.getContentVerifierFactory(ecKey.getPublic())));
    Assert.assertTrue(sd.getSigners().get(1)
        .verify(KeyUtil.getContentVerifierFactory(edKey.getPublic())));
  }

  @Test
  public void withoutContent() throws Exception {
    // e.g. the SCEP CertRep with status FAILURE: the empty content is signed
    CmsSignedData sd = new CmsSignedData(new CmsSignedData.Builder()
        .addSigner(signer(SignAlgo.ECDSA_SHA256, ecKey), ecCert, SHA256, null, null)
        .build().getEncoded());
    Assert.assertNull(sd.getContent());
    Assert.assertTrue(sd.getSigners().get(0)
        .verify(KeyUtil.getContentVerifierFactory(ecKey.getPublic())));
  }

  @Test
  public void detachedContentIsNotEncapsulated() throws Exception {
    CmsSignedData sd = new CmsSignedData(new CmsSignedData.Builder()
        .setContent(ID_DATA, CONTENT, false)
        .addSigner(signer(SignAlgo.ECDSA_SHA256, ecKey), ecCert, SHA256, null, null)
        .build().getEncoded());
    Assert.assertNull(sd.getContent());
    Assert.assertNull(sd.getSignedData().getEncapContentInfo().getContent());
  }

  @Test
  public void wrongKeyOrTamperedContentRejected() throws Exception {
    byte[] encoded = new CmsSignedData.Builder()
        .setContent(ID_DATA, CONTENT, true)
        .addSigner(signer(SignAlgo.ECDSA_SHA256, ecKey), ecCert, SHA256, null, null)
        .build().getEncoded();

    // another key
    KeyPairGenerator ecGen = KeyPairGenerator.getInstance("EC");
    ecGen.initialize(new ECGenParameterSpec("secp256r1"));
    CmsSigner signer = new CmsSignedData(encoded).getSigners().get(0);
    Assert.assertFalse(signer.verify(KeyUtil.getContentVerifierFactory(
        ecGen.generateKeyPair().getPublic())));

    // tampered content: the message-digest attribute does not match
    String hex = org.xipki.codec.Hex.encode(encoded);
    String contentHex = org.xipki.codec.Hex.encode(CONTENT);
    Assert.assertEquals(1, hex.split(contentHex, -1).length - 1);
    byte[] tamperedContent = CONTENT.clone();
    tamperedContent[0] ^= 0x01;
    byte[] tampered = org.xipki.codec.Hex.decode(
        hex.replace(contentHex, org.xipki.codec.Hex.encode(tamperedContent)));
    CmsSigner tamperedSigner = new CmsSignedData(tampered).getSigners().get(0);
    Assert.assertThrows(PkixException.class, () -> tamperedSigner.verify(
        KeyUtil.getContentVerifierFactory(ecKey.getPublic())));
  }

  @Test
  public void invalidSignedAttributesRejected() throws Exception {
    // content-type attribute does not match the eContentType
    assertVerifyFails("content-type", new Attributes(Collections.singletonList(
        Attribute.ofCmsContentType(new Asn1Oid("1.2.840.113549.1.7.2")))), null);

    // message-digest attribute of another content
    assertVerifyFails("message-digest", new Attributes(Collections.singletonList(
        Attribute.ofMessageDigest(new byte[32]))), null);

    // cmsAlgorithmProtect with another digest algorithm
    assertVerifyFails("cmsAlgorithmProtect", new Attributes(Collections.singletonList(
        Attribute.ofCmsAlgorithmProtection(CMSAlgorithmProtection.ofSignatureAlgorithm(
            SHA512, SignAlgo.ECDSA_SHA256.algorithmIdentifier())))), null);

    // content-type as unsigned attribute
    assertVerifyFails("unsigned content-type", null, new Attributes(Collections.singletonList(
        Attribute.ofCmsContentType(ID_DATA))));
  }

  @Test
  public void malformedInputRejected() {
    Assert.assertThrows(PkixException.class, () -> new CmsSignedData(new byte[]{1, 2, 3}));
    // ContentInfo of type id-data
    Assert.assertThrows(PkixException.class, () -> new CmsSignedData(
        org.xipki.codec.Hex.decode("300f06092a864886f70d010701a0020400")));
  }

  // ---------------- interoperability ----------------

  @Test
  public void verifyBouncyCastleSignedData() throws Exception {
    BouncyCastleProvider bc = new BouncyCastleProvider();
    CMSSignedDataGenerator gen = new CMSSignedDataGenerator();
    gen.addSignerInfoGenerator(new JcaSignerInfoGeneratorBuilder(
        new JcaDigestCalculatorProviderBuilder().setProvider(bc).build())
        .build(new JcaContentSignerBuilder("SHA256withECDSA").setProvider(bc)
            .build(ecKey.getPrivate()), ecJceCert));
    gen.addCertificates(new JcaCertStore(Collections.singletonList(ecJceCert)));
    byte[] encoded = gen.generate(new CMSProcessableByteArray(CONTENT), true).getEncoded();

    CmsSignedData sd = new CmsSignedData(encoded);
    Assert.assertArrayEquals(CONTENT, sd.getContent());
    CmsSigner signer = sd.getSigners().get(0);
    Assert.assertTrue(signer.matches(ecCert));
    Assert.assertTrue(signer.verify(KeyUtil.getContentVerifierFactory(ecKey.getPublic())));
  }

  @Test
  public void verifyOpenSslSignedData() throws Exception {
    // openssl cms -sign -in data.txt -signer ee-rsa.pem -inkey ee-rsa.key -certfile ca.pem
    //   -nodetach
    byte[] encoded;
    try (InputStream is = getClass().getResourceAsStream("/cms/openssl-signed-rsa.der")) {
      encoded = is.readAllBytes();
    }
    CmsSignedData sd = new CmsSignedData(encoded);
    Assert.assertEquals("hello cms\n", new String(sd.getContent(), StandardCharsets.UTF_8));

    CmsSigner signer = sd.getSigners().get(0);
    X509Certificate signerCert = null;
    for (X509Certificate c : sd.getCertificates()) {
      if (signer.matches(c)) {
        signerCert = c;
      }
    }
    Assert.assertNotNull("signer certificate", signerCert);
    Assert.assertTrue(signer.verify(KeyUtil.getContentVerifierFactory(
        KeyInfoUtil.getPublicKey(signerCert.getSubjectPublicKeyInfo()))));
  }

  // ---------------- helpers ----------------

  private static void assertVerifyFails(String name, Attributes signed, Attributes unsigned)
      throws Exception {
    byte[] encoded = new CmsSignedData.Builder()
        .setContent(ID_DATA, CONTENT, true)
        .addSigner(signer(SignAlgo.ECDSA_SHA256, ecKey), ecCert, SHA256, signed, unsigned)
        .build().getEncoded();
    CmsSigner signer = new CmsSignedData(encoded).getSigners().get(0);
    try {
      boolean valid = signer.verify(KeyUtil.getContentVerifierFactory(ecKey.getPublic()));
      Assert.assertFalse(name + ": accepted", valid);
    } catch (PkixException e) {
      // expected
    }
  }

  private static ContentSigner signer(SignAlgo algo, KeyPair kp) throws Exception {
    return SignatureSigner.newContentSigner(algo, kp.getPrivate());
  }

  private static boolean bcVerify(byte[] encoded, KeyPair kp) throws Exception {
    SignerInformation si = new CMSSignedData(encoded).getSignerInfos()
        .getSigners().iterator().next();
    return si.verify(new JcaSimpleSignerInfoVerifierBuilder()
        .setProvider(new BouncyCastleProvider()).build(kp.getPublic()));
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
