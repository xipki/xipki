// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.pkix.test;

import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.junit.AfterClass;
import org.junit.Assert;
import org.junit.BeforeClass;
import org.junit.Test;
import org.xipki.asn1.pkcs10.CertificationRequest;
import org.xipki.codec.Base64;
import org.xipki.codec.exception.GenerationException;
import org.xipki.codec.x509.SubjectPublicKeyInfo;
import org.xipki.crypto.core.SignAlgo;
import org.xipki.pkix.Securities;
import org.xipki.pkix.SecurityFactory;
import org.xipki.pkix.cert.CertVariant;
import org.xipki.pkix.cert.CsrVariant;
import org.xipki.pkix.cert.SubjectPublicKeyInfoVariant;
import org.xipki.pkix.cert.X509Cert;
import org.xipki.pkix.sign.AlgorithmValidator;
import org.xipki.pkix.sign.ConcurrentSigner;
import org.xipki.pkix.sign.SignatureSigner;
import org.xipki.pkix.sign.SignerConf;
import org.xipki.pkix.util.CertUtil;

import java.io.ByteArrayOutputStream;
import java.math.BigInteger;
import java.nio.file.Files;
import java.security.InvalidKeyException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.cert.X509Certificate;
import java.security.spec.ECGenParameterSpec;
import java.util.Collections;
import java.util.Date;

/**
 * Tests the security factory created by {@link Securities}: the signer is checked against its
 * certificate, and the proof-of-possession (POP) of CSRs.
 *
 * @author Lijun Liao (xipki)
 */
public class SecurityFactoryImplTest {

  private static final String PASSWORD = "p12-secret";

  private static final org.xipki.asn1.x500.X500Name SUBJECT =
      new org.xipki.asn1.x500.X500Name("CN=pop test");

  private static Securities securities;

  private static SecurityFactory factory;

  private static KeyPair key1;

  private static KeyPair key2;

  private static X509Certificate cert1;

  private static X509Certificate cert2;

  @BeforeClass
  public static void init() throws Exception {
    securities = new Securities();
    securities.init(null, Files.createTempDirectory("xipki-securities-").toString());
    factory = securities.securityFactory();

    KeyPairGenerator gen = KeyPairGenerator.getInstance("EC");
    gen.initialize(new ECGenParameterSpec("secp256r1"));
    key1 = gen.generateKeyPair();
    key2 = gen.generateKeyPair();
    cert1 = selfSigned("CN=key1", key1);
    cert2 = selfSigned("CN=key2", key2);
  }

  @AfterClass
  public static void close() throws Exception {
    securities.close();
  }

  // ---------------- signer ----------------

  @Test
  public void signerMatchingCertificate() throws Exception {
    ConcurrentSigner signer = factory.createSigner("pkcs12", conf(key1, cert1),
        (CertVariant[]) null);
    Assert.assertEquals(SignAlgo.ECDSA_SHA256, signer.algorithm());
    Assert.assertTrue(factory.supportedSignerTypes().contains("pkcs12"));
  }

  @Test
  public void signerWithMismatchingCertificateRejected() throws Exception {
    // the keystore contains the private key of key1 with the certificate of key2
    SignerConf conf = conf(key1, cert2);
    GenerationException ex = Assert.assertThrows(GenerationException.class,
        () -> factory.createSigner("pkcs12", conf, (CertVariant[]) null));
    Assert.assertTrue(ex.getMessage(), ex.getMessage().contains("does not match"));
    // the password is masked in the message, and not changed in the configuration
    Assert.assertFalse(ex.getMessage(), ex.getMessage().contains(PASSWORD));
    Assert.assertEquals(PASSWORD, conf.password());

    // the certificate is given explicitly
    Assert.assertThrows(GenerationException.class, () -> factory.createSigner("pkcs12",
        conf(key1, cert1),
        new CertVariant[]{CertVariant.ofX509(new X509Cert(null, cert2.getEncoded()))}));
  }

  @Test
  public void unknownSignerTypeRejected() {
    Assert.assertThrows(GenerationException.class,
        () -> factory.createSigner("nosuchtype", conf(key1, cert1), (CertVariant[]) null));
  }

  // ---------------- proof of possession ----------------

  @Test
  public void popOfValidCsr() throws Exception {
    Assert.assertTrue(factory.verifyPop(csr(key1, key1, SignAlgo.ECDSA_SHA256), null));
    Assert.assertTrue(factory.verifyPop(csr(key1, key1, SignAlgo.ECDSA_SHA256),
        AlgorithmValidator.INSTANCE));
  }

  @Test
  public void popSignedByAnotherKeyRejected() throws Exception {
    // the CSR contains the public key of key1, but is signed with key2
    Assert.assertFalse(factory.verifyPop(
        csr(key1, key2, SignAlgo.ECDSA_SHA256), null));
  }

  @Test
  public void popWithTamperedCsrRejected() throws Exception {
    byte[] encoded = csr(key1, key1, SignAlgo.ECDSA_SHA256).getEncoded();
    // the subject CN "pop test" -> "pop tesu"
    String hex = org.xipki.codec.Hex.encode(encoded);
    String cn = org.xipki.codec.Hex.encode("pop test".getBytes());
    byte[] tampered = org.xipki.codec.Hex.decode(hex.replace(cn,
        org.xipki.codec.Hex.encode("pop tesu".getBytes())));
    Assert.assertFalse(factory.verifyPop(CertUtil.parseCsr(tampered), null));
  }

  @Test
  public void popWithNotPermittedAlgorithmRejected() throws Exception {
    // SHA-1 is not permitted by default
    CsrVariant sha1 = csr(key1, key1, SignAlgo.ECDSA_SHA1);
    Assert.assertFalse(factory.verifyPop(sha1, null));
    // but by a validator which permits it
    Assert.assertTrue(factory.verifyPop(sha1,
        new AlgorithmValidator(Collections.singletonList(SignAlgo.ECDSA_SHA1))));
    // a validator which permits only another algorithm
    Assert.assertFalse(factory.verifyPop(
        csr(key1, key1, SignAlgo.ECDSA_SHA256),
        new AlgorithmValidator(Collections.singletonList(SignAlgo.ED25519))));
  }

  // ---------------- keys ----------------

  @Test
  public void generatePublicKey() throws Exception {
    SubjectPublicKeyInfo spki = SubjectPublicKeyInfo.fromPublicKey(key1.getPublic());
    Assert.assertEquals(key1.getPublic(), factory.generatePublicKey(
        SubjectPublicKeyInfoVariant.ofX509(spki)));
    // a truncated EC point. A point that is not on the curve is accepted here, as by the JDK's
    // KeyFactory; it is rejected by the ECDH key agreement.
    byte[] point = java.util.Arrays.copyOf(spki.subjectPublicKey(), 33);
    Assert.assertThrows(InvalidKeyException.class, () -> factory.generatePublicKey(
        SubjectPublicKeyInfoVariant.ofX509(
            new SubjectPublicKeyInfo(spki.getAlgorithm(), point))));
  }

  @Test
  public void defaults() {
    Assert.assertNotNull("CsrControl without etc/csr.json", factory.csrControl());
    Assert.assertEquals(32, factory.dfltSignerParallelism());
  }

  // ---------------- helpers ----------------

  private static CsrVariant csr(KeyPair subjectKey, KeyPair signingKey, SignAlgo algo)
      throws Exception {
    return CsrVariant.ofX509(new CertificationRequest.CsrBuilder(SUBJECT,
        SubjectPublicKeyInfo.fromPublicKey(subjectKey.getPublic()))
        .build(SignatureSigner.newContentSigner(algo, signingKey.getPrivate())));
  }

  private static SignerConf conf(KeyPair key, X509Certificate cert) throws Exception {
    KeyStore ks = KeyStore.getInstance("PKCS12");
    ks.load(null, null);
    // the JDK does not check that the certificate matches the key
    ks.setKeyEntry("main", key.getPrivate(), PASSWORD.toCharArray(),
        new X509Certificate[]{cert});
    ByteArrayOutputStream bout = new ByteArrayOutputStream();
    ks.store(bout, PASSWORD.toCharArray());
    return new SignerConf().setKeystore("base64:" + Base64.encodeToString(bout.toByteArray()))
        .setPassword(PASSWORD);
  }

  private static X509Certificate selfSigned(String subject, KeyPair kp) throws Exception {
    X500Name name = new X500Name(subject);
    Date notBefore = new Date(System.currentTimeMillis() - 60_000);
    Date notAfter = new Date(System.currentTimeMillis() + 86_400_000);
    return new JcaX509CertificateConverter().getCertificate(new JcaX509v3CertificateBuilder(
        name, BigInteger.valueOf(System.nanoTime()), notBefore, notAfter, name,
        kp.getPublic()).build(new JcaContentSignerBuilder("SHA256withECDSA")
        .build(kp.getPrivate())));
  }

}
