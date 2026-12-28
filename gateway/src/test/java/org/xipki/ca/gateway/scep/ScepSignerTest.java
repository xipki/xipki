// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.ca.gateway.scep;

import org.junit.Assert;
import org.junit.BeforeClass;
import org.junit.Test;
import org.xipki.asn1.x500.X500Name;
import org.xipki.asn1.x509.X509Certificate;
import org.xipki.asn1.x509.Extension;
import org.xipki.asn1.x509.KeyUsage;
import org.xipki.ca.gateway.CaNameSigners;
import org.xipki.ca.gateway.GatewayConf;
import org.xipki.codec.Base64;
import org.xipki.codec.exception.InvalidConfException;
import org.xipki.codec.x509.PrivateKeyInfo;
import org.xipki.codec.x509.SubjectPublicKeyInfo;
import org.xipki.crypto.core.KeySpec;
import org.xipki.crypto.core.SignAlgo;
import org.xipki.pkix.cert.CertVariant;
import org.xipki.pkix.cert.X509Cert;
import org.xipki.pkix.pkcs12.KeypairWithCert;
import org.xipki.pkix.pkcs12.P12ContentSignerBuilder;
import org.xipki.pkix.pkcs12.Pkcs12KeyStore;
import org.xipki.pkix.sign.ConcurrentSigner;
import org.xipki.pkix.sign.SignatureSigner;
import org.xipki.pkix.util.KeyUtil;

import java.io.ByteArrayOutputStream;
import java.math.BigInteger;
import java.security.KeyPair;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.List;
import java.util.Map;

/**
 * Tests of {@link ScepSigner} and {@link CaNameScepSigners} with separate decryption key.
 *
 * @author Lijun Liao (xipki)
 */
public class ScepSignerTest {

  private static KeyPair signKp;

  private static KeyPair encKp;

  @BeforeClass
  public static void init() throws Exception {
    signKp = KeyUtil.generateKeyPair(KeySpec.RSA2048);
    encKp = KeyUtil.generateKeyPair(KeySpec.RSA2048);
  }

  @Test
  public void testWithoutDecryptor() throws Exception {
    ScepSigner signer = new ScepSigner(signer(signKp,
        cert(signKp, "CN=RA", KeyUsage.digitalSignature, KeyUsage.keyEncipherment)));
    Assert.assertSame(signer.cert(), signer.encryptionCert());
  }

  @Test
  public void testWithDecryptor() throws Exception {
    CertVariant encCert = cert(encKp, "CN=RA-ENC", KeyUsage.keyEncipherment);
    ScepSigner signer = new ScepSigner(
        signer(signKp, cert(signKp, "CN=RA", KeyUsage.digitalSignature)),
        new KeypairWithCert(encKp.getPrivate(), new CertVariant[]{encCert}));
    Assert.assertEquals(encCert.x509(), signer.encryptionCert());
    Assert.assertNotEquals(signer.cert(), signer.encryptionCert());
  }

  @Test
  public void testInvalidKeyUsages() throws Exception {
    ConcurrentSigner goodSigner = signer(signKp, cert(signKp, "CN=RA", KeyUsage.digitalSignature));
    ConcurrentSigner badSigner = signer(signKp,
        cert(signKp, "CN=RA", KeyUsage.digitalSignature, KeyUsage.keyEncipherment));
    CertVariant goodEncCert = cert(encKp, "CN=RA-ENC", KeyUsage.keyEncipherment);
    CertVariant badEncCert = cert(encKp, "CN=RA-ENC",
        KeyUsage.keyEncipherment, KeyUsage.digitalSignature);

    assertInvalid(badSigner, new KeypairWithCert(encKp.getPrivate(),
        new CertVariant[]{goodEncCert}), "signer certificate");
    assertInvalid(goodSigner, new KeypairWithCert(encKp.getPrivate(),
        new CertVariant[]{badEncCert}), "decryptor certificate");
    // decryption key does not match the certificate
    assertInvalid(goodSigner, new KeypairWithCert(signKp.getPrivate(),
        new CertVariant[]{goodEncCert}), "does not match");
    // same key
    assertInvalid(goodSigner, new KeypairWithCert(signKp.getPrivate(),
        new CertVariant[]{cert(signKp, "CN=RA-ENC", KeyUsage.keyEncipherment)}), "signing key");
  }

  @Test
  public void testCaNameScepSigners() throws Exception {
    ConcurrentSigner raSigner =
        signer(signKp, cert(signKp, "CN=RA", KeyUsage.digitalSignature));
    CertVariant encCert = cert(encKp, "CN=RA-ENC", KeyUsage.keyEncipherment);

    Pkcs12KeyStore ks = new Pkcs12KeyStore();
    ks.setKeyEntry("main", PrivateKeyInfo.fromEncoded(encKp.getPrivate().getEncoded()),
        encCert);
    ByteArrayOutputStream bout = new ByteArrayOutputStream();
    ks.store(bout, "CHANGEIT".toCharArray());

    GatewayConf.SignerConf decryptorConf = new GatewayConf.SignerConf("pkcs12",
        "password=CHANGEIT,keystore=base64:" + Base64.encodeToString(bout.toByteArray()), null);
    ScepProtocolConf.CaNameDecryptorsConf decryptorsConf =
        new ScepProtocolConf.CaNameDecryptorsConf(null, List.of(
            new ScepProtocolConf.CaNameDecryptorConf(decryptorConf, List.of("SubCA"))));

    // signer as default, decryptor for subca only
    CaNameScepSigners signers = new CaNameScepSigners(
        new CaNameSigners(raSigner, null), decryptorsConf, null);
    Assert.assertEquals(encCert.x509(), signers.getSigner("subca").encryptionCert());
    ScepSigner other = signers.getSigner("other");
    Assert.assertSame(other.cert(), other.encryptionCert());

    // decryptor for a CA without signer
    try {
      new CaNameScepSigners(
          new CaNameSigners(null, Map.of("other", raSigner)), decryptorsConf, null);
      Assert.fail("InvalidConfException expected");
    } catch (InvalidConfException ex) {
      Assert.assertTrue(ex.getMessage(), ex.getMessage().contains("no signer"));
    }
  }

  private static void assertInvalid(
      ConcurrentSigner signer, KeypairWithCert decryptor, String expMessage) {
    try {
      new ScepSigner(signer, decryptor);
      Assert.fail("IllegalArgumentException expected");
    } catch (IllegalArgumentException ex) {
      Assert.assertTrue(ex.getMessage(), ex.getMessage().contains(expMessage));
    }
  }

  private static ConcurrentSigner signer(KeyPair kp, CertVariant cert) throws Exception {
    return new P12ContentSignerBuilder(
        new KeypairWithCert(kp.getPrivate(), new CertVariant[]{cert}))
        .createSigner(SignAlgo.RSA_SHA256, 1);
  }

  private static CertVariant cert(KeyPair kp, String subject, KeyUsage... usages) throws Exception {
    X500Name name = new X500Name(subject);
    Instant notBefore = Instant.now().minus(5, ChronoUnit.MINUTES);
    X509Certificate.V3CertBuilder builder = new X509Certificate.V3CertBuilder(BigInteger.ONE,
        notBefore, notBefore.plus(1, ChronoUnit.DAYS), name,
        SubjectPublicKeyInfo.fromEncoded(kp.getPublic().getEncoded()));
    builder.addExtension(Extension.ofKeyUsage(true, new KeyUsage(usages)));
    return CertVariant.ofX509(
        new X509Cert(builder.build(
            SignatureSigner.newContentSigner(SignAlgo.RSA_SHA256, kp.getPrivate()))));
  }

}
