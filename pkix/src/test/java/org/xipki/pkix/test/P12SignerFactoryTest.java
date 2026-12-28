// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.pkix.test;

import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.junit.Assert;
import org.junit.BeforeClass;
import org.junit.Test;
import org.xipki.codec.Base64;
import org.xipki.codec.exception.GenerationException;
import org.xipki.codec.x509.PrivateKeyInfo;
import org.xipki.crypto.core.KeySpec;
import org.xipki.crypto.core.SignAlgo;
import org.xipki.pkix.SecurityFactoryImpl;
import org.xipki.pkix.cert.CertVariant;
import org.xipki.pkix.pkcs12.KeystoreGenerationParameters;
import org.xipki.pkix.pkcs12.P12SignerFactory;
import org.xipki.pkix.pkcs12.Pkcs12KeyStore;
import org.xipki.pkix.pkcs12.Pkcs12KeyStoreWrapper;
import org.xipki.pkix.sign.ConcurrentSigner;
import org.xipki.pkix.sign.Signer;
import org.xipki.pkix.sign.SignerConf;
import org.xipki.pkix.util.KeyUtil;
import org.xipki.util.password.OBFPasswordService;

import java.io.ByteArrayOutputStream;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.PublicKey;
import java.security.cert.X509Certificate;
import java.security.spec.ECGenParameterSpec;
import java.util.Date;

/**
 * Tests {@link P12SignerFactory}: the keystore given as file or inline (base64), plain and
 * obfuscated passwords, the selection of the key by label, the default and explicit signature
 * algorithms, the parallelism, and the rejection of invalid configurations.
 *
 * @author Lijun Liao (xipki)
 */
public class P12SignerFactoryTest {

  private static final byte[] DATA = "data to be signed".getBytes(StandardCharsets.UTF_8);

  private static final String PASSWORD = "p12-secret";

  private static KeyPair ecKey;

  private static KeyPair rsaKey;

  /** PKCS#12 keystore with the EC key (label "ec") and the RSA key (label "rsa"). */
  private static byte[] keystore;

  private static Path dir;

  private static final SecurityFactoryImpl securityFactory = new SecurityFactoryImpl();

  @BeforeClass
  public static void init() throws Exception {
    KeyPairGenerator ecGen = KeyPairGenerator.getInstance("EC");
    ecGen.initialize(new ECGenParameterSpec("secp256r1"));
    ecKey = ecGen.generateKeyPair();
    KeyPairGenerator rsaGen = KeyPairGenerator.getInstance("RSA");
    rsaGen.initialize(2048);
    rsaKey = rsaGen.generateKeyPair();

    KeyStore ks = KeyStore.getInstance("PKCS12");
    ks.load(null, null);
    ks.setKeyEntry("ec", ecKey.getPrivate(), PASSWORD.toCharArray(),
        new X509Certificate[]{selfSigned("CN=ec", ecKey, "SHA256withECDSA")});
    ks.setKeyEntry("rsa", rsaKey.getPrivate(), PASSWORD.toCharArray(),
        new X509Certificate[]{selfSigned("CN=rsa", rsaKey, "SHA256withRSA")});
    ByteArrayOutputStream bout = new ByteArrayOutputStream();
    ks.store(bout, PASSWORD.toCharArray());
    keystore = bout.toByteArray();

    dir = Files.createTempDirectory("xipki-p12-");
    Files.write(dir.resolve("keys.p12"), keystore);
  }

  @Test
  public void signerTypes() {
    P12SignerFactory f = new P12SignerFactory();
    Assert.assertTrue(f.canCreateSigner("pkcs12"));
    Assert.assertTrue(f.canCreateSigner("PKCS12"));
    Assert.assertTrue(f.canCreateSigner("jceks"));
    Assert.assertFalse(f.canCreateSigner("pkcs11"));
  }

  @Test
  public void keystoreFileRelativeToBasedir() throws Exception {
    SignerConf conf = new SignerConf().setKeystore("file:keys.p12").setPassword(PASSWORD)
        .setKeyLabel("ec");
    ConcurrentSigner signer = newSigner(new P12SignerFactory(dir.toString()), conf);
    // default algorithm for P-256
    Assert.assertEquals(SignAlgo.ECDSA_SHA256, signer.algorithm());
    assertSignature(signer, ecKey);
  }

  @Test
  public void inlineKeystoreAndExplicitAlgorithm() throws Exception {
    SignerConf conf = new SignerConf().setKeystore("base64:" + Base64.encodeToString(keystore))
        .setPassword(PASSWORD).setKeyLabel("rsa").setAlgo(SignAlgo.RSAPSS_SHA256);
    ConcurrentSigner signer = newSigner(new P12SignerFactory(), conf);
    Assert.assertEquals(SignAlgo.RSAPSS_SHA256, signer.algorithm());
    assertSignature(signer, rsaKey);
  }

  @Test
  public void obfuscatedPassword() throws Exception {
    SignerConf conf = new SignerConf().setKeystore("base64:" + Base64.encodeToString(keystore))
        .setPassword(OBFPasswordService.obfuscate(PASSWORD)).setKeyLabel("ec");
    assertSignature(newSigner(new P12SignerFactory(), conf), ecKey);
  }

  @Test
  public void parallelism() throws Exception {
    SignerConf conf = new SignerConf().setKeystore("base64:" + Base64.encodeToString(keystore))
        .setPassword(PASSWORD).setKeyLabel("ec").setParallelism(2);
    ConcurrentSigner signer = newSigner(new P12SignerFactory(), conf);
    signer.borrowSigner(100);
    signer.borrowSigner(100);
    // only 2 signers
    Assert.assertThrows(Exception.class, () -> signer.borrowSigner(100));
  }

  /**
   * A keystore whose key entry holds a C509 certificate, without a certificate chain given:
   * the certificate format must be taken from the keystore, not default to X.509.
   */
  @Test
  public void c509KeystoreWithoutCertChain() throws Exception {
    Pkcs12KeyStoreWrapper ks = KeyUtil.generateC509KeyPair3(KeySpec.P256,
        new KeystoreGenerationParameters(PASSWORD.toCharArray()));
    SignerConf conf = new SignerConf()
        .setKeystore("base64:" + Base64.encodeToString(ks.keystore())).setPassword(PASSWORD);
    ConcurrentSigner signer = newSigner(new P12SignerFactory(), conf);

    Assert.assertTrue("C509 certificate expected", signer.cert().hasC509());
    Assert.assertEquals(SignAlgo.ECDSA_SHA256, signer.algorithm());
    assertSignature(signer, signer.cert().publicKey());
  }

  /** The key of a keystore with C509 certificates is selected by its label. */
  @Test
  public void c509KeystoreWithSeveralKeys() throws Exception {
    Pkcs12KeyStore ks = new Pkcs12KeyStore();
    ks.setC509KeyEntry("ec", PrivateKeyInfo.fromPrivateKey(ecKey.getPrivate()),
        C509TestUtil.selfSigned("CN=ec", ecKey));
    ks.setC509KeyEntry("rsa", PrivateKeyInfo.fromPrivateKey(rsaKey.getPrivate()),
        C509TestUtil.selfSigned("CN=rsa", rsaKey));
    ByteArrayOutputStream bout = new ByteArrayOutputStream();
    ks.store(bout, PASSWORD.toCharArray());
    String b64 = "base64:" + Base64.encodeToString(bout.toByteArray());

    for (String label : new String[]{"ec", "rsa"}) {
      ConcurrentSigner signer = newSigner(new P12SignerFactory(),
          new SignerConf().setKeystore(b64).setPassword(PASSWORD).setKeyLabel(label));
      Assert.assertTrue(label, signer.cert().hasC509());
      Assert.assertEquals("CN=" + label, signer.cert().subjectText());
      assertSignature(signer, "ec".equals(label) ? ecKey : rsaKey);
    }

    P12SignerFactory f = new P12SignerFactory();
    SignerConf[] invalid = {
        new SignerConf().setKeystore(b64).setPassword("wrong").setKeyLabel("ec"),
        new SignerConf().setKeystore(b64).setPassword(PASSWORD).setKeyLabel("dsa"),
        new SignerConf().setKeystore(b64).setPassword(PASSWORD).setKeyLabel("ec")
            .setAlgo(SignAlgo.RSA_SHA256)};
    for (SignerConf conf : invalid) {
      Assert.assertThrows(GenerationException.class,
          () -> f.newSigner(securityFactory, "pkcs12", conf, null));
    }
  }

  @Test
  public void invalidConfigurationsRejected() throws Exception {
    String b64 = "base64:" + Base64.encodeToString(keystore);
    P12SignerFactory f = new P12SignerFactory(dir.toString());
    SignerConf[] invalid = {
        // wrong password
        new SignerConf().setKeystore(b64).setPassword("wrong").setKeyLabel("ec"),
        // unknown key label
        new SignerConf().setKeystore(b64).setPassword(PASSWORD).setKeyLabel("dsa"),
        // file does not exist
        new SignerConf().setKeystore("file:no-such.p12").setPassword(PASSWORD),
        // unknown content format
        new SignerConf().setKeystore("ldap:x").setPassword(PASSWORD),
        // no PKCS#12 keystore
        new SignerConf().setKeystore("base64:" + Base64.encodeToString(new byte[]{1, 2, 3}))
            .setPassword(PASSWORD),
        // algorithm does not match the key
        new SignerConf().setKeystore(b64).setPassword(PASSWORD).setKeyLabel("ec")
            .setAlgo(SignAlgo.RSA_SHA256),
    };

    StringBuilder failures = new StringBuilder();
    for (SignerConf conf : invalid) {
      try {
        f.newSigner(securityFactory, "pkcs12", conf, (CertVariant[]) null);
        failures.append("\n").append(conf).append(": accepted");
      } catch (GenerationException e) {
        // expected
      } catch (RuntimeException e) {
        failures.append("\n").append(conf).append(": rejected with ").append(e)
            .append(" instead of a GenerationException");
      }
    }
    Assert.assertEquals("", failures.toString());

    SignerConf valid = new SignerConf().setKeystore(b64).setPassword(PASSWORD).setKeyLabel("ec");
    Assert.assertThrows(GenerationException.class,
        () -> f.newSigner(securityFactory, "pkcs11", valid, null));
    Assert.assertThrows(GenerationException.class,
        () -> f.newSigner(null, "pkcs12", valid, null));
  }

  // ---------------- helpers ----------------

  private static ConcurrentSigner newSigner(P12SignerFactory f, SignerConf conf)
      throws Exception {
    return f.newSigner(securityFactory, "pkcs12", conf, null);
  }

  private static void assertSignature(ConcurrentSigner signer, KeyPair kp) throws Exception {
    assertSignature(signer, kp.getPublic());
  }

  private static void assertSignature(ConcurrentSigner signer, PublicKey publicKey)
      throws Exception {
    byte[] signature = signer.atomicX509Sign(DATA);
    Assert.assertTrue("signature", KeyUtil.getContentVerifierFactory(publicKey)
        .get(signer.x509Algorithm()).atomicX509Verify(DATA, signature));

    Signer signer0 = signer.borrowSigner();
    try {
      C509TestUtil.assertSignAndVerify(signer.algorithm(), signer0.contentSigner(),
          KeyUtil.getContentVerifierFactory(publicKey), DATA);
    } finally {
      signer.requiteSigner(signer0);
    }
  }

  private static X509Certificate selfSigned(String subject, KeyPair keyPair, String sigAlg)
      throws Exception {
    X500Name name = new X500Name(subject);
    Date notBefore = new Date(System.currentTimeMillis() - 60_000);
    Date notAfter = new Date(System.currentTimeMillis() + 86_400_000);
    return new JcaX509CertificateConverter().getCertificate(new JcaX509v3CertificateBuilder(
        name, BigInteger.valueOf(System.nanoTime()), notBefore, notAfter, name,
        keyPair.getPublic()).build(new JcaContentSignerBuilder(sigAlg)
        .build(keyPair.getPrivate())));
  }

}
