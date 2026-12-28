// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.pkix.test;

import org.junit.Assert;
import org.junit.Test;
import org.xipki.codec.c509.BytesSignatureValue;
import org.xipki.codec.crypto.ContentSigner;
import org.xipki.crypto.core.KeySpec;
import org.xipki.crypto.core.SignAlgo;
import org.xipki.pkix.sign.HmacSigner;
import org.xipki.pkix.sign.SignatureSigner;
import org.xipki.pkix.sign.Signer;
import org.xipki.pkix.util.KeyUtil;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.SecureRandom;
import java.security.Signature;

/**
 * Tests the software signers: atomic and streaming signing, and that the state is reset.
 *
 * @author Lijun Liao (xipki)
 */
public class SoftwareSignerTest {

  private static final byte[] DATA = "data to be signed".getBytes(StandardCharsets.US_ASCII);

  private static final SecureRandom RND = new SecureRandom();

  @Test
  public void hmac() throws Exception {
    byte[] keyValue = new byte[32];
    RND.nextBytes(keyValue);

    Signer signer = new HmacSigner(SignAlgo.HMAC_SHA256,
        new SecretKeySpec(keyValue, "HMAC-SHA256"));
    assertAlgId(SignAlgo.HMAC_SHA256, signer);

    Mac mac = Mac.getInstance("HmacSHA256");
    mac.init(new SecretKeySpec(keyValue, "HmacSHA256"));
    byte[] expected = mac.doFinal(DATA);

    ContentSigner contentSigner = signer.contentSigner();
    Assert.assertArrayEquals(expected, contentSigner.atomicX509Sign(DATA));
    Assert.assertArrayEquals(expected, signer.x509Sign(DATA));
    // hmacWithSHA256 is also a C509 signature algorithm (KEM proof of possession)
    Assert.assertArrayEquals(expected,
        ((BytesSignatureValue) contentSigner.atomicC509Sign(DATA)).value());

    // HMAC-SHA1 has no C509 signature algorithm
    ContentSigner sha1Signer = new HmacSigner(SignAlgo.HMAC_SHA1,
        new SecretKeySpec(keyValue, "HMAC-SHA1")).contentSigner();
    Assert.assertThrows(Exception.class, () -> sha1Signer.atomicC509Sign(DATA));
    for (int i = 0; i < 2; i++) {
      contentSigner.getOutputStream().write(DATA);
      Assert.assertArrayEquals("streaming " + i, expected, contentSigner.getX509Signature());
    }
  }

  @Test
  public void signatureEcdsa() throws Exception {
    testSignature(KeySpec.P256, SignAlgo.ECDSA_SHA256, "SHA256withECDSA");
  }

  @Test
  public void signatureRsa() throws Exception {
    testSignature(KeySpec.RSA2048, SignAlgo.RSA_SHA256, "SHA256withRSA");
  }

  @Test
  public void signatureEcdsaP384() throws Exception {
    testSignature(KeySpec.P384, SignAlgo.ECDSA_SHA384, "SHA384withECDSA");
  }

  /** SHA-224 based algorithms have no C509 identifier. */
  @Test
  public void signatureRsaSha224() throws Exception {
    testSignature(KeySpec.RSA2048, SignAlgo.RSA_SHA224, "SHA224withRSA");
  }

  @Test
  public void signatureEd25519() throws Exception {
    testSignature(KeySpec.ED25519, SignAlgo.ED25519, "Ed25519");
  }

  private static void testSignature(KeySpec keySpec, SignAlgo algo, String jdkName)
      throws Exception {
    KeyPair kp = KeyUtil.generateKeyPair(keySpec);
    Signer signer = new SignatureSigner(algo, Signature.getInstance(jdkName),
        kp.getPrivate(), null);
    assertAlgId(algo, signer);

    ContentSigner[] contentSigners = {signer.contentSigner(),
        SignatureSigner.newContentSigner(algo, kp.getPrivate())};
    for (ContentSigner contentSigner : contentSigners) {
      Assert.assertTrue("atomic", verify(jdkName, kp, DATA,
          contentSigner.atomicX509Sign(DATA)));

      for (int i = 0; i < 2; i++) {
        contentSigner.getOutputStream().write(DATA);
        Assert.assertTrue("streaming " + i,
            verify(jdkName, kp, DATA, contentSigner.getX509Signature()));
      }

      byte[] otherData = DATA.clone();
      otherData[0] ^= 1;
      Assert.assertFalse("other data",
          verify(jdkName, kp, otherData, contentSigner.atomicX509Sign(DATA)));

      C509TestUtil.assertSignAndVerify(algo, contentSigner,
          KeyUtil.getContentVerifierFactory(kp.getPublic()), DATA);
    }
  }

  private static boolean verify(String jdkName, KeyPair kp, byte[] data, byte[] signature)
      throws Exception {
    Signature verifier = Signature.getInstance(jdkName);
    verifier.initVerify(kp.getPublic());
    verifier.update(data);
    return verifier.verify(signature);
  }

  private static void assertAlgId(SignAlgo algo, Signer signer) {
    Assert.assertArrayEquals(algo.algorithmIdentifier().getEncoded(),
        signer.getEncodedX509AlgId());
    Assert.assertEquals(algo.algorithmIdentifier(), signer.contentSigner().x509Algorithm());
  }

}
