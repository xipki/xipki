// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.pkix.test;

import org.junit.Assert;
import org.junit.BeforeClass;
import org.junit.Test;
import org.xipki.codec.exception.InvalidConfException;
import org.xipki.crypto.core.HashAlgo;
import org.xipki.crypto.core.SignAlgo;
import org.xipki.crypto.core.SignAlgoMode;
import org.xipki.pkix.sign.AlgorithmValidator;
import org.xipki.pkix.sign.SignAlgos;
import org.xipki.pkix.sign.SignerConf;

import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.NoSuchAlgorithmException;
import java.security.spec.ECGenParameterSpec;
import java.util.Arrays;
import java.util.Collections;

/**
 * Tests {@link SignerConf}, {@link SignAlgos} and {@link AlgorithmValidator}.
 *
 * @author Lijun Liao (xipki)
 */
public class SignerConfTest {

  private static KeyPair ecKey;

  private static KeyPair rsaKey;

  @BeforeClass
  public static void init() throws Exception {
    KeyPairGenerator ecGen = KeyPairGenerator.getInstance("EC");
    ecGen.initialize(new ECGenParameterSpec("secp384r1"));
    ecKey = ecGen.generateKeyPair();
    KeyPairGenerator rsaGen = KeyPairGenerator.getInstance("RSA");
    rsaGen.initialize(2048);
    rsaKey = rsaGen.generateKeyPair();
  }

  // ---------------- SignerConf ----------------

  @Test
  public void valuesRoundTrip() throws Exception {
    SignerConf conf = new SignerConf()
        .setAlgo(SignAlgo.ECDSA_SHA384).setMode(SignAlgoMode.RSAPSS)
        .setPassword("pwd").setKeystore("file:a.p12").setParallelism(4)
        .setModule("m1").setSlot(2).setSlotId(1234567890123L)
        .setKeyId(new byte[]{1, 2, (byte) 0xff}).setKeyLabel("label");

    // through the text form
    SignerConf parsed = new SignerConf(conf.conf().getEncoded());
    for (SignerConf c : new SignerConf[]{conf, parsed}) {
      Assert.assertEquals(SignAlgo.ECDSA_SHA384, c.algo());
      Assert.assertEquals(SignAlgoMode.RSAPSS, c.mode());
      Assert.assertEquals("pwd", c.password());
      Assert.assertEquals("file:a.p12", c.keystore());
      Assert.assertEquals(Integer.valueOf(4), c.parallelism());
      Assert.assertEquals("m1", c.module());
      Assert.assertEquals(Integer.valueOf(2), c.slot());
      Assert.assertEquals(Long.valueOf(1234567890123L), c.slotId());
      Assert.assertArrayEquals(new byte[]{1, 2, (byte) 0xff}, c.keyId());
      Assert.assertEquals("label", c.keyLabel());
    }

    SignerConf empty = new SignerConf();
    Assert.assertNull(empty.algo());
    Assert.assertNull(empty.mode());
    Assert.assertNull(empty.hash());
    Assert.assertNull(empty.parallelism());
    Assert.assertNull(empty.slot());
  }

  @Test
  public void hash() throws Exception {
    SignerConf conf = new SignerConf().setHash(HashAlgo.SHA384);
    Assert.assertEquals(HashAlgo.SHA384, conf.hash());
    // the hash is independent of the algorithm
    conf.setAlgo(SignAlgo.ECDSA_SHA256);
    Assert.assertEquals(HashAlgo.SHA384, conf.hash());
  }

  @Test
  public void copyIsIndependent() throws Exception {
    SignerConf conf = new SignerConf().setAlgo(SignAlgo.ECDSA_SHA256).setPassword("pwd");
    SignerConf copy = conf.copy();
    Assert.assertEquals(SignAlgo.ECDSA_SHA256, copy.algo());
    Assert.assertEquals("pwd", copy.password());

    // changing the copy does not change the original
    copy.setAlgo(SignAlgo.ECDSA_SHA384).setPassword("other");
    Assert.assertEquals(SignAlgo.ECDSA_SHA256, conf.algo());
    Assert.assertEquals("pwd", conf.password());
  }

  @Test
  public void invalidValuesRejected() {
    Assert.assertThrows(InvalidConfException.class,
        () -> new SignerConf().putPair(SignerConf.name_algo, "NOSUCHALGO").algo());
    Assert.assertThrows(InvalidConfException.class,
        () -> new SignerConf().putPair(SignerConf.name_mode, "XYZ").mode());
    Assert.assertThrows(InvalidConfException.class,
        () -> new SignerConf().putPair(SignerConf.name_parallelism, "0").parallelism());
    Assert.assertThrows(InvalidConfException.class,
        () -> new SignerConf().putPair(SignerConf.name_parallelism, "x").parallelism());
    Assert.assertThrows(IllegalArgumentException.class, () -> new SignerConf().setParallelism(0));
    Assert.assertThrows(IllegalArgumentException.class, () -> new SignerConf().setSlot(-1));
  }

  // ---------------- SignAlgos ----------------

  @Test
  public void signAlgoForKey() throws Exception {
    // default for P-384
    Assert.assertEquals(SignAlgo.ECDSA_SHA384, SignAlgos.getInstance(ecKey.getPrivate(), null));
    // explicit algorithm
    Assert.assertEquals(SignAlgo.RSA_SHA384, SignAlgos.getInstance(rsaKey.getPrivate(),
        new SignerConf().setAlgo(SignAlgo.RSA_SHA384)));
    // the hash of ECDSA is bound to the curve: SHA-256 is not allowed for P-384
    Assert.assertThrows(NoSuchAlgorithmException.class, () -> SignAlgos.getInstance(
        ecKey.getPrivate(), new SignerConf().setAlgo(SignAlgo.ECDSA_SHA256)));
    // mode and hash for RSA
    Assert.assertEquals(SignAlgo.RSAPSS_SHA384, SignAlgos.getInstance(rsaKey.getPrivate(),
        new SignerConf().setMode(SignAlgoMode.RSAPSS).setHash(HashAlgo.SHA384)));
    // algorithm does not match the key
    Assert.assertThrows(NoSuchAlgorithmException.class, () -> SignAlgos.getInstance(
        ecKey.getPrivate(), new SignerConf().setAlgo(SignAlgo.RSA_SHA256)));
  }

  // ---------------- AlgorithmValidator ----------------

  @Test
  public void defaultValidatorRejectsSha1() {
    AlgorithmValidator v = AlgorithmValidator.INSTANCE;
    Assert.assertFalse(v.isAlgorithmPermitted(SignAlgo.RSA_SHA1));
    Assert.assertFalse(v.isAlgorithmPermitted(SignAlgo.ECDSA_SHA1));
    Assert.assertFalse(v.isAlgorithmPermitted(SignAlgo.RSA_SHA1.algorithmIdentifier()));
    Assert.assertTrue(v.isAlgorithmPermitted(SignAlgo.ECDSA_SHA256));
    Assert.assertTrue(v.isAlgorithmPermitted(SignAlgo.ED25519));
    Assert.assertTrue(v.isAlgorithmPermitted(SignAlgo.RSAPSS_SHA384.algorithmIdentifier()));
  }

  @Test
  public void customValidator() throws Exception {
    AlgorithmValidator v = AlgorithmValidator.buildAlgorithmValidator(
        Arrays.asList("SHA256withECDSA", "Ed25519", "NoSuchAlgo"));
    Assert.assertTrue(v.isAlgorithmPermitted(SignAlgo.ECDSA_SHA256));
    Assert.assertTrue(v.isAlgorithmPermitted(SignAlgo.ED25519.algorithmIdentifier()));
    Assert.assertFalse(v.isAlgorithmPermitted(SignAlgo.ECDSA_SHA384));
    Assert.assertFalse(v.isAlgorithmPermitted(SignAlgo.RSA_SHA256.algorithmIdentifier()));
    Assert.assertTrue(v.isC509AlgorithmPermitted(SignAlgo.ECDSA_SHA256.c509AlgorithmIdentifier()));
    Assert.assertFalse(v.isC509AlgorithmPermitted(SignAlgo.ECDSA_SHA384.c509AlgorithmIdentifier()));

    // none of the names is supported
    Assert.assertThrows(NoSuchAlgorithmException.class,
        () -> AlgorithmValidator.buildAlgorithmValidator(Collections.singletonList("Foo")));
  }

  @Test
  public void emptyValidatorIsConsistent() {
    // an empty set of algorithms: all three methods give the same answer
    AlgorithmValidator v = new AlgorithmValidator(Collections.emptyList());
    boolean byAlgId = v.isAlgorithmPermitted(SignAlgo.ECDSA_SHA256.algorithmIdentifier());
    boolean byC509 = v.isC509AlgorithmPermitted(SignAlgo.ECDSA_SHA256.c509AlgorithmIdentifier());
    boolean byAlgo = v.isAlgorithmPermitted(SignAlgo.ECDSA_SHA256);
    Assert.assertEquals("by AlgorithmIdentifier and by C509 ID", byAlgId, byC509);
    Assert.assertEquals("by AlgorithmIdentifier and by SignAlgo", byAlgId, byAlgo);
  }

}
