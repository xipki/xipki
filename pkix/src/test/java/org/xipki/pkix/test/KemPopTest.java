// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.pkix.test;

import org.junit.Assert;
import org.junit.Test;
import org.xipki.codec.x509.SubjectPublicKeyInfo;
import org.xipki.crypto.core.KeySpec;
import org.xipki.crypto.core.SubjectPublicKeyInfoVariant;
import org.xipki.crypto.core.XiSecurityException;
import org.xipki.pkix.kem.KemPop;
import org.xipki.pkix.util.KeyUtil;

import java.util.Arrays;

/**
 * Tests of {@link KemPop}: the validation of the KEM public keys before the encapsulation.
 *
 * @author Lijun Liao (xipki)
 */
public class KemPopTest {

  private static SubjectPublicKeyInfoVariant spki(KeySpec keySpec, byte[] rawKey) {
    return SubjectPublicKeyInfoVariant.ofX509(
        new SubjectPublicKeyInfo(keySpec.algorithmIdentifier(), rawKey));
  }

  private static byte[] rawKey(KeySpec keySpec) throws Exception {
    return KeyUtil.createX509SubjectPublicKeyInfo(KeyUtil.generateKeyPair(keySpec).getPublic())
        .subjectPublicKey();
  }

  private static void assertRejected(KeySpec keySpec, byte[] rawKey) {
    try {
      KemPop.encapsulate(keySpec, spki(keySpec, rawKey));
      Assert.fail(keySpec + ": accepted invalid key");
    } catch (XiSecurityException ex) {
      // expected
    }
  }

  /** FIPS 203, Section 7.2: type check (length) and modulus check. */
  @Test
  public void mlkemEncapsulationKeyCheck() throws Exception {
    for (KeySpec keySpec : new KeySpec[]{KeySpec.MLKEM512, KeySpec.MLKEM768,
        KeySpec.MLKEM1024, KeySpec.MLKEM768_X25519, KeySpec.MLKEM1024_P384}) {
      byte[] pk = rawKey(keySpec);
      Assert.assertEquals(keySpec.name(), 32,
          KemPop.encapsulate(keySpec, spki(keySpec, pk)).secret().length);

      // the first coefficient is 0xFFF >= q
      byte[] bad = pk.clone();
      bad[0] = (byte) 0xFF;
      bad[1] |= 0x0F;
      assertRejected(keySpec, bad);

      // the second coefficient is 0xFFF >= q, in the middle of the vector t
      bad = pk.clone();
      bad[301] |= (byte) 0xF0;
      bad[302] = (byte) 0xFF;
      assertRejected(keySpec, bad);

      if (keySpec.isMlkem()) {
        assertRejected(keySpec, Arrays.copyOf(pk, pk.length - 1));
      }
    }
  }

  @Test
  public void xdhKeyLength() throws Exception {
    for (KeySpec keySpec : new KeySpec[]{KeySpec.X25519, KeySpec.X448}) {
      byte[] pk = rawKey(keySpec);
      KemPop.encapsulate(keySpec, spki(keySpec, pk));
      assertRejected(keySpec, Arrays.copyOf(pk, pk.length - 1));
      assertRejected(keySpec, Arrays.copyOf(pk, pk.length + 1));
    }
  }

}
