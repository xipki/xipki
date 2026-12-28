// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.pkix.cmp.test;

import org.junit.Assert;
import org.junit.Test;
import org.xipki.crypto.core.HashAlgo;
import org.xipki.crypto.core.SignAlgo;
import org.xipki.pkix.cmp.CmpUtil;

/**
 * Test of {@link CmpUtil#getCertHashAlgo}: the hash algorithm of the certHash in certConf,
 * see RFC 9810, section 5.3.18, and RFC 9481, section 3.3.
 *
 * @author Lijun Liao (xipki)
 */
public class CmpUtilCertHashTest {

  @Test
  public void testGetCertHashAlgo() {
    assertCertHashAlgo(HashAlgo.SHA1,     SignAlgo.RSA_SHA1);
    assertCertHashAlgo(HashAlgo.SHA256,   SignAlgo.RSA_SHA256);
    assertCertHashAlgo(HashAlgo.SHA384,   SignAlgo.ECDSA_SHA384);
    assertCertHashAlgo(HashAlgo.SHA3_256, SignAlgo.ECDSA_SHA3_256);
    assertCertHashAlgo(HashAlgo.SHA512,   SignAlgo.RSAPSS_SHA512);
    assertCertHashAlgo(HashAlgo.SHAKE256, SignAlgo.RSAPSS_SHAKE256);
    assertCertHashAlgo(HashAlgo.SM3,      SignAlgo.SM2_SM3);
    assertCertHashAlgo(HashAlgo.SHA512,   SignAlgo.ED25519);
    assertCertHashAlgo(HashAlgo.SHAKE256, SignAlgo.ED448);

    // no hash algorithm is defined, the client must specify the hashAlg.
    assertCertHashAlgo(null, SignAlgo.MLDSA44);
    assertCertHashAlgo(null, SignAlgo.MLDSA65);
    assertCertHashAlgo(null, SignAlgo.MLDSA87);
    assertCertHashAlgo(null, SignAlgo.MLDSA44_ED25519);
    assertCertHashAlgo(null, SignAlgo.MLDSA87_P521);
  }

  private static void assertCertHashAlgo(HashAlgo expected, SignAlgo signAlgo) {
    Assert.assertEquals(signAlgo.name(), expected,
        CmpUtil.getCertHashAlgo(signAlgo.algorithmIdentifier()));
    Assert.assertEquals(signAlgo.name(), expected, CmpUtil.getCertHashAlgo(signAlgo));
  }

}
