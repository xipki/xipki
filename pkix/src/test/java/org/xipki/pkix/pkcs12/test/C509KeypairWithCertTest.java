// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.pkix.pkcs12.test;

import org.junit.Assert;
import org.junit.Test;
import org.xipki.crypto.core.KeySpec;
import org.xipki.pkix.cert.C509Cert;
import org.xipki.pkix.cert.CertVariant;
import org.xipki.pkix.pkcs12.KeypairWithCert;
import org.xipki.pkix.pkcs12.KeystoreGenerationParameters;
import org.xipki.pkix.util.KeyUtil;

import java.io.ByteArrayInputStream;

/**
 * {@link KeypairWithCert}: the key is in a keystore without C509 certificate, the
 * certificate chain is given explicitly.
 *
 * @author Lijun Liao (xipki)
 */
public class C509KeypairWithCertTest {

  private static final char[] PWD = "CHANGEIT".toCharArray();

  @Test
  public void externalCertOfKeyWithoutC509Cert() throws Exception {
    byte[] c509Ks = KeyUtil.generateC509KeyPair3(KeySpec.P256,
        new KeystoreGenerationParameters(PWD)).keystore();
    C509Cert cert = KeypairWithCert.fromPKCS12Keystore(new ByteArrayInputStream(c509Ks),
        PWD, null, PWD, (CertVariant) null).certChain()[0].c509();

    // the keystore contains only an X.509 certificate
    byte[] x509Ks = KeyUtil.generateX509KeyPair3(KeySpec.P256,
        new KeystoreGenerationParameters(PWD)).keystore();
    KeypairWithCert keypair = KeypairWithCert.fromPKCS12Keystore(
        new ByteArrayInputStream(x509Ks), PWD, null, PWD, CertVariant.ofC509(cert));
    Assert.assertEquals(1, keypair.certChain().length);
    Assert.assertEquals(CertVariant.ofC509(cert), keypair.certChain()[0]);
  }

}
