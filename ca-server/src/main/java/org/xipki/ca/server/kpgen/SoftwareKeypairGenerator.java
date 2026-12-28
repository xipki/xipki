// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.ca.server.kpgen;

import org.xipki.ca.api.kpgen.KeypairGenerator;
import org.xipki.codec.util.ConfPairs;
import org.xipki.codec.x509.PrivateKeyInfo;
import org.xipki.codec.x509.SubjectPublicKeyInfo;
import org.xipki.crypto.core.CertFormat;
import org.xipki.crypto.core.KeySpec;
import org.xipki.crypto.core.XiSecurityException;
import org.xipki.pkix.cert.KeyInfoPair;
import org.xipki.pkix.util.KeyUtil;

import java.io.IOException;
import java.security.KeyPair;

/**
 * Software Keypair Generator.
 *
 * @author Lijun Liao (xipki)
 */
public class SoftwareKeypairGenerator extends KeypairGenerator {

  public SoftwareKeypairGenerator() {
  }

  @Override
  public void initialize0(ConfPairs conf) {
  }

  @Override
  public KeyInfoPair generateKeypair(KeySpec keyspec, CertFormat certFormat)
      throws XiSecurityException {
    if (!supports(keyspec)) {
      throw new XiSecurityException(name + " cannot generate keypair of keyspec " + keyspec);
    }

    try {
      KeyPair kp = KeyUtil.generateKeyPair(keyspec);
      return new KeyInfoPair(SubjectPublicKeyInfo.fromPublicKey(kp.getPublic()),
          PrivateKeyInfo.fromPrivateKey(kp.getPrivate()));
    } catch (Exception ex) {
      throw new XiSecurityException(ex);
    }
  }

  @Override
  public boolean isHealthy() {
    return true;
  }

  @Override
  public void close() throws IOException {
  }

}
