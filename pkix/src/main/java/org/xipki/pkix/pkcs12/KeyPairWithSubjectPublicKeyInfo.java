// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.pkix.pkcs12;

import org.xipki.crypto.core.SubjectPublicKeyInfoVariant;

import java.security.KeyPair;

/**
 * Key Pair With Subject Public Key information.
 *
 * @author Lijun Liao (xipki)
 */
public class KeyPairWithSubjectPublicKeyInfo {

  private final KeyPair keypair;

  private final SubjectPublicKeyInfoVariant subjectPublicKeyInfo;

  public KeyPairWithSubjectPublicKeyInfo(
      KeyPair keypair, SubjectPublicKeyInfoVariant subjectPublicKeyInfo) {
    this.keypair = keypair;
    this.subjectPublicKeyInfo = subjectPublicKeyInfo;
  }

  public KeyPair keypair() {
    return keypair;
  }

  public SubjectPublicKeyInfoVariant subjectPublicKeyInfo() {
    return subjectPublicKeyInfo;
  }

}
