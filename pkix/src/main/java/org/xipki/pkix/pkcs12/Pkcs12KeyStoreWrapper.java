// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.pkix.pkcs12;

import org.xipki.codec.util.Args;
import org.xipki.crypto.core.SubjectPublicKeyInfoVariant;

/**
 * PKCS12 Key Store Wrapper.
 *
 * @author Lijun Liao (xipki)
 */
public class Pkcs12KeyStoreWrapper {

  private final byte[] keystore;

  private Pkcs12KeyStore keystoreObject;

  private SubjectPublicKeyInfoVariant subjectPublicKeyInfo;

  public Pkcs12KeyStoreWrapper(byte[] keystore) {
    this.keystore = Args.notNull(keystore, "keystore");
  }

  public byte[] keystore() {
    return keystore;
  }

  public Pkcs12KeyStore keystoreObject() {
    return keystoreObject;
  }

  public void setKeystoreObject(Pkcs12KeyStore keystoreObject) {
    this.keystoreObject = keystoreObject;
  }

  public SubjectPublicKeyInfoVariant getSubjectPublicKeyInfo() {
    return subjectPublicKeyInfo;
  }

  public void setSubjectPublicKeyInfo(SubjectPublicKeyInfoVariant subjectPublicKeyInfo) {
    this.subjectPublicKeyInfo = subjectPublicKeyInfo;
  }

}
