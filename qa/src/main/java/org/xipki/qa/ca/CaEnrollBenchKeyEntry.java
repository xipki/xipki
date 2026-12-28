// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.qa.ca;

import org.xipki.codec.c509.C509SubjectPublicKeyInfo;
import org.xipki.crypto.core.KeySpec;
import org.xipki.crypto.core.SubjectPublicKeyInfoVariant;
import org.xipki.pkix.util.KeyUtil;

/**
 * CA Enroll Bench Key entry.
 *
 * @author Lijun Liao (xipki)
 */
public class CaEnrollBenchKeyEntry {

  private final SubjectPublicKeyInfoVariant spki;

  private final KeySpec keySpec;

  private final boolean c509;

  public CaEnrollBenchKeyEntry(boolean c509, KeySpec keySpec, boolean reuse) throws Exception {
    this.keySpec = keySpec;
    this.c509 = c509;
    if (reuse) {
      this.spki = generateSubjectPKInfo(c509, keySpec);
    } else {
      this.spki = null;
    }
  }

  public SubjectPublicKeyInfoVariant getSubjectPublicKeyInfo() throws Exception {
    if (spki != null) {
      return spki;
    } else {
      return generateSubjectPKInfo(c509, keySpec);
    }
  }

  private static SubjectPublicKeyInfoVariant generateSubjectPKInfo(boolean c509, KeySpec keySpec)
      throws Exception {
    SubjectPublicKeyInfoVariant spki = KeyUtil.generateX509KeyPair2(keySpec).subjectPublicKeyInfo();
    return c509
        ? SubjectPublicKeyInfoVariant.ofC509(
            C509SubjectPublicKeyInfo.fromSubjectPublicKeyInfo(spki.x509()))
        : spki;
  }

}
