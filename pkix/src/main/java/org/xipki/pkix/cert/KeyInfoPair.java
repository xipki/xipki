// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.pkix.cert;

import org.xipki.codec.util.Args;
import org.xipki.codec.x509.PrivateKeyInfo;
import org.xipki.codec.x509.SubjectPublicKeyInfo;

/**
 * Key Info Pair.
 *
 * @author Lijun Liao (xipki)
 */
public class KeyInfoPair {

  private final PrivateKeyInfo _private;

  private final SubjectPublicKeyInfo _public;

  public KeyInfoPair(SubjectPublicKeyInfo _public, PrivateKeyInfo _private) {
    this._private = Args.notNull(_private, "_private");
    this._public = Args.notNull(_public, "_public");
  }

  public PrivateKeyInfo getPrivate() {
    return _private;
  }

  public SubjectPublicKeyInfo getPublic() {
    return _public;
  }

}
