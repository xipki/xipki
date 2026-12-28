// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.ocsp.api;

import org.xipki.crypto.core.HashAlgo;

/**
 * Issuer in an OCSP request.
 *
 * @author Lijun Liao (xipki)
 */
public abstract class RequestIssuer {

  protected final HashAlgo hashAlgo;

  protected RequestIssuer(HashAlgo hashAlgo) {
    this.hashAlgo = hashAlgo;
  }

  public HashAlgo hashAlgorithm() {
    return hashAlgo;
  }

}
