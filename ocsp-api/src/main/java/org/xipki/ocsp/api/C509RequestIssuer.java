// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.ocsp.api;

import org.xipki.c509.ocsp.C509HashedId;
import org.xipki.codec.util.Args;
import org.xipki.crypto.core.HashAlgo;

/**
 * Issuer in a C509 OCSP request, identified by the hash value of its certificate.
 *
 * @author Lijun Liao (xipki)
 */
public class C509RequestIssuer extends RequestIssuer {

  private final C509HashedId issuerHash;

  public C509RequestIssuer(HashAlgo hashAlgo, C509HashedId issuerHash) {
    super(Args.notNull(hashAlgo, "hashAlgo"));
    this.issuerHash = Args.notNull(issuerHash, "issuerHash");
  }

  public C509HashedId issuerHash() {
    return issuerHash;
  }

  @Override
  public String toString() {
    return issuerHash + " (" + hashAlgo + ")";
  }

}
