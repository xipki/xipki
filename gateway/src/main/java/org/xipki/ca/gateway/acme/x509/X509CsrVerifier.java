// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.ca.gateway.acme.x509;

/**
 * Verifies the proof of possession of a CSR, as configured in the gateway (POP control).
 *
 * @author Lijun Liao (xipki)
 */
public interface X509CsrVerifier {

  /**
   * Verifies the proof of possession of the CSR.
   *
   * @param csr the CSR.
   * @return whether the proof of possession is valid.
   * @throws Exception if the CSR could not be verified.
   */
  boolean verify(X509AcmeCsr csr) throws Exception;

}
