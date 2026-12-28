// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.ca.gateway.acme.c509;

import org.xipki.c509.csr.C509CertificationRequest;

/**
 * Verifies the proof of possession of a C509 CSR, as configured in the gateway (POP control).
 *
 * @author Lijun Liao (xipki)
 */
public interface C509CsrVerifier {

  /**
   * Verifies the proof of possession of the CSR.
   *
   * @param csr the CSR.
   * @return whether the proof of possession is valid.
   * @throws Exception if the CSR could not be verified.
   */
  boolean verify(C509CertificationRequest csr) throws Exception;

}
