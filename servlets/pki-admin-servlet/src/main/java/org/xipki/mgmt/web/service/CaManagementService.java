// Copyright (c) 2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.mgmt.web.service;

import org.xipki.ca.api.mgmt.CaManager;
import org.xipki.pkix.cert.NameVariant;
import org.xipki.crypto.core.CertFormat;
import org.xipki.ca.api.mgmt.CaMgmtException;
import org.xipki.ca.api.mgmt.CaSystemStatus;
import org.xipki.mgmt.web.core.ApiException;

/**
 * Provides the official CA manager and checks the status needed by PKI Admin operations.
 *
 * @author palos.chen@trustasia.com
 */
public class CaManagementService {

  private final CaManager caMgmtClient;

  private volatile CertFormat certFormat;

  /** Creates the service around a management implementation or test double. */
  public CaManagementService(CaManager caMgmtClient) {
    this.caMgmtClient = caMgmtClient;
  }

  public CaManager getCaManager() {
    return caMgmtClient;
  }

  /** The certificate format (X.509 or C509) of the CA system; it does not change at runtime. */
  public CertFormat certFormat() throws CaMgmtException {
    CertFormat format = certFormat;
    if (format == null) {
      format = caMgmtClient.getCertFormat();
      certFormat = format;
    }
    return format;
  }

  /** Parses a subject or subject pattern in the certificate format of the CA. */
  public NameVariant subject(String text) throws CaMgmtException {
    if (text == null || text.isBlank()) {
      throw new IllegalArgumentException("Subject required");
    }
    CertFormat format = certFormat();
    try {
      return NameVariant.of(format, text);
    } catch (RuntimeException ex) {
      throw new IllegalArgumentException("Invalid subject", ex);
    }
  }

  public boolean isReady() {
    try {
      return caMgmtClient.getCaSystemStatus() == CaSystemStatus.STARTED_AS_MASTER
          && caMgmtClient.getCaNames() != null;
    } catch (CaMgmtException ex) {
      return false;
    }
  }

  /** Configured/inactive CAs are not present in XiPKI's runtime instance map. */
  public void requireStarted(String name) throws CaMgmtException {
    if (!caMgmtClient.getSuccessfulCaNames().contains(name)) {
      throw new ApiException(409, "CA is not running; refresh the CA list and select a running CA");
    }
  }
}
