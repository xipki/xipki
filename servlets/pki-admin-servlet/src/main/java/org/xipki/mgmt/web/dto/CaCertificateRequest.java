// Copyright (c) 2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.mgmt.web.dto;

import org.xipki.mgmt.web.core.Json;

import java.util.List;
import java.util.Objects;

/**
 * @author palos.chen@trustasia.com
 */
public final class CaCertificateRequest implements Json.Data {
  private final String certificate;
  private final List<String> certificateChain;

  public CaCertificateRequest(String certificate, List<String> certificateChain) {
    this.certificate = certificate;
    this.certificateChain = certificateChain;
  }

  public String certificate() {
    return certificate;
  }

  public List<String> certificateChain() {
    return certificateChain;
  }

  @Override
  public boolean equals(Object obj) {
    if (this == obj) {
      return true;
    }
    if (!(obj instanceof CaCertificateRequest)) {
      return false;
    }
    CaCertificateRequest other = (CaCertificateRequest) obj;
    return Objects.equals(certificate, other.certificate)
        && Objects.equals(certificateChain, other.certificateChain);
  }

  @Override
  public int hashCode() {
    return Objects.hash(certificate, certificateChain);
  }

  @Override
  public String toString() {
    return "CaCertificateRequest[certificate=" + certificate
        + ", certificateChain=" + certificateChain
        + "]";
  }
}
