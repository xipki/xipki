// Copyright (c) 2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.mgmt.web.dto;

import org.xipki.mgmt.web.core.Json;

import java.util.List;
import java.util.Objects;

/**
 * @author palos.chen@trustasia.com
 */
public final class ImportCaRequest implements Json.Data {
  private final String name;
  private final String certificate;
  private final List<String> certificateChain;
  private final Long nextCrlNo;
  private final CaConfigurationRequest config;
  private final CaKeyRequest key;
  private final Boolean acceptUnknownRevocation;

  public ImportCaRequest(String name, String certificate, List<String> certificateChain,
                         Long nextCrlNo, CaConfigurationRequest config, CaKeyRequest key,
                         Boolean acceptUnknownRevocation) {
    this.name = name;
    this.certificate = certificate;
    this.certificateChain = certificateChain;
    this.nextCrlNo = nextCrlNo;
    this.config = config;
    this.key = key;
    this.acceptUnknownRevocation = acceptUnknownRevocation;
  }

  public String name() {
    return name;
  }

  public String certificate() {
    return certificate;
  }

  public List<String> certificateChain() {
    return certificateChain;
  }

  public Long nextCrlNo() {
    return nextCrlNo;
  }

  public CaConfigurationRequest config() {
    return config;
  }

  public CaKeyRequest key() {
    return key;
  }

  public Boolean acceptUnknownRevocation() {
    return acceptUnknownRevocation;
  }

  @Override
  public boolean equals(Object obj) {
    if (this == obj) {
      return true;
    }
    if (!(obj instanceof ImportCaRequest)) {
      return false;
    }
    ImportCaRequest other = (ImportCaRequest) obj;
    return Objects.equals(name, other.name)
        && Objects.equals(certificate, other.certificate)
        && Objects.equals(certificateChain, other.certificateChain)
        && Objects.equals(nextCrlNo, other.nextCrlNo)
        && Objects.equals(config, other.config)
        && Objects.equals(key, other.key)
        && Objects.equals(acceptUnknownRevocation, other.acceptUnknownRevocation);
  }

  @Override
  public int hashCode() {
    return Objects.hash(name, certificate, certificateChain, nextCrlNo,
        config, key, acceptUnknownRevocation);
  }

  @Override
  public String toString() {
    return "ImportCaRequest[name=" + name
        + ", certificate=" + certificate
        + ", certificateChain=" + certificateChain
        + ", nextCrlNo=" + nextCrlNo
        + ", config=" + config
        + ", key=" + key
        + ", acceptUnknownRevocation=" + acceptUnknownRevocation
        + "]";
  }
}
