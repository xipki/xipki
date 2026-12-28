// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.ca.gateway.acme;

import org.xipki.pkix.cose.CoseKey;

import java.util.Map;
import java.util.Objects;

/**
 * X.509 or C509 certificate.
 *
 * @author Lijun Liao (xipki)
 */

public class AcmeKeyVariant {

  private final Map<String, String> x509;

  private final CoseKey c509;

  private AcmeKeyVariant(Map<String, String> x509, CoseKey c509) {
    this.x509 = x509;
    this.c509 = c509;
  }

  public static AcmeKeyVariant ofX509(Map<String, String> key) {
    return key == null ? null : new AcmeKeyVariant(key, null);
  }

  public static AcmeKeyVariant ofC509(CoseKey key) {
    return key == null ? null : new AcmeKeyVariant(null, key);
  }

  public boolean hasX509() {
    return x509 != null;
  }

  public boolean hasC509() {
    return c509 != null;
  }

  public Map<String, String> x509() {
    if (x509 == null) {
      throw new IllegalStateException("x509 is not set");
    }
    return x509;
  }

  public CoseKey c509() {
    if (c509 == null) {
      throw new IllegalStateException("c509 is not set");
    }
    return c509;
  }

  @Override
  public int hashCode() {
    return x509 != null ? x509.hashCode() : c509.hashCode();
  }

  @Override
  public boolean equals(Object obj) {
    if (this == obj) {
      return true;
    }

    if (!(obj instanceof AcmeKeyVariant)) {
      return false;
    }

    AcmeKeyVariant b = (AcmeKeyVariant) obj;
    return Objects.equals(x509, b.x509)
        && Objects.equals(c509, b.c509);
  }

}
