// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.pkix.cert;

import org.xipki.asn1.x509.CertificatePolicies;
import org.xipki.asn1.x509.PolicyInformation;
import org.xipki.c509.ext.C509CertificatePolicies;
import org.xipki.pkix.cert.id.CertificatePolicyID;

import java.util.Objects;

/**
 * X.509 or C509 certificate policies.
 *
 * @author Lijun Liao (xipki)
 */

public class CertificatePoliciesVariant {

  private final CertificatePolicies x509;

  private final C509CertificatePolicies c509;

  private CertificatePoliciesVariant(CertificatePolicies x509, C509CertificatePolicies c509) {
    this.x509 = x509;
    this.c509 = c509;
  }

  public static CertificatePoliciesVariant ofX509(CertificatePolicies policies) {
    return policies == null ? null : new CertificatePoliciesVariant(policies, null);
  }

  public static CertificatePoliciesVariant ofC509(C509CertificatePolicies policies) {
    return policies == null ? null : new CertificatePoliciesVariant(null, policies);
  }

  public boolean hasX509() {
    return x509 != null;
  }

  public boolean hasC509() {
    return c509 != null;
  }

  public CertificatePolicies x509() {
    if (x509 == null) {
      throw new IllegalStateException("x509 is not set");
    }
    return x509;
  }

  public C509CertificatePolicies c509() {
    if (c509 == null) {
      throw new IllegalStateException("c509 is not set");
    }
    return c509;
  }

  public boolean contains(CertificatePolicyID policyId) {
    if (x509 != null) {
      for (PolicyInformation m : x509) {
        if (policyId.matchOid(m.getPolicyIdentifier())) {
          return true;
        }
      }
    } else {
      for (C509CertificatePolicies.Policy m : c509.policies()) {
        if (policyId.matchId(m.id())) {
          return true;
        }
      }
    }
    return false;
  }

  public ExtensionValueVariant toExtensionValue() {
    return x509 != null ? ExtensionValueVariant.ofX509(x509.toAsn1Primitive())
        : ExtensionValueVariant.ofC509(c509);
  }

  @Override
  public int hashCode() {
    return x509 != null ? x509.hashCode() : c509.hashCode();
  }

  @Override
  public String toString() {
    return x509 != null ? x509.toString() : c509.toString();
  }

  @Override
  public boolean equals(Object obj) {
    if (this == obj) {
      return true;
    }

    if (!(obj instanceof CertificatePoliciesVariant)) {
      return false;
    }

    CertificatePoliciesVariant b = (CertificatePoliciesVariant) obj;
    return Objects.equals(x509, b.x509)
        && Objects.equals(c509, b.c509);
  }
}
