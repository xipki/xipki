// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.qa.ocsp;

import org.xipki.pkix.cert.CrlReason;

/**
 * OCSP Cert Status enumeration.
 *
 * @author Lijun Liao (xipki)
 */
public enum QaOcspCertStatus {

  issuerUnknown,
  /** only in C509 OCSP responses */
  notIssued,
  unknown,
  good,
  rev_noreason,
  unspecified,
  keyCompromise,
  cACompromise,
  affiliationChanged,
  superseded,
  cessationOfOperation,
  certificateHold,
  removeFromCRL,
  privilegeWithdrawn,
  aACompromise;

  public static QaOcspCertStatus forName(String name) {
    for (QaOcspCertStatus entry : values()) {
      if (entry.name().equalsIgnoreCase(name)) {
        return entry;
      }
    }

    throw new IllegalArgumentException("invalid OcspCertStatus " + name);
  }

  /** Returns the status of a certificate revoked for the given reason, or null if unknown. */
  public static QaOcspCertStatus ofReason(CrlReason reason) {
    switch (reason) {
      case UNSPECIFIED:
        return unspecified;
      case KEY_COMPROMISE:
        return keyCompromise;
      case CA_COMPROMISE:
        return cACompromise;
      case AFFILIATION_CHANGED:
        return affiliationChanged;
      case SUPERSEDED:
        return superseded;
      case CERTIFICATE_HOLD:
        return certificateHold;
      case REMOVE_FROM_CRL:
        return removeFromCRL;
      case PRIVILEGE_WITHDRAWN:
        return privilegeWithdrawn;
      case AA_COMPROMISE:
        return aACompromise;
      case CESSATION_OF_OPERATION:
        return cessationOfOperation;
      default:
        return null;
    }
  }

}
