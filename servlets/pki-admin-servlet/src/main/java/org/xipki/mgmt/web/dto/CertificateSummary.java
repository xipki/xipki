// Copyright (c) 2026 xipki. All rights reserved.
// License Apache License 2.0
// Copyright (c) 2026 trustasia-com. All rights reserved.

package org.xipki.mgmt.web.dto;

import org.xipki.codec.Base64;
import org.xipki.mgmt.web.core.Json;
import org.xipki.mgmt.web.security.AccessControl;
import org.xipki.pkix.cert.CertVariant;

/**
 * Public certificate fields for preview, without a trust or validity decision.
 *
 * @author palos.chen@trustasia.com
 */
public final class CertificateSummary implements Json.Data {
  private final String base64;
  private final String subject;
  private final String issuer;
  private final String serial;
  private final String notBefore;
  private final String notAfter;
  private final String fingerprint;

  public CertificateSummary(CertVariant cert) {
    byte[] encoded = cert.getEncoded();
    base64 = Base64.encodeToString(encoded);
    subject = cert.subjectText();
    issuer = cert.issuerText();
    serial = cert.serialNumber().toString(16);
    notBefore = cert.notBefore().toString();
    notAfter = cert.notAfter().toString();
    fingerprint = AccessControl.fingerprint(encoded);
  }
}
