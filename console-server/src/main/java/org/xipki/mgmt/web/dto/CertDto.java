// Copyright (c) 2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.mgmt.web.dto;

import org.xipki.ca.api.mgmt.CertListInfo;
import org.xipki.ca.api.mgmt.CertWithRevocationInfo;
import org.xipki.mgmt.web.service.CertificateMaterial;
import org.xipki.pkix.cert.CertRevocationInfo;
import org.xipki.pkix.cert.CertVariant;
import org.xipki.util.misc.PemEncoder;
import org.xipki.util.misc.PemEncoder.PemLabel;

import java.nio.charset.StandardCharsets;

/**
 * Certificate response DTO.
 *
 * @author palos.chen@trustasia.com
 */
public class CertDto {

  private String serialNumber;
  private String subject;
  private String issuer;
  private String notBefore;
  private String notAfter;
  private String certPem;
  private String profile;
  // revocation
  private Boolean revoked;
  private String revocationTime;
  private String revocationReason;
  private String invalidityTime;

  public static CertDto fromCertWithRevocation(CertWithRevocationInfo info) {
    CertDto dto = new CertDto();
    CertVariant cert = info.cert().cert();
    dto.subject = CertificateMaterial.subject(cert).getName();
    dto.issuer = CertificateMaterial.issuer(cert).getName();
    dto.serialNumber = cert.serialNumber().toString(16);
    dto.notBefore = cert.notBefore().toString();
    dto.notAfter = cert.notAfter().toString();
    dto.profile = info.certprofile();

    try {
      dto.certPem =
          new String(
              PemEncoder.encode(cert.getEncoded(), PemLabel.CERTIFICATE), StandardCharsets.UTF_8);
    } catch (Exception e) {
      throw new IllegalStateException("Unable to encode the certificate", e);
    }

    dto.setRevocation(info.revInfo());

    return dto;
  }

  public static CertDto fromCertListInfo(CertListInfo info) {
    CertDto dto = new CertDto();
    dto.serialNumber = info.serialNumber().toString(16);
    dto.subject = info.subject();
    dto.notBefore = info.notBefore().toString();
    dto.notAfter = info.notAfter().toString();
    dto.revoked = false;
    dto.setRevocation(info.getRevocationInfo());
    return dto;
  }

  private void setRevocation(CertRevocationInfo rev) {
    if (rev == null) {
      return;
    }
    revoked = true;
    revocationTime = rev.revocationTime() == null ? null : rev.revocationTime().toString();
    revocationReason = rev.reason() == null ? null : rev.reason().description();
    invalidityTime = rev.invalidityTime() == null ? null : rev.invalidityTime().toString();
  }

  // Getters and setters
  public String getSerialNumber() {
    return serialNumber;
  }

  public void setSerialNumber(String serialNumber) {
    this.serialNumber = serialNumber;
  }

  public String getSubject() {
    return subject;
  }

  public void setSubject(String subject) {
    this.subject = subject;
  }

  public String getIssuer() {
    return issuer;
  }

  public void setIssuer(String issuer) {
    this.issuer = issuer;
  }

  public String getNotBefore() {
    return notBefore;
  }

  public void setNotBefore(String notBefore) {
    this.notBefore = notBefore;
  }

  public String getNotAfter() {
    return notAfter;
  }

  public void setNotAfter(String notAfter) {
    this.notAfter = notAfter;
  }

  public String getCertPem() {
    return certPem;
  }

  public void setCertPem(String certPem) {
    this.certPem = certPem;
  }

  public String getProfile() {
    return profile;
  }

  public void setProfile(String profile) {
    this.profile = profile;
  }

  public Boolean isRevoked() {
    return revoked;
  }

  public void setRevoked(Boolean revoked) {
    this.revoked = revoked;
  }

  public String getRevocationTime() {
    return revocationTime;
  }

  public void setRevocationTime(String revocationTime) {
    this.revocationTime = revocationTime;
  }

  public String getRevocationReason() {
    return revocationReason;
  }

  public void setRevocationReason(String revocationReason) {
    this.revocationReason = revocationReason;
  }

  public String getInvalidityTime() {
    return invalidityTime;
  }

  public void setInvalidityTime(String invalidityTime) {
    this.invalidityTime = invalidityTime;
  }
}
