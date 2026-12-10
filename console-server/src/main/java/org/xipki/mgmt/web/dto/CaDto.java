// Copyright (c) 2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.mgmt.web.dto;

import org.xipki.ca.api.mgmt.CaStatus;
import org.xipki.ca.api.mgmt.entry.BaseCaInfo;
import org.xipki.ca.api.mgmt.entry.CaEntry;
import org.xipki.mgmt.web.service.CaCertificateValidationService;
import org.xipki.mgmt.web.service.CertificateMaterial;
import org.xipki.pkix.cert.CertVariant;
import org.xipki.util.misc.PemEncoder;
import org.xipki.util.misc.PemEncoder.PemLabel;

import java.nio.charset.StandardCharsets;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * CA response DTO.
 *
 * @author palos.chen@trustasia.com
 */
public class CaDto {

  private String name;
  private String status;
  private String subject;
  private String serialNumber;
  private String notBefore;
  private String notAfter;
  private String signerType;
  private String maxValidity;
  private String certPem;
  private int serialNoLen;
  private List<String> permissions;
  private List<String> aliases;
  private List<String> profiles;
  private List<String> publishers;
  private boolean saveCert;
  private boolean saveKeypair;
  private String runtimeState;
  private Map<String, String> revocationInfo;
  private String certificateFingerprint;
  private String issuer;
  private boolean selfSigned;
  private String revocationCheck;
  private String subjectKeyFingerprint;
  private int pathLength = -1;
  private String chainStatus;
  private List<String> chainCertificateFingerprints;
  private String parentCertificateFingerprint;
  private List<String> webPermissions;

  public static CaDto fromEntry(CaEntry entry) {
    CaDto dto = new CaDto();
    dto.name = entry.ident().name();

    BaseCaInfo base = entry.base();
    if (base != null) {
      CaStatus caStatus = base.status();
      dto.status = caStatus != null ? caStatus.name() : "unknown";
      dto.maxValidity = base.maxValidity() != null ? base.maxValidity().toString() : null;
      dto.serialNoLen = base.snSize();
      dto.saveCert = base.isSaveCert();
      dto.saveKeypair = base.isSaveKeypair();
      dto.signerType = base.signerType();
      var rev = base.revocationInfo();
      if (rev != null) {
        dto.revocationInfo = new LinkedHashMap<>();
        dto.revocationInfo.put("reason", rev.reason().description());
        dto.revocationInfo.put("revocationTime", rev.revocationTime().toString());
        if (rev.invalidityTime() != null) {
          dto.revocationInfo.put("invalidityTime", rev.invalidityTime().toString());
        }
      }
      if (base.permissions() != null) {
        dto.permissions = base.permissions().toPermissionTexts();
      }
    }

    CertVariant cert = entry.cert();
    if (cert != null) {
      dto.subject = CertificateMaterial.subject(cert).getName();
      dto.issuer = CertificateMaterial.issuer(cert).toString();
      dto.selfSigned = CaCertificateValidationService.selfSigned(cert);
      dto.serialNumber = cert.serialNumber().toString(16);
      dto.notBefore = cert.notBefore().toString();
      dto.notAfter = cert.notAfter().toString();
      dto.certificateFingerprint = CaCertificateValidationService.fingerprint(cert);
      dto.subjectKeyFingerprint = CaCertificateValidationService.keyFingerprint(cert);
      dto.pathLength = cert.basicConstraints();
      dto.chainStatus = "unverified";
      dto.chainCertificateFingerprints = List.of(dto.certificateFingerprint);
      try {
        dto.certPem =
            new String(
                PemEncoder.encode(cert.getEncoded(), PemLabel.CERTIFICATE), StandardCharsets.UTF_8);
      } catch (Exception e) {
        throw new IllegalStateException("Unable to encode the CA certificate", e);
      }
    }

    return dto;
  }

  // Getters and setters
  public String getName() {
    return name;
  }

  public void setName(String name) {
    this.name = name;
  }

  public String getStatus() {
    return status;
  }

  public void setStatus(String status) {
    this.status = status;
  }

  public String getSubject() {
    return subject;
  }

  public void setSubject(String subject) {
    this.subject = subject;
  }

  public String getSerialNumber() {
    return serialNumber;
  }

  public void setSerialNumber(String serialNumber) {
    this.serialNumber = serialNumber;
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

  public String getSignerType() {
    return signerType;
  }

  public void setSignerType(String signerType) {
    this.signerType = signerType;
  }

  public String getMaxValidity() {
    return maxValidity;
  }

  public void setMaxValidity(String maxValidity) {
    this.maxValidity = maxValidity;
  }

  public String getCertPem() {
    return certPem;
  }

  public void setCertPem(String certPem) {
    this.certPem = certPem;
  }

  public int getSerialNoLen() {
    return serialNoLen;
  }

  public void setSerialNoLen(int serialNoLen) {
    this.serialNoLen = serialNoLen;
  }

  public List<String> getPermissions() {
    return permissions;
  }

  public void setPermissions(List<String> permissions) {
    this.permissions = permissions;
  }

  public List<String> getAliases() {
    return aliases;
  }

  public void setAliases(List<String> aliases) {
    this.aliases = aliases;
  }

  public List<String> getProfiles() {
    return profiles;
  }

  public void setProfiles(List<String> profiles) {
    this.profiles = profiles;
  }

  public List<String> getPublishers() {
    return publishers;
  }

  public void setPublishers(List<String> publishers) {
    this.publishers = publishers;
  }

  public boolean isSaveCert() {
    return saveCert;
  }

  public void setSaveCert(boolean saveCert) {
    this.saveCert = saveCert;
  }

  public boolean isSaveKeypair() {
    return saveKeypair;
  }

  public void setSaveKeypair(boolean saveKeypair) {
    this.saveKeypair = saveKeypair;
  }

  public String getRuntimeState() {
    return runtimeState;
  }

  public void setRuntimeState(String state) {
    this.runtimeState = state;
  }

  public Map<String, String> getRevocationInfo() {
    return revocationInfo;
  }

  public void setRevocationInfo(Map<String, String> value) {
    this.revocationInfo = value;
  }

  public String getCertificateFingerprint() {
    return certificateFingerprint;
  }

  public void setCertificateFingerprint(String value) {
    certificateFingerprint = value;
  }

  public String getIssuer() {
    return issuer;
  }

  public boolean isSelfSigned() {
    return selfSigned;
  }

  public void setSelfSigned(boolean value) {
    selfSigned = value;
  }

  public String getRevocationCheck() {
    return revocationCheck;
  }

  public void setRevocationCheck(String value) {
    revocationCheck = value;
  }

  public void setIssuer(String value) {
    issuer = value;
  }

  public String getSubjectKeyFingerprint() {
    return subjectKeyFingerprint;
  }

  public void setSubjectKeyFingerprint(String value) {
    subjectKeyFingerprint = value;
  }

  public int getPathLength() {
    return pathLength;
  }

  public void setPathLength(int value) {
    pathLength = value;
  }

  public String getChainStatus() {
    return chainStatus;
  }

  public void setChainStatus(String value) {
    chainStatus = value;
  }

  public List<String> getChainCertificateFingerprints() {
    return chainCertificateFingerprints;
  }

  public void setChainCertificateFingerprints(List<String> value) {
    chainCertificateFingerprints = value;
  }

  public String getParentCertificateFingerprint() {
    return parentCertificateFingerprint;
  }

  public void setParentCertificateFingerprint(String value) {
    parentCertificateFingerprint = value;
  }

  public List<String> getWebPermissions() {
    return webPermissions;
  }

  public void setWebPermissions(List<String> value) {
    webPermissions = value;
  }
}
