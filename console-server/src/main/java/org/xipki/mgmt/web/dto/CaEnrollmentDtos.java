// Copyright (c) 2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.mgmt.web.dto;

import java.util.List;

/**
 * @author palos.chen@trustasia.com
 */
public final class CaEnrollmentDtos {
  public static class Prepare extends StrictRequest {
    private String idempotencyKey;
    private String purpose;
    private String mode;
    private String name;
    private String parentCa;
    private String profile;
    private String subject;
    private String csr;
    private String notBefore;
    private String notAfter;
    private CaConfigurationRequest config;
    private CaKeyRequest key;

    public String getIdempotencyKey() {
      return idempotencyKey;
    }

    public void setIdempotencyKey(String idempotencyKey) {
      this.idempotencyKey = idempotencyKey;
    }

    public String getPurpose() {
      return purpose;
    }

    public void setPurpose(String purpose) {
      this.purpose = purpose;
    }

    public String getMode() {
      return mode;
    }

    public void setMode(String mode) {
      this.mode = mode;
    }

    public String getName() {
      return name;
    }

    public void setName(String name) {
      this.name = name;
    }

    public String getParentCa() {
      return parentCa;
    }

    public String getProfile() {
      return profile;
    }

    public String getSubject() {
      return subject;
    }

    public void setSubject(String subject) {
      this.subject = subject;
    }

    public String getCsr() {
      return csr;
    }

    public String getNotBefore() {
      return notBefore;
    }

    public String getNotAfter() {
      return notAfter;
    }

    public CaConfigurationRequest getConfig() {
      return config;
    }

    public void setConfig(CaConfigurationRequest config) {
      this.config = config;
    }

    public CaKeyRequest getKey() {
      return key;
    }

    public void setKey(CaKeyRequest key) {
      this.key = key;
    }
  }

  public static class Action extends StrictRequest {
    private Long version;

    public Long getVersion() {
      return version;
    }
  }

  public static class Certificate extends Action {
    private String certificate;
    private List<String> certificateChain;
    private Boolean acceptUnknownRevocation;

    public String getCertificate() {
      return certificate;
    }

    public List<String> getCertificateChain() {
      return certificateChain;
    }

    public Boolean getAcceptUnknownRevocation() {
      return acceptUnknownRevocation;
    }
  }

  public static class Reconcile extends Action {
    private Boolean confirmRegistrationNotCompleted;

    public Boolean getConfirmRegistrationNotCompleted() {
      return confirmRegistrationNotCompleted;
    }
  }

  private CaEnrollmentDtos() {}
}
