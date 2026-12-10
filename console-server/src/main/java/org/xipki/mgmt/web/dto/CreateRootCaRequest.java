// Copyright (c) 2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.mgmt.web.dto;

/**
 * @author palos.chen@trustasia.com
 */
public class CreateRootCaRequest extends StrictRequest {
  private String name;
  private String subject;
  private String profile;
  private String serialNumber;
  private String notBefore;
  private String notAfter;
  private Long nextCrlNo;
  private CaConfigurationRequest config;
  private CaKeyRequest key;

  public String getName() {
    return name;
  }

  public void setName(String name) {
    this.name = name;
  }

  public String getSubject() {
    return subject;
  }

  public void setSubject(String subject) {
    this.subject = subject;
  }

  public String getProfile() {
    return profile;
  }

  public void setProfile(String profile) {
    this.profile = profile;
  }

  public String getSerialNumber() {
    return serialNumber;
  }

  public String getNotBefore() {
    return notBefore;
  }

  public String getNotAfter() {
    return notAfter;
  }

  public Long getNextCrlNo() {
    return nextCrlNo;
  }

  public void setNextCrlNo(Long nextCrlNo) {
    this.nextCrlNo = nextCrlNo;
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
