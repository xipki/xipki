// Copyright (c) 2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.mgmt.web.dto;

/**
 * User-confirmed identity inputs and the signing key of the root CA for the deployment-wide
 * Quick Start workflow.
 *
 * @author palos.chen@trustasia.com
 */
public class QuickStartRequest extends StrictRequest {
  private String caName;
  private String organization;
  private String country;
  private Boolean confirmed;
  private CaKeyRequest key;

  public String getCaName() {
    return caName;
  }

  public void setCaName(String caName) {
    this.caName = caName;
  }

  public String getOrganization() {
    return organization;
  }

  public void setOrganization(String organization) {
    this.organization = organization;
  }

  public String getCountry() {
    return country;
  }

  public void setCountry(String country) {
    this.country = country;
  }

  public Boolean getConfirmed() {
    return confirmed;
  }

  public void setConfirmed(Boolean confirmed) {
    this.confirmed = confirmed;
  }

  /** The signing key of the root CA, required until the CA has been created. */
  public CaKeyRequest getKey() {
    return key;
  }

  public void setKey(CaKeyRequest key) {
    this.key = key;
  }
}
