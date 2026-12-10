// Copyright (c) 2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.mgmt.web.dto;

/**
 * Write-only signer materials. Never serialize this DTO in a response or log.
 *
 * @author palos.chen@trustasia.com
 */
public class CaKeyRequest extends StrictRequest {
  private String mode;
  private String algorithm;
  private String pkcs12;
  private String password;
  private String keyAlias;
  private String signatureAlgorithm;
  private String module;
  private Integer slotIndex;
  private String keyId;
  private String keyLabel;

  public String getMode() {
    return mode;
  }

  public void setMode(String mode) {
    this.mode = mode;
  }

  public String getAlgorithm() {
    return algorithm;
  }

  public void setAlgorithm(String algorithm) {
    this.algorithm = algorithm;
  }

  public String getPkcs12() {
    return pkcs12;
  }

  public void setPkcs12(String pkcs12) {
    this.pkcs12 = pkcs12;
  }

  public String getPassword() {
    return password;
  }

  public void setPassword(String password) {
    this.password = password;
  }

  public String getKeyAlias() {
    return keyAlias;
  }

  public void setKeyAlias(String keyAlias) {
    this.keyAlias = keyAlias;
  }

  public String getSignatureAlgorithm() {
    return signatureAlgorithm;
  }

  public void setSignatureAlgorithm(String signatureAlgorithm) {
    this.signatureAlgorithm = signatureAlgorithm;
  }

  public String getModule() {
    return module;
  }

  public void setModule(String module) {
    this.module = module;
  }

  public Integer getSlotIndex() {
    return slotIndex;
  }

  public void setSlotIndex(Integer slotIndex) {
    this.slotIndex = slotIndex;
  }

  public String getKeyId() {
    return keyId;
  }

  public void setKeyId(String keyId) {
    this.keyId = keyId;
  }

  public String getKeyLabel() {
    return keyLabel;
  }

  public void setKeyLabel(String keyLabel) {
    this.keyLabel = keyLabel;
  }
}
