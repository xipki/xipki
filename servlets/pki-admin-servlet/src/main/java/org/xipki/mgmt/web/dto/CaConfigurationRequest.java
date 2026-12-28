// Copyright (c) 2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.mgmt.web.dto;

import org.xipki.mgmt.web.core.OmitIfNull;

import java.util.List;

/**
 * Null means unchanged; destructive material replacement requires explicit consent.
 *
 * @author palos.chen@trustasia.com
 */
public class CaConfigurationRequest extends StrictRequest {
  private String status;
  private Boolean acceptUnknownRevocation;
  private String maxValidity;
  private String signerType;
  private String signerConf;
  private CaKeyRequest key;
  private Boolean replaceSigner;
  private Boolean replaceCertificates;
  private String crlControl;
  private String ctlogControl;
  // added later: not in the idempotency hash input of existing requests
  @OmitIfNull
  private String mtcControl;
  private String revokeSuspendedControl;
  private String crlSignerName;
  private List<String> keypairGenNames;
  private Boolean saveCert;
  private Boolean saveKeypair;
  private String validityMode;
  private List<String> permissions;
  private Integer keepExpiredCertDays;
  private Integer expirationPeriod;
  private String extraControl;
  private CaUrisRequest caUris;
  private String encodedCert;
  private List<String> encodedCertchain;
  private Integer numCrls;
  private Integer serialNoLen;

  public String getStatus() {
    return status;
  }

  public void setStatus(String status) {
    this.status = status;
  }

  public Boolean getAcceptUnknownRevocation() {
    return acceptUnknownRevocation;
  }

  public void setAcceptUnknownRevocation(Boolean acceptUnknownRevocation) {
    this.acceptUnknownRevocation = acceptUnknownRevocation;
  }

  public String getMaxValidity() {
    return maxValidity;
  }

  public void setMaxValidity(String maxValidity) {
    this.maxValidity = maxValidity;
  }

  public String getSignerType() {
    return signerType;
  }

  public String getSignerConf() {
    return signerConf;
  }

  public void setSignerConf(String signerConf) {
    this.signerConf = signerConf;
  }

  public CaKeyRequest getKey() {
    return key;
  }

  public Boolean getReplaceSigner() {
    return replaceSigner;
  }

  public Boolean getReplaceCertificates() {
    return replaceCertificates;
  }

  public String getCrlControl() {
    return crlControl;
  }

  public void setCrlControl(String crlControl) {
    this.crlControl = crlControl;
  }

  public String getCtlogControl() {
    return ctlogControl;
  }

  public void setCtlogControl(String ctlogControl) {
    this.ctlogControl = ctlogControl;
  }

  public String getMtcControl() {
    return mtcControl;
  }

  public void setMtcControl(String mtcControl) {
    this.mtcControl = mtcControl;
  }

  public String getRevokeSuspendedControl() {
    return revokeSuspendedControl;
  }

  public void setRevokeSuspendedControl(String revokeSuspendedControl) {
    this.revokeSuspendedControl = revokeSuspendedControl;
  }

  public String getCrlSignerName() {
    return crlSignerName;
  }

  public void setCrlSignerName(String crlSignerName) {
    this.crlSignerName = crlSignerName;
  }

  public List<String> getKeypairGenNames() {
    return keypairGenNames;
  }

  public void setKeypairGenNames(List<String> keypairGenNames) {
    this.keypairGenNames = keypairGenNames;
  }

  public Boolean getSaveCert() {
    return saveCert;
  }

  public void setSaveCert(Boolean saveCert) {
    this.saveCert = saveCert;
  }

  public Boolean getSaveKeypair() {
    return saveKeypair;
  }

  public void setSaveKeypair(Boolean saveKeypair) {
    this.saveKeypair = saveKeypair;
  }

  public String getValidityMode() {
    return validityMode;
  }

  public void setValidityMode(String validityMode) {
    this.validityMode = validityMode;
  }

  public List<String> getPermissions() {
    return permissions;
  }

  public void setPermissions(List<String> permissions) {
    this.permissions = permissions;
  }

  public Integer getKeepExpiredCertDays() {
    return keepExpiredCertDays;
  }

  public void setKeepExpiredCertDays(Integer keepExpiredCertDays) {
    this.keepExpiredCertDays = keepExpiredCertDays;
  }

  public Integer getExpirationPeriod() {
    return expirationPeriod;
  }

  public void setExpirationPeriod(Integer expirationPeriod) {
    this.expirationPeriod = expirationPeriod;
  }

  public String getExtraControl() {
    return extraControl;
  }

  public void setExtraControl(String extraControl) {
    this.extraControl = extraControl;
  }

  public CaUrisRequest getCaUris() {
    return caUris;
  }

  public void setCaUris(CaUrisRequest caUris) {
    this.caUris = caUris;
  }

  public String getEncodedCert() {
    return encodedCert;
  }

  public List<String> getEncodedCertchain() {
    return encodedCertchain;
  }

  public Integer getNumCrls() {
    return numCrls;
  }

  public void setNumCrls(Integer numCrls) {
    this.numCrls = numCrls;
  }

  public Integer getSerialNoLen() {
    return serialNoLen;
  }

  public void setSerialNoLen(Integer serialNoLen) {
    this.serialNoLen = serialNoLen;
  }

  public static class CaUrisRequest extends StrictRequest {
    private List<String> cacertUris;
    private List<String> ocspUris;
    private List<String> crlUris;
    private List<String> deltaCrlUris;

    public List<String> getCacertUris() {
      return cacertUris;
    }

    public void setCacertUris(List<String> cacertUris) {
      this.cacertUris = cacertUris;
    }

    public List<String> getOcspUris() {
      return ocspUris;
    }

    public void setOcspUris(List<String> ocspUris) {
      this.ocspUris = ocspUris;
    }

    public List<String> getCrlUris() {
      return crlUris;
    }

    public void setCrlUris(List<String> crlUris) {
      this.crlUris = crlUris;
    }

    public List<String> getDeltaCrlUris() {
      return deltaCrlUris;
    }

    public void setDeltaCrlUris(List<String> deltaCrlUris) {
      this.deltaCrlUris = deltaCrlUris;
    }
  }
}
