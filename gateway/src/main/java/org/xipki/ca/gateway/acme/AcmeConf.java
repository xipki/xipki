// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.ca.gateway.acme;

import org.xipki.codec.exception.CodecException;
import org.xipki.codec.exception.InvalidConfException;
import org.xipki.codec.json.JsonList;
import org.xipki.codec.json.JsonMap;
import org.xipki.codec.util.Args;

import java.util.ArrayList;
import java.util.Base64;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/**
 * Configuration of the ACME protocol.
 *
 * @author Lijun Liao (xipki)
 */
public class AcmeConf {

  /**
   * CA profile definition.
   */
  public static class CaProfile {

    private final List<String> keyTypes;

    private final String ca;

    private final String tlsProfile;

    public CaProfile(List<String> keyTypes, String ca, String tlsProfile) {
      this.keyTypes = keyTypes;
      this.ca = Args.notBlank(ca, "ca");
      this.tlsProfile = Args.notBlank(tlsProfile, "tlsProfile");
    }

    public List<String> keyTypes() {
      return keyTypes;
    }

    public String ca() {
      return ca;
    }

    public String tlsProfile() {
      return tlsProfile;
    }

    public static CaProfile parse(JsonMap json) throws CodecException {
      return new CaProfile(json.getStringList("keyTypes"),
          json.getNnString("ca"), json.getNnString("tlsProfile"));
    }

  }

  /**
   * ACME configuration.
   */
  public static class Acme {

    private int cacheSize = 1000;

    private int nonceNumBytes = 16;

    private int tokenNumBytes = 16;

    private int syncDbSeconds = 60;

    // Number of threads which validate the challenges.
    private int challengeValidatorThreads = 10;

    // Maximal number of authorizations of an account whose challenges wait for the validation or
    // are being validated.
    private int maxProcessingChallengesPerAccount = 100;

    // Maximal number of identifiers (DNS names) of an order.
    private int maxIdentifiersPerOrder = 100;

    private String dbConf;

    // optional. If not set, any valid email address will be accepted.
    // You can specify to the class name implementing
    // org.xipki.ca.gateway.acme.ContactVerifier
    private String contactVerifier;

    private String baseUrl;

    private String termsOfService;

    private String website;

    private List<String> caaIdentities;

    private boolean dnssecValidation;

    private boolean allowPrivateChallengeTargets;

    private List<String> dnsResolvers;

    private String dnssecTrustAnchorsFile;

    private CleanupOrderConf cleanupOrder;

    private List<CaProfile> caProfiles;

    private List<String> challengeTypes;

    // RFC 8555, Section 7.3.4: whether newAccount requests must have an external account
    // binding. Requires eabKeys.
    private boolean externalAccountRequired;

    // RFC 8555, Section 7.3.4: the MAC keys of the external account bindings, by key
    // identifier (kid). If present, every external account binding is verified. If absent, an
    // external account binding is ignored and not stored.
    private Map<String, byte[]> eabKeys;

    public boolean externalAccountRequired() {
      return externalAccountRequired;
    }

    public void setExternalAccountRequired(boolean externalAccountRequired) {
      this.externalAccountRequired = externalAccountRequired;
    }

    public Map<String, byte[]> eabKeys() {
      return eabKeys == null ? Collections.emptyMap() : eabKeys;
    }

    public void setEabKeys(Map<String, byte[]> eabKeys) {
      this.eabKeys = eabKeys;
    }

    public String baseUrl() {
      if (baseUrl != null) {
        if (!baseUrl.endsWith("/")) {
          baseUrl += "/";
        }
      }

      return baseUrl;
    }

    public int syncDbSeconds() {
      return syncDbSeconds;
    }

    public void setSyncDbSeconds(int syncDbSeconds) {
      this.syncDbSeconds = syncDbSeconds;
    }

    public int challengeValidatorThreads() {
      return challengeValidatorThreads;
    }

    public void setChallengeValidatorThreads(int challengeValidatorThreads) {
      this.challengeValidatorThreads = challengeValidatorThreads;
    }

    public int maxProcessingChallengesPerAccount() {
      return maxProcessingChallengesPerAccount;
    }

    public void setMaxProcessingChallengesPerAccount(int maxProcessingChallengesPerAccount) {
      this.maxProcessingChallengesPerAccount = maxProcessingChallengesPerAccount;
    }

    public int maxIdentifiersPerOrder() {
      return maxIdentifiersPerOrder;
    }

    public void setMaxIdentifiersPerOrder(int maxIdentifiersPerOrder) {
      this.maxIdentifiersPerOrder = maxIdentifiersPerOrder;
    }

    public int cacheSize() {
      return cacheSize;
    }

    public void setCacheSize(int cacheSize) {
      this.cacheSize = cacheSize;
    }

    public String dbConf() {
      return dbConf;
    }

    public void setDbConf(String dbConf) {
      this.dbConf = dbConf;
    }

    public List<CaProfile> caProfiles() {
      return caProfiles;
    }

    public void setCaProfiles(List<CaProfile> caProfiles) {
      this.caProfiles = caProfiles;
    }

    public String contactVerifier() {
      return contactVerifier;
    }

    public void setContactVerifier(String contactVerifier) {
      this.contactVerifier = contactVerifier;
    }

    public int nonceNumBytes() {
      return nonceNumBytes;
    }

    public int tokenNumBytes() {
      return tokenNumBytes;
    }

    public CleanupOrderConf cleanupOrder() {
      return cleanupOrder;
    }

    public void setCleanupOrder(CleanupOrderConf cleanupOrder) {
      this.cleanupOrder = cleanupOrder;
    }

    public void setTokenNumBytes(int tokenNumBytes) {
      this.tokenNumBytes = tokenNumBytes;
    }

    public void setNonceNumBytes(int nonceNumBytes) {
      this.nonceNumBytes = nonceNumBytes;
    }

    public void setBaseUrl(String baseUrl) {
      this.baseUrl = baseUrl;
    }

    public String termsOfService() {
      return termsOfService;
    }

    public void setTermsOfService(String termsOfService) {
      this.termsOfService = termsOfService;
    }

    public String website() {
      return website;
    }

    public void setWebsite(String website) {
      this.website = website;
    }

    public List<String> caaIdentities() {
      return caaIdentities;
    }

    public void setCaaIdentities(List<String> caaIdentities) {
      this.caaIdentities = caaIdentities;
    }

    public boolean dnssecValidation() {
      return dnssecValidation;
    }

    public void setDnssecValidation(boolean dnssecValidation) {
      this.dnssecValidation = dnssecValidation;
    }

    public boolean allowPrivateChallengeTargets() {
      return allowPrivateChallengeTargets;
    }

    public void setAllowPrivateChallengeTargets(boolean allowPrivateChallengeTargets) {
      this.allowPrivateChallengeTargets = allowPrivateChallengeTargets;
    }

    public List<String> dnsResolvers() {
      return dnsResolvers == null ? null : Collections.unmodifiableList(dnsResolvers);
    }

    public void setDnsResolvers(List<String> dnsResolvers) {
      this.dnsResolvers = dnsResolvers == null ? null : new ArrayList<>(dnsResolvers);
    }

    public String dnssecTrustAnchorsFile() {
      return dnssecTrustAnchorsFile;
    }

    public void setDnssecTrustAnchorsFile(String dnssecTrustAnchorsFile) {
      this.dnssecTrustAnchorsFile = dnssecTrustAnchorsFile;
    }

    public List<String> challengeTypes() {
      return challengeTypes;
    }

    public void setChallengeTypes(List<String> challengeTypes) {
      this.challengeTypes = challengeTypes;
    }

    public void validate() throws InvalidConfException {
      if ((syncDbSeconds < 1)) {
        throw new InvalidConfException("syncDbSeconds must be not less than 1");
      }

      if (challengeValidatorThreads < 1) {
        throw new InvalidConfException("challengeValidatorThreads must be not less than 1");
      }

      if (maxProcessingChallengesPerAccount < 1) {
        throw new InvalidConfException(
            "maxProcessingChallengesPerAccount must be not less than 1");
      }

      if (maxIdentifiersPerOrder < 1) {
        throw new InvalidConfException("maxIdentifiersPerOrder must be not less than 1");
      }

      if (nonceNumBytes < 12) {
        throw new InvalidConfException("nonceNumBytes must be not less than 12");
      }

      if (tokenNumBytes < 12) {
        throw new InvalidConfException("tokenNumBytes must be not less than 12");
      }

      if (baseUrl == null || baseUrl.isEmpty()) {
        throw new InvalidConfException("baseUrl must be present and not blank.");
      }

      if (caProfiles == null || caProfiles.isEmpty()) {
        throw new InvalidConfException("profiles must be present and not empty.");
      }

      if (externalAccountRequired && (eabKeys == null || eabKeys.isEmpty())) {
        throw new InvalidConfException("eabKeys must be present if externalAccountRequired");
      }

      if (dnssecValidation
          && (dnssecTrustAnchorsFile == null || dnssecTrustAnchorsFile.isBlank())) {
        throw new InvalidConfException(
            "dnssecTrustAnchorsFile must be specified if dnssecValidation is enabled");
      }
    }

    public static Acme parse(JsonMap json) throws CodecException {
      Acme ret = new Acme();
      ret.setBaseUrl(json.getString("baseUrl"));
      ret.setCaaIdentities(json.getStringList("caaIdentities"));
      ret.setDbConf(json.getString("dbConf"));
      Integer i = json.getInt("cacheSize");
      if (i != null) {
        ret.setCacheSize(i);
      }

      i = json.getInt("nonceNumBytes");
      if (i != null) {
        ret.setNonceNumBytes(i);
      }

      i = json.getInt("tokenNumBytes");
      if (i != null) {
        ret.setTokenNumBytes(i);
      }

      i = json.getInt("syncDbSeconds");
      if (i != null) {
        ret.setSyncDbSeconds(i);
      }

      i = json.getInt("challengeValidatorThreads");
      if (i != null) {
        ret.setChallengeValidatorThreads(i);
      }

      i = json.getInt("maxProcessingChallengesPerAccount");
      if (i != null) {
        ret.setMaxProcessingChallengesPerAccount(i);
      }

      i = json.getInt("maxIdentifiersPerOrder");
      if (i != null) {
        ret.setMaxIdentifiersPerOrder(i);
      }

      ret.setContactVerifier(json.getString("contactVerifier"));
      ret.setTermsOfService(json.getString("termsOfService"));
      ret.setWebsite(json.getString("website"));
      ret.setDnssecValidation(json.getBool("dnssecValidation", false));
      ret.setAllowPrivateChallengeTargets(json.getBool("allowPrivateChallengeTargets", false));
      ret.setDnsResolvers(json.getStringList("dnsResolvers"));
      ret.setDnssecTrustAnchorsFile(json.getString("dnssecTrustAnchorsFile"));

      JsonMap map = json.getMap("cleanupOrder");
      if (map != null) {
        ret.setCleanupOrder(CleanupOrderConf.parse(map));
      }

      JsonList list = json.getList("caProfiles");
      if (list != null) {
        List<CaProfile> caProfiles = new ArrayList<>(list.size());
        for (JsonMap v : list.toMapList()) {
          caProfiles.add(CaProfile.parse(v));
        }
        ret.setCaProfiles(caProfiles);
      }

      ret.setChallengeTypes(json.getStringList("challengeTypes"));
      ret.setExternalAccountRequired(json.getBool("externalAccountRequired", false));

      // [{"kid": "...", "key": "<base64url MAC key>"}]
      list = json.getList("eabKeys");
      if (list != null) {
        Map<String, byte[]> keys = new HashMap<>();
        for (JsonMap v : list.toMapList()) {
          String kid = v.getNnString("kid");
          if (kid.isEmpty() || kid.length() > 100) {
            // column ACCOUNT.EAB_KID
            throw new CodecException("eabKeys.kid must have 1 to 100 characters: " + kid);
          }
          String key = v.getNnString("key");
          byte[] keyBytes;
          try {
            keyBytes = Base64.getUrlDecoder().decode(key.replace('+', '-').replace('/', '_'));
          } catch (IllegalArgumentException ex) {
            throw new CodecException("invalid eabKeys.key of kid " + kid);
          }
          if (keys.put(kid, keyBytes) != null) {
            throw new CodecException("duplicate eabKeys.kid " + kid);
          }
        }
        ret.setEabKeys(keys);
      }
      return ret;
    }
  }

  /**
   * Cleanup Order configuration.
   */
  public static class CleanupOrderConf {

    private final int expiredCertDays;

    private final int expiredOrderDays;

    public CleanupOrderConf(int expiredCertDays, int expiredOrderDays) {
      this.expiredCertDays = expiredCertDays;
      this.expiredOrderDays = expiredOrderDays;
    }

    public int expiredCertDays() {
      return expiredCertDays;
    }

    public int expiredOrderDays() {
      return expiredOrderDays;
    }

    public static CleanupOrderConf parse(JsonMap json) throws CodecException {
      return new CleanupOrderConf(json.getNnInt("expiredCertDays"),
          json.getNnInt("expiredOrderDays"));
    }

  }

}
