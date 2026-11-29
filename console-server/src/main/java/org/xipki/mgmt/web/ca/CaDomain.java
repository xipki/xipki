// Copyright (c) 2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.mgmt.web.ca;

import org.xipki.ca.api.mgmt.CaMgmtException;
import org.xipki.ca.api.mgmt.CaStatus;
import org.xipki.ca.api.mgmt.CrlControl;
import org.xipki.ca.api.mgmt.CtlogControl;
import org.xipki.ca.api.mgmt.Permissions;
import org.xipki.ca.api.mgmt.RevokeSuspendedControl;
import org.xipki.codec.util.ConfPairs;
import org.xipki.mgmt.web.ca.Crypto.X509Cert;
import org.xipki.pkix.ca.CaUris;
import org.xipki.pkix.ca.ValidityMode;
import org.xipki.pkix.cert.CertRevocationInfo;
import org.xipki.pkix.cert.CrlReason;
import org.xipki.util.conf.Validity;
import org.xipki.util.misc.NameId;

import java.math.BigInteger;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collection;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Objects;
import java.util.Set;

/**
 * Console's stable management data model. Official XiPKI types are isolated in
 * OfficialCaMgmtClientAdapter so controllers do not depend on transport details.
 *
 * @author palos.chen@trustasia.com
 */
public final class CaDomain {

  private CaDomain() {}

  public static class BaseCaInfo {

    private String signerType;
    private CaUris caUris;
    private CrlControl crlControl;
    private String crlSignerName;
    private CtlogControl ctlogControl;
    private int expirationPeriod = 365;
    private ConfPairs extraControl;
    private int keepExpiredCertDays = -1;
    private List<String> keypairGenNames;
    private Validity maxValidity;
    private long nextCrlNo;
    private int numCrls = 30;
    private Permissions permissions;
    private CertRevocationInfo revocationInfo;
    private RevokeSuspendedControl revokeSuspendedControl;
    private boolean saveCert = true;
    private boolean saveKeypair = false;
    private int snSize = 20;
    private CaStatus status = CaStatus.active;
    private ValidityMode validityMode = ValidityMode.STRICT;

    public BaseCaInfo(String signerType, Permissions permissions) {
      this.signerType = signerType;
      this.permissions = permissions;
    }

    public String getSignerType() {
      return signerType;
    }

    public void setSignerType(String value) {
      signerType = value;
    }

    public CaUris getCaUris() {
      return caUris;
    }

    public void setCaUris(CaUris value) {
      caUris = value;
    }

    public CrlControl getCrlControl() {
      return crlControl;
    }

    public void setCrlControl(CrlControl value) {
      crlControl = value;
    }

    public String getCrlSignerName() {
      return crlSignerName;
    }

    public void setCrlSignerName(String value) {
      crlSignerName = value;
    }

    public CtlogControl getCtlogControl() {
      return ctlogControl;
    }

    public void setCtlogControl(CtlogControl value) {
      ctlogControl = value;
    }

    public int getExpirationPeriod() {
      return expirationPeriod;
    }

    public void setExpirationPeriod(int value) {
      expirationPeriod = value;
    }

    public ConfPairs getExtraControl() {
      return extraControl;
    }

    public void setExtraControl(ConfPairs value) {
      extraControl = value;
    }

    public int getKeepExpiredCertDays() {
      return keepExpiredCertDays;
    }

    public void setKeepExpiredCertDays(int value) {
      keepExpiredCertDays = value;
    }

    public List<String> getKeypairGenNames() {
      return keypairGenNames;
    }

    public void setKeypairGenNames(List<String> value) {
      keypairGenNames = value;
    }

    public Validity getMaxValidity() {
      return maxValidity;
    }

    public void setMaxValidity(Validity value) {
      maxValidity = value;
    }

    public long getNextCrlNo() {
      return nextCrlNo;
    }

    public void setNextCrlNo(long value) {
      nextCrlNo = value;
    }

    public int getNumCrls() {
      return numCrls;
    }

    public void setNumCrls(int value) {
      numCrls = value;
    }

    public Permissions getPermissions() {
      return permissions;
    }

    public void setPermissions(Permissions value) {
      permissions = value;
    }

    public CertRevocationInfo getRevocationInfo() {
      return revocationInfo;
    }

    public void setRevocationInfo(CertRevocationInfo value) {
      revocationInfo = value;
    }

    public RevokeSuspendedControl getRevokeSuspendedControl() {
      return revokeSuspendedControl;
    }

    public void setRevokeSuspendedControl(RevokeSuspendedControl value) {
      revokeSuspendedControl = value;
    }

    public boolean isSaveCert() {
      return saveCert;
    }

    public void setSaveCert(boolean value) {
      saveCert = value;
    }

    public boolean isSaveKeypair() {
      return saveKeypair;
    }

    public void setSaveKeypair(boolean value) {
      saveKeypair = value;
    }

    public int getSnSize() {
      return snSize;
    }

    public void setSnSize(int value) {
      if (value < 1 || value > 20) {
        throw new IllegalArgumentException("Invalid serial length");
      }
      snSize = value;
    }

    public CaStatus getStatus() {
      return status;
    }

    public void setStatus(CaStatus value) {
      status = value;
    }

    public ValidityMode getValidityMode() {
      return validityMode;
    }

    public void setValidityMode(ValidityMode value) {
      validityMode = value;
    }
  }

  public static class ChangeCaEntry {

    private NameId ident;
    private CaStatus status;
    private Validity maxValidity;
    private ValidityMode validityMode;
    private List<String> permissions;
    private Integer serialNoLen;
    private Integer numCrls;
    private Integer expirationPeriod;
    private Integer keepExpiredCertDays;
    private Boolean saveCert;
    private Boolean saveKeypair;
    private List<String> keypairGenNames;
    private String crlSignerName;
    private String crlControl;
    private String ctlogControl;
    private String revokeSuspendedControl;
    private String extraControl;
    private CaUris caUris;
    private String signerType;
    private String signerConf;
    private byte[] encodedCert;
    private List<byte[]> encodedCertchain;

    public ChangeCaEntry(NameId ident) {
      this.ident = ident;
    }

    public NameId getIdent() {
      return ident;
    }

    public void setIdent(NameId value) {
      ident = value;
    }

    public CaStatus getStatus() {
      return status;
    }

    public void setStatus(CaStatus value) {
      status = value;
    }

    public Validity getMaxValidity() {
      return maxValidity;
    }

    public void setMaxValidity(Validity value) {
      maxValidity = value;
    }

    public ValidityMode getValidityMode() {
      return validityMode;
    }

    public void setValidityMode(ValidityMode value) {
      validityMode = value;
    }

    public List<String> getPermissions() {
      return permissions;
    }

    public void setPermissions(List<String> value) {
      permissions = value;
    }

    public Integer getSerialNoLen() {
      return serialNoLen;
    }

    public void setSerialNoLen(Integer value) {
      if (value != null && (value < 1 || value > 20)) {
        throw new IllegalArgumentException("Invalid serial length");
      }
      serialNoLen = value;
    }

    public Integer getNumCrls() {
      return numCrls;
    }

    public void setNumCrls(Integer value) {
      numCrls = value;
    }

    public Integer getExpirationPeriod() {
      return expirationPeriod;
    }

    public void setExpirationPeriod(Integer value) {
      expirationPeriod = value;
    }

    public Integer getKeepExpiredCertDays() {
      return keepExpiredCertDays;
    }

    public void setKeepExpiredCertDays(Integer value) {
      keepExpiredCertDays = value;
    }

    public Boolean getSaveCert() {
      return saveCert;
    }

    public void setSaveCert(Boolean value) {
      saveCert = value;
    }

    public Boolean getSaveKeypair() {
      return saveKeypair;
    }

    public void setSaveKeypair(Boolean value) {
      saveKeypair = value;
    }

    public List<String> getKeypairGenNames() {
      return keypairGenNames;
    }

    public void setKeypairGenNames(List<String> value) {
      keypairGenNames = value;
    }

    public String getCrlSignerName() {
      return crlSignerName;
    }

    public void setCrlSignerName(String value) {
      crlSignerName = value;
    }

    public String getCrlControl() {
      return crlControl;
    }

    public void setCrlControl(String value) {
      crlControl = value;
    }

    public String getCtlogControl() {
      return ctlogControl;
    }

    public void setCtlogControl(String value) {
      ctlogControl = value;
    }

    public String getRevokeSuspendedControl() {
      return revokeSuspendedControl;
    }

    public void setRevokeSuspendedControl(String value) {
      revokeSuspendedControl = value;
    }

    public String getExtraControl() {
      return extraControl;
    }

    public void setExtraControl(String value) {
      extraControl = value;
    }

    public CaUris getCaUris() {
      return caUris;
    }

    public void setCaUris(CaUris value) {
      caUris = value;
    }

    public String getSignerType() {
      return signerType;
    }

    public void setSignerType(String value) {
      signerType = value;
    }

    public String getSignerConf() {
      return signerConf;
    }

    public void setSignerConf(String value) {
      signerConf = value;
    }

    public byte[] getEncodedCert() {
      return encodedCert;
    }

    public void setEncodedCert(byte[] value) {
      encodedCert = value;
    }

    public List<byte[]> getEncodedCertchain() {
      return encodedCertchain;
    }

    public void setEncodedCertchain(List<byte[]> value) {
      encodedCertchain = value;
    }
  }

  public static class CaEntry {

    private BaseCaInfo base;
    private NameId ident;
    private String signerConf;
    private X509Cert cert;
    private List<X509Cert> certchain;

    public CaEntry(BaseCaInfo base, NameId ident, String signerConf) {
      this.base = base;
      this.ident = ident;
      this.signerConf = signerConf;
    }

    public BaseCaInfo getBase() {
      return base;
    }

    public void setBase(BaseCaInfo value) {
      base = value;
    }

    public NameId getIdent() {
      return ident;
    }

    public void setIdent(NameId value) {
      ident = value;
    }

    public String getSignerConf() {
      return signerConf;
    }

    public void setSignerConf(String value) {
      signerConf = value;
    }

    public X509Cert getCert() {
      return cert;
    }

    public void setCert(X509Cert value) throws CaMgmtException {
      if (value != null) {
        boolean[] usage = value.getKeyUsage();
        if (value.getBasicConstraints() < 0 || usage == null || usage.length <= 5 || !usage[5]) {
          throw new CaMgmtException("CA certificate with keyCertSign required");
        }
      }
      cert = value;
    }

    public List<X509Cert> getCertchain() {
      return certchain;
    }

    public void setCertchain(List<X509Cert> value) {
      certchain = value;
    }
  }

  public static class CertprofileEntry {
    private transient boolean faulty;

    public boolean faulty() {
      return faulty;
    }

    public boolean isFaulty() {
      return faulty;
    }

    public void setFaulty(boolean value) {
      faulty = value;
    }

    private NameId ident;
    private String type;
    private String conf;

    public CertprofileEntry(NameId ident, String type, String conf) {
      this.ident = ident;
      this.type = type;
      this.conf = conf;
    }

    public NameId getIdent() {
      return ident;
    }

    public void setIdent(NameId value) {
      ident = value;
    }

    public String getType() {
      return type;
    }

    public void setType(String value) {
      type = value;
    }

    public String getConf() {
      return conf;
    }

    public void setConf(String value) {
      conf = value;
    }
  }

  public static class PublisherEntry {
    private transient boolean faulty;

    public boolean faulty() {
      return faulty;
    }

    public boolean isFaulty() {
      return faulty;
    }

    public void setFaulty(boolean value) {
      faulty = value;
    }

    private NameId ident;
    private String type;
    private String conf;

    public PublisherEntry(NameId ident, String type, String conf) {
      this.ident = ident;
      this.type = type;
      this.conf = conf;
    }

    public NameId getIdent() {
      return ident;
    }

    public void setIdent(NameId value) {
      ident = value;
    }

    public String getType() {
      return type;
    }

    public void setType(String value) {
      type = value;
    }

    public String getConf() {
      return conf;
    }

    public void setConf(String value) {
      conf = value;
    }
  }

  public static class RequestorEntry {
    private transient boolean faulty;

    public boolean faulty() {
      return faulty;
    }

    public boolean isFaulty() {
      return faulty;
    }

    public void setFaulty(boolean value) {
      faulty = value;
    }

    private NameId ident;
    private String type;
    private String conf;

    public RequestorEntry(NameId ident, String type, String conf) {
      this.ident = ident;
      this.type = type;
      this.conf = conf;
    }

    public NameId getIdent() {
      return ident;
    }

    public void setIdent(NameId value) {
      ident = value;
    }

    public String getType() {
      return type;
    }

    public void setType(String value) {
      type = value;
    }

    public String getConf() {
      return conf;
    }

    public void setConf(String value) {
      conf = value;
    }
  }

  public static class KeypairGenEntry {
    private transient boolean faulty;

    public boolean faulty() {
      return faulty;
    }

    public boolean isFaulty() {
      return faulty;
    }

    public void setFaulty(boolean value) {
      faulty = value;
    }

    private String name;
    private String type;
    private String conf;

    public KeypairGenEntry(String name, String type, String conf) {
      this.name = name;
      this.type = type;
      this.conf = conf;
    }

    public String getName() {
      return name;
    }

    public void setName(String value) {
      name = value;
    }

    public String getType() {
      return type;
    }

    public void setType(String value) {
      type = value;
    }

    public String getConf() {
      return conf;
    }

    public void setConf(String value) {
      conf = value;
    }
  }

  public static class SignerEntry {
    private transient boolean faulty;

    public boolean faulty() {
      return faulty;
    }

    public boolean isFaulty() {
      return faulty;
    }

    public void setFaulty(boolean value) {
      faulty = value;
    }

    private String name;
    private String type;
    private String conf;
    private String base64Cert;

    public SignerEntry(String name, String type, String conf, String base64Cert) {
      this.name = name;
      this.type = type;
      this.conf = conf;
      this.base64Cert = base64Cert;
    }

    public String getName() {
      return name;
    }

    public void setName(String value) {
      name = value;
    }

    public String getType() {
      return type;
    }

    public void setType(String value) {
      type = value;
    }

    public String getConf() {
      return conf;
    }

    public void setConf(String value) {
      conf = value;
    }

    public String base64Cert() {
      return base64Cert;
    }

    public String getBase64Cert() {
      return base64Cert;
    }

    public void setBase64Cert(String value) {
      base64Cert = value;
    }
  }

  public static class CaHasRequestorEntry {

    private NameId requestorIdent;
    private Permissions permissions;
    private Set<String> profiles;

    public CaHasRequestorEntry(NameId ident, Permissions permissions, Collection<String> profiles) {
      this.requestorIdent = ident;
      this.permissions = permissions;
      this.profiles = profiles == null ? null : new LinkedHashSet<>(profiles);
    }

    public NameId getRequestorIdent() {
      return requestorIdent;
    }

    public void setRequestorIdent(NameId value) {
      requestorIdent = value;
    }

    public Permissions getPermissions() {
      return permissions;
    }

    public void setPermissions(Permissions value) {
      permissions = value;
    }

    public Set<String> getProfiles() {
      return profiles;
    }

    public void setProfiles(Set<String> value) {
      profiles = value;
    }
  }

  public record CaProfileEntry(String profileName, Set<String> aliases) {
    public CaProfileEntry(String name, List<String> aliases) {
      this(name, aliases == null ? Set.of() : new LinkedHashSet<>(aliases));
    }

    public String getEncoded() {
      return profileName + (aliases.isEmpty() ? "" : ":" + String.join(",", aliases));
    }

    public String getProfileName() {
      return profileName;
    }

    public Set<String> getAliases() {
      return aliases;
    }

    public List<String> getProfileAliases() {
      return new ArrayList<>(aliases);
    }

    public boolean containsNameOrAlias(String name) {
      return profileName.equalsIgnoreCase(name)
          || aliases.stream().anyMatch(a -> a.equalsIgnoreCase(name));
    }

    public static CaProfileEntry decode(String text) {
      var parts = text.split(":", -1);
      return new CaProfileEntry(
          parts[0],
          parts.length < 2 || parts[1].isBlank()
              ? Set.of()
              : new LinkedHashSet<>(Arrays.asList(parts[1].split(","))));
    }
  }

  public record CertListInfo(
      BigInteger serialNumber,
      String subject,
      Instant notBefore,
      Instant notAfter,
      CertRevocationInfo revocationInfo) {
    public BigInteger getSerialNumber() {
      return serialNumber;
    }

    public String getSubject() {
      return subject;
    }

    public Instant getNotBefore() {
      return notBefore;
    }

    public Instant getNotAfter() {
      return notAfter;
    }

    public CertRevocationInfo getRevocationInfo() {
      return revocationInfo;
    }
  }

  public record CertWithDbId(X509Cert cert) {
    public X509Cert getCert() {
      return cert;
    }
  }

  public record CertWithRevocationInfo(
      CertWithDbId cert, String certprofile, CertRevocationInfo revInfo) {
    public CertWithDbId getCert() {
      return cert;
    }

    public String getCertprofile() {
      return certprofile;
    }

    public CertRevocationInfo getRevInfo() {
      return revInfo;
    }

    public boolean isRevoked() {
      return revInfo != null;
    }
  }

  public record KeyCertBytesPair(byte[] key, byte[] cert) {
    public byte[] getKey() {
      return key;
    }

    public byte[] getCert() {
      return cert;
    }
  }
}
