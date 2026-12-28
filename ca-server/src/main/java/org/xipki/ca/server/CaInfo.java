// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.ca.server;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.xipki.ca.api.PublicCaInfo;
import org.xipki.ca.api.mgmt.CaStatus;
import org.xipki.ca.api.mgmt.CrlControl;
import org.xipki.ca.api.mgmt.CtlogControl;
import org.xipki.ca.api.mgmt.MtcControl;
import org.xipki.ca.api.mgmt.PermissionConstants;
import org.xipki.ca.api.mgmt.Permissions;
import org.xipki.ca.api.mgmt.RevokeSuspendedControl;
import org.xipki.ca.api.mgmt.entry.BaseCaInfo;
import org.xipki.ca.api.mgmt.entry.CaEntry;
import org.xipki.ca.api.profile.ctrl.ValidityMode;
import org.xipki.ca.sdk.ErrorCode;
import org.xipki.ca.sdk.OperationException;
import org.xipki.codec.util.Args;
import org.xipki.codec.util.ConfPairs;
import org.xipki.crypto.core.HashAlgo;
import org.xipki.crypto.core.KeySpec;
import org.xipki.crypto.core.SignAlgo;
import org.xipki.crypto.core.XiSecurityException;
import org.xipki.pkix.SecurityFactory;
import org.xipki.pkix.cert.CertRevocationInfo;
import org.xipki.pkix.cert.CertVariant;
import org.xipki.pkix.sign.ConcurrentSigner;
import org.xipki.pkix.sign.SignerConf;
import org.xipki.util.conf.Validity;
import org.xipki.util.misc.CollectionUtil;
import org.xipki.util.misc.LogUtil;
import org.xipki.util.misc.NameId;
import org.xipki.util.misc.RandomUtil;

import java.math.BigInteger;
import java.security.SecureRandom;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/**
 * CA information.
 *
 * @author Lijun Liao (xipki)
 */
public class CaInfo {

  private static final Logger LOG = LoggerFactory.getLogger(CaInfo.class);

  private final CaEntry caEntry;

  private final Instant noNewCertificateAfter;

  private final BigInteger serialNumber;

  private final Instant notBefore;

  private final Instant notAfter;

  private final boolean selfSigned;

  private final PublicCaInfo publicCaInfo;

  private final List<CertVariant> certchain;

  private final CertStore certStore;

  private final RandomSerialNumberGenerator randomSnGenerator;

  private final KeySpec caKeySpec;

  private Map<SignAlgo, ConcurrentSigner> signers;

  private ConcurrentSigner dfltSigner;

  private final ConfPairs extraControl;

  /** Cache of the hash values of the encoded CA certificate. */
  private final Map<HashAlgo, byte[]> certHashes = new ConcurrentHashMap<>();

  public CaInfo(CaEntry caEntry, CertStore certStore) throws OperationException {
    this.caEntry = Args.notNull(caEntry, "caEntry");
    this.certStore = certStore;

    CertVariant cert = caEntry.cert();
    this.notBefore = cert.notBefore();
    this.notAfter = cert.notAfter();
    this.serialNumber = cert.serialNumber();
    this.selfSigned = cert.isSelfSigned();

    BaseCaInfo base = caEntry.base();

    this.noNewCertificateAfter = notAfter.minus(base.expirationPeriod(), ChronoUnit.DAYS);
    this.randomSnGenerator = RandomSerialNumberGenerator.getInstance();
    this.extraControl = base.extraControl();

    List<CertVariant> certs = caEntry.certchain();
    this.certchain = certs == null ? Collections.emptyList() : certs;
    try {
      this.publicCaInfo = new PublicCaInfo(caEntry.cert(), base.caUris(), base.extraControl());
    } catch (IllegalArgumentException ex) {
      throw new OperationException(ErrorCode.SYSTEM_FAILURE,
          "invalid configuration of CA " + caEntry.ident().name() + ": " + ex.getMessage());
    }
    // keyspec
    caKeySpec = caEntry.cert().subjectPublicKeyInfo().keySpec();
  } // constructor

  public KeySpec caKeySpec() {
    return caKeySpec;
  }

  public long getNextCrlNumber() {
    return caEntry.base().nextCrlNo();
  }

  public void setNextCrlNumber(long crlNumber) {
    caEntry.base().setNextCrlNo(crlNumber);
  }

  public PublicCaInfo publicCaInfo() {
    return publicCaInfo;
  }

  public String subject() {
    return caEntry.subject();
  }

  public Instant notBefore() {
    return notBefore;
  }

  public Instant notAfter() {
    return notAfter;
  }

  public BigInteger serialNumber() {
    return serialNumber;
  }

  public boolean isSelfSigned() {
    return selfSigned;
  }

  public Instant noNewCertificateAfter() {
    return noNewCertificateAfter;
  }

  public CaEntry caEntry() {
    return caEntry;
  }

  public int pathLenConstraint() {
    return caEntry.pathLenConstraint();
  }

  public NameId ident() {
    return caEntry.ident();
  }

  public Validity maxValidity() {
    return caEntry.base().maxValidity();
  }

  public CertVariant cert() {
    return publicCaInfo.caCert();
  }

  /**
   * Returns the hash value of the encoded CA certificate, computed once per hash algorithm.
   * @param hashAlgo the hash algorithm.
   * @return the hash value.
   */
  public byte[] certHash(HashAlgo hashAlgo) {
    return certHashes.computeIfAbsent(hashAlgo, a -> a.hash(cert().getEncoded())).clone();
  }

  public List<CertVariant> certchain() {
    return certchain;
  }

  public String crlSignerName() {
    return caEntry.base().crlSignerName();
  }

  public void setCrlSignerName(String crlSignerName) {
    caEntry.base().setCrlSignerName(crlSignerName);
  }

  public CrlControl crlControl() {
    return caEntry.base().crlControl();
  }

  public CtlogControl ctlogControl() {
    return caEntry.base().ctlogControl();
  }

  public MtcControl mtcControl() {
    return caEntry.base().mtcControl();
  }

  public List<String> keypairGenNames() {
    return caEntry.base().keypairGenNames();
  }

  public ConfPairs extraControl() {
    return extraControl;
  }

  public int numCrls() {
    return caEntry.base().numCrls();
  }

  public CaStatus status() {
    return caEntry.base().status();
  }

  public void setStatus(CaStatus status) {
    caEntry.base().setStatus(status);
  }

  @Override
  public String toString() {
    return caEntry.toString(false);
  }

  public String toString(boolean verbose) {
    return caEntry.toString(verbose);
  }

  public boolean isSaveCert() {
    return caEntry.base().isSaveCert();
  }

  public boolean isSaveKeypair() {
    return caEntry.base().isSaveKeypair();
  }

  public String hexSha1OfCert() {
    return caEntry.hexSha1OfCert();
  }

  public ValidityMode validityMode() {
    return caEntry.base().validityMode();
  }

  public CertRevocationInfo revocationInfo() {
    return caEntry.base().revocationInfo();
  }

  public void setRevocationInfo(CertRevocationInfo revocationInfo) {
    caEntry.base().setRevocationInfo(revocationInfo);
  }

  public int keepExpiredCertDays() {
    return caEntry.base().keepExpiredCertDays();
  }

  public BigInteger nextSerial() {
    return randomSnGenerator.nextSerialNumber(caEntry.base().snSize());
  }

  public long nextCrlNumber() throws OperationException {
    BaseCaInfo base = caEntry.base();
    long crlNo = base.nextCrlNo();
    long currentMaxNo = certStore.getMaxCrlNumber(caEntry.ident());
    if (crlNo <= currentMaxNo) {
      crlNo = currentMaxNo + 1;
    }
    base.setNextCrlNo(crlNo + 1);
    return crlNo;
  }

  public Long getMaxFullCrlNumber() throws OperationException {
    long crlNumber = certStore.getMaxFullCrlNumber(caEntry.ident());
    return crlNumber == 0 ? null : crlNumber;
  }

  public ConcurrentSigner getSigner(List<SignAlgo> algos) {
    if (CollectionUtil.isEmpty(algos)) {
      return dfltSigner;
    }

    for (SignAlgo m : algos) {
      if (signers.containsKey(m)) {
        return signers.get(m);
      }
    }

    return null;
  } // method getSigner

  public boolean initSigner(SecurityFactory securityFactory) throws XiSecurityException {
    if (signers != null) {
      return true;
    }
    dfltSigner = null;

    List<CaEntry.CaSignerConf> signerConfs = CaEntry.splitCaSignerConfs(caEntry.signerConf());

    Map<SignAlgo, ConcurrentSigner> tmpSigners = new HashMap<>();
    for (CaEntry.CaSignerConf m : signerConfs) {
      SignerConf signerConf = new SignerConf(m.conf());
      ConcurrentSigner signer;
      try {
        signer = securityFactory.createSigner(caEntry.base().signerType(),
                  signerConf, caEntry.cert());

        if (dfltSigner == null) {
          dfltSigner = signer;
        }
        tmpSigners.put(m.algo(), signer);
      } catch (Throwable th) {
        LogUtil.error(LOG, th, "could not initialize the CA signer for CA "
            + caEntry.ident().name());
        for (ConcurrentSigner ccs : tmpSigners.values()) {
          ccs.close();
        }
        tmpSigners.clear();
        throw new XiSecurityException("could not initialize the CA signer");
      }
    }

    this.signers = Collections.unmodifiableMap(tmpSigners);
    return true;
  } // method initSigner

  public boolean isSignerRequired() {
    Permissions permissions = caEntry.base().permissions();
    return permissions.isPermitted(PermissionConstants.ENROLL_CROSS)
        || permissions.isPermitted(PermissionConstants.ENROLL_CERT)
        || permissions.isPermitted(PermissionConstants.GEN_CRL)
        || permissions.isPermitted(PermissionConstants.REENROLL_CERT);
  }

  public RevokeSuspendedControl revokeSuspendedCertsControl() {
    return caEntry.base().revokeSuspendedControl();
  }

  /**
   * Random serial number generator.
   *
   * @author Lijun Liao (xipki)
   */
  private static class RandomSerialNumberGenerator {

    private static RandomSerialNumberGenerator instance;

    private final SecureRandom random;

    private RandomSerialNumberGenerator() {
      this.random = RandomUtil.random();
    }

    /**
     * Generate the next serial number.
     * @param byteLen byte length of the serial number.
     * @return the serial number.
     */
    public BigInteger nextSerialNumber(int byteLen) {
      final byte[] rndBytes = new byte[byteLen];
      random.nextBytes(rndBytes);
      // clear the highest bit.
      rndBytes[0] &= 0x7F;
      // set the second-highest bit
      rndBytes[0] |= 0x40;
      return new BigInteger(rndBytes);

    } // method nextSerialNumber

    public static synchronized RandomSerialNumberGenerator getInstance() {
      if (instance == null) {
        instance = new RandomSerialNumberGenerator();
      }
      return instance;
    } // method RandomSerialNumberGenerator

  }

}
