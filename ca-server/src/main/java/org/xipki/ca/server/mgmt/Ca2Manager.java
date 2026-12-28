// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.ca.server.mgmt;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.xipki.ca.api.ExtendedCertInfo;
import org.xipki.ca.api.PublicCaInfo;
import org.xipki.ca.api.mgmt.CaManager;
import org.xipki.ca.api.mgmt.CaMgmtException;
import org.xipki.ca.api.mgmt.CaProfileEntry;
import org.xipki.ca.api.mgmt.CaStatus;
import org.xipki.ca.api.mgmt.CertListInfo;
import org.xipki.ca.api.mgmt.CertListOrderBy;
import org.xipki.ca.api.mgmt.CertWithRevocationInfo;
import org.xipki.ca.api.mgmt.CrlControl;
import org.xipki.ca.api.mgmt.CtlogControl;
import org.xipki.ca.api.mgmt.entry.BaseCaInfo;
import org.xipki.ca.api.mgmt.entry.CaEntry;
import org.xipki.ca.api.mgmt.entry.CaEntry.CaSignerConf;
import org.xipki.ca.api.mgmt.entry.CaHasRequestorEntry;
import org.xipki.ca.api.mgmt.entry.ChangeCaEntry;
import org.xipki.ca.api.profile.ctrl.CertLevel;
import org.xipki.ca.sdk.CaAuditConstants;
import org.xipki.ca.sdk.ErrorCode;
import org.xipki.ca.sdk.OperationException;
import org.xipki.ca.server.Ca;
import org.xipki.ca.server.CaConfStore;
import org.xipki.ca.server.CaInfo;
import org.xipki.ca.server.CaUtil;
import org.xipki.ca.server.CertStore;
import org.xipki.ca.server.CertTemplateData;
import org.xipki.ca.server.CtLogClient;
import org.xipki.ca.server.CtLogPublicKeyFinder;
import org.xipki.ca.server.IdentifiedCertprofile;
import org.xipki.codec.exception.GenerationException;
import org.xipki.codec.exception.InvalidConfException;
import org.xipki.codec.util.Args;
import org.xipki.codec.util.ConfPairs;
import org.xipki.codec.util.StringUtil;
import org.xipki.crypto.core.SubjectPublicKeyInfoVariant;
import org.xipki.crypto.core.XiSecurityException;
import org.xipki.datasource.DataAccessException;
import org.xipki.pkix.SecurityFactory;
import org.xipki.pkix.cert.CertRevocationInfo;
import org.xipki.pkix.cert.CertVariant;
import org.xipki.pkix.cert.CrlReason;
import org.xipki.pkix.cert.CrlVariant;
import org.xipki.pkix.cert.CsrVariant;
import org.xipki.pkix.cert.ExtensionsVariant;
import org.xipki.pkix.cert.KeyCertBytesPair;
import org.xipki.pkix.cert.NameVariant;
import org.xipki.pkix.sign.ConcurrentSigner;
import org.xipki.pkix.sign.SignerConf;
import org.xipki.pkix.util.CertUtil;
import org.xipki.util.audit.AuditEvent;
import org.xipki.util.exception.PkixException;
import org.xipki.util.http.SslContextConf;
import org.xipki.util.misc.LogUtil;
import org.xipki.util.misc.NameId;

import java.math.BigInteger;
import java.security.cert.CertificateEncodingException;
import java.time.Instant;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Manages the CAs.
 *
 * @author Lijun Liao (xipki)
 */
class Ca2Manager {

  private static final Logger LOG = LoggerFactory.getLogger(Ca2Manager.class);

  private boolean caAliasesInitialized;

  private boolean casInitialized;

  private final CaManagerImpl manager;

  Ca2Manager(CaManagerImpl manager) {
    this.manager = Args.notNull(manager, "manager");
  } // constructor

  void reset() {
    caAliasesInitialized = false;
    casInitialized = false;
  }

  void close() {
    for (String caName : manager.cas.keySet()) {
      Ca ca = manager.cas.get(caName);
      try {
        ca.close();
      } catch (Throwable th) {
        LogUtil.error(LOG, th, "could not call ca.close() for CA " + caName);
      }
    }
  }

  void restartCa(String name) throws CaMgmtException {
    assertMasterMode();

    name = Args.toNonBlankLower(name, "name");

    NameId ident = manager.idNameMap.getCa(name);
    if (ident == null) {
      throw new CaMgmtException("Unknown CA " + name);
    }

    createAndStartCA(name);
  } // method restartCa

  boolean startCa(String caName) {
    CaInfo caEntry = manager.caInfos.get(caName);

    CtlogControl ctlogControl = caEntry.ctlogControl();
    CtLogClient ctlogClient = null;
    if (ctlogControl != null && ctlogControl.isEnabled()) {
      // the SCTs must be verifiable: the public keys of the CT logs are required
      CtLogPublicKeyFinder finder = manager.ctLogPublicKeyFinder();
      if (finder == null || !finder.hasPublicKeys()) {
        LOG.error("CT log is enabled for CA {}, but no public keys of CT logs are configured "
            + "(ctLog.keydir)", caName);
        return false;
      }

      String name = ctlogControl.sslContextName();
      SslContextConf ctxConf;
      if (name == null) {
        ctxConf = null;
      } else {
        ctxConf = manager.caServerConf.getSslContextConf(name);
        if (ctxConf == null) {
          LOG.error("getSslContextConf (ca={}): found no SslContext named {}", caName, name);
          return false;
        }
      }
      ctlogClient = new CtLogClient(ctlogControl.servers(), ctxConf);
    }

    Ca ca;
    try {
      ca = new Ca(manager, caEntry, manager.certstore, ctlogClient);
    } catch (Exception ex) {
      LogUtil.error(LOG, ex, "X509CA.<init> (ca=" + caName + ")");
      return false;
    }

    manager.cas.put(caName, ca);

    return true;
  } // method startCa

  Set<String> getSuccessfulCaNames() {
    Set<String> ret = new HashSet<>();
    for (String name : manager.cas.keySet()) {
      if (CaStatus.active == manager.caInfos.get(name).status()) {
        ret.add(name);
      }
    }
    return ret;
  } // method getSuccessfulCaNames

  Set<String> getFailedCaNames() {
    Set<String> ret = new HashSet<>();
    for (String name : manager.caInfos.keySet()) {
      if (CaStatus.active == manager.caInfos.get(name).status()
          && !manager.cas.containsKey(name)) {
        ret.add(name);
      }
    }
    return ret;
  } // method getFailedCaNames

  Set<String> getInactiveCaNames() {
    Set<String> ret = new HashSet<>();
    for (String name : manager.caInfos.keySet()) {
      if (CaStatus.inactive == manager.caInfos.get(name).status()) {
        ret.add(name);
      }
    }
    return ret;
  } // method getInactiveCaNames

  void initCaAliases() throws CaMgmtException {
    if (caAliasesInitialized) {
      return;
    }

    Map<String, Integer> map = manager.caConfStore.createCaAliases();
    manager.caAliases.clear();
    manager.caAliases.putAll(map);

    LOG.info("caAliases: {}", manager.caAliases);
    caAliasesInitialized = true;
  } // method initCaAliases

  void initCas() throws CaMgmtException {
    if (casInitialized) {
      return;
    }

    manager.caInfos.clear();
    manager.caHasRequestors.clear();
    manager.caHasPublishers.clear();
    manager.caHasProfiles.clear();
    manager.idNameMap.clearCa();

    List<String> names = manager.caConfStore.getCaNames();
    for (String name : names) {
      createCa(name);
    }
    casInitialized = true;
  } // method initCas

  boolean createCa(String name) throws CaMgmtException {
    manager.caInfos.remove(name);
    manager.idNameMap.removeCa(name);
    manager.caHasProfiles.remove(name);
    manager.caHasPublishers.remove(name);
    manager.caHasRequestors.remove(name);
    Ca oldCa = manager.cas.remove(name);
    if (oldCa != null) {
      oldCa.close();
    }

    CaConfStore queryExecutor = manager.caConfStore;

    CaInfo ca = queryExecutor.createCaInfo(name, manager.certstore);
    LOG.info("created CA {}:\n{}", name, ca.toString(false));
    manager.caInfos.put(name, ca);
    manager.idNameMap.addCa(ca.ident());
    Set<CaHasRequestorEntry> caReqEntries = queryExecutor.createCaHasRequestors(ca.ident());
    manager.caHasRequestors.put(name, caReqEntries);
    if (LOG.isInfoEnabled()) {
      StringBuilder sb = new StringBuilder();
      for (CaHasRequestorEntry entry : caReqEntries) {
        sb.append("\n").append(entry.toString("    "));
      }
      LOG.info("CA {} is associated requestors:{}", name, sb);
    }

    Set<CaProfileIdAliases> profileIds = queryExecutor.createCaHasProfiles(ca.ident());
    Set<CaProfileEntry> caProfileEntries = new HashSet<>();
    for (CaProfileIdAliases id : profileIds) {
      String profileName = manager.idNameMap.getCertprofileName(id.id());
      caProfileEntries.add(new CaProfileEntry(profileName, StringUtil.split(id.aliases(), ",")));
    }
    manager.caHasProfiles.put(name, caProfileEntries);
    LOG.info("CA {} is associated with profiles: {}", name, caProfileEntries);

    Set<Integer> publisherIds = queryExecutor.createCaHasPublishers(ca.ident());
    Set<String> publisherNames = new HashSet<>();
    for (Integer id : publisherIds) {
      publisherNames.add(manager.idNameMap.getPublisherName(id));
    }
    manager.caHasPublishers.put(name, publisherNames);
    LOG.info("CA {} is associated with publishers: {}", name, publisherNames);

    return true;
  } // method createCa

  void addCa(CaEntry caEntry, CertStore certstore) throws CaMgmtException {
    assertMasterMode();

    NameId ident = Args.notNull(caEntry, "caEntry").ident();
    String name = ident.name();
    CaManagerImpl.checkName(name, "CA name");

    if (manager.caInfos.containsKey(name)) {
      throw new CaMgmtException("CA named " + name + " exists");
    }

    checkCrlControl(caEntry.base().crlControl());

    SecurityFactory securityFactory = manager.securityFactory;
    String origSignerConf = caEntry.signerConf();
    String newSignerConf = CaUtil.canonicalizeSignerConf(
        withDefaultSignAlgo(securityFactory, caEntry.base().signerType(), origSignerConf),
        manager.basedir());
    if (!origSignerConf.equals(newSignerConf)) {
      caEntry.setSignerConf(newSignerConf);
    }

    BaseCaInfo base = caEntry.base();
    checkExtraControl(base.extraControl());

    try {
      List<CaSignerConf> signerConfs = CaEntry.splitCaSignerConfs(caEntry.signerConf());
      for (CaSignerConf m : signerConfs) {
        SignerConf signerConf = new SignerConf(m.conf());
        ConcurrentSigner signer = securityFactory.createSigner(
            base.signerType(), signerConf, caEntry.cert());

        try {
          if (caEntry.cert() == null) {
            if (signer.cert() == null) {
              throw new CaMgmtException("CA signer without certificate is not allowed");
            }
            caEntry.setCert(signer.cert());
          }
        } finally {
          signer.close();
        }
      }
    } catch (XiSecurityException | GenerationException ex) {
      throw new CaMgmtException("could not create signer for new CA "
          + name + ": " + ex.getMessage(), ex);
    }

    manager.caConfStore.addCa(caEntry);
    certstore.addCa(caEntry.ident(), caEntry.cert(), base.revocationInfo());
    createAndStartCA(name);
  } // method addCa

  private void checkCrlControl(CrlControl control) throws CaMgmtException {
    try {
      CaUtil.checkCrlControl(manager.certFormat, control);
    } catch (InvalidConfException ex) {
      throw new CaMgmtException(ex.getMessage(), ex);
    }
  }

  void changeCa(ChangeCaEntry entry) throws CaMgmtException {
    assertMasterMode();

    String name = Args.notNull(entry, "entry").ident().name();
    NameId ident = manager.idNameMap.getCa(name);
    if (ident == null) {
      throw new CaMgmtException("Unknown CA " + name);
    }

    String crlControl = entry.crlControl();
    if (crlControl != null && !CaManager.NULL.equalsIgnoreCase(crlControl)) {
      try {
        checkCrlControl(new CrlControl(crlControl));
      } catch (InvalidConfException ex) {
        throw new CaMgmtException(ex.getMessage(), ex);
      }
    }

    entry.ident().setId(ident.id());

    String extraControl = entry.extraControl();
    if (extraControl != null && !CaManager.NULL.equalsIgnoreCase(extraControl)) {
      checkExtraControl(new ConfPairs(extraControl));
    }

    byte[] encodedCert = entry.encodedCert();
    CertVariant newCert = null;
    if (encodedCert != null) {
      newCert = CaUtil.parseCert(encodedCert);

      // the certificates are in the certstore, which may be another database than the caconf
      long numCerts;
      try {
        numCerts = manager.certstore.getCountOfCerts(ident, false);
      } catch (OperationException ex) {
        throw new CaMgmtException(ex);
      }

      if (numCerts > 0) {
        throw new CaMgmtException("Cannot change certificate of CA which has issued certificates");
      }
    }

    CaInfo caInfo0 = manager.caInfos.get(name);
    manager.caConfStore.changeCa(entry, caInfo0.caEntry().base(), manager.securityFactory);
    if (newCert != null) {
      // Both databases should have the same certificate. If the certstore could not be
      // changed, the start of the CA (DbCertStore.addCa) takes the certificate of the caconf,
      // since the CA has no issued certificates.
      try {
        manager.certstore.changeCaCert(ident, newCert);
      } catch (CaMgmtException ex) {
        LogUtil.error(LOG, ex, "could not change the certificate of CA " + name
            + " in the certstore, it will be changed at the start of the CA");
      }
    }

    createAndStartCA(name);
  } // method changeCa

  /**
   * Checks the extraControl of a CA, e.g. the SubjectAltName of the CA.
   * @param extraControl the extraControl, may be {@code null}.
   * @throws CaMgmtException if the extraControl is invalid.
   */
  private void checkExtraControl(ConfPairs extraControl) throws CaMgmtException {
    try {
      PublicCaInfo.parseSubjectAltName(manager.certFormat, extraControl);
    } catch (PkixException ex) {
      throw new CaMgmtException("invalid extraControl "
          + PublicCaInfo.EXTRA_CONTROL_SAN + ": " + ex.getMessage(), ex);
    }
  }

  private void createAndStartCA(String caName) throws CaMgmtException {
    if (createCa(caName)) {
      CaInfo caInfo = manager.caInfos.get(caName);
      if (CaStatus.active != caInfo.status()) {
        return;
      }

      if (startCa(caName)) {
        LOG.info("started CA {}", caName);
      } else {
        LOG.error("could not start CA {}", caName);
      }
    } else {
      LOG.error("could not create CA {}", caName);
    }
  }

  void addCaAlias(String aliasName, String caName) throws CaMgmtException {
    assertMasterMode();

    aliasName = Args.toNonBlankLower(aliasName, "aliasName");
    Ca ca = getCaInstance(caName);
    if (ca == null) {
      throw new CaMgmtException("unknown CA " + caName);
    }

    if (manager.caAliases.get(aliasName) != null) {
      throw new CaMgmtException("unknown CA alias " + aliasName);
    }

    manager.caConfStore.addCaAlias(aliasName, ca.caIdent());
    manager.caAliases.put(aliasName, ca.caIdent().id());
  } // method addCaAlias

  void removeCaAlias(String name) throws CaMgmtException {
    assertMasterMode();

    name = Args.toNonBlankLower(name, "name");
    manager.caConfStore.removeCaAlias(name);
    manager.caAliases.remove(name);
  } // method removeCaAlias

  String getCaNameForAlias(String aliasName) {
    aliasName = Args.toNonBlankLower(aliasName, "aliasName");
    Integer caId = manager.caAliases.get(aliasName);
    for (String name : manager.cas.keySet()) {
      Ca ca = manager.cas.get(name);
      if (ca.caIdent().id().equals(caId)) {
        return ca.caIdent().name();
      }
    }
    return null;
  } // method getCaNameForAlias

  Set<String> getAliasesForCa(String caName) {
    caName = Args.toNonBlankLower(caName, "caName");
    Set<String> aliases = new HashSet<>();
    Ca ca = manager.cas.get(caName);
    if (ca == null) {
      return aliases;
    }

    NameId caIdent = ca.caIdent();

    for (String alias : manager.caAliases.keySet()) {
      Integer thisCaId = manager.caAliases.get(alias);
      if (caIdent.id().equals(thisCaId)) {
        aliases.add(alias);
      }
    }

    return aliases;
  } // method getAliasesForCa

  void removeCa(String name) throws CaMgmtException {
    assertMasterMode();

    name = Args.toNonBlankLower(name, "name");

    manager.caConfStore.deleteCa(name);

    LOG.info("removed CA '{}'", name);
    manager.caInfos.remove(name);
    manager.idNameMap.removeCa(name);
    manager.caHasProfiles.remove(name);
    manager.caHasPublishers.remove(name);
    manager.caHasRequestors.remove(name);
    Ca ca = manager.cas.remove(name);
    if (ca != null) {
      ca.close();
    }
  } // method removeCa

  void revokeCa(String caName, CertRevocationInfo revocationInfo) throws CaMgmtException {
    assertMasterModeAndSetuped();

    caName = Args.toNonBlankLower(caName, "caName");
    Args.notNull(revocationInfo, "revocationInfo");

    if (!manager.cas.containsKey(caName)) {
      throw new CaMgmtException("unknown CA " + caName);
    }

    LOG.info("revoking CA '{}'", caName);
    Ca ca = manager.cas.get(caName);

    CertRevocationInfo currentRevInfo = ca.caInfo().revocationInfo();
    if (currentRevInfo != null) {
      CrlReason currentReason = currentRevInfo.reason();
      if (currentReason != CrlReason.CERTIFICATE_HOLD) {
        throw new CaMgmtException("CA " + caName +
            " has been revoked with reason " + currentReason.name());
      }
    }

    manager.caConfStore.revokeCa(caName, revocationInfo);

    try {
      ca.revokeCa(manager.byCaRequestor, revocationInfo);
    } catch (OperationException ex) {
      throw new CaMgmtException("could not revoke CA: " + ex.getMessage(), ex);
    }
    LOG.info("revoked CA '{}'", caName);
    CaManagerImpl.auditLogPciEvent(true, "REVOKE CA " + caName);
  } // method revokeCa

  void unrevokeCa(String caName) throws CaMgmtException {
    assertMasterModeAndSetuped();

    caName = Args.toNonBlankLower(caName, "caName");

    if (!manager.cas.containsKey(caName)) {
      throw new CaMgmtException("could not find CA named " + caName);
    }

    LOG.info("unrevoking of CA '{}'", caName);

    manager.caConfStore.unrevokeCa(caName);

    Ca ca = manager.cas.get(caName);
    try {
      ca.unrevokeCa(manager.byCaRequestor);
    } catch (OperationException ex) {
      throw new CaMgmtException("could not unrevoke CA " + caName + ": " + ex.getMessage(), ex);
    }
    LOG.info("unrevoked CA '{}'", caName);

    CaManagerImpl.auditLogPciEvent(true, "UNREVOKE CA " + caName);
  } // method unrevokeCa

  /**
   * Adds the default signature algorithm of the key if the signer configuration has none, as the
   * signer itself does (e.g. SHA256withECDSA for a P-256 key). The CA configuration requires it.
   */
  private static String withDefaultSignAlgo(
      SecurityFactory securityFactory, String signerType, String signerConf)
      throws CaMgmtException {
    ConfPairs pairs = new ConfPairs(signerConf);
    if (pairs.value(SignerConf.name_algo) != null) {
      return signerConf;
    }

    ConcurrentSigner signer;
    try {
      signer = securityFactory.createSigner(
          signerType, new SignerConf(signerConf), (CertVariant[]) null);
    } catch (Exception ex) {
      throw new CaMgmtException("could not determine the signature algorithm of the CA key: "
          + ex.getMessage(), ex);
    }

    try {
      pairs.putPair(SignerConf.name_algo, signer.algorithm().jceName());
      return pairs.getEncoded();
    } finally {
      signer.close();
    }
  } // method withDefaultSignAlgo

  Ca getCaInstance(String caName) throws CaMgmtException {
    caName = Args.toNonBlankLower(caName, "caName");
    Ca ca = manager.cas.get(caName);
    if (ca == null) {
      throw new CaMgmtException("unknown CA " + caName);
    }
    return ca;
  } // method getCaInstance

  CertVariant generateRootCa(
      CaEntry caEntry, String profileName, String subject, List<String> subjectAltNames,
      String serialNumber, Instant notBefore, Instant notAfter, CertStore certstore)
      throws CaMgmtException {
    assertMasterModeAndSetuped();
    profileName = Args.toNonBlankLower(profileName, "profileName");

    BaseCaInfo base = caEntry.base();
    if (base.expirationPeriod() < 0) {
      LOG.warn("invalid expirationPeriod: {}", base.expirationPeriod());
      return null;
    }

    IdentifiedCertprofile certprofile = manager.getIdentifiedCertprofile(profileName);
    if (certprofile == null) {
      throw new CaMgmtException("unknown certprofile " + profileName);
    }

    checkExtraControl(base.extraControl());

    caEntry.setSignerConf(
        withDefaultSignAlgo(manager.securityFactory, base.signerType(), caEntry.signerConf()));

    CertVariant caCert;
    try {
      caCert = SelfSignedCertBuilder.generateSelfSigned(
          manager.certFormat, manager.securityFactory,
          base.signerType(), caEntry.signerConf(), certprofile,
          subject, subjectAltNames, base.caUris(), base.extraControl(),
          serialNumber, notBefore, notAfter, base.mtcControl());
    } catch (OperationException | InvalidConfException ex) {
      throw new CaMgmtException(ex.getClass().getName() + ": " + ex.getMessage(), ex);
    }

    String signerConf = caEntry.signerConf();
    if (StringUtil.orEqualsIgnoreCase(base.signerType(), "PKCS12", "JCEKS")) {
      try {
        signerConf = CaUtil.canonicalizeSignerConf(signerConf, manager.basedir());
      } catch (Exception ex) {
        throw new CaMgmtException(ex.getClass().getName() + ": " + ex.getMessage(), ex);
      }
    }

    CaEntry entry = caEntry.copy();
    entry.setSignerConf(signerConf);
    entry.setCert(caCert);
    addCa(entry, certstore);
    return caCert;
  }

  CertVariant generateCrossCertificate(
      String caName, String profileName, byte[] encodedCsr, byte[] encodedTargetCert,
      Instant notBefore, Instant notAfter) throws CaMgmtException {
    caName = Args.toNonBlankLower(caName, "caName");
    profileName = Args.toNonBlankLower(profileName, "profileName");
    Args.notNull(encodedCsr, "encodedCsr");
    Args.notNull(encodedTargetCert, "encodedTargetCert");

    IdentifiedCertprofile certProfile = manager.getIdentifiedCertprofile(profileName);
    if (certProfile == null) {
      throw new CaMgmtException("unknown certificate profile " + profileName);
    }

    if (certProfile.certLevel() != CertLevel.CROSS) {
      throw new CaMgmtException("certificate profile " + profileName +
          " is not for CROSS certificate");
    }

    Ca ca = getCaInstance(caName);
    CsrVariant csr;
    try {
      csr = CertUtil.parseCsr(encodedCsr);
    } catch (Exception ex) {
      throw new CaMgmtException("invalid CSR request. ERROR: " + ex.getMessage());
    }

    CertVariant targetCert;
    try {
      targetCert = CertUtil.parseCert(encodedTargetCert);
      CertUtil.assertCsrAndCertMatch(csr, targetCert, true);
    } catch (XiSecurityException | CertificateEncodingException ex) {
      throw new CaMgmtException(ex.getMessage());
    }

    if (!manager.securityFactory().verifyPop(csr, null, null)) {
      throw new CaMgmtException("could not validate POP for the CSR");
    }

    ExtensionsVariant extensions = targetCert.getExtensions();
    NameVariant subject = targetCert.subject();
    SubjectPublicKeyInfoVariant publicKeyInfo = targetCert.subjectPublicKeyInfo();

    if (notBefore != null) {
      Instant now = Instant.now();
      if (notBefore.isBefore(now)) {
        notBefore = now;
      }

      Instant targetCertNotBefore = targetCert.notBefore();
      if (notBefore.isBefore(targetCertNotBefore)) {
        notBefore = targetCertNotBefore;
      }
    }

    Instant targetCertNotAfter = targetCert.notAfter();
    if (notAfter == null) {
      notAfter = targetCertNotAfter;
    } else {
      if (notAfter.isAfter(targetCertNotAfter)) {
        notAfter = targetCertNotAfter;
      }
    }

    CertTemplateData certTemplateData = new CertTemplateData(subject,
        publicKeyInfo, notBefore, notAfter, extensions, profileName);
    certTemplateData.setForCrossCert(true);

    ExtendedCertInfo certInfo;
    try {
      certInfo = ca.generateCert(manager.byCaRequestor, certTemplateData, null);
    } catch (OperationException ex) {
      throw new CaMgmtException(ex.getMessage(), ex);
    }

    return certInfo.cert().cert();
  }

  KeyCertBytesPair generateKeyCert(
      String caName, String profileName, String subject, Instant notBefore, Instant notAfter)
      throws CaMgmtException {
    profileName = Args.toNonBlankLower(profileName, "profileName");
    Args.notBlank(subject, "subject");

    AuditEvent event = new AuditEvent(CaAuditConstants.APPNAME);
    event.addEventType("CAMGMT_GEN_KEYCERT");

    Ca ca = getCaInstance(caName);
    NameVariant subjectObj = NameVariant.of(manager.certFormat, subject);

    CertTemplateData certTemplateData = new CertTemplateData(
        subjectObj, null, notBefore, notAfter, null, profileName, BigInteger.ONE, true);

    ExtendedCertInfo certInfo;
    try {
      certInfo = ca.generateCert(manager.byCaRequestor, certTemplateData, null);
    } catch (OperationException ex) {
      throw new CaMgmtException(ex.getMessage(), ex);
    }

    return new KeyCertBytesPair(certInfo.privateKey().getEncoded(),
        certInfo.cert().getEncodedCert());
  }

  CertVariant generateCertificate(
      String caName, String profileName, byte[] encodedCsr, Instant notBefore, Instant notAfter)
      throws CaMgmtException {
    profileName = Args.toNonBlankLower(profileName, "profileName");
    Args.notNull(encodedCsr, "encodedCsr");

    AuditEvent event = new AuditEvent(CaAuditConstants.APPNAME);
    event.addEventType("CAMGMT_GEN_CERT");

    Ca ca = getCaInstance(caName);
    CsrVariant csr;
    try {
      csr = CertUtil.parseCsr(encodedCsr);
    } catch (Exception ex) {
      throw new CaMgmtException("invalid CSR request. ERROR: " + ex.getMessage(), ex);
    }

    if (!manager.securityFactory().verifyPop(csr, null, null)) {
      throw new CaMgmtException("could not validate POP for the CSR");
    }

    ExtensionsVariant extensions = csr.extensionRequest();
    NameVariant subject = csr.subject();
    SubjectPublicKeyInfoVariant publicKeyInfo = csr.subjectPKInfo();

    CertTemplateData certTemplateData = new CertTemplateData(subject,
        publicKeyInfo, notBefore, notAfter, extensions, profileName);

    ExtendedCertInfo certInfo;
    try {
      certInfo = ca.generateCert(manager.byCaRequestor, certTemplateData, null);
    } catch (OperationException ex) {
      throw new CaMgmtException(ex.getMessage(), ex);
    }

    return certInfo.cert().cert();
  } // method generateCertificate

  void revokeCertificate(
      String caName, BigInteger serialNumber, CrlReason reason, Instant invalidityTime)
      throws CaMgmtException {
    assertMasterModeAndSetuped();

    Args.notNull(serialNumber, "serialNumber");

    Ca ca = getCaInstance(caName);
    try {
      if (ca.revokeCert(manager.byCaRequestor, serialNumber, reason, invalidityTime) == null) {
        throw new CaMgmtException("could not revoke non-existing certificate");
      }
    } catch (OperationException ex) {
      throw new CaMgmtException(ex.getMessage(), ex);
    }
  } // method revokeCertificate

  void unsuspendCertificate(String caName, BigInteger serialNumber) throws CaMgmtException {
    assertMasterModeAndSetuped();
    Args.notNull(serialNumber, "serialNumber");

    Ca ca = getCaInstance(caName);
    try {
      if (ca.unsuspendCert(manager.byCaRequestor, serialNumber) == null) {
        throw new CaMgmtException("could not unsuspend non-existing certificate");
      }
    } catch (OperationException ex) {
      throw new CaMgmtException(ex.getMessage(), ex);
    }
  } // method unrevokeCertificate

  void removeCertificate(String caName, BigInteger serialNumber) throws CaMgmtException {
    assertMasterModeAndSetuped();

    Args.notNull(serialNumber, "serialNumber");
    Ca ca = getCaInstance(caName);

    try {
      if (ca.removeCert(manager.byCaRequestor, serialNumber) == null) {
        throw new CaMgmtException("could not remove certificate");
      }
    } catch (OperationException ex) {
      throw new CaMgmtException(ex.getMessage(), ex);
    }
  } // method removeCertificate

  CrlVariant generateCrlOnDemand(String caName) throws CaMgmtException {
    assertMasterModeAndSetuped();

    Ca ca = getCaInstance(caName);
    try {
      return ca.generateCrlOnDemand(manager.byCaRequestor);
    } catch (OperationException ex) {
      throw new CaMgmtException(ex.getMessage(), ex);
    }
  } // method generateCrlOnDemand

  CrlVariant getCrl(String caName, Long crlNumber) throws CaMgmtException {
    Ca ca = getCaInstance(caName);
    try {
      CrlVariant crl = ca.getCrl(manager.byCaRequestor, crlNumber);
      if (crl == null) {
        LOG.warn("found no CRL for CA {} and crlNumber {}", caName, crlNumber);
      }
      return crl;
    } catch (OperationException ex) {
      throw new CaMgmtException(ex.getMessage(), ex);
    }
  } // method getCrl

  CrlVariant getCurrentCrl(String caName) throws CaMgmtException {
    caName = Args.toNonBlankLower(caName, "caName");
    Ca ca = getCaInstance(caName);
    try {
      CrlVariant crl = ca.getCurrentCrl(manager.byCaRequestor);
      if (crl == null) {
        LOG.warn("found no CRL for CA {}", caName);
      }
      return crl;
    } catch (OperationException ex) {
      throw new CaMgmtException(ex.getMessage(), ex);
    }
  } // method getCurrentCrl

  CertWithRevocationInfo getCert(String caName, BigInteger serialNumber) throws CaMgmtException {
    Args.notNull(serialNumber, "serialNumber");
    Ca ca = getCaInstance(caName);
    try {
      return ca.getCertWithRevocationInfo(serialNumber);
    } catch (OperationException ex) {
      throw new CaMgmtException(ex.getMessage(), ex);
    }
  } // method getCert

  CertWithRevocationInfo getCert(NameVariant issuer, BigInteger serialNumber)
      throws CaMgmtException {
    Args.notNull(issuer, "issuer");
    Args.notNull(serialNumber, "serialNumber");

    NameId caId = null;
    for (String name : manager.caInfos.keySet()) {
      CaInfo ca = manager.caInfos.get(name);
      if (issuer.equals(manager.caInfos.get(name).cert().subject())) {
        caId = ca.ident();
        break;
      }
    }

    if (caId == null) {
      return null;
    }

    try {
      return manager.certstore.getCertWithRevocationInfo(caId.id(),
          serialNumber, manager.idNameMap);
    } catch (OperationException ex) {
      throw new CaMgmtException(ex.getMessage(), ex);
    }
  } // method getCert

  List<CertListInfo> listCertificates(
      String caName, String subjectPattern, Instant validFrom,
      Instant validTo, CertListOrderBy orderBy, int numEntries) throws CaMgmtException {
    Args.range(numEntries, "numEntries", 1, 1000);
    Ca ca = getCaInstance(caName);
    try {
      return ca.listCerts(subjectPattern, validFrom, validTo, orderBy, numEntries);
    } catch (OperationException ex) {
      throw new CaMgmtException(ex.getMessage(), ex);
    }
  } // method listCertificates

  void commitNextCrlNo(NameId ca, long nextCrlNo) throws OperationException {
    try {
      manager.caConfStore.commitNextCrlNoIfLess(ca, nextCrlNo);
    } catch (CaMgmtException ex) {
      if (ex.getCause() instanceof DataAccessException) {
        throw new OperationException(ErrorCode.DATABASE_FAILURE, ex.getMessage());
      } else {
        throw new OperationException(ErrorCode.SYSTEM_FAILURE, ex.getMessage());
      }
    } catch (RuntimeException ex) {
      throw new OperationException(ErrorCode.SYSTEM_FAILURE, ex.getMessage());
    }
  } // method commitNextCrlNo

  private void assertMasterMode() throws CaMgmtException {
    manager.assertMasterMode();
  }

  private void assertMasterModeAndSetuped() throws CaMgmtException {
    manager.assertMasterModeAndSetuped();
  }

}
