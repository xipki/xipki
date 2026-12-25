// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.ca.server.mgmt;

import org.bouncycastle.asn1.ASN1Set;
import org.bouncycastle.asn1.pkcs.Attribute;
import org.bouncycastle.asn1.pkcs.CertificationRequest;
import org.bouncycastle.asn1.pkcs.CertificationRequestInfo;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.Certificate;
import org.bouncycastle.asn1.x509.Extensions;
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.xipki.ca.api.CertificateInfo;
import org.xipki.ca.api.NameId;
import org.xipki.ca.api.PublicCaInfo;
import org.xipki.ca.api.mgmt.CaManager;
import org.xipki.ca.api.mgmt.CaMgmtException;
import org.xipki.ca.api.mgmt.CaProfileEntry;
import org.xipki.ca.api.mgmt.CaStatus;
import org.xipki.ca.api.mgmt.CertListInfo;
import org.xipki.ca.api.mgmt.CertListOrderBy;
import org.xipki.ca.api.mgmt.CertWithRevocationInfo;
import org.xipki.ca.api.mgmt.CtlogControl;
import org.xipki.ca.api.mgmt.entry.BaseCaInfo;
import org.xipki.ca.api.mgmt.entry.CaEntry;
import org.xipki.ca.api.mgmt.entry.CaEntry.CaSignerConf;
import org.xipki.ca.api.mgmt.entry.CaHasRequestorEntry;
import org.xipki.ca.api.mgmt.entry.ChangeCaEntry;
import org.xipki.ca.api.profile.ctrl.CertLevel;
import org.xipki.ca.sdk.CaAuditConstants;
import org.xipki.ca.server.CaConfStore;
import org.xipki.ca.server.CaInfo;
import org.xipki.ca.server.CaUtil;
import org.xipki.ca.server.CertStore;
import org.xipki.ca.server.CertTemplateData;
import org.xipki.ca.server.CtLogClient;
import org.xipki.ca.server.CtLogPublicKeyFinder;
import org.xipki.ca.server.IdentifiedCertprofile;
import org.xipki.ca.server.X509Ca;
import org.xipki.security.OIDs;
import org.xipki.security.SecurityFactory;
import org.xipki.security.exception.BadInputException;
import org.xipki.security.exception.ErrorCode;
import org.xipki.security.exception.OperationException;
import org.xipki.security.exception.XiSecurityException;
import org.xipki.security.pkix.CertRevocationInfo;
import org.xipki.security.pkix.CrlReason;
import org.xipki.security.pkix.KeyCertBytesPair;
import org.xipki.security.pkix.X509Cert;
import org.xipki.security.pkix.X509Crl;
import org.xipki.security.sign.ConcurrentSigner;
import org.xipki.security.sign.SignerConf;
import org.xipki.security.util.X509Util;
import org.xipki.util.codec.Args;
import org.xipki.util.conf.ConfPairs;
import org.xipki.util.conf.InvalidConfException;
import org.xipki.util.datasource.DataAccessException;
import org.xipki.util.extra.audit.AuditEvent;
import org.xipki.util.extra.exception.ObjectCreationException;
import org.xipki.util.extra.http.SslContextConf;
import org.xipki.util.extra.misc.LogUtil;
import org.xipki.util.misc.StringUtil;

import java.io.IOException;
import java.math.BigInteger;
import java.security.cert.CertificateException;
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
    for (String caName : manager.x509cas.keySet()) {
      X509Ca ca = manager.x509cas.get(caName);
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

    X509Ca ca;
    try {
      ca = new X509Ca(manager, caEntry, manager.certstore, ctlogClient);
    } catch (Exception ex) {
      LogUtil.error(LOG, ex, "X509CA.<init> (ca=" + caName + ")");
      return false;
    }

    manager.x509cas.put(caName, ca);

    return true;
  } // method startCa

  Set<String> getSuccessfulCaNames() {
    Set<String> ret = new HashSet<>();
    for (String name : manager.x509cas.keySet()) {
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
          && !manager.x509cas.containsKey(name)) {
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
    X509Ca oldCa = manager.x509cas.remove(name);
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

    SecurityFactory securityFactory = manager.securityFactory;
    String origSignerConf = caEntry.signerConf();
    String newSignerConf = CaUtil.canonicalizeSignerConf(origSignerConf);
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
            if (signer.x509Cert() == null) {
              throw new CaMgmtException("CA signer without certificate is not allowed");
            }
            caEntry.setCert(signer.x509Cert());
          }
        } finally {
          signer.close();
        }
      }
    } catch (XiSecurityException | ObjectCreationException ex) {
      throw new CaMgmtException("could not create signer for new CA "
          + name + ": " + ex.getMessage(), ex);
    }

    manager.caConfStore.addCa(caEntry);
    certstore.addCa(caEntry.ident(), caEntry.cert(), base.revocationInfo());
    createAndStartCA(name);
  } // method addCa

  void changeCa(ChangeCaEntry entry) throws CaMgmtException {
    assertMasterMode();

    String name = Args.notNull(entry, "entry").ident().name();
    NameId ident = manager.idNameMap.getCa(name);
    if (ident == null) {
      throw new CaMgmtException("Unknown CA " + name);
    }

    entry.ident().setId(ident.id());

    String extraControl = entry.extraControl();
    if (extraControl != null && !CaManager.NULL.equalsIgnoreCase(extraControl)) {
      checkExtraControl(new ConfPairs(extraControl));
    }

    byte[] encodedCert = entry.encodedCert();
    X509Cert newCert = null;
    if (encodedCert != null) {
      try {
        newCert = X509Util.parseCert(encodedCert);
      } catch (CertificateException ex) {
        throw new CaMgmtException("could not parse the certificate", ex);
      }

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
  static void checkExtraControl(ConfPairs extraControl) throws CaMgmtException {
    try {
      PublicCaInfo.parseSubjectAltName(extraControl);
    } catch (BadInputException ex) {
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
    X509Ca ca = getX509Ca(caName);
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
    for (String name : manager.x509cas.keySet()) {
      X509Ca ca = manager.x509cas.get(name);
      if (ca.caIdent().id().equals(caId)) {
        return ca.caIdent().name();
      }
    }
    return null;
  } // method getCaNameForAlias

  Set<String> getAliasesForCa(String caName) {
    caName = Args.toNonBlankLower(caName, "caName");
    Set<String> aliases = new HashSet<>();
    X509Ca ca = manager.x509cas.get(caName);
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
    X509Ca ca = manager.x509cas.remove(name);
    if (ca != null) {
      ca.close();
    }
  } // method removeCa

  void revokeCa(String caName, CertRevocationInfo revocationInfo) throws CaMgmtException {
    assertMasterModeAndSetuped();

    caName = Args.toNonBlankLower(caName, "caName");
    Args.notNull(revocationInfo, "revocationInfo");

    if (!manager.x509cas.containsKey(caName)) {
      throw new CaMgmtException("unkown CA " + caName);
    }

    LOG.info("revoking CA '{}'", caName);
    X509Ca ca = manager.x509cas.get(caName);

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

    if (!manager.x509cas.containsKey(caName)) {
      throw new CaMgmtException("could not find CA named " + caName);
    }

    LOG.info("unrevoking of CA '{}'", caName);

    manager.caConfStore.unrevokeCa(caName);

    X509Ca ca = manager.x509cas.get(caName);
    try {
      ca.unrevokeCa(manager.byCaRequestor);
    } catch (OperationException ex) {
      throw new CaMgmtException("could not unrevoke CA " + caName + ": " + ex.getMessage(), ex);
    }
    LOG.info("unrevoked CA '{}'", caName);

    CaManagerImpl.auditLogPciEvent(true, "UNREVOKE CA " + caName);
  } // method unrevokeCa

  X509Ca getX509Ca(String caName) throws CaMgmtException {
    caName = Args.toNonBlankLower(caName, "caName");
    X509Ca ca = manager.x509cas.get(caName);
    if (ca == null) {
      throw new CaMgmtException("unknown CA " + caName);
    }
    return ca;
  } // method getX509Ca

  X509Cert generateRootCa(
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

    X509Cert caCert;
    try {
      caCert = SelfSignedCertBuilder.generateSelfSigned(manager.securityFactory,
          base.signerType(), caEntry.signerConf(), certprofile,
          subject, subjectAltNames, base.caUris(), base.extraControl(),
          serialNumber, notBefore, notAfter);
    } catch (OperationException | InvalidConfException ex) {
      throw new CaMgmtException(ex.getClass().getName() + ": " + ex.getMessage(), ex);
    }

    String signerConf = caEntry.signerConf();
    if (StringUtil.orEqualsIgnoreCase(base.signerType(), "PKCS12", "JCEKS")) {
      try {
        signerConf = CaUtil.canonicalizeSignerConf(signerConf);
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

  X509Cert generateCrossCertificate(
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

    X509Ca ca = getX509Ca(caName);
    CertificationRequest csr;
    try {
      csr = X509Util.parseCsr(encodedCsr);
    } catch (Exception ex) {
      throw new CaMgmtException("invalid CSR request. ERROR: " + ex.getMessage());
    }

    Certificate targetCert = Certificate.getInstance(encodedTargetCert);
    try {
      X509Util.assertCsrAndCertMatch(csr, targetCert, true);
    } catch (XiSecurityException ex) {
      throw new CaMgmtException(ex.getMessage());
    }

    if (!manager.securityFactory().verifyPop(csr, null, null, null)) {
      throw new CaMgmtException("could not validate POP for the CSR");
    }

    Extensions extensions = targetCert.getTBSCertificate().getExtensions();
    X500Name subject = targetCert.getSubject();
    SubjectPublicKeyInfo publicKeyInfo = targetCert.getSubjectPublicKeyInfo();

    if (notBefore != null) {
      Instant now = Instant.now();
      if (notBefore.isBefore(now)) {
        notBefore = now;
      }

      Instant targetCertNotBefore = targetCert.getStartDate().getDate().toInstant();
      if (notBefore.isBefore(targetCertNotBefore)) {
        notBefore = targetCertNotBefore;
      }
    }

    Instant targetCertNotAfter = targetCert.getEndDate().getDate().toInstant();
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

    CertificateInfo certInfo;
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

    X509Ca ca = getX509Ca(caName);
    X500Name x500Subject = new X500Name(subject);

    CertTemplateData certTemplateData = new CertTemplateData(
        x500Subject, null, notBefore, notAfter, null, profileName, BigInteger.ONE, true);

    CertificateInfo certInfo;
    try {
      certInfo = ca.generateCert(manager.byCaRequestor, certTemplateData, null);
    } catch (OperationException ex) {
      throw new CaMgmtException(ex.getMessage(), ex);
    }

    try {
      return new KeyCertBytesPair(certInfo.privateKey().getEncoded(),
          certInfo.cert().cert().getEncoded());
    } catch (IOException ex) {
      throw new CaMgmtException(ex.getMessage(), ex);
    }
  }

  X509Cert generateCertificate(
      String caName, String profileName, byte[] encodedCsr, Instant notBefore, Instant notAfter)
      throws CaMgmtException {
    profileName = Args.toNonBlankLower(profileName, "profileName");
    Args.notNull(encodedCsr, "encodedCsr");

    AuditEvent event = new AuditEvent(CaAuditConstants.APPNAME);
    event.addEventType("CAMGMT_GEN_CERT");

    X509Ca ca = getX509Ca(caName);
    CertificationRequest csr;
    try {
      csr = X509Util.parseCsr(encodedCsr);
    } catch (Exception ex) {
      throw new CaMgmtException("invalid CSR request. ERROR: " + ex.getMessage());
    }

    CertificationRequestInfo cri = csr.getCertificationRequestInfo();
    if (!manager.securityFactory().verifyPop(csr, null, null, null)) {
      throw new CaMgmtException("could not validate POP for the CSR");
    }

    Extensions extensions = null;
    ASN1Set attrs = cri.getAttributes();
    for (int i = 0; i < attrs.size(); i++) {
      Attribute attr = Attribute.getInstance(attrs.getObjectAt(i));
      if (OIDs.PKCS9.pkcs9_at_extensionRequest.equals(attr.getAttrType())) {
        extensions = Extensions.getInstance(attr.getAttributeValues()[0]);
      }
    }

    X500Name subject = cri.getSubject();
    SubjectPublicKeyInfo publicKeyInfo = cri.getSubjectPublicKeyInfo();

    CertTemplateData certTemplateData = new CertTemplateData(subject,
        publicKeyInfo, notBefore, notAfter, extensions, profileName);

    CertificateInfo certInfo;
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

    X509Ca ca = getX509Ca(caName);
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

    X509Ca ca = getX509Ca(caName);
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
    X509Ca ca = getX509Ca(caName);

    try {
      if (ca.removeCert(manager.byCaRequestor, serialNumber) == null) {
        throw new CaMgmtException("could not remove certificate");
      }
    } catch (OperationException ex) {
      throw new CaMgmtException(ex.getMessage(), ex);
    }
  } // method removeCertificate

  X509Crl generateCrlOnDemand(String caName) throws CaMgmtException {
    assertMasterModeAndSetuped();

    X509Ca ca = getX509Ca(caName);
    try {
      return ca.generateCrlOnDemand(manager.byCaRequestor);
    } catch (OperationException ex) {
      throw new CaMgmtException(ex.getMessage(), ex);
    }
  } // method generateCrlOnDemand

  X509Crl getCrl(String caName, BigInteger crlNumber) throws CaMgmtException {
    Args.notNull(crlNumber, "crlNumber");
    X509Ca ca = getX509Ca(caName);
    try {
      X509Crl crl = ca.getCrl(manager.byCaRequestor, crlNumber);
      if (crl == null) {
        LOG.warn("found no CRL for CA {} and crlNumber {}", caName, crlNumber);
      }
      return crl;
    } catch (OperationException ex) {
      throw new CaMgmtException(ex.getMessage(), ex);
    }
  } // method getCrl

  X509Crl getCurrentCrl(String caName) throws CaMgmtException {
    caName = Args.toNonBlankLower(caName, "caName");
    X509Ca ca = getX509Ca(caName);
    try {
      X509Crl crl = ca.getCurrentCrl(manager.byCaRequestor);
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
    X509Ca ca = getX509Ca(caName);
    try {
      return ca.getCertWithRevocationInfo(serialNumber);
    } catch (OperationException ex) {
      throw new CaMgmtException(ex.getMessage(), ex);
    }
  } // method getCert

  CertWithRevocationInfo getCert(X500Name issuer, BigInteger serialNumber) throws CaMgmtException {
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
      String caName, X500Name subjectPattern, Instant validFrom,
      Instant validTo, CertListOrderBy orderBy, int numEntries) throws CaMgmtException {
    Args.range(numEntries, "numEntries", 1, 1000);
    X509Ca ca = getX509Ca(caName);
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
