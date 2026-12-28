// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.ca.server;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.xipki.ca.api.PublicCaInfo;
import org.xipki.ca.api.mgmt.entry.CertprofileEntry;
import org.xipki.ca.api.profile.BadCertTemplateException;
import org.xipki.ca.api.profile.Certprofile;
import org.xipki.ca.api.profile.CertprofileException;
import org.xipki.ca.api.profile.ExtensionValueBundle;
import org.xipki.ca.api.profile.ExtensionValues;
import org.xipki.ca.api.profile.ProfileUtil;
import org.xipki.ca.api.profile.SubjectInfo;
import org.xipki.ca.api.profile.ctrl.*;
import org.xipki.codec.Hex;
import org.xipki.codec.exception.CodecException;
import org.xipki.codec.util.Args;
import org.xipki.codec.util.AuthorityKeyIdentifierMode;
import org.xipki.codec.util.TripleState;
import org.xipki.crypto.core.CertFormat;
import org.xipki.crypto.core.KeySpec;
import org.xipki.crypto.core.SignAlgo;
import org.xipki.crypto.core.SubjectPublicKeyInfoVariant;
import org.xipki.pkix.cert.AltNameVariant;
import org.xipki.pkix.cert.CertVariant;
import org.xipki.pkix.cert.CertificatePoliciesVariant;
import org.xipki.pkix.cert.ExtensionValueVariant;
import org.xipki.pkix.cert.ExtensionVariant;
import org.xipki.pkix.cert.ExtensionsVariant;
import org.xipki.pkix.cert.GeneralNameVariant;
import org.xipki.pkix.cert.KeyUsage;
import org.xipki.pkix.cert.NameVariant;
import org.xipki.pkix.cert.id.ExtendedKeyUsageID;
import org.xipki.pkix.cert.id.ExtensionID;
import org.xipki.util.conf.Validity;
import org.xipki.util.misc.CollectionUtil;
import org.xipki.util.misc.NameId;

import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedList;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Identified certificate profile definition.
 *
 * @author Lijun Liao (xipki)
 */
public class IdentifiedCertprofile {

  private static final Logger log = LoggerFactory.getLogger(IdentifiedCertprofile.class);
  private final CertprofileEntry dbEntry;
  private final Certprofile certprofile;
  private final CertFormat certFormat;

  public IdentifiedCertprofile(CertFormat certFormat, CertprofileEntry dbEntry,
                               Certprofile certprofile)
      throws CertprofileException {
    this.dbEntry = Args.notNull(dbEntry, "dbEntry");
    this.certprofile = Args.notNull(certprofile, "certprofile");

    this.certprofile.initialize(certFormat, dbEntry.conf());
    this.certFormat = certFormat;
  } // constructor

  public NameId ident() {
    return dbEntry.ident();
  }

  public Certprofile certprofile() {
    return certprofile;
  }

  public CertprofileEntry dbEntry() {
    return dbEntry;
  }

  public List<SignAlgo> signatureAlgorithms() {
    return certprofile.signatureAlgorithms();
  }

  public Instant getNotBefore(Instant notBefore) {
    return certprofile.notBefore(notBefore);
  }

  public Validity validity() {
    return certprofile.validity();
  }

  public boolean hasNoWellDefinedExpirationDate() {
    return certprofile.hasNoWellDefinedExpirationDate();
  }

  public ValidityMode notAfterMode() {
    return certprofile.notAfterMode();
  }

  public CertLevel certLevel() {
    return certprofile.certLevel();
  }

  public KeypairGenControl keypairGenControl() {
    return certprofile.keypairGenControl();
  }

  public SubjectPublicKeyInfoVariant checkPublicKey(SubjectPublicKeyInfoVariant publicKey)
      throws BadCertTemplateException {
    return certprofile.checkPublicKey(Args.notNull(publicKey, "publicKey"));
  }

  public byte[] getSubjectKeyIdentifier(SubjectPublicKeyInfoVariant publicKey) {
    return certprofile.subjectKeyIdentifier(publicKey);
  }

  public ExtensionsControl extensionControls() {
    return certprofile.extensionsControl();
  }

  public Integer pathLenBasicConstraint() {
    return certprofile.pathLenBasicConstraint();
  }

  public int maxCertSize() {
    return certprofile.maxCertSize();
  }

  public SubjectInfo getSubject(NameVariant requestedSubject) throws BadCertTemplateException {
    return CertprofileUtil.getSubject(certprofile, requestedSubject);
  }

  /**
   * Get the extensions.
   *
   * @param requestedSubject
   *        Subject requested subject. Must not be {@code null}.
   * @param grantedSubject
   *        Granted subject. Must not be {@code null}.
   * @param requestedExtensions
   *        Extensions requested by the requestor. Could be {@code null}.
   * @param publicKeyInfo
   *        Subject public key. Must not be {@code null}.
   * @param publicCaInfo
   *        CA information. Must not be {@code null}.
   * @param crlSignerCert
   *        CRL signer certificate. Could be {@code null}.
   * @param notBefore
   *        NotBefore. Must not be {@code null}.
   * @param notAfter
   *        NotAfter. Must not be {@code null}.
   * @return the extensions of the certificate to be issued.
   * @throws BadCertTemplateException
   *         if the requestedSubject, requestedExtensions and publicKeyInfo
   *         does not match the requested certificate profile.
   * @throws CertprofileException
   *         if any error occurs.
   */
  public ExtensionValues getExtensions(
      NameVariant requestedSubject, NameVariant grantedSubject,
      ExtensionsVariant requestedExtensions, SubjectPublicKeyInfoVariant publicKeyInfo,
      PublicCaInfo publicCaInfo, CertVariant crlSignerCert, Instant notBefore, Instant notAfter)
      throws CertprofileException, BadCertTemplateException {
    Args.notNull(publicKeyInfo, "publicKeyInfo");
    ExtensionValues values = new ExtensionValues();

    ExtensionsControl controls = certprofile.extensionsControl();
    List<ExtensionID> types = new ArrayList<>(controls.types());

    // CTLog extension will be processed by the CA
    types.remove(ExtensionID.signedCertificateTimestampList);

    Map<ExtensionID, ExtensionVariant> requestedExtns = new HashMap<>();
    boolean c509 = certFormat == CertFormat.C509;
    if (publicKeyInfo.hasC509() != c509) {
      throw new BadCertTemplateException(
          "the public key does not have the format of the certificate profile");
    }

    // remove the request extensions which are not permitted in the request
    if (requestedExtensions != null) {
      List<ExtensionID> ids = requestedExtensions.getExtensionIDs();
      for (ExtensionID m : ids) {
        ExtensionControl control = controls.getControl(m);
        if (control == null) {
          log.warn("ignore extension {}, it is not defined in the profile", m);
        } else {
          if (control.isPermittedInRequest()) {
            if (requestedExtensions.hasC509() != c509) {
              throw new BadCertTemplateException(
                  "the requested extensions do not have the format of the certificate profile");
            }
            requestedExtns.put(m, requestedExtensions.getExtension(m));
          } else {
            log.warn("ignore extension {}, it is not allowed in the request", m);
          }
        }
      }
    }

    // SubjectKeyIdentifier
    addExtnSubjectKeyIdentifier(values, types, controls, publicKeyInfo);

    // Authority key identifier
    addExtnAuthorityKeyIdentifier(values, types, controls, publicCaInfo);

    // IssuerAltName
    addExtnIssuerAltName(values, types, controls);

    // AuthorityInfoAccess
    addExtnAuthorityInfoAccess(values, types, controls, publicCaInfo);

    // CRLDistributionPoints
    addExtnCRLDistributionPoints(values, types, controls, publicCaInfo);

    // FreshestCRL
    addExtnFreshestCRL(values, types, controls, publicCaInfo);

    // BasicConstraints
    addExtnBasicConstraints(values, types, controls, requestedExtns);

    // KeyUsage
    KeySpec publicKeySpec = publicKeyInfo.keySpec();
    if (publicKeySpec == null) {
      throw new BadCertTemplateException("Unknown public key spec");
    }
    addExtnKeyUsage(values, types, controls, requestedExtns, publicKeySpec);

    // ExtendedKeyUsage
    addExtnExtendedKeyUsage(values, types, controls, requestedExtns);

    // ocsp-nocheck
    addExtnPkixOcspNoCheck(values, types, controls);

    // noRevAvail
    addExtnNoRevAvail(values, types, controls);

    // SubjectInfoAccess
    addExtnSubjectInfoAccess(values, types, controls, requestedExtns);

    // CertificatePolicies
    addExtnCertificatePolicies(values, types, controls);

    ExtensionValues subvalues = certprofile.getExtensions(types,
        requestedSubject, grantedSubject, requestedExtns, notBefore, notAfter, publicCaInfo);

    for (ExtensionID type : new ArrayList<>(types)) {
      ExtensionControl extControl = controls.getControl(type);
      ExtensionValueBundle value = subvalues.getExtensionValue(type);
      if (value == null && extControl.isPermittedInRequest()) {
        ExtensionVariant reqExt = requestedExtns.get(type);
        if (reqExt != null) {
          try {
            if (ExtensionID.qcStatements.equals(type) && reqExt.hasX509()) {
              // validate the QCStatements taken from the request, e.g. QcPSB
              reqExt.x509().parseValue();
              ProfileUtil.checkQcStatements(reqExt.x509().getQCStatements());
            }
            value = new ExtensionValueBundle(extControl.isCritical(), reqExt.value());
          } catch (CodecException e) {
            throw new BadCertTemplateException("could not parse requested extension " + type, e);
          }
        }
      }

      if (value != null) {
        CertprofileUtil.addExtension(values, type, extControl, value.value());
        types.remove(type);
      }
    }

    Set<ExtensionID> unprocessedExtTypes = new HashSet<>();
    for (ExtensionID type : types) {
      if (controls.getControl(type).isRequired()) {
        unprocessedExtTypes.add(type);
      }
    }

    if (CollectionUtil.isNotEmpty(unprocessedExtTypes)) {
      throw new CertprofileException("could not add required extensions " + unprocessedExtTypes);
    }

    // Check the SubjectAltNames
    if (certprofile.certDomain() == CertDomain.CABForumBR && certLevel() == CertLevel.EndEntity) {
      assertCommonNameInSAN(grantedSubject, values);
    }

    return values;
  } // method getExtensions

  private void addExtnSubjectKeyIdentifier(
      ExtensionValues values, List<ExtensionID> types, ExtensionsControl controls,
      SubjectPublicKeyInfoVariant publicKeyInfo) throws CertprofileException {
    ExtensionID extType = ExtensionID.subjectKeyIdentifier;
    ExtensionControl extControl = controls.getControl(extType);
    if (extControl == null) {
      return;
    }

    types.remove(extType);
    byte[] value = certprofile.subjectKeyIdentifier(publicKeyInfo);
    CertprofileUtil.addExtension(values, extType, extControl,
        ExtensionValueVariant.ofSubjectKeyIdentifier(certFormat, value));
  }

  private void addExtnAuthorityKeyIdentifier(
      ExtensionValues values, List<ExtensionID> types, ExtensionsControl controls,
      PublicCaInfo publicCaInfo) throws CertprofileException {
    ExtensionID extType = ExtensionID.authorityKeyIdentifier;
    ExtensionControl extControl = controls.getControl(extType);
    if (extControl == null) {
      values.setAkiMode(AuthorityKeyIdentifierMode.NONE);
      return;
    }

    types.remove(extType);
    if (publicCaInfo.subjectKeyIdentifier() != null) {
      values.setAkiMode(AuthorityKeyIdentifierMode.KEY_ID);
    } else if (extControl.isRequired()) {
      throw new CertprofileException("could not add required extension " + extType
          + ": the CA certificate has no SubjectKeyIdentifier");
    } else {
      values.setAkiMode(AuthorityKeyIdentifierMode.NONE);
    }
  }

  private void addExtnIssuerAltName(
      ExtensionValues values, List<ExtensionID> types, ExtensionsControl controls) {
    ExtensionID extType = ExtensionID.issuerAltName;
    ExtensionControl extControl = controls.getControl(extType);

    if (extControl == null) {
      values.setIssuerAltNameMode(TripleState.forbidden);
    } else {
      types.remove(extType);
      // the certificate builder fails if a required IssuerAltName cannot be added
      values.setIssuerAltNameMode(
          extControl.isRequired() ? TripleState.required : TripleState.optional);
    }
  }

  private void addExtnAuthorityInfoAccess(
      ExtensionValues values, List<ExtensionID> types,
      ExtensionsControl controls, PublicCaInfo publicCaInfo) throws CertprofileException {
    ExtensionID extType = ExtensionID.authorityInfoAccess;
    ExtensionControl extControl = controls.getControl(extType);
    CaUris caUris = publicCaInfo.caUris();

    if (extControl == null) {
      return;
    }

    types.remove(extType);
    AuthorityInfoAccessControl aiaControl = certprofile.aiaControl();

    List<String> caIssuers = null;
    if (aiaControl != null && aiaControl.isIncludesCaIssuers()) {
      caIssuers = caUris.cacertUris();
    }

    List<String> ocspUris = null;
    if (aiaControl != null && aiaControl.isIncludesOcsp()) {
      ocspUris = caUris.ocspUris();
    }

    boolean noUri = CollectionUtil.isEmpty(caIssuers) && CollectionUtil.isEmpty(ocspUris);

    ExtensionValueVariant value = noUri ? null
        : ExtensionValueVariant.ofAuthorityInfoAccess(certFormat, caIssuers, ocspUris);

    CertprofileUtil.addExtension(values, extType, extControl, value);
  }

  private void addExtnCRLDistributionPoints(
      ExtensionValues values, List<ExtensionID> types,
      ExtensionsControl controls, PublicCaInfo publicCaInfo) throws CertprofileException {
    // CRLDistributionPoints
    ExtensionID extType = ExtensionID.crlDistributionPoints;
    ExtensionControl extControl = controls.getControl(extType);
    if (extControl == null) {
      return;
    }

    types.remove(extType);
    CertVariant crlSignerCert = publicCaInfo.crlSignerCert();
    NameVariant crlSignerSubject = (crlSignerCert == null)
        ? null : crlSignerCert.subject();
    NameVariant caSubject = publicCaInfo.subject();

    List<String> uris = publicCaInfo.caUris().crlUris();
    boolean noUri = CollectionUtil.isEmpty(uris);
    ExtensionValueVariant value = noUri ? null
        : ExtensionValueVariant.ofCrlDistributionPoints(
            certFormat, uris, caSubject, crlSignerSubject);

    CertprofileUtil.addExtension(values, extType, extControl, value);
  }

  private void addExtnFreshestCRL(
      ExtensionValues values, List<ExtensionID> types,
      ExtensionsControl controls, PublicCaInfo publicCaInfo) throws CertprofileException {
    ExtensionID extType = ExtensionID.freshestCRL;
    ExtensionControl extControl = controls.getControl(extType);
    if (extControl == null) {
      return;
    }

    types.remove(extType);
    CertVariant crlSignerCert = publicCaInfo.crlSignerCert();
    NameVariant crlSignerSubject = (crlSignerCert == null) ? null : crlSignerCert.subject();
    NameVariant caSubject = publicCaInfo.subject();

    List<String> uris = publicCaInfo.caUris().deltaCrlUris();
    boolean noUri = CollectionUtil.isEmpty(uris);
    ExtensionValueVariant value = noUri ? null
        : ExtensionValueVariant.ofCrlDistributionPoints(
            certFormat, uris, caSubject, crlSignerSubject);
    CertprofileUtil.addExtension(values, extType, extControl, value);
  }

  private void addExtnBasicConstraints(
      ExtensionValues values, List<ExtensionID> types, ExtensionsControl controls,
      Map<ExtensionID, ExtensionVariant> requestedExtns) throws CertprofileException {
    ExtensionID extType = ExtensionID.basicConstraints;
    ExtensionControl extControl = controls.getControl(extType);
    if (extControl == null) {
      return;
    }

    types.remove(extType);
    CertLevel certLevel = certprofile.certLevel();

    // Level EE
    if (certLevel == CertLevel.EndEntity) {
      CertprofileUtil.addExtension(values, extType, extControl,
          ExtensionValueVariant.ofBasicConstraints(certFormat, false, null));
      return;
    }

    // Level CA+
    Integer pathLen = certprofile.pathLenBasicConstraint();
    ExtensionVariant requestedExtn = requestedExtns.get(extType);

    if (requestedExtn != null) {
      if (!requestedExtn.isCa()) {
        throw new CertprofileException(
            "could not enroll a CA certificate for an EndEntity request");
      }

      Integer requestedPathLen = requestedExtn.pathLenConstraint();
      if (requestedPathLen != null) {
        if (pathLen == null) {
          pathLen = requestedPathLen;
        } else if (requestedPathLen >= 0 && requestedPathLen < pathLen) {
          pathLen = requestedPathLen;
        }
      }
    }

    CertprofileUtil.addExtension(values, extType, extControl,
        ExtensionValueVariant.ofBasicConstraints(certFormat, true, pathLen));
  }

  private void addExtnKeyUsage(
      ExtensionValues values, List<ExtensionID> types, ExtensionsControl controls,
      Map<ExtensionID, ExtensionVariant> requestedExtns, KeySpec keySpec)
      throws CertprofileException {
    ExtensionID extType = ExtensionID.keyUsage;
    ExtensionControl extControl = controls.getControl(extType);
    if (extControl == null) {
      return;
    }

    types.remove(extType);
    Set<KeyUsage> usages = new HashSet<>();
    // have a copy
    Set<KeySingleUsage> thisKeyUsage = certprofile.keyUsage(keySpec);
    if (thisKeyUsage == null || thisKeyUsage.isEmpty()) {
      throw new CertprofileException("KeyUsage does not allow empty usages.");
    }

    Set<KeySingleUsage> usageOccs = new HashSet<>(thisKeyUsage);

    removeKeyUsagesNotPermitted(keySpec, usageOccs);

    CertLevel certLevel = certprofile.certLevel();
    CertDomain certDomain = certprofile.certDomain();
    if (certLevel == CertLevel.EndEntity) {
      // make sure the EE certificate does not contain CA-only usages
      if (containsKeyusage(usageOccs, KeyUsage.keyCertSign)) {
        throw new CertprofileException(
            "EndEntity profile must not contain CA-only keyUsage keyCertSign");
      }
    } else {
      // make sure the CA certificate contains usage keyCertSign and cRLSign
      boolean containsCaUsage = containsKeyusage(usageOccs, KeyUsage.keyCertSign)
              || containsKeyusage(usageOccs, KeyUsage.cRLSign);
      if (!containsCaUsage) {
        throw new CertprofileException(
            "CA profile does not contain any of keyCertSign and cRLSign, ");
      }
    }

    if (certDomain == CertDomain.CABForumBR) {
      if (certLevel == CertLevel.RootCA || certLevel == CertLevel.SubCA) {
        if (!containsKeyusage(usageOccs, KeyUsage.cRLSign)) {
          throw new CertprofileException("CA profile does not contain keyUsage cRLSign");
        }
      } else if (certLevel == CertLevel.EndEntity) {
        if (containsKeyusage(usageOccs, KeyUsage.cRLSign)) {
          throw new CertprofileException("EndEntity profile must not contain keyUsage cRLSign");
        }
      }
    }

    for (KeySingleUsage k : usageOccs) {
      if (k.isRequired()) {
        usages.add(k.keyUsage());
      }
    }

    // the optional KeyUsage will only be set if requested explicitly
    CertprofileUtil.addRequestedKeyusage(usages, requestedExtns, usageOccs);

    if (usages.isEmpty()) {
      throw new CertprofileException("KeyUsage does not allow empty usages.");
    }

    CertprofileUtil.addExtension(values, extType, extControl,
        ExtensionValueVariant.ofKeyUsage(certFormat, usages));
  }

  /**
   * Removes the optional key usages which are not permitted for the key spec.
   * @param keySpec the key spec of the public key.
   * @param usageOccs the key usages, will be modified.
   * @throws CertprofileException if a required key usage is not permitted for the key spec.
   */
  static void removeKeyUsagesNotPermitted(KeySpec keySpec, Set<KeySingleUsage> usageOccs)
      throws CertprofileException {
    // Signature only key specs
    if (keySpec.isMldsa() || keySpec.isEdwardsEC() || keySpec.isCompositeMLDSA()) {
      removeKeyUsage(keySpec, usageOccs, KeyUsage.keyAgreement,
          KeyUsage.dataEncipherment, KeyUsage.keyEncipherment,
          KeyUsage.decipherOnly,     KeyUsage.encipherOnly);
    } else if (keySpec.isMlkem() || keySpec.isCompositeMLKEM()) {
      // RFC 9935, section 5, and draft-ietf-lamps-pq-composite-kem, section 5.2:
      // keyEncipherment MUST be the only key usage.
      removeKeyUsage(keySpec, usageOccs, KeyUsage.keyCertSign, KeyUsage.cRLSign,
          KeyUsage.digitalSignature, KeyUsage.contentCommitment,
          KeyUsage.dataEncipherment, KeyUsage.keyAgreement,
          KeyUsage.encipherOnly,     KeyUsage.decipherOnly);
    } else if (keySpec.isMontgomeryEC()) {
      // RFC 8410, section 5: keyAgreement MUST be present, one of encipherOnly and
      // decipherOnly MAY be present.
      removeKeyUsage(keySpec, usageOccs, KeyUsage.keyCertSign, KeyUsage.cRLSign,
          KeyUsage.digitalSignature, KeyUsage.contentCommitment,
          KeyUsage.dataEncipherment, KeyUsage.keyEncipherment);
    } else if (keySpec.isRSA()) {
      removeKeyUsage(keySpec, usageOccs, KeyUsage.keyAgreement);
    } else if (keySpec.isWeierstrassEC()) {
      // all usages are allowed
    }
  } // method removeKeyUsagesNotPermitted

  private static void removeKeyUsage(
      KeySpec keySpec, Set<KeySingleUsage> usageControls, KeyUsage... usages)
      throws CertprofileException {
    for (KeyUsage usage : usages) {
      KeySingleUsage singleUsage = null;
      for (KeySingleUsage control : usageControls) {
        if (usage == control.keyUsage()) {
          if (!control.isRequired()) {
            singleUsage = control;
            break;
          }

          throw new CertprofileException("KeyUsage " + usage +
              " is required but is not allowed for the key-spec " + keySpec);
        }
      }

      if (singleUsage != null) {
        usageControls.remove(singleUsage);
      }
    }
  }

  private static boolean containsKeyusage(Set<KeySingleUsage> usageControls, KeyUsage usage) {
    for (KeySingleUsage entry : usageControls) {
      if (usage == entry.keyUsage()) {
        return true;
      }
    }
    return false;
  }

  private void addExtnExtendedKeyUsage(
      ExtensionValues values, List<ExtensionID> types, ExtensionsControl controls,
      Map<ExtensionID, ExtensionVariant> requestedExtns) throws CertprofileException {
    ExtensionID extType = ExtensionID.extendedKeyUsage;
    ExtensionControl extControl = controls.getControl(extType);
    if (extControl == null) {
      return;
    }

    types.remove(extType);
    List<ExtendedKeyUsageID> usages = new LinkedList<>();
    Set<ExtKeyUsageControl> usageOccs = certprofile.extendedKeyUsages();
    for (ExtKeyUsageControl k : usageOccs) {
      if (k.isRequired()) {
        usages.add(k.extKeyUsage());
      }
    }

    // the optional ExtKeyUsage will only be set if requested explicitly
    CertprofileUtil.addRequestedExtKeyusage(usages, requestedExtns, usageOccs);

    if (extControl.isCritical() && usages.contains(ExtendedKeyUsageID.any)) {
      extControl = new ExtensionControl(extControl.type(), false,
          extControl.isRequired(), extControl.inRequest());
    }

    if (!extControl.isCritical() && usages.contains(ExtendedKeyUsageID.timestamping)) {
      extControl = new ExtensionControl(extControl.type(), true,
          extControl.isRequired(), extControl.inRequest());
    }

    CertprofileUtil.addExtension(values, extType, extControl,
        ExtensionValueVariant.ofExtendedKeyUsage(certFormat, usages));
  }

  private void addExtnPkixOcspNoCheck(
      ExtensionValues values, List<ExtensionID> types, ExtensionsControl controls)
      throws CertprofileException {
    ExtensionID extType = ExtensionID.ocspNoCheck;
    ExtensionControl extControl = controls.getControl(extType);
    if (extControl == null) {
      return;
    }

    types.remove(extType);
    // the extension ocsp-nocheck will only be set if requested explicitly
    CertprofileUtil.addExtension(values, extType, extControl,
        ExtensionValueVariant.ofNull(certFormat));
  }

  private void addExtnNoRevAvail(
      ExtensionValues values, List<ExtensionID> types, ExtensionsControl controls)
      throws CertprofileException {
    ExtensionID extType = ExtensionID.noRevAvail;
    ExtensionControl extControl = controls.getControl(extType);
    if (extControl == null) {
      return;
    }

    types.remove(extType);
    // the extension noRevAvail will only be set if requested explicitly
    CertprofileUtil.addExtension(values, extType, extControl,
        ExtensionValueVariant.ofNull(certFormat));
  }

  private void addExtnSubjectInfoAccess(
      ExtensionValues values, List<ExtensionID> types,
      ExtensionsControl controls, Map<ExtensionID, ExtensionVariant> requestedExtns)
      throws BadCertTemplateException, CertprofileException {
    ExtensionID extType = ExtensionID.subjectInfoAccess;
    types.remove(extType);
    ExtensionControl extControl = controls.getControl(extType);
    if (extControl == null) {
      return;
    }

    ExtensionValueVariant value = CertprofileUtil.createSubjectInfoAccess(
        certFormat, requestedExtns, certprofile.subjectInfoAccessModes());
    CertprofileUtil.addExtension(values, extType, extControl, value);
  }

  private void addExtnCertificatePolicies(
      ExtensionValues values, List<ExtensionID> types, ExtensionsControl controls)
      throws CertprofileException {
    ExtensionID extType = ExtensionID.certificatePolicies;
    ExtensionControl extControl = controls.getControl(extType);
    if (extControl == null) {
      return;
    }

    types.remove(extType);
    CertificatePoliciesVariant value = certprofile.certificatePolicies();
    // null: no policies are configured
    CertprofileUtil.addExtension(values, extType, extControl,
        value == null ? null : value.toExtensionValue());
  }

  private void assertCommonNameInSAN(NameVariant subject, ExtensionValues values)
      throws BadCertTemplateException {
    // Make sure that the commonName is included in SubjectAltName
    String commonName = subject.commonName();
    boolean commonNameInSan = commonName == null;

    ExtensionValueBundle extValue = values.getExtensionValue(ExtensionID.subjectAlternativeName);
    if (extValue == null) {
      throw new BadCertTemplateException("extension SubjectAlternativeNames is not present");
    }

    // No private IP address is permitted
    AltNameVariant altName;
    try {
      altName = AltNameVariant.of(extValue.value());
    } catch (CodecException e) {
      throw new BadCertTemplateException(
          "could not parsing extension value of subjectAlternativeName", e);
    }

    int size = altName.size();

    for (int index = 0; index < size; index++) {
      GeneralNameVariant gn = altName.get(index);
      String domain = gn.dnsName();
      byte[] ipAddress = gn.ipAddress();

      if (domain != null) {
        if (!commonNameInSan && domain.equals(commonName)) {
          commonNameInSan = true;
        }

        if (domain.indexOf('_') != -1) {
          throw new BadCertTemplateException("invalid DNSName " + domain);
        }

        if (!ExtensionSpec.isValidPublicDomain(domain)) {
          throw new BadCertTemplateException("invalid DNSName " + domain);
        }
      } else if (ipAddress != null) {
        if (ipAddress.length == 4) { // IPv4 address
          if (!commonNameInSan) {
            String ipAddressText =
                (0xFF & ipAddress[0]) + "." + (0xFF & ipAddress[1])
                + "." + (0xFF & ipAddress[2]) + "." + (0xFF & ipAddress[3]);
            if (ipAddressText.equalsIgnoreCase(commonName)) {
              commonNameInSan = true;
            }
          }

          //if (!ExtensionSpec.isValidPublicIPv4Address(octets)) {
          //  throw new BadCertTemplateException(
          //      "invalid IPv4Address " + ipAddressText);
          //}
        } else if (ipAddress.length == 16) { // IPv6 address
          if (!commonNameInSan) {
            // get the number of ":"
            List<Integer> positions = new ArrayList<>(7);
            int n = commonName.length();

            for (int i = 0; i < n; i++) {
              if (commonName.charAt(i) == ':') {
                positions.add(i);
              }
            }

            if (positions.size() == 7) {
              String[] blocks = new String[8];
              blocks[0] = commonName.substring(0, positions.get(0));
              for (int i = 0; i < 6; i++) {
                blocks[i + 1] = commonName.substring(positions.get(i) + 1, positions.get(i + 1));
              }
              blocks[7] = commonName.substring(positions.get(6) + 1);

              byte[] commonNameBytes = new byte[16];
              for (int i = 0; i < 8; i++) {
                String block = blocks[i];
                int blen = block.length();
                if (blen == 1 | blen == 2) {
                  commonNameBytes[i * 2 + 1] = (byte) Integer.parseInt(block, 16);
                } else if (blen == 3 | blen == 4) {
                  commonNameBytes[i * 2] = (byte)
                      Integer.parseInt(block.substring(0, blen - 2), 16);
                  commonNameBytes[i * 2 + 1] = (byte)
                      Integer.parseInt(block.substring(blen - 2), 16);
                } else if (blen != 0) {
                  throw new BadCertTemplateException(
                      "invalid IP address in commonName " + commonName);
                }
              }

              if (Arrays.equals(commonNameBytes, ipAddress)) {
                commonNameInSan = true;
              }
            }
          }
        } else {
          throw new BadCertTemplateException("invalid IP address " + Hex.encode(ipAddress));
        }
      }
    }

    if (!commonNameInSan) {
      throw new BadCertTemplateException("content of subject:commonName " +
          "is not included in extension:SubjectAlternativeNames");
    }
  }

}
