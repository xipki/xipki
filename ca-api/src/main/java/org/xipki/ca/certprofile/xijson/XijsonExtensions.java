// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.ca.certprofile.xijson;

import org.xipki.asn1.ccc.SimpleExtensionSchema;
import org.xipki.asn1.cert.DocumentTypeListSyntax;
import org.xipki.asn1.smime.SMIMECapabilities;
import org.xipki.asn1.smime.SMIMECapability;
import org.xipki.asn1.spdm.SpdmCertOid;
import org.xipki.asn1.spdm.SpdmCertOids;
import org.xipki.asn1.stir.JWTClaimConstraints;
import org.xipki.asn1.stir.JWTClaimNames;
import org.xipki.asn1.stir.JWTClaimPermittedValues;
import org.xipki.asn1.stir.JWTClaimPermittedValuesList;
import org.xipki.asn1.x500.X500Name;
import org.xipki.asn1.x509.GeneralName;
import org.xipki.asn1.x509.GeneralNames;
import org.xipki.asn1.x509.GeneralSubtree;
import org.xipki.asn1.x509.GeneralSubtrees;
import org.xipki.asn1.x509.NameConstraints;
import org.xipki.asn1.x509.OtherName;
import org.xipki.asn1.x509.PolicyInformation;
import org.xipki.asn1.x509.PolicyQualifierInfo;
import org.xipki.asn1.x509.UserNotice;
import org.xipki.asn1.x509.qualified.Iso4217CurrencyCode;
import org.xipki.asn1.x509.qualified.MonetaryValue;
import org.xipki.asn1.x509.qualified.PdsLocation;
import org.xipki.asn1.x509.qualified.PdsLocations;
import org.xipki.asn1.x509.qualified.QCStatement;
import org.xipki.asn1.x509.qualified.QCStatements;
import org.xipki.c509.base.C509ObjectId;
import org.xipki.c509.ext.C509AltName;
import org.xipki.c509.ext.C509CertificatePolicies;
import org.xipki.c509.ext.C509NameConstraints;
import org.xipki.c509.ext.C509PolicyQualifierInfo;
import org.xipki.c509.ext.C509RawExtnValue;
import org.xipki.c509.name.C509GeneralName;
import org.xipki.c509.name.C509GeneralNames;
import org.xipki.c509.name.C509Name;
import org.xipki.ca.api.profile.BadCertTemplateException;
import org.xipki.ca.api.profile.CertprofileException;
import org.xipki.ca.api.profile.ExtensionValueBundle;
import org.xipki.ca.api.profile.ProfileUtil;
import org.xipki.ca.api.profile.ctrl.AuthorityInfoAccessControl;
import org.xipki.ca.api.profile.ctrl.ExtKeyUsageControl;
import org.xipki.ca.api.profile.ctrl.ExtensionsControl;
import org.xipki.ca.api.profile.ctrl.KeySingleUsage;
import org.xipki.ca.api.profile.ctrl.SubjectControl;
import org.xipki.ca.api.profile.ctrl.SubjectKeyIdControl;
import org.xipki.ca.certprofile.xijson.conf.ExtensionType;
import org.xipki.ca.certprofile.xijson.conf.ExtensionValueConf;
import org.xipki.ca.certprofile.xijson.conf.GeneralNameType;
import org.xipki.ca.certprofile.xijson.conf.GeneralSubtreeType;
import org.xipki.ca.certprofile.xijson.conf.RdnType;
import org.xipki.ca.certprofile.xijson.conf.XijsonCertprofileType;
import org.xipki.codec.Hex;
import org.xipki.codec.asn1.Asn1IA5String;
import org.xipki.codec.asn1.Asn1Integer;
import org.xipki.codec.asn1.Asn1Oid;
import org.xipki.codec.asn1.Asn1Primitive;
import org.xipki.codec.exception.CodecException;
import org.xipki.codec.util.Args;
import org.xipki.codec.util.IPAddressUtil;
import org.xipki.codec.util.StringUtil;
import org.xipki.codec.util.TripleState;
import org.xipki.asn1.x509.id.AttributeOIDs;
import org.xipki.asn1.x509.id.ExtensionOIDs;
import org.xipki.asn1.x509.id.PolicyQualifierOIDs;
import org.xipki.asn1.x509.id.QCStatementOIDs;
import org.xipki.asn1.x509.id.SpdmOIDs;
import org.xipki.crypto.core.CertFormat;
import org.xipki.crypto.core.KeySpec;
import org.xipki.pkix.cert.AltNameVariant;
import org.xipki.pkix.cert.CertificatePoliciesVariant;
import org.xipki.pkix.cert.ExtensionValueVariant;
import org.xipki.pkix.cert.GeneralNameVariant;
import org.xipki.pkix.cert.NameVariant;
import org.xipki.pkix.cert.id.AccessMethodID;
import org.xipki.pkix.cert.id.AttributeType;
import org.xipki.pkix.cert.id.CertificatePolicyID;
import org.xipki.pkix.cert.id.CoseAlgorithmID;
import org.xipki.pkix.cert.id.ExtensionID;
import org.xipki.pkix.cert.id.GeneralNameTag;
import org.xipki.pkix.cert.id.RDNAttributeType;
import org.xipki.util.conf.Validity;
import org.xipki.util.misc.CollectionUtil;

import java.math.BigInteger;
import java.util.*;

/**
 * Xijson Extensions.
 *
 * @author Lijun Liao (xipki)
 */
public class XijsonExtensions {

  private final CertFormat certFormat;

  private final List<ExtensionID> extensionIDs;

  private AuthorityInfoAccessControl aiaControl;

  private Map<RDNAttributeType, GeneralNameTag> subjectToSubjectAltNameModes;

  private Set<GeneralNameTag> subjectAltNameModes;

  private Map<AccessMethodID, Set<GeneralNameTag>> subjectInfoAccessModes;

  private ExtensionValueConf.BiometricInfo biometricInfo;

  private CertificatePoliciesVariant certificatePolicies;

  private final Map<ExtensionID, ExtensionValueBundle> constantExtensions;

  private Set<ExtKeyUsageControl> extendedKeyusages;

  private final ExtensionsControl extensionsControl;

  private SubjectKeyIdControl subjectKeyId;

  private ExtensionValueBundle inhibitAnyPolicy;

  private KeyUsageControl keyUsage;

  private ExtensionValueBundle nameConstraints;

  private Integer pathLen;

  private ExtensionValueBundle policyConstraints;

  private ExtensionValueBundle policyMappings;

  private Validity privateKeyUsagePeriod;

  private ExtensionValueBundle qcStatements;

  private List<QcStatementOption> qcStatementsOption;

  private ExtensionValueBundle smimeCapabilities;

  private ExtensionValueBundle tlsFeature;

  private List<AttributeType> subjectDirectoryAttributes;

  private ExtensionID cccExtensionSchemaType;

  private ExtensionValueBundle cccSimpleExtensionSchemaValue;

  private ExtensionValueBundle microsoftCertTemplateName;

  private ExtensionValueBundle microsoftCertTemplateInformation;

  private ExtensionValueConf.MicrosoftSID microsoftSID;

  private ExtensionValueBundle spdmCertOids;

  private ExtensionValueBundle stirJWTClaimPermittedValues;

  private ExtensionValueBundle masaUrl;

  private ExtensionValueBundle mrtdDocumentTypes;

  XijsonExtensions(XijsonCertprofile certprofile, XijsonCertprofileType conf,
                   SubjectControl subjectControl) throws CertprofileException {
    Args.notNull(subjectControl, "subjectControl");
    this.certFormat = certprofile.certFormat();

    List<ExtensionType> extensionsConf = conf.extensions();
    List<ExtensionID> extensionIDs = new ArrayList<>(extensionsConf.size());
    for (ExtensionType t : extensionsConf) {
      Asn1Oid oid = t.type().id().oid();
      if (oid == null) {
        throw new CertprofileException("Extension ID does not have OID: " + t.type().id());
      }

      extensionIDs.add(t.type());
    }
    this.extensionIDs = Collections.unmodifiableList(extensionIDs);

    // Extensions
    Map<ExtensionID, ExtensionType> extensions = Args.notNull(conf, "conf").buildExtensions();

    // Extension controls
    this.extensionsControl = conf.buildExtensionControls();

    // get a copy of extensions IDs
    Set<ExtensionID> extnIds = new HashSet<>(this.extensionIDs);

    // AuthorityInfoAccess
    initAuthorityInfoAccess(extnIds, extensions);

    // AuthorityKeyIdentifier
    initAuthorityKeyIdentifier(extnIds);

    // SubjectKeyIdentifier
    initSubjectKeyIdentifier(extnIds, extensions);

    // BasicConstraints
    initBasicConstraints(extnIds, extensions);

    // Certificate Policies
    try {
      initCertificatePolicies(extnIds, extensions);
    } catch (CodecException e) {
      throw new CertprofileException("could not initialize extension CertificatePolicies", e);
    }

    // BiometricInfo
    initBiometricInfo(extnIds, extensions);

    // ExtendedKeyUsage
    initExtendedKeyUsage(extnIds, extensions);

    // Inhibit anyPolicy
    initInhibitAnyPolicy(extnIds, extensions);

    // KeyUsage
    initKeyUsage(extnIds, extensions);

    // Name Constraints
    initNameConstraints(extnIds, extensions);

    // Policy Constraints
    initPolicyConstraints(extnIds, extensions);

    // Policy Mappings
    initPolicyMappings(extnIds, extensions);

    // PrivateKeyUsagePeriod
    initPrivateKeyUsagePeriod(extnIds, extensions);

    // QCStatements
    try {
      initQcStatements(extnIds, extensions);
    } catch (CodecException e) {
      throw new CertprofileException("could not initialize extension QCStatements", e);
    }

    // SMIMECapabilities
    initSmimeCapabilities(extnIds, extensions);

    // SubjectAltNameMode
    initSubjectAlternativeName(extnIds, extensions);

    initSubjectToSubjectAltNames(conf.subject());

    // SubjectInfoAccess
    initSubjectInfoAccess(extnIds, extensions);

    // SubjectDirectoryAttributes
    initSubjectDirectoryAttributeTypes(extnIds, extensions);

    // TlsFeature
    initTlsFeature(extnIds, extensions);

    // CCC
    initCCCExtensionSchemas(extnIds, extensions);

    // Microsoft
    initMicrosoftExtensions(extnIds, extensions);

    // SPDM
    initSpdmExtensions(extnIds, extensions);

    // STIR
    initStirExtensions(extnIds, extensions);

    // RFC8226
    initRfc8226Extensions(extnIds, extensions);

    // BRSKI
    initBrskiExtensions(extnIds, extensions);

    // ICAO MRTD
    initMrtdExtensions(extnIds, extensions);

    // DICE
    initDiceExtensions(extnIds, extensions);

    // constant extensions
    this.constantExtensions = buildConstantExtensions(certFormat, conf.extensions());
    if (this.constantExtensions != null) {
      extnIds.removeAll(this.constantExtensions.keySet());
    }

    // validate the configuration

    /*
     * RFC 5280, Section 4.1.2.7 Subject
     *    Conforming implementations generating new certificates with
     *    electronic mail addresses MUST use the rfc822Name in the subject
     *    alternative name extension (Section 4.2.1.6) to describe such
     *    identities.  Simultaneous inclusion of the emailAddress attribute in
     *    the subject distinguished name to support legacy implementations is
     *    deprecated but permitted.
     *
     * Make sure that if email address is contained in subject, it must be
     * duplicated in the SubjectAltName extension as rfc822Name.
     */
    if (subjectControl.getControl(AttributeOIDs.emailAddress) != null) {
      Asn1Oid type = ExtensionOIDs.subjectAlternativeName;
      if (!extensionsControl.containsID(type)) {
        throw new CertprofileException("attribute emailAddress cannot be configured if extension" +
            " subjectAltNames is not permitted");
      }

      if (subjectAltNameModes != null) {
        if (!subjectAltNameModes.contains(GeneralNameTag.rfc822Name)) {
          throw new CertprofileException("attribute emailAddress cannot be " +
              "configured if extension subjectAltNames with rfc822Name is not permitted");
        }
      }
    }

    // Remove the extension processed not by the Certprofile, but by the CA
    Arrays.asList(
            ExtensionID.issuerAltName,
            ExtensionID.authorityInfoAccess,
            ExtensionID.crlDistributionPoints,
            ExtensionID.freshestCRL,
            ExtensionID.subjectKeyIdentifier,
            ExtensionID.subjectInfoAccess,
            ExtensionID.ocspNoCheck,
            ExtensionID.noRevAvail,
            ExtensionID.signedCertificateTimestampList)
        .forEach(extnIds::remove);

    Set<ExtensionID> copyOfExtnIds = new HashSet<>(extnIds);

    // extensions that will just use the requested value
    if (!extnIds.isEmpty()) {
      for (ExtensionID extnId : copyOfExtnIds) {
        ExtensionType type = extensions.get(extnId);
        TripleState state = type.inRequest();
        if (state == TripleState.required) {
          extnIds.remove(extnId);
        }
      }
    }

    if (!extnIds.isEmpty()) {
      throw new CertprofileException("Cannot process the extensions: " + extnIds);
    }
  } // constructor

  private void initAuthorityInfoAccess(
      Set<ExtensionID> extnIds, Map<ExtensionID, ExtensionType> extensions) {
    ExtensionID type = ExtensionID.authorityInfoAccess;
    if (!extensionsControl.containsID(type)) {
      return;
    }

    extnIds.remove(type);
    ExtensionValueConf.AuthorityInfoAccess extConf =
        getExtension(type, extensions).authorityInfoAccess();
    this.aiaControl = (extConf == null)
        ? new AuthorityInfoAccessControl(false, true)
        : new AuthorityInfoAccessControl(extConf.isIncludeCaIssuers(), extConf.isIncludeOcsp());
  }

  /**
   * Extensions whose values are computed by the CA: from the CA (e.g. its subject key
   * identifier, SubjectAltName and URIs), from the public key, from the CT logs, or from
   * the dedicated configuration in the certprofile (e.g. certificate level and key usages).
   * Constant values are not permitted for them.
   */
  private static final Set<ExtensionID> CA_COMPUTED_EXTENSIONS = Set.of(
      // computed from the CA, the public key or the CT logs
      ExtensionID.subjectKeyIdentifier,
      ExtensionID.authorityKeyIdentifier,
      ExtensionID.issuerAltName,
      ExtensionID.authorityInfoAccess,
      ExtensionID.crlDistributionPoints,
      ExtensionID.freshestCRL,
      ExtensionID.signedCertificateTimestampList,
      // computed from the dedicated configuration in the certprofile
      ExtensionID.basicConstraints,
      ExtensionID.keyUsage,
      ExtensionID.extendedKeyUsage,
      ExtensionID.ocspNoCheck,
      ExtensionID.certificatePolicies);

  private Map<ExtensionID, ExtensionValueBundle> buildConstantExtensions(
      CertFormat certFormat, List<ExtensionType> extensions)
      throws CertprofileException {
    Map<ExtensionID, ExtensionValueBundle> map = new HashMap<>();

    for (ExtensionType m : extensions) {
      ExtensionID id = m.type();
      if (!id.id().hasOid()) {
        continue;
      }

      if (ExtensionID.subjectAlternativeName.equals(id)
          || ExtensionID.subjectInfoAccess.equals(id)
          || ExtensionID.biometricInfo.equals(id)) {
        continue;
      }

      if (m.constant() == null) {
        continue;
      }

      if (CA_COMPUTED_EXTENSIONS.contains(id)) {
        throw new CertprofileException("constant value is not permitted for extension "
            + id + ", its value is computed by the CA");
      }

      ExtensionValueVariant value;
      try {
        if (certFormat == CertFormat.C509) {
          value = ExtensionValueVariant.ofC509(new C509RawExtnValue(m.constant().toCbor()));
        } else {
          value = ExtensionValueVariant.ofX509(m.constant().toASN1());
        }
      } catch (CodecException ex) {
        throw new CertprofileException(ex.getMessage(), ex);
      }

      ExtensionValueBundle extension = new ExtensionValueBundle(m.isCritical(), value);

      map.put(id, extension);
    }

    if (CollectionUtil.isEmpty(map)) {
      return null;
    }

    return Collections.unmodifiableMap(map);
  } // buildConstantExtensions

  private void initAuthorityKeyIdentifier(Set<ExtensionID> extnIds) {
    ExtensionID type = ExtensionID.authorityKeyIdentifier;
    if (extensionsControl.containsID(type)) {
      extnIds.remove(type);
    }
  }

  private void initSubjectKeyIdentifier(
      Set<ExtensionID> extnIds, Map<ExtensionID, ExtensionType> extensions) {
    ExtensionID type = ExtensionID.subjectKeyIdentifier;
    if (!extensionsControl.containsID(type)) {
      return;
    }

    extnIds.remove(type);
    this.subjectKeyId = getExtension(type, extensions).subjectKeyIdentifier();

    if (subjectKeyId == null) {
      subjectKeyId = new SubjectKeyIdControl();
    }
  }

  private void initBasicConstraints(
      Set<ExtensionID> extnIds, Map<ExtensionID, ExtensionType> extensions) {
    ExtensionID type = ExtensionID.basicConstraints;
    if (!extensionsControl.containsID(type)) {
      return;
    }

    extnIds.remove(type);
    ExtensionValueConf.BasicConstraints extConf = getExtension(type, extensions).basicConstraints();
    if (extConf == null) {
      extConf = getExtension(type, extensions).basicConstraints();
    }

    if (extConf != null) {
      this.pathLen = extConf.pathLen();
    }
  }

  private void initBiometricInfo(
      Set<ExtensionID> extnIds, Map<ExtensionID, ExtensionType> extensions) {
    ExtensionID type = ExtensionID.biometricInfo;
    if (!extensionsControl.containsID(type)) {
      return;
    }

    extnIds.remove(type);
    this.biometricInfo = getExtension(type, extensions).biometricInfo();
  }

  private void initCertificatePolicies(
      Set<ExtensionID> extnIds, Map<ExtensionID, ExtensionType> extensions) throws CodecException {
    ExtensionID type = ExtensionID.certificatePolicies;
    if (!extensionsControl.containsID(type)) {
      return;
    }

    extnIds.remove(type);
    ExtensionValueConf.CertificatePolicies extConf
        = getExtension(type, extensions).certificatePolicies();
    if (extConf == null) {
      return;
    }

    certificatePolicies = toCertificatePolicies(extConf.certificatePolicyInformations());
  }

  private CertificatePoliciesVariant toCertificatePolicies(
      List<ExtensionValueConf.CertificatePolicyInformationType> policyPairs)
      throws CodecException {
    List<CertificatePolicyInformation> policyInfos = toPolicyInfos(policyPairs);
    int size = policyInfos.size();

    if (certFormat == CertFormat.X509) {
      PolicyInformation[] infos = new PolicyInformation[size];

      int idx = 0;
      for (CertificatePolicyInformation policyInfo : policyInfos) {
        List<CertificatePolicyQualifier> qualifiers = policyInfo.qualifiers();
        PolicyQualifierInfo.Seq1 policyQualifiers = CollectionUtil.isEmpty(qualifiers)
            ? null : createX509PolicyQualifiers(qualifiers);
        CertificatePolicyID policyOid = policyInfo.certPolicyId();

        infos[idx++] = (policyQualifiers == null)
            ? new PolicyInformation(policyOid.id().nonNullOid())
            : new PolicyInformation(policyOid.id().nonNullOid(), policyQualifiers);
      }

      return CertificatePoliciesVariant.ofX509(new org.xipki.asn1.x509.CertificatePolicies(infos));
    } else {
      List<C509CertificatePolicies.Policy> infos = new ArrayList<>(size);

      for (CertificatePolicyInformation policyInfo : policyInfos) {
        List<CertificatePolicyQualifier> qualifiers = policyInfo.qualifiers();
        List<C509PolicyQualifierInfo> policyQualifiers = CollectionUtil.isEmpty(qualifiers)
            ? null : createC509PolicyQualifiers(qualifiers);
        CertificatePolicyID policyOid = policyInfo.certPolicyId();

        infos.add(new C509CertificatePolicies.Policy(
            policyOid.id().nonNullLongId(), policyQualifiers));
      }

      return CertificatePoliciesVariant.ofC509(new C509CertificatePolicies(infos));
    }
  } // method toCertificatePolicies

  private static PolicyQualifierInfo.Seq1 createX509PolicyQualifiers(
      List<CertificatePolicyQualifier> qualifiers) throws CodecException {
    List<PolicyQualifierInfo> qualifierInfos = new LinkedList<>();
    for (CertificatePolicyQualifier qualifier : qualifiers) {
      PolicyQualifierInfo qualifierInfo;
      if (qualifier.cpsUri() != null) {
        qualifierInfo = PolicyQualifierInfo.ofCps(qualifier.cpsUri());
      } else if (qualifier.userNotice() != null) {
        UserNotice userNotice = new UserNotice(null, qualifier.userNotice());
        qualifierInfo = PolicyQualifierInfo.create(PolicyQualifierOIDs.id_qt_unotice, userNotice);
      } else {
        qualifierInfo = null;
      }

      if (qualifierInfo != null) {
        qualifierInfos.add(qualifierInfo);
      }
      //PolicyQualifierId qualifierId
    }

    return new PolicyQualifierInfo.Seq1(qualifierInfos);
  } // method createPolicyQualifiers

  private static List<CertificatePolicyInformation> toPolicyInfos(
      List<ExtensionValueConf.CertificatePolicyInformationType> policyPairs) {
    List<CertificatePolicyInformation> ret = new ArrayList<>(policyPairs.size());

    for (ExtensionValueConf.CertificatePolicyInformationType policyPair : policyPairs) {
      List<CertificatePolicyQualifier> qualifiers = null;
      if (CollectionUtil.isNotEmpty(policyPair.policyQualifiers())) {
        qualifiers = new ArrayList<>(policyPair.policyQualifiers().size());
        for (ExtensionValueConf.PolicyQualifier m : policyPair.policyQualifiers()) {
          if (m.type() == ExtensionValueConf.PolicyQualifierType.cpsUri) {
            qualifiers.add(CertificatePolicyQualifier.getInstanceForCpsUri(m.value()));
          } else {
            qualifiers.add(CertificatePolicyQualifier.getInstanceForUserNotice(m.value()));
          }
        }
      }

      ret.add(new CertificatePolicyInformation(policyPair.policyIdentifier(), qualifiers));
    }

    return ret;
  }

  private static List<C509PolicyQualifierInfo> createC509PolicyQualifiers(
      List<CertificatePolicyQualifier> qualifiers) {
    List<C509PolicyQualifierInfo> qualifierInfos = new ArrayList<>(qualifiers.size());

    for (CertificatePolicyQualifier qualifier : qualifiers) {
      C509PolicyQualifierInfo qualifierInfo;
      if (qualifier.cpsUri() != null) {
        qualifierInfo = C509PolicyQualifierInfo.cps(qualifier.cpsUri());
      } else if (qualifier.userNotice() != null) {
        qualifierInfo = C509PolicyQualifierInfo.userNotice(qualifier.userNotice());
      } else {
        qualifierInfo = null;
      }

      if (qualifierInfo != null) {
        qualifierInfos.add(qualifierInfo);
      }
      //PolicyQualifierId qualifierId
    }

    return qualifierInfos;
  } // method createPolicyQualifiers

  private void initExtendedKeyUsage(
      Set<ExtensionID> extnIds, Map<ExtensionID, ExtensionType> extensions) {
    ExtensionID type = ExtensionID.extendedKeyUsage;
    if (!extensionsControl.containsID(type)) {
      return;
    }

    extnIds.remove(type);
    ExtensionValueConf.ExtendedKeyUsage extConf = getExtension(type, extensions).extendedKeyUsage();
    if (extConf != null) {
      this.extendedKeyusages = extConf.toXiExtKeyUsageOptions();
    }
  }

  private void initInhibitAnyPolicy(
      Set<ExtensionID> extnIds, Map<ExtensionID, ExtensionType> extensions)
      throws CertprofileException {
    ExtensionID type = ExtensionID.inhibitAnyPolicy;
    if (!extensionsControl.containsID(type)) {
      return;
    }

    extnIds.remove(type);
    ExtensionValueConf.InhibitAnyPolicy extConf = getExtension(type, extensions).inhibitAnyPolicy();
    if (extConf == null) {
      return;
    }

    int skipCerts = extConf.skipCerts();
    if (skipCerts < 0) {
      throw new CertprofileException(
          "negative inhibitAnyPolicy.skipCerts is not allowed: " + skipCerts);
    }

    boolean critical = critical(type);
    this.inhibitAnyPolicy = new ExtensionValueBundle(critical,
        ExtensionValueVariant.ofInhibitAnyPolicy(certFormat, skipCerts));
  }

  private void initKeyUsage(Set<ExtensionID> extnIds, Map<ExtensionID, ExtensionType> extensions) {
    ExtensionID type = ExtensionID.keyUsage;
    if (!extensionsControl.containsID(type)) {
      return;
    }

    extnIds.remove(type);
    ExtensionValueConf.KeyUsage extConf = getExtension(type, extensions).keyUsage();
    if (extConf != null) {
      this.keyUsage = extConf.toXiKeyUsageOptions();
    }
  }

  private void initNameConstraints(
      Set<ExtensionID> extnIds, Map<ExtensionID, ExtensionType> extensions) {
    ExtensionID type = ExtensionID.nameConstraints;
    if (!extensionsControl.containsID(type)) {
      return;
    }

    extnIds.remove(type);
    ExtensionValueConf.NameConstraints extConf = getExtension(type, extensions).nameConstraints();
    if (extConf == null) {
      return;
    }

    boolean critical = critical(type);
    ExtensionValueVariant extnValue;
    if (certFormat == CertFormat.C509) {
      C509GeneralNames permitted = buildC509GeneralSubtrees(extConf.permittedSubtrees());
      C509GeneralNames excluded  = buildC509GeneralSubtrees(extConf.excludedSubtrees());
      extnValue = (permitted == null && excluded == null) ? null
          : ExtensionValueVariant.ofC509(new C509NameConstraints(permitted, excluded));
    } else {
      GeneralSubtrees permitted = buildX509GeneralSubtrees(extConf.permittedSubtrees());
      GeneralSubtrees excluded  = buildX509GeneralSubtrees(extConf.excludedSubtrees());
      extnValue = (permitted == null && excluded == null) ? null
          : ExtensionValueVariant.ofX509(
              new NameConstraints(permitted, excluded).toAsn1Primitive());
    }

    this.nameConstraints = ExtensionValueBundle.build(critical, extnValue);
  }

  private static GeneralSubtrees buildX509GeneralSubtrees(List<GeneralSubtreeType> subtrees) {
    if (CollectionUtil.isEmpty(subtrees)) {
      return null;
    }

    final int n = subtrees.size();
    GeneralSubtree[] ret = new GeneralSubtree[n];
    for (int i = 0; i < n; i++) {
      ret[i] = buildX509GeneralSubtree(subtrees.get(i));
    }

    return new GeneralSubtrees(ret);
  }

  private static GeneralSubtree buildX509GeneralSubtree(GeneralSubtreeType type) {
    GeneralSubtreeType baseType = Args.notNull(type, "type");
    GeneralName base;
    if (baseType.directoryName() != null) {
      base = GeneralName.ofDirectoryName(new X500Name(baseType.directoryName()));
    } else if (baseType.dnsName() != null) {
      base = GeneralName.ofDnsName(baseType.dnsName());
    } else if (baseType.ipAddress() != null) {
      base = GeneralName.ofIPAddress(baseType.ipAddress());
    } else if (baseType.rfc822Name() != null) {
      base = GeneralName.ofRfc822Name(baseType.rfc822Name());
    } else if (baseType.uri() != null) {
      base = GeneralName.ofUri(baseType.uri());
    } else {
      throw new IllegalStateException(
          "should not reach here, unknown child of GeneralSubtreeType");
    }

    return new GeneralSubtree(base, null, null);
  }

  private static C509GeneralNames buildC509GeneralSubtrees(List<GeneralSubtreeType> subtrees) {
    if (CollectionUtil.isEmpty(subtrees)) {
      return null;
    }

    List<C509GeneralName> ret = new ArrayList<>(subtrees.size());
    for (GeneralSubtreeType subtree : subtrees) {
      ret.add(buildC509GeneralSubtree(subtree));
    }

    return new C509GeneralNames(ret);
  }

  private static C509GeneralName buildC509GeneralSubtree(GeneralSubtreeType type) {
    GeneralSubtreeType baseType = Args.notNull(type, "type");
    if (baseType.directoryName() != null) {
      return C509GeneralName.directory(new C509Name(baseType.directoryName()));
    } else if (baseType.dnsName() != null) {
      return C509GeneralName.dns(baseType.dnsName());
    } else if (baseType.ipAddress() != null) {
      return C509GeneralName.ip(
          IPAddressUtil.ipAddrToGeneralNameEncoding(baseType.ipAddress()));
    } else if (baseType.rfc822Name() != null) {
      return C509GeneralName.rfc822(baseType.rfc822Name());
    } else if (baseType.uri() != null) {
      return C509GeneralName.uri(baseType.uri());
    } else {
      throw new IllegalStateException(
          "should not reach here, unknown child of GeneralSubtreeType");
    }
  }

  private void initPolicyConstraints(
      Set<ExtensionID> extnIds, Map<ExtensionID, ExtensionType> extensions)
      throws CertprofileException {
    ExtensionID type = ExtensionID.policyConstraints;
    if (!extensionsControl.containsID(type)) {
      return;
    }

    extnIds.remove(type);
    ExtensionValueConf.PolicyConstraints extConf =
        getExtension(type, extensions).policyConstraints();
    if (extConf == null) {
      return;
    }

    Integer require = extConf.requireExplicitPolicy();
    if (require != null && require < 0) {
      throw new CertprofileException("negative requireExplicitPolicy is not allowed: " + require);
    }

    Integer inhibit = extConf.inhibitPolicyMapping();
    if (inhibit != null && inhibit < 0) {
      throw new CertprofileException("negative inhibitPolicyMapping is not allowed: " + inhibit);
    }

    if (require == null && inhibit == null) {
      return;
    }

    boolean critical = critical(type);
    this.policyConstraints = ExtensionValueBundle.build(critical,
        ExtensionValueVariant.ofPolicyConstraints(certFormat, require, inhibit));
  } // method initPolicyConstraints

  private void initPrivateKeyUsagePeriod(
      Set<ExtensionID> extnIds, Map<ExtensionID, ExtensionType> extensions) {
    ExtensionID type = ExtensionID.privateKeyUsagePeriod;
    if (extensionsControl.containsID(type)) {
      extnIds.remove(type);
      ExtensionValueConf.PrivateKeyUsagePeriod extConf =
          getExtension(type, extensions).privateKeyUsagePeriod();
      if (extConf != null) {
        privateKeyUsagePeriod = Validity.getInstance(extConf.validity());
      }
    }
  }

  private void initPolicyMappings(
      Set<ExtensionID> extnIds, Map<ExtensionID, ExtensionType> extensions) {
    ExtensionID type = ExtensionID.policyMappings;
    if (!extensionsControl.containsID(type)) {
      return;
    }

    extnIds.remove(type);
    ExtensionValueConf.PolicyMappings extConf = getExtension(type, extensions).policyMappings();
    if (extConf == null) {
      return;
    }

    boolean critical = critical(type);
    List<ExtensionValueConf.PolicyIdMappingType> mappings = extConf.mappings();

    List<CertificatePolicyID> issuerPolicies = new ArrayList<>(mappings.size());
    List<CertificatePolicyID> subjectPolicies = new ArrayList<>(mappings.size());
    for (ExtensionValueConf.PolicyIdMappingType mapping : mappings) {
      issuerPolicies.add(mapping.issuerDomainPolicy());
      subjectPolicies.add(mapping.subjectDomainPolicy());
    }

    this.policyMappings = ExtensionValueBundle.build(critical,
        ExtensionValueVariant.ofPolicyMappings(certFormat, issuerPolicies, subjectPolicies));
  }

  // X509 only
  private void initQcStatements(
      Set<ExtensionID> extnIds, Map<ExtensionID, ExtensionType> extensions)
      throws CertprofileException, CodecException {
    ExtensionID type = ExtensionID.qcStatements;
    if (!extensionsControl.containsID(type)) {
      return;
    }

    extnIds.remove(type);
    ExtensionValueConf.QcStatements extConf = getExtension(type, extensions).qcStatements();
    if (extConf == null) {
      return;
    }

    List<ExtensionValueConf.QcStatementType> qcStatementTypes = extConf.qcStatements();
    this.qcStatementsOption = new ArrayList<>(qcStatementTypes.size());
    Set<String> currencyCodes = new HashSet<>();
    boolean requireInfoFromReq = false;

    for (ExtensionValueConf.QcStatementType m : qcStatementTypes) {
      Asn1Oid qcStatementId = m.statementId().id().nonNullOid();
      ExtensionValueConf.QcStatementValueType statementValue = m.statementValue();
      boolean isQcPsb = QCStatementOIDs.id_etsi_qcs_QcPSB.equals(qcStatementId);
      if (isQcPsb) {
        // ETSI TS 119 412-6: countryOfLegislation is an ISO 3166 alpha-2 country code or 'EU'
        validateQcPsb(statementValue);
      } else if (statementValue != null && statementValue.qcPsb() != null) {
        throw new CertprofileException("qcPsb is not permitted for the QCStatement "
            + m.statementId().mainAlias());
      }

      QcStatementOption qcStatementOption;

      if (isQcPsb && statementValue == null) {
        // QcPSB without value: taken from the request, and validated while issuing.
        if (!extensionsControl.getControl(type).isPermittedInRequest()) {
          throw new CertprofileException("QCStatement QcPSB without value requires that "
              + "the extension QCStatements is permitted in the request");
        }
        qcStatementOption = new QcStatementOption(qcStatementId);
        requireInfoFromReq = true;
      } else if (statementValue == null) {
        qcStatementOption = new QcStatementOption(QCStatement.create(qcStatementId));
      } else if (statementValue.qcRetentionPeriod() != null) {
        QCStatement qcStatement = QCStatement.create(qcStatementId,
            new Asn1Integer(BigInteger.valueOf(statementValue.qcRetentionPeriod())));
        qcStatementOption = new QcStatementOption(qcStatement);
      } else if (statementValue.constant() != null) {
        Asn1Primitive constantStatementValue;
        try {
          constantStatementValue = statementValue.constant().toASN1();
        } catch (CodecException ex) {
          throw new CertprofileException("can not parse the constant value of QcStatement");
        }
        qcStatementOption = new QcStatementOption(
            QCStatement.create(qcStatementId, constantStatementValue));
      } else if (statementValue.qcEuLimitValue() != null) {
        ExtensionValueConf.QcEuLimitValueType euLimitType = statementValue.qcEuLimitValue();
        String tmpCurrency = euLimitType.currency().toUpperCase();
        if (currencyCodes.contains(tmpCurrency)) {
          throw new CertprofileException("Duplicated definition of qcStatements with " +
              "QCEuLimitValue for the currency " + tmpCurrency);
        }

        Iso4217CurrencyCode currency = StringUtil.isNumber(tmpCurrency)
            ? Iso4217CurrencyCode.ofNumeric(Integer.parseInt(tmpCurrency))
            : Iso4217CurrencyCode.ofAlphabetic(tmpCurrency);

        ExtensionValueConf.Range2Type r1 = euLimitType.amount();
        ExtensionValueConf.Range2Type r2 = euLimitType.exponent();
        if (r1.min() == r1.max() && r2.min() == r2.max()) {
          MonetaryValue monetaryValue = new MonetaryValue(currency, r1.min(), r2.min());
          qcStatementOption = new QcStatementOption(
              QCStatement.create(qcStatementId, monetaryValue));
        } else {
          qcStatementOption = new QcStatementOption(qcStatementId,
                                new MonetaryValueOption(currency, r1, r2));
          requireInfoFromReq = true;
        }
        currencyCodes.add(tmpCurrency);
      } else if (statementValue.qcPsb() != null) {
        qcStatementOption = new QcStatementOption(QCStatement.createNoParse(
            qcStatementId, statementValue.qcPsb().toASN1()));
      } else if (statementValue.pdsLocations() != null) {
        List<PdsLocation> vec = new LinkedList<>();
        for (ExtensionValueConf.PdsLocationType pl : statementValue.pdsLocations()) {
          String lang = pl.language();
          vec.add(new PdsLocation(pl.url(), lang));
        }

        qcStatementOption = new QcStatementOption(
            QCStatement.create(qcStatementId, new PdsLocations(vec)));
      } else {
        throw new CertprofileException("unknown value of qcStatement");
      }

      this.qcStatementsOption.add(qcStatementOption);
    } // end for

    if (requireInfoFromReq) {
      return;
    }

    List<QCStatement> vec = new LinkedList<>();
    for (QcStatementOption m : qcStatementsOption) {
      if (m.statement() == null) {
        throw new IllegalStateException("should not reach here");
      }
      vec.add(m.statement());
    }
    qcStatements = new ExtensionValueBundle(critical(type),
        ExtensionValueVariant.ofX509(new QCStatements(vec).toAsn1Primitive()));
    qcStatementsOption = null;
  } // method initQcStatements

  private static void validateQcPsb(ExtensionValueConf.QcStatementValueType statementValue)
      throws CertprofileException {
    if (statementValue == null) {
      // taken from the request
      return;
    }

    try {
      if (statementValue.qcPsb() != null) {
        statementValue.qcPsb().toASN1();
      } else if (statementValue.constant() != null) {
        ExtensionValueConf.QcPsbType.getInstance(statementValue.constant().toASN1());
      } else {
        throw new CertprofileException("QCStatement QcPSB requires qcPsb or constant value");
      }
    } catch (CodecException | IllegalArgumentException ex) {
      throw new CertprofileException("invalid QCStatement QcPSB: " + ex.getMessage(), ex);
    }
  } // method validateQcPsb

  // X509 only
  private void initSmimeCapabilities(
      Set<ExtensionID> extnIds, Map<ExtensionID, ExtensionType> extensions) {
    ExtensionID type = ExtensionID.smimeCapabilities;
    if (!extensionsControl.containsID(type)) {
      return;
    }

    extnIds.remove(type);

    ExtensionValueConf.SmimeCapabilities extConf =
        getExtension(type, extensions).smimeCapabilities();
    if (extConf == null) {
      return;
    }

    List<ExtensionValueConf.SmimeCapability> list = extConf.capabilities();

    boolean critical = critical(type);
    List<SMIMECapability> vec = new LinkedList<>();
    for (ExtensionValueConf.SmimeCapability m : list) {
      CoseAlgorithmID oid = m.capabilityId();
      Asn1Primitive params = null;
      Integer capParams = m.parameter();
      if (capParams != null) {
        params = new Asn1Integer(BigInteger.valueOf(capParams));
      }
      vec.add(new SMIMECapability(oid.id().nonNullOid(), params));
    }

    smimeCapabilities = new ExtensionValueBundle(critical,
        ExtensionValueVariant.ofX509(new SMIMECapabilities(vec).toAsn1Primitive()));
  } // method initSmimeCapabilities

  private void initSubjectAlternativeName(
      Set<ExtensionID> extnIds, Map<ExtensionID, ExtensionType> extensions) {
    ExtensionID type = ExtensionID.subjectAlternativeName;
    if (!extensionsControl.containsID(type)) {
      return;
    }

    extnIds.remove(type);
    GeneralNameType extConf = getExtension(type, extensions).subjectAltName();
    if (extConf != null) {
      this.subjectAltNameModes = extConf.modes();
    }
  } // method initSubjectAlternativeName

  private void initSubjectToSubjectAltNames(List<RdnType> list) throws CertprofileException {
    if (CollectionUtil.isEmpty(list)) {
      return;
    }

    subjectToSubjectAltNameModes = new HashMap<>();
    for (RdnType m : list) {
      GeneralNameTag targetTag = m.toSAN();
      /*
       * RFC 5280, Section 4.1.2.7 Subject
       *    Conforming implementations generating new certificates with
       *    electronic mail addresses MUST use the rfc822Name in the subject
       *    alternative name extension (Section 4.2.1.6) to describe such
       *    identities.  Simultaneous inclusion of the emailAddress attribute
       *    in the subject distinguished name to support legacy implementations
       *    is deprecated but permitted.
       *
       * Make sure that if email address is contained in subject, it must be
       * duplicated in the SubjectAltName extension as rfc822Name.
       */
      if (m.type().equals(RDNAttributeType.emailAddress)) {
        // we allow targetTag to be null to generate legacy certificates.
        if (targetTag != null && targetTag != GeneralNameTag.rfc822Name) {
          throw new CertprofileException("toSAN != rfc822Name: " + targetTag);
        }
      }

      if (targetTag == null) {
        continue;
      }

      if (!extensionsControl.containsID(ExtensionID.subjectAlternativeName)) {
        throw new CertprofileException("toSAN " + targetTag
            + " cannot be configured if extension subjectAltName is not permitted");
      }

      // no configured modes: all modes are allowed
      if (subjectAltNameModes != null && !subjectAltNameModes.contains(targetTag)) {
        throw new CertprofileException("target tag " + targetTag + " not allowed in SAN");
      }

      if (!(targetTag.equals(GeneralNameTag.rfc822Name)
          || targetTag.equals(GeneralNameTag.DNSName)
          || targetTag.equals(GeneralNameTag.uri)
          || targetTag.equals(GeneralNameTag.IPAddress)
          || targetTag.equals(GeneralNameTag.directoryName)
          || targetTag.equals(GeneralNameTag.registeredID)
          || targetTag.equals(GeneralNameTag.smtpUTF8Mailbox))) {
        throw new CertprofileException("unsupported toSAN tag " + targetTag);
      }

      subjectToSubjectAltNameModes.put(m.type(), targetTag);
    }
  } // method initSubjectToSubjectAltNames

  private void initSubjectInfoAccess(
      Set<ExtensionID> extnIds, Map<ExtensionID, ExtensionType> extensions) {
    ExtensionID type = ExtensionID.subjectInfoAccess;
    if (!extensionsControl.containsID(type)) {
      return;
    }

    extnIds.remove(type);
    ExtensionValueConf.SubjectInfoAccess extConf =
        getExtension(type, extensions).subjectInfoAccess();
    if (extConf == null) {
      return;
    }

    List<ExtensionValueConf.Access> list = extConf.accesses();
    this.subjectInfoAccessModes = new HashMap<>();
    for (ExtensionValueConf.Access entry : list) {
      this.subjectInfoAccessModes.put(entry.accessMethod(),
          entry.accessLocation().modes());
    }
  } // method initSubjectInfoAccess

  private void initSubjectDirectoryAttributeTypes(
      Set<ExtensionID> extnIds, Map<ExtensionID, ExtensionType> extensions)
      throws CertprofileException {
    ExtensionID type = ExtensionID.subjectDirectoryAttributes;
    if (!extensionsControl.containsID(type)) {
      return;
    }

    extnIds.remove(type);
    ExtensionValueConf.SubjectDirectoryAttributes extConf =
        getExtension(type, extensions).subjectDirectoryAttributes();
    if (extConf == null) {
      // allow all attributes
      return;
    }

    List<String> list = extConf.types();
    this.subjectDirectoryAttributes = new ArrayList<>(list.size());
    for (String attrType : list) {
      AttributeType o = AttributeType.ofText(attrType);
      if (o == null) {
        throw new CertprofileException("invalid SubjectDirectoryAttribute type " + attrType);
      }
      this.subjectDirectoryAttributes.add(o);
    }

    if (this.subjectDirectoryAttributes.isEmpty()) {
      throw new CertprofileException("SubjectDirectoryAttribute does not have non-empty types");
    }
  } // method initSubjectDirectoryAttributeTypes

  private void initTlsFeature(
      Set<ExtensionID> extnIds, Map<ExtensionID, ExtensionType> extensions) {
    ExtensionID type = ExtensionID.tlsFeature;
    if (!extensionsControl.containsID(type)) {
      return;
    }

    extnIds.remove(type);
    ExtensionValueConf.TlsFeature extConf = getExtension(type, extensions).tlsFeature();
    if (extConf == null) {
      return;
    }

    List<Integer> list = new ArrayList<>(extConf.features().size());
    list.addAll(extConf.features());
    Collections.sort(list);

    int[] features = new int[list.size()];
    int idx = 0;
    for (Integer m : list) {
      features[idx++] = m;
    }
    boolean critical = critical(type);
    tlsFeature = new ExtensionValueBundle(critical,
        ExtensionValueVariant.ofTlsFeatures(certFormat, features));
  }

  // X509 only
  private void initCCCExtensionSchemas(
      Set<ExtensionID> extnIds, Map<ExtensionID, ExtensionType> extensions)
      throws CertprofileException {
    ExtensionID type = null;
    for (ExtensionID m : extnIds) {
      if (!m.id().hasOid()) {
        continue;
      }

      if (m.id().nonNullOid().on(ExtensionOIDs.id_ccc_extn)) {
        if (type != null) {
          throw new CertprofileException("Maximal one CCC Extension is " +
              "allowed, but configured at least 2.");
        }
        type = m;
      }
    }

    if (type == null) {
      return;
    }

    extnIds.remove(type);
    ExtensionType ex = extensions.get(type);
    if (!ex.isCritical()) {
      throw new CertprofileException("CCC Extension must be set to " +
          "critical, but configured non-critical.");
    }

    List<ExtensionID> simpleSchemaTypes = Arrays.asList(
        ExtensionID.CCC_F_External_CACert,
        ExtensionID.CCC_J_VehicleOEMCACert,
        ExtensionID.CCC_K_VehicleCert,
        ExtensionID.CCC_M_VehicleOEMCACert,
        ExtensionID.CCC_P_VehicleOEMEncCert,
        ExtensionID.CCC_Q_VehicleOEMSigCert,
        ExtensionID.CCC_R_CertificationBodyCert,
        ExtensionID.CCC_S_SBxDKisIntermediateCACert,
        ExtensionID.CCC_U_SBxDKisRootCACert,
        ExtensionID.CCC_DeviceEncCert,
        ExtensionID.CCC_VehicleIntermediateCert);

    if (simpleSchemaTypes.contains(type)) {
      ExtensionValueConf.CCCSimpleExtensionSchema schema = ex.cccExtensionSchema();
      int version = (schema == null) ? 1 : schema.version();
      this.cccSimpleExtensionSchemaValue = new ExtensionValueBundle(ex.isCritical(),
          ExtensionValueVariant.ofX509(new SimpleExtensionSchema(version).toAsn1Primitive()));
      this.cccExtensionSchemaType = type;
    } else if (ExtensionID.CCC_E_Instance_CACert.equals(type) ||
        ExtensionID.CCC_H_EndpointCert.equals(type) ||
        ExtensionID.CCC_T_SBxDKisEndpointCert.equals(type)) {
      this.cccExtensionSchemaType = type;
    }
  }

  // X509 only
  private void initMicrosoftExtensions(
      Set<ExtensionID> extnIds, Map<ExtensionID, ExtensionType> extensions) {
    ExtensionID type = ExtensionID.microsoft_CertificateTemplateName;
    if (extensionsControl.containsID(type)) {
      extnIds.remove(type);
      ExtensionValueConf.MicrosoftCertificateTemplateName extConf =
          getExtension(type, extensions).microsoftCertificateTemplateName();
      if (extConf == null) {
        return;
      }

      Asn1Primitive extnValue = extConf.toExtensionValue();
      boolean critical = critical(type);
      microsoftCertTemplateName = new ExtensionValueBundle(critical,
          ExtensionValueVariant.ofX509(extnValue));
    }

    type = ExtensionID.microsoft_CertificateTemplateInformation;
    if (extensionsControl.containsID(type)) {
      extnIds.remove(type);
      ExtensionValueConf.MicrosoftCertificateTemplateInformation extConf =
          getExtension(type, extensions).microsoftCertificateTemplateInformation();
      if (extConf == null) {
        return;
      }

      boolean critical = critical(type);
      microsoftCertTemplateInformation = new ExtensionValueBundle(critical,
          ExtensionValueVariant.ofX509(extConf.toExtensionValue()));
    }

    type = ExtensionID.microsoft_SID;
    if (extensionsControl.containsID(type)) {
      extnIds.remove(type);
      ExtensionValueConf.MicrosoftSID extConf =
          getExtension(type, extensions).microsoftSID();
      if (extConf == null) {
        return;
      }

      microsoftSID = extConf;
    }
  }

  // X509 only
  private void initSpdmExtensions(
      Set<ExtensionID> extnIds, Map<ExtensionID, ExtensionType> extensions)
      throws CertprofileException {
    ExtensionID type = ExtensionID.SPDM_Extension;
    if (extensionsControl.containsID(type)) {
      extnIds.remove(type);
      ExtensionValueConf.SpdmCertOids extConf = getExtension(type, extensions).spdmCertOids();
      if (extConf == null) {
        throw new CertprofileException("spdmCertOids is not present");
      }

      List<SpdmCertOid> list = new LinkedList<>();
      for (ExtensionValueConf.SpdmCertOid oid : extConf.oids()) {
        String oidType = oid.type().replace("-", "");
        Asn1Oid asn1Oid = null;
        if (oidType.contains(".")) {
          try {
            asn1Oid = new Asn1Oid(oidType);
          } catch (Exception e) {
          }
        }

        if (asn1Oid == null) {
          if ("DMTFHardwareIdentity".equalsIgnoreCase(oidType)) {
            asn1Oid = SpdmOIDs.id_DMTF_hardware_identity;
          } else if ("DMTFMutableCertificate".equalsIgnoreCase(oidType)) {
            asn1Oid = SpdmOIDs.id_DMTF_mutable_certificate;
          }
        }

        if (asn1Oid == null) {
          throw new CertprofileException("invalid SpdmCertOid.type " + oidType);
        }

        list.add(new SpdmCertOid(asn1Oid, oid.definition()));
      }

      spdmCertOids = ExtensionValueBundle.build(critical(type),
          ExtensionValueVariant.ofX509(new SpdmCertOids(list).toAsn1Primitive()));
    }
  }

  // X509 only
  private void initStirExtensions(
      Set<ExtensionID> extnIds, Map<ExtensionID, ExtensionType> extensions)
      throws CertprofileException {
    ExtensionID type = ExtensionID.STIR_JWTClaimConstraints;
    if (extensionsControl.containsID(type)) {
      extnIds.remove(type);
      ExtensionValueConf.JWTClaimConstraints extConf =
          getExtension(type, extensions).stirJWTClaimConstraints();
      if (extConf == null) {
        throw new CertprofileException("stirJWTClaimConstraints is not present");
      }

      JWTClaimNames mustInclude = null;
      if (extConf.mustInclude() != null) {
        mustInclude = new JWTClaimNames(extConf.mustInclude().toArray(new String[0]));
      }

      JWTClaimPermittedValuesList valuesList = null;
      if (extConf.permittedValues() != null) {
        List<JWTClaimPermittedValues> pv = new LinkedList<>();
        for (ExtensionValueConf.JWTClaimPermittedValues m : extConf.permittedValues()) {
          pv.add(new JWTClaimPermittedValues(m.claim(), m.permitted()));
        }
        valuesList = new JWTClaimPermittedValuesList(pv);
      }

      JWTClaimConstraints v = new JWTClaimConstraints(mustInclude, valuesList);
      stirJWTClaimPermittedValues = ExtensionValueBundle.build(critical(type),
          ExtensionValueVariant.ofX509(v.toAsn1Primitive()));
    }
  }

  private void initRfc8226Extensions(
      Set<ExtensionID> extnIds, Map<ExtensionID, ExtensionType> extensions) {
    ExtensionID type = ExtensionID.STIR_TNAuthList;
    // the value is always taken from the request
    if (extensionsControl.containsID(type)
        && extensionsControl.getControl(type).isPermittedInRequest()) {
      extnIds.remove(type);
    }
  }

  private void initBrskiExtensions(
      Set<ExtensionID> extnIds, Map<ExtensionID, ExtensionType> extensions) {
    ExtensionID type = ExtensionID.masaUrl;
    if (extensionsControl.containsID(type)) {
      extnIds.remove(type);
      ExtensionValueConf.MasaUrl extConf = getExtension(type, extensions).masaUrl();
      this.masaUrl = (extConf == null) ? null
          : new ExtensionValueBundle(critical(type),
              ExtensionValueVariant.ofX509(new Asn1IA5String(extConf.url())));
    }
  }

  // X509 only
  private void initMrtdExtensions(
      Set<ExtensionID> extnIds, Map<ExtensionID, ExtensionType> extensions)
      throws CertprofileException {
    ExtensionID type = ExtensionID.MRTD_NameChange;
    if (extensionsControl.containsID(type)) {
      extnIds.remove(type);
    }

    type = ExtensionID.MRTD_DocumentTypeList;
    if (extensionsControl.containsID(type)) {
      extnIds.remove(type);
      ExtensionValueConf.MrtdDocumentTypeListSyntax extConf =
          getExtension(type, extensions).mrtdDocumentTypes();
      if (extConf == null) {
        throw new CertprofileException("mrtdDocumentTypes is not present for the extension "
            + type);
      }
      this.mrtdDocumentTypes = ExtensionValueBundle.build(critical(type),
          ExtensionValueVariant.ofX509(
              new DocumentTypeListSyntax(extConf.types()).toAsn1Primitive()));
    }
  }

  private void initDiceExtensions(
      Set<ExtensionID> extnIds, Map<ExtensionID, ExtensionType> extensions) {
    ExtensionID type = ExtensionID.dice_ueid;
    if (extensionsControl.containsID(type)) {
      extnIds.remove(type);
    }
  }

  public static AltNameVariant createRequestedSubjectAltNames(
      NameVariant reqSubject, AltNameVariant sanExtnValue, Set<GeneralNameTag> subjectAltNameModes,
      Map<RDNAttributeType, GeneralNameTag> subjectToSubjectAltNameModes)
      throws BadCertTemplateException {
    if (reqSubject.hasX509() && (sanExtnValue == null || sanExtnValue.hasX509())) {
      List<GeneralName> list = new LinkedList<>();
      if (sanExtnValue != null) {
        for (GeneralName generalName : sanExtnValue.x509()) {
          list.add(ProfileUtil.createGeneralName(
              GeneralNameVariant.ofX509(generalName), subjectAltNameModes).x509());
        }
      }

      if (subjectToSubjectAltNameModes != null) {
        for (RDNAttributeType attrType : subjectToSubjectAltNameModes.keySet()) {
          GeneralNameTag targetTag = subjectToSubjectAltNameModes.get(attrType);

          for (String text : reqSubject.attributeTexts(attrType)) {
            if (subjectAltNameModes == null || subjectAltNameModes.contains(targetTag)) {
              list.add(ofTagName(targetTag, text));
            }
          }
        }
      }

      return list.isEmpty() ? null : AltNameVariant.ofX509(
          new GeneralNames(list.toArray(new GeneralName[0])));
    } else if (reqSubject.hasC509() && (sanExtnValue == null || sanExtnValue.hasC509())) {
      List<C509GeneralName> list = new LinkedList<>();

      if (sanExtnValue != null) {
        int size = sanExtnValue.c509().names().size();
        for (int i = 0; i < size; i++) {
          C509GeneralName generalName = sanExtnValue.c509().names().asList().get(i);
          list.add(ProfileUtil.createGeneralName(
              GeneralNameVariant.ofC509(generalName), subjectAltNameModes).c509());
        }
      }

      if (subjectToSubjectAltNameModes != null) {
        for (RDNAttributeType attrType : subjectToSubjectAltNameModes.keySet()) {
          GeneralNameTag targetTag = subjectToSubjectAltNameModes.get(attrType);
          for (String text : reqSubject.attributeTexts(attrType)) {
            if (subjectAltNameModes == null || subjectAltNameModes.contains(targetTag)) {
              C509GeneralName gn;
              if (GeneralNameTag.uri.equals(targetTag)) {
                gn = C509GeneralName.uri(text);
              } else if (GeneralNameTag.DNSName.equals(targetTag)) {
                gn = C509GeneralName.dns(text);
              } else if (GeneralNameTag.IPAddress.equals(targetTag)) {
                gn = C509GeneralName.ip(text);
              } else if (GeneralNameTag.smtpUTF8Mailbox.equals(targetTag)) {
                gn = C509GeneralName.smtpUtf8Mailbox(text);
              } else if (GeneralNameTag.registeredID.equals(targetTag)) {
                gn = C509GeneralName.registeredId(C509ObjectId.of(text));
              } else if (GeneralNameTag.rfc822Name.equals(targetTag)) {
                gn = C509GeneralName.rfc822(text);
              } else if (GeneralNameTag.directoryName.equals(targetTag)) {
                gn = C509GeneralName.directory(new C509Name(text));
              } else {
                throw new IllegalStateException("unsupported GeneralNameTag " + targetTag);
              }

              list.add(gn);
            }
          }
        }
      }

      return list.isEmpty() ? null
          : AltNameVariant.ofC509(new C509AltName(new C509GeneralNames(list)));
    } else {
      throw new IllegalStateException("reqSubject and sanExtnValue do not match");
    }
  }

  private static GeneralName ofTagName(GeneralNameTag tag, String name)
      throws BadCertTemplateException {
    Args.notNull(name, "name");
    if (tag.equals(GeneralNameTag.rfc822Name)
        || tag.equals(GeneralNameTag.DNSName)
        || tag.equals(GeneralNameTag.uri)
        || tag.equals(GeneralNameTag.registeredID)
        || tag.equals(GeneralNameTag.directoryName)
        || tag.equals(GeneralNameTag.IPAddress)) {
      return GeneralName.ofTagName((int) tag.id().nonNullLongId(), name);
    }

    try {
      if (tag.equals(GeneralNameTag.smtpUTF8Mailbox)) {
        OtherName on = OtherName.ofSmtpUTF8Mailbox(name);
        return GeneralName.ofOtherName(on);
      } else if (tag.equals(GeneralNameTag.MACAddress)) {
        OtherName on = OtherName.ofMacAddress(Hex.decode(name));
        return GeneralName.ofOtherName(on);
      } else {
        throw new BadCertTemplateException("can't process String for tag: " + tag);
      }
    } catch (CodecException ex) {
      throw new BadCertTemplateException(ex.getMessage(), ex);
    }
  }

  public AuthorityInfoAccessControl aiaControl() {
    return aiaControl;
  }

  public ExtensionValueConf.BiometricInfo biometricInfo() {
    return biometricInfo;
  }

  public Validity privateKeyUsagePeriod() {
    return privateKeyUsagePeriod;
  }

  public ExtensionValueBundle qcStatements() {
    return qcStatements;
  }

  List<QcStatementOption> qcStatementsOption() {
    return qcStatementsOption;
  }

  public Set<GeneralNameTag> subjectAltNameModes() {
    return subjectAltNameModes;
  }

  public Map<RDNAttributeType, GeneralNameTag> subjectToSubjectAltNameModes() {
    return subjectToSubjectAltNameModes;
  }

  public Map<AccessMethodID, Set<GeneralNameTag>> subjectInfoAccessModes() {
    return subjectInfoAccessModes;
  }

  public List<AttributeType> subjectDirectoryAttributes() {
    return subjectDirectoryAttributes;
  }

  public CertificatePoliciesVariant certificatePolicies() {
    return certificatePolicies;
  }

  public Map<ExtensionID, ExtensionValueBundle> constantExtensions() {
    return constantExtensions;
  }

  public Set<ExtKeyUsageControl> extendedKeyusages() {
    return extendedKeyusages;
  }

  public ExtensionsControl extensionControls() {
    return extensionsControl;
  }

  public SubjectKeyIdControl subjectKeyIdentifier() {
    return subjectKeyId;
  }

  public ExtensionValueBundle inhibitAnyPolicy() {
    return inhibitAnyPolicy;
  }

  public Set<KeySingleUsage> getKeyUsage(KeySpec keySpec) {
    return keyUsage == null ? null : keyUsage.getUsages(keySpec);
  }

  public ExtensionValueBundle nameConstraints() {
    return nameConstraints;
  }

  public Integer pathLen() {
    return pathLen;
  }

  public ExtensionValueBundle policyConstraints() {
    return policyConstraints;
  }

  public ExtensionValueBundle policyMappings() {
    return policyMappings;
  }

  public ExtensionValueBundle smimeCapabilities() {
    return smimeCapabilities;
  }

  public ExtensionValueBundle tlsFeature() {
    return tlsFeature;
  }

  public ExtensionID cccExtensionSchemaType() {
    return cccExtensionSchemaType;
  }

  public ExtensionValueBundle cccSimpleExtensionSchemaValue() {
    return cccSimpleExtensionSchemaValue;
  }

  public ExtensionValueBundle microsoftCertTemplateName() {
    return microsoftCertTemplateName;
  }

  public ExtensionValueBundle microsoftCertTemplateInformation() {
    return microsoftCertTemplateInformation;
  }

  public ExtensionValueConf.MicrosoftSID microsoftSID() {
    return microsoftSID;
  }

  public ExtensionValueBundle spdmCertOids() {
    return spdmCertOids;
  }

  public ExtensionValueBundle stirJWTClaimPermittedValues() {
    return stirJWTClaimPermittedValues;
  }

  public ExtensionValueBundle masaUrl() {
    return masaUrl;
  }

  public ExtensionValueBundle mrtdDocumentTypes() {
    return mrtdDocumentTypes;
  }

  public List<ExtensionID> extensionIDs() {
    return extensionIDs;
  }

  private static ExtensionType getExtension(
      ExtensionID type, Map<ExtensionID, ExtensionType> extensions) {
    return Optional.ofNullable(extensions.get(type)).orElseThrow(() ->
        new IllegalStateException("should not reach here: undefined extension " + type));
  }

  private boolean critical(ExtensionID type) {
    return extensionsControl.getControl(type).isCritical();
  }

}
