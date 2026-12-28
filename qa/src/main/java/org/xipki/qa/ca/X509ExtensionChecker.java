// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.qa.ca;

import org.xipki.asn1.ccc.SimpleExtensionSchema;
import org.xipki.asn1.cert.CtLog;
import org.xipki.asn1.smime.SMIMECapabilities;
import org.xipki.asn1.smime.SMIMECapability;
import org.xipki.asn1.x500.X500Name;
import org.xipki.asn1.x509.*;
import org.xipki.asn1.x509.qualified.Iso4217CurrencyCode;
import org.xipki.asn1.x509.qualified.MonetaryValue;
import org.xipki.asn1.x509.qualified.PdsLocation;
import org.xipki.asn1.x509.qualified.PdsLocations;
import org.xipki.asn1.x509.qualified.QCStatement;
import org.xipki.asn1.x509.qualified.QCStatements;
import org.xipki.ca.api.profile.BadCertTemplateException;
import org.xipki.ca.api.profile.CertprofileException;
import org.xipki.ca.api.profile.ExtensionValueBundle;
import org.xipki.ca.api.profile.ProfileUtil;
import org.xipki.ca.api.profile.ctrl.ExtensionControl;
import org.xipki.ca.api.profile.ctrl.ExtensionsControl;
import org.xipki.ca.certprofile.xijson.conf.ExtensionType;
import org.xipki.ca.certprofile.xijson.conf.ExtensionValueConf;
import org.xipki.ca.certprofile.xijson.conf.GeneralSubtreeType;
import org.xipki.codec.Hex;
import org.xipki.codec.asn1.AbstractAsn1String;
import org.xipki.codec.asn1.Asn1GeneralizedTime;
import org.xipki.codec.asn1.Asn1IA5String;
import org.xipki.codec.asn1.Asn1Integer;
import org.xipki.codec.asn1.Asn1Oid;
import org.xipki.codec.asn1.Asn1Primitive;
import org.xipki.codec.asn1.Asn1PrintableString;
import org.xipki.codec.asn1.Asn1Utf8String;
import org.xipki.codec.exception.CodecException;
import org.xipki.asn1.x509.id.ExtensionOIDs;
import org.xipki.asn1.x509.id.PolicyQualifierOIDs;
import org.xipki.asn1.x509.id.QCStatementOIDs;
import org.xipki.pkix.cert.AttributeVariant;
import org.xipki.pkix.cert.CertVariant;
import org.xipki.pkix.cert.ExtensionVariant;
import org.xipki.pkix.cert.ExtensionsVariant;
import org.xipki.pkix.cert.KeyUsage;
import org.xipki.pkix.cert.id.AbstractID;
import org.xipki.pkix.cert.id.AccessMethodID;
import org.xipki.pkix.cert.id.AttributeType;
import org.xipki.pkix.cert.id.CoseAlgorithmID;
import org.xipki.pkix.cert.id.ExtensionID;
import org.xipki.pkix.cert.id.GeneralNameTag;
import org.xipki.pkix.cert.id.QCStatementID;
import org.xipki.qa.CheckerUtil;
import org.xipki.util.conf.Validity;
import org.xipki.util.misc.CollectionUtil;

import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedList;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

import static org.xipki.qa.CheckerUtil.addViolation;

/**
 * Extension checker for X.509 certificates.
 *
 * @author Lijun Liao (xipki)
 */
class X509ExtensionChecker extends ExtensionChecker {

  private static final byte[] DER_NULL = new byte[] {5, 0};

  private ExtensionValueConf.QcStatements qcStatements;

  private QaExtensionValue smimeCapabilities;

  private ExtensionValueConf.MicrosoftCertificateTemplateName microsoftCertificateTemplateName;

  private ExtensionValueConf.MicrosoftCertificateTemplateInformation
      microsoftCertificateTemplateInformation;

  private ExtensionID cccExtensionSchemaType;

  private byte[] cccExtensionSchemaValue;

  X509ExtensionChecker(
      ExtensionsChecker caller, Map<ExtensionID, ExtensionType> extensions,
      ExtensionsControl extensionControls) throws CertprofileException {
    super(caller);

    // SMIMECapabilities
    ExtensionID type = ExtensionID.smimeCapabilities;
    if (extensionControls.containsID(type)) {
      List<ExtensionValueConf.SmimeCapability> list =
          extensions.get(type).smimeCapabilities().capabilities();

      List<SMIMECapability> vec = new LinkedList<>();
      for (ExtensionValueConf.SmimeCapability m : list) {
        // current X.509 only
        CoseAlgorithmID oid = m.capabilityId();
        Asn1Primitive params = null;
        Integer capParam = m.parameter();
        if (capParam != null) {
          params = new Asn1Integer(capParam);
        }
        SMIMECapability cap = new SMIMECapability(oid.id().nonNullOid(), params);
        vec.add(cap);
      }

      SMIMECapabilities extValue = new SMIMECapabilities(vec);
      smimeCapabilities = new QaExtensionValue(
          extensionControls.getControl(type).isCritical(), extValue.getEncoded());
    }

    type = ExtensionID.qcStatements;
    if (extensionControls.containsID(type)) {
      this.qcStatements = extensions.get(type).qcStatements();
    }

    // CCC
    initCCCExtensionSchemas(extensions);

    // Microsoft
    type = ExtensionID.microsoft_CertificateTemplateName;
    if (extensionControls.containsID(type)) {
      this.microsoftCertificateTemplateName =
          extensions.get(type).microsoftCertificateTemplateName();
    }

    type = ExtensionID.microsoft_CertificateTemplateInformation;
    if (extensionControls.containsID(type)) {
      this.microsoftCertificateTemplateInformation =
          extensions.get(type).microsoftCertificateTemplateInformation();
    }
  } // constructor

  private void initCCCExtensionSchemas(Map<ExtensionID, ExtensionType> extensions)
      throws CertprofileException {
    Set<ExtensionID> extnIds = extensions.keySet();
    ExtensionID type = null;
    for (ExtensionID m : extnIds) {
      if (m.id().hasOid() && m.id().nonNullOid().on(ExtensionOIDs.id_ccc_extn)) {
        if (type != null) {
          throw new CertprofileException(
              "Maximal one CCC Extension is allowed, but configured at least 2.");
        }
        type = m;
      }
    }

    if (type == null) {
      return;
    }

    ExtensionType ex = extensions.get(type);
    if (!ex.isCritical()) {
      throw new CertprofileException(
          "CCC Extension must be set to critical, but configured non-critical.");
    }

    List<ExtensionID> simpleSchemaTypes = List.of(
        ExtensionID.CCC_K_VehicleCert,
        ExtensionID.CCC_F_External_CACert,
        ExtensionID.CCC_P_VehicleOEMEncCert,
        ExtensionID.CCC_Q_VehicleOEMSigCert,
        ExtensionID.CCC_DeviceEncCert,
        ExtensionID.CCC_VehicleIntermediateCert,
        ExtensionID.CCC_J_VehicleOEMCACert,
        ExtensionID.CCC_M_VehicleOEMCACert);

    if (!simpleSchemaTypes.contains(type)) {
      return;
    }

    int schemaVersion = ex.cccExtensionSchema() != null ?
        ex.cccExtensionSchema().version() : 1;

    SimpleExtensionSchema schema = new SimpleExtensionSchema(schemaVersion);
    this.cccExtensionSchemaType = type;
    this.cccExtensionSchemaValue = schema.getEncoded();
  }

  private static Extension getExtension(Extensions extensions, ExtensionID extensionId) {
    return extensions == null ? null : extensions.getExtension(extensionId.id().nonNullOid());
  }

  @Override
  protected String idText(AbstractID id) {
    return id.id().nonNullOid().getId();
  }

  @Override
  protected List<String> accessUris(
      ExtensionVariant extn, AccessMethodID accessMethod, StringBuilder failureMsg) {
    List<String> uris = new LinkedList<>();
    for (AccessDescription accessDescription : extn.x509().getAuthorityInfoAccess()) {
      if (!accessMethod.matchOid(accessDescription.getAccessMethod())) {
        continue;
      }

      GeneralName accessLocation = accessDescription.getAccessLocation();
      if (accessLocation.getTagNo() == GeneralName.tag_uri) {
        uris.add(accessLocation.uri());
      } else {
        addViolation(failureMsg, "tag of accessLocation of AIA ",
            accessLocation.getTagNo(), GeneralName.tag_uri);
        uris.add(null);
      }
    }
    return uris;
  }

  @Override
  protected byte[] authorityKeyId(ExtensionVariant extn) {
    return extn.x509().getAuthorityKeyIdentifier().keyIdentifier();
  }

  @Override
  protected byte[] subjectKeyId(ExtensionVariant extn) {
    return extn.x509().getSubjectKeyIdentifier().getKeyIdentifier();
  }

  @Override
  protected boolean isCa(ExtensionVariant extn) {
    return extn.x509().getBasicConstraints().isCA();
  }

  @Override
  protected Integer pathLen(ExtensionVariant extn) {
    return extn.x509().getBasicConstraints().pathLenConstraint();
  }

  @Override
  protected List<Policy> policies(ExtensionVariant extn) {
    List<Policy> ret = new LinkedList<>();
    for (PolicyInformation info : extn.x509().getCertificatePolicies()) {
      Policy policy = new Policy(info.getPolicyIdentifier().getId());
      ret.add(policy);

      PolicyQualifierInfo.Seq1 qualifiers = info.getPolicyQualifiers();
      if (qualifiers == null) {
        continue;
      }

      int size = qualifiers.size();
      for (int i = 0; i < size; i++) {
        PolicyQualifierInfo isPolicyQualifierInfo = qualifiers.get(i);

        Asn1Oid isPolicyQualifierId = isPolicyQualifierInfo.getPolicyQualifierId();
        if (PolicyQualifierOIDs.id_qt_cps.equals(isPolicyQualifierId)) {
          String isCpsUri = isPolicyQualifierInfo.cps();
          policy.cpsUris.add(isCpsUri);
        } else if (PolicyQualifierOIDs.id_qt_unotice.equals(isPolicyQualifierId)) {
          UserNotice isUserNotice = isPolicyQualifierInfo.getUserNotice();
          String explicitText = isUserNotice.explicitText();
          if (explicitText != null) {
            policy.userNotices.add(explicitText);
          }
        }
      }
    }
    return ret;
  } // method policies

  @Override
  protected Map<String, String> policyMappings(ExtensionVariant extn) {
    Map<String, String> ret = new HashMap<>();
    PolicyMappings mappings = extn.x509().getPolicyMappings();
    int size = mappings.size();
    for (int i = 0; i < size; i++) {
      PolicyMapping m = mappings.get(i);
      ret.put(m.getIssuerDomainPolicy().getId(), m.getSubjectDomainPolicy().getId());
    }
    return ret;
  }

  @Override
  protected Integer requireExplicitPolicy(ExtensionVariant extn) {
    return extn.x509().getPolicyConstraints().requireExplicitPolicyMapping();
  }

  @Override
  protected Integer inhibitPolicyMapping(ExtensionVariant extn) {
    return extn.x509().getPolicyConstraints().inhibitPolicyMapping();
  }

  @Override
  protected int skipCerts(ExtensionVariant extn) {
    return extn.x509().getInhibitAnyPolicy().intValueExact();
  }

  @Override
  protected List<Set<String>> distributionPointUrls(
      boolean deltaCrl, ExtensionVariant extn, String type, StringBuilder failureMsg) {
    List<Set<String>> ret = new LinkedList<>();
    CRLDistributionPoints points = deltaCrl
        ? extn.x509().getFreshestCRL() : extn.x509().getCRLDistributionPoints();
    if (points == null) {
      return ret;
    }

    for (DistributionPoint entry : points) {
      int asn1Type = entry.getDistributionPoint().getTagNo();
      if (asn1Type != DistributionPointName.tag_fullName) {
        addViolation(failureMsg,
            "tag of DistributionPointName of CRLDistributionPoints of " + type,
            asn1Type, DistributionPointName.tag_fullName);
        ret.add(null);
        continue;
      }

      Set<String> isCrlUrls = new HashSet<>();
      GeneralNames isDistributionPointNames = entry.getDistributionPoint().getFullName();

      for (GeneralName name : isDistributionPointNames) {
        if (name.getTagNo() != GeneralName.tag_uri) {
          addViolation(failureMsg, "tag of URL of " + type, name.getTagNo(), GeneralName.tag_uri);
        } else {
          String uri = ((AbstractAsn1String) name.getChoiceData()).getString();
          isCrlUrls.add(uri);
        }
      }
      ret.add(isCrlUrls);
    }
    return ret;
  } // method distributionPointUrls

  @Override
  protected Set<String> extKeyUsages(ExtensionVariant extn) {
    return toTexts(extn.x509().getExtendedKeyUsage());
  }

  @Override
  protected Set<String> extKeyUsages(byte[] extensionValue) throws CodecException {
    return toTexts(ExtendedKeyUsage.fromEncoded(extensionValue));
  }

  private static Set<String> toTexts(ExtendedKeyUsage usages) {
    Set<String> ret = new HashSet<>();
    if (usages != null) {
      for (Asn1Oid usage : usages) {
        ret.add(usage.getId());
      }
    }
    return ret;
  }

  @Override
  protected void checkKeyUsageSyntax(StringBuilder failureMsg, ExtensionVariant extn) {
    int len = extn.x509().getKeyUsage().toBooleans().length;
    if (len > 9) {
      failureMsg.append("invalid syntax: size of valid bits is larger than 9: ")
          .append(len).append("; ");
    }
  }

  @Override
  protected Set<String> keyUsages(byte[] extensionValue) {
    Set<String> usages = new HashSet<>();
    org.xipki.asn1.x509.KeyUsage reqKeyUsage;
    try {
      reqKeyUsage = org.xipki.asn1.x509.KeyUsage.fromEncoded(extensionValue);
    } catch (CodecException e) {
      throw new RuntimeException("could not parse key usage");
    }

    for (KeyUsage k : KeyUsage.values()) {
      if (reqKeyUsage.hasFlag(k.asn1())) {
        usages.add(k.getName());
      }
    }

    return usages;
  } // method getKeyUsage

  @Override
  protected List<?> subtrees(ExtensionVariant extn, boolean permitted) {
    NameConstraints nameConstraints = extn.x509().getNameConstraints();
    GeneralSubtrees subtrees = permitted ? nameConstraints.getPermittedSubtrees()
        : nameConstraints.getExcludedSubtrees();
    if (subtrees == null) {
      return null;
    }

    List<GeneralName> ret = new ArrayList<>(subtrees.size());
    for (int i = 0; i < subtrees.size(); i++) {
      ret.add(subtrees.get(i).getBase());
    }
    return ret;
  }

  @Override
  protected Object generalName(GeneralSubtreeType subtree) {
    if (subtree.directoryName() != null) {
      return GeneralName.ofDirectoryName(new X500Name(subtree.directoryName()));
    } else if (subtree.dnsName() != null) {
      return GeneralName.ofDnsName(subtree.dnsName());
    } else if (subtree.ipAddress() != null) {
      return GeneralName.ofIPAddress(subtree.ipAddress());
    } else if (subtree.rfc822Name() != null) {
      return GeneralName.ofRfc822Name(subtree.rfc822Name());
    } else if (subtree.uri() != null) {
      return GeneralName.ofUri(subtree.uri());
    } else {
      throw new IllegalStateException("should not reach here, unknown child of GeneralName");
    }
  }

  @Override
  protected Map<AttributeType, AttributeVariant> subjectDirectoryAttributes(
      ExtensionVariant extn) {
    Map<AttributeType, AttributeVariant> ret = new HashMap<>();
    for (Attribute m : extn.x509().getSubjectDirectoryAttributes()) {
      AttributeVariant attr = AttributeVariant.ofX509(m);
      ret.put(attr.type(), attr);
    }
    return ret;
  }

  @Override
  protected byte[] encodedValue(AttributeVariant attribute) {
    return attribute.x509().getAttrValues().getEncoded();
  }

  @Override
  protected Set<Integer> tlsFeatures(ExtensionVariant extn) {
    Set<Integer> ret = new HashSet<>();
    for (Asn1Integer feature : extn.x509().getTlsFeatures()) {
      ret.add(feature.intValueExact());
    }
    return ret;
  }

  @Override
  protected boolean isNullValue(ExtensionVariant extn) {
    return Arrays.equals(DER_NULL, extn.encodedValue());
  }

  @Override
  byte[] expectedValue(ExtensionID type, ExtensionVariant requestedExtn) {
    Extension reqExt = requestedExtn.x509();
    String str;
    if (ExtensionID.CN_residentIdCardNumber.equals(type)) {
      str = reqExt.CN_ResidentIdCardNumber();
    } else if (ExtensionID.CN_passportNumber.equals(type)) {
      str = reqExt.CN_PassportNumber();
    } else if (ExtensionID.CN_socialInsuranceNumber.equals(type)) {
      str = reqExt.CN_SocialInsuranceNumber();
    } else if (ExtensionID.CN_UnifiedSocialCreditCode.equals(type)) {
      str = reqExt.CN_UnifiedSocialCreditCode();
    } else {
      return requestedExtn.encodedValue();
    }

    Asn1Primitive extnValue = ExtensionID.CN_passportNumber.equals(type)
        ? new Asn1Utf8String(str) : new Asn1PrintableString(str);
    return extnValue.getEncoded();
  } // method expectedValue

  @Override
  boolean checkFormatSpecificExtn(
      StringBuilder failureMsg, ExtensionID type, ExtensionVariant extnVariant,
      ExtensionsVariant requestedExtnsVariant, ExtensionControl extnControl, CertVariant cert) {
    Extension extn = extnVariant.x509();
    Extensions requestedExtns = requestedExtnsVariant == null ? null
        : requestedExtnsVariant.x509();

    // without configured value
    if ((qcStatements == null && ExtensionID.qcStatements.equals(type))
        || (microsoftCertificateTemplateName == null
            && ExtensionID.microsoft_CertificateTemplateName.equals(type))
        || (microsoftCertificateTemplateInformation == null
            && ExtensionID.microsoft_CertificateTemplateInformation.equals(type))) {
      caller.checkConstantExtnValue(type, failureMsg, extnVariant, requestedExtnsVariant,
          extnControl);
    } else if (ExtensionID.qcStatements.equals(type)) {
      checkExtnQcStatements(failureMsg, extn, requestedExtns);
    } else if (ExtensionID.microsoft_CertificateTemplateName.equals(type)) {
      checkExpectedAsn1(failureMsg, extn.extnValue(),
          microsoftCertificateTemplateName.toExtensionValue());
    } else if (ExtensionID.microsoft_CertificateTemplateInformation.equals(type)) {
      checkExpectedAsn1(failureMsg, extn.extnValue(),
          microsoftCertificateTemplateInformation.toExtensionValue());
    } else if (ExtensionID.smimeCapabilities.equals(type)) {
      checkSmimeCapabilities(failureMsg, extn);
    } else if (ExtensionID.signedCertificateTimestampList.equals(type)) {
      checkScts(failureMsg, extn);
    } else if (cccExtensionSchemaType != null && cccExtensionSchemaType.equals(type)) {
      byte[] extnValue = extn.extnValue();
      if (!Arrays.equals(cccExtensionSchemaValue, extnValue)) {
        addViolation(failureMsg, "extension value", Hex.encode(extnValue),
            Hex.encode(cccExtensionSchemaValue));
      }
    } else if (ExtensionID.privateKeyUsagePeriod.equals(type)) {
      checkExtnPrivateKeyUsagePeriod(failureMsg, extn, cert.notBefore(), cert.notAfter());
    } else if (ExtensionID.microsoft_SID.equals(type)) {
      checkExtnMicrosoftSid(failureMsg, extn, requestedExtns);
    } else if (ExtensionID.STIR_TNAuthList.equals(type)) {
      checkExtnStirTNAuthList(failureMsg, extn, requestedExtns);
    } else if (ExtensionID.STIR_JWTClaimConstraints.equals(type)) {
      checkExtnStirJWTClaimConstraints(failureMsg, extn);
    } else if (ExtensionID.SPDM_Extension.equals(type)) {
      checkExtnSpdmCertOids(failureMsg, extn);
    } else if (ExtensionID.masaUrl.equals(type)) {
      checkExtnMasaUrl(failureMsg, extn, requestedExtns);
    } else if (ExtensionID.MRTD_NameChange.equals(type)) {
      checkExtnNullValue(failureMsg, extnVariant);
    } else if (ExtensionID.MRTD_DocumentTypeList.equals(type)) {
      checkExtnMrtdDocumentTypeList(failureMsg, extn);
    } else if (ExtensionID.dice_ueid.equals(type)) {
      checkExtnDiceUeid(failureMsg, extn, requestedExtns);
    } else {
      return false;
    }
    return true;
  } // method checkFormatSpecificExtn

  private void checkQcPsbFromRequest(
      StringBuilder failureMsg, int index, QCStatement is, Extension reqExtension) {
    String desc = "statementInfo[" + index + "]";
    if (is.getStatementInfo() == null) {
      addViolation(failureMsg, desc, "absent", "present");
      return;
    }

    try {
      byte[] isValue = is.getStatementInfo().getEncoded();
      // the issued QcPSB must be valid
      ProfileUtil.checkQcPsb(is.getStatementInfo());

      QCStatement reqStmt = null;
      if (reqExtension != null) {
        QCStatements seq = reqExtension.getQCStatements();
        for (int j = 0; j < seq.size(); j++) {
          QCStatement stmt = seq.get(j);
          if (QCStatementOIDs.id_etsi_qcs_QcPSB.equals(stmt.getStatementId())) {
            reqStmt = stmt;
            break;
          }
        }
      }

      if (reqStmt == null) {
        failureMsg.append(desc).append(": QcPSB is not in the request; ");
        return;
      }

      byte[] expValue = ProfileUtil.checkQcPsb(reqStmt.getStatementInfo()).getEncoded();
      if (!Arrays.equals(isValue, expValue)) {
        addViolation(failureMsg, desc, Hex.encode(isValue), Hex.encode(expValue));
      }
    } catch (Exception ex) {
      failureMsg.append(desc).append(": invalid QcPSB: ").append(ex.getMessage()).append("; ");
    }
  } // method checkQcPsbFromRequest

  private void checkExtnQcStatements(
      StringBuilder failureMsg, Extension extn, Extensions requestedExtns) {
    final int expSize = qcStatements.qcStatements().size();
    QCStatements extValue = extn.getQCStatements();
    final int isSize = extValue.size();
    if (isSize != expSize) {
      addViolation(failureMsg, "number of statements", isSize, expSize);
      return;
    }

    // extract the euLimit and pdsLocations data from request
    Map<String, int[]> reqQcEuLimits = new HashMap<>();
    Extension reqExtension = getExtension(requestedExtns, ExtensionID.qcStatements);
    if (reqExtension != null) {
      QCStatements seq = reqExtension.getQCStatements();

      final int n = seq.size();
      for (int j = 0; j < n; j++) {
        QCStatement stmt = seq.get(j);
        if (QCStatementID.etsi_qcs_QcLimitValue.id().nonNullOid().equals(stmt.getStatementId())) {

          MonetaryValue monetaryValue = stmt.getQcLimitValue();
          int amount = monetaryValue.amount();
          int exponent = monetaryValue.exponent();
          Iso4217CurrencyCode currency = monetaryValue.getCurrency();
          String currencyS = currency.isAlphabetic()
              ? currency.alphabetic().toUpperCase()
              : currency.numeric().toString();
          reqQcEuLimits.put(currencyS, new int[]{amount, exponent});
        }
      }
    }

    for (int i = 0; i < expSize; i++) {
      QCStatement is = extValue.get(i);
      ExtensionValueConf.QcStatementType exp = qcStatements.qcStatements().get(i);
      if (!is.getStatementId().equals(exp.statementId().id().nonNullOid())) {
        addViolation(failureMsg, "statementId[" + i + "]",
            is.getStatementId().getId(), exp.statementId().id().nonNullOid());
        continue;
      }

      if (exp.statementValue() == null) {
        if (QCStatementOIDs.id_etsi_qcs_QcPSB.equals(exp.statementId().id().nonNullOid())) {
          // QcPSB taken from the request
          checkQcPsbFromRequest(failureMsg, i, is, reqExtension);
        } else if (is.getStatementInfo() != null) {
          addViolation(failureMsg, "statementInfo[" + i + "]", "present", "absent");
        }
        continue;
      }

      if (is.getStatementInfo() == null) {
        addViolation(failureMsg, "statementInfo[" + i + "]", "absent", "present");
        continue;
      }

      ExtensionValueConf.QcStatementValueType expStatementValue = exp.statementValue();

      try {
        if (expStatementValue.constant() != null) {
          byte[] expValue = expStatementValue.constant().toASN1().getEncoded();
          byte[] isValue = is.getStatementInfo().getEncoded();

          if (!Arrays.equals(isValue, expValue)) {
            addViolation(failureMsg, "statementInfo[" + i + "]",
                Hex.encode(isValue), Hex.encode(expValue));
          }
        } else if (expStatementValue.qcPsb() != null) {
          byte[] expValue = expStatementValue.qcPsb().toASN1().getEncoded();
          byte[] isValue = is.getStatementInfo().getEncoded();

          if (!Arrays.equals(isValue, expValue)) {
            addViolation(failureMsg, "statementInfo[" + i + "]",
                Hex.encode(isValue), Hex.encode(expValue));
          }
        } else if (expStatementValue.qcRetentionPeriod() != null) {
          String isValue = ((Asn1Integer) is.getStatementInfo()).getValue().toString();

          String expValue = expStatementValue.qcRetentionPeriod().toString();
          if (!isValue.equals(expValue)) {
            addViolation(failureMsg, "statementInfo[" + i + "]", isValue, expValue);
          }
        } else if (expStatementValue.pdsLocations() != null) {
          PdsLocations pdsLocs = is.getQcPDS();
          Set<String> pdsLocations = new HashSet<>();

          int size = pdsLocs.size();
          for (int k = 0; k < size; k++) {
            PdsLocation pdsLoc = pdsLocs.get(k);

            String url = pdsLoc.url();
            String lang = pdsLoc.language();
            pdsLocations.add("url=" + url + ",lang=" + lang);
          }

          Set<String> expectedPdsLocations = new HashSet<>();
          for (ExtensionValueConf.PdsLocationType m : expStatementValue.pdsLocations()) {
            expectedPdsLocations.add("url=" + m.url() + ",lang=" + m.language());
          }

          Set<String> diffs = CheckerUtil.elementInBnotInA(expectedPdsLocations, pdsLocations);

          if (CollectionUtil.isNotEmpty(diffs)) {
            failureMsg.append("statementInfo[").append(i).append("]: ")
                .append(diffs).append(" are present but not expected; ");
          }

          diffs = CheckerUtil.elementInBnotInA(pdsLocations, expectedPdsLocations);
          if (CollectionUtil.isNotEmpty(diffs)) {
            failureMsg.append("statementInfo[").append(i).append("]: ")
                .append(diffs).append(" are absent but are required; ");
          }
        } else if (expStatementValue.qcEuLimitValue() != null) {
          ExtensionValueConf.QcEuLimitValueType euLimitConf = expStatementValue.qcEuLimitValue();
          String expCurrency = euLimitConf.currency().toUpperCase();
          int[] expAmountExp = reqQcEuLimits.get(expCurrency);

          ExtensionValueConf.Range2Type range = euLimitConf.amount();
          int value;
          if (range.min() == range.max()) {
            value = range.min();
          } else if (expAmountExp != null) {
            value = expAmountExp[0];
          } else {
            failureMsg.append("found no QcEuLimit for currency '")
                .append(expCurrency).append("'; ");
            return;
          }
          String expAmount = Integer.toString(value);

          range = euLimitConf.exponent();
          if (range.min() == range.max()) {
            value = range.min();
          } else if (expAmountExp != null) {
            value = expAmountExp[1];
          } else {
            failureMsg.append("found no QcEuLimit for currency '")
                .append(expCurrency).append("'; ");
            return;
          }
          String expExponent = Integer.toString(value);

          MonetaryValue monterayValue = is.getQcLimitValue();
          Iso4217CurrencyCode currency = monterayValue.getCurrency();
          String isCurrency = currency.isAlphabetic()
              ? currency.alphabetic() : Integer.toString(currency.numeric());
          String isAmount = monterayValue.getAmount().toString();
          String isExponent = monterayValue.getExponent().toString();
          if (!isCurrency.equals(expCurrency)) {
            addViolation(failureMsg, "statementInfo[" + i +
                    "].qcEuLimit.currency", isCurrency, expCurrency);
          }
          if (!isAmount.equals(expAmount)) {
            addViolation(failureMsg, "statementInfo[" + i +
                    "].qcEuLimit.amount", isAmount, expAmount);
          }
          if (!isExponent.equals(expExponent)) {
            addViolation(failureMsg, "statementInfo[" + i +
                    "].qcEuLimit.exponent", isExponent, expExponent);
          }
        } else {
          throw new IllegalStateException("statementInfo[" + i + "]should not reach here");
        }
      } catch (CodecException ex) {
        failureMsg.append("statementInfo[").append(i).append("] has incorrect syntax; ");
      }
    }
  } // method checkExtnQcStatements

  private void checkSmimeCapabilities(StringBuilder failureMsg, Extension extn) {
    byte[] expected = smimeCapabilities.getValue();
    byte[] extnValue = extn.extnValue();
    if (!Arrays.equals(expected, extnValue)) {
      addViolation(failureMsg, "extension values", Hex.encode(extnValue), Hex.encode(expected));
    }
  } // method checkSmimeCapabilities

  private void checkScts(StringBuilder failureMsg, Extension extn) {
    // just check the syntax
    try {
      CtLog.SignedCertificateTimestampList sctList =
          CtLog.SignedCertificateTimestampList.getInstance(
              extn.signedCertificateTimestampList());
      int size = sctList.sctList().size();
      for (int i = 0; i < size; i++) {
        CtLog.getSignatureObject(sctList.sctList().get(i).digitallySigned());
      }
    } catch (Exception ex) {
      failureMsg.append("invalid syntax: ").append(ex.getMessage()).append("; ");
    }
  } // method checkScts

  private void checkExtnPrivateKeyUsagePeriod(
      StringBuilder failureMsg, Extension extn, Instant certNotBefore, Instant certNotAfter) {
    Asn1GeneralizedTime notBefore = new Asn1GeneralizedTime(certNotBefore);
    Instant dateNotAfter;
    Validity privateKeyUsagePeriod = getCertprofile().extensions().privateKeyUsagePeriod();
    if (privateKeyUsagePeriod == null) {
      dateNotAfter = certNotAfter;
    } else {
      dateNotAfter = privateKeyUsagePeriod.add(certNotBefore);
      if (dateNotAfter.isAfter(certNotAfter)) {
        dateNotAfter = certNotAfter;
      }
    }
    Asn1GeneralizedTime notAfter = new Asn1GeneralizedTime(dateNotAfter);

    PrivateKeyUsagePeriod extValue = extn.getPrivateKeyUsagePeriod();

    Asn1GeneralizedTime time = extValue.getNotBefore();
    if (time == null) {
      failureMsg.append("notBefore is absent but expected present; ");
    } else if (!time.equals(notBefore)) {
      addViolation(failureMsg, "notBefore", time.getText(), notBefore.getText());
    }

    time = extValue.getNotAfter();
    if (time == null) {
      failureMsg.append("notAfter is absent but expected present; ");
    } else if (!time.equals(notAfter)) {
      addViolation(failureMsg, "notAfter", time.getText(), notAfter.getText());
    }
  } // method checkExtnPrivateKeyUsagePeriod

  private void checkExtnMicrosoftSid(
      StringBuilder failureMsg, Extension extn, Extensions requestedExtns) {
    ExtensionValueConf.MicrosoftSID template = getCertprofile().extensions().microsoftSID();
    if (template == null) {
      return;
    }

    Extension rExtn = getExtension(requestedExtns, ExtensionID.microsoft_SID);
    checkExpectedValue(failureMsg, extn.extnValue(), rExtn.extnValue());
  } // method checkExtnMicrosoftSid

  private void checkExtnStirTNAuthList(
      StringBuilder failureMsg, Extension extn, Extensions requestedExtns) {
    try {
      Extension rExtn = getExtension(requestedExtns, ExtensionID.STIR_TNAuthList);
      checkExpectedValue(failureMsg, extn.extnValue(), rExtn.extnValue());
    } catch (RuntimeException ex) {
      CheckerUtil.addViolation(failureMsg, "extension value",
          ex.getMessage(), "profile conform");
    }
  } // method checkExtnMicrosoftSid

  private void checkExtnStirJWTClaimConstraints(StringBuilder failureMsg, Extension extn) {
    try {
      ExtensionValueBundle expectedExtnValue =
          getCertprofile().extensions().stirJWTClaimPermittedValues();
      checkExpectedAsn1(failureMsg, extn.extnValue(), expectedExtnValue.value().x509());
    } catch (RuntimeException ex) {
      CheckerUtil.addViolation(failureMsg, "extension value",
          ex.getMessage(), "profile conform");
    }
  } // method checkExtnStirJWTClaimConstraints

  private void checkExtnSpdmCertOids(StringBuilder failureMsg, Extension extn) {
    try {
      ExtensionValueBundle expectedExtnValue = getCertprofile().extensions().spdmCertOids();
      checkExpectedAsn1(failureMsg, extn.extnValue(), expectedExtnValue.value().x509());
    } catch (RuntimeException ex) {
      CheckerUtil.addViolation(failureMsg, "extension value",
          ex.getMessage(), "profile conform");
    }
  } // method checkExtnSpdmCertOids

  private void checkExtnMasaUrl(
      StringBuilder failureMsg, Extension extn, Extensions requestedExtns) {
    try {
      Asn1Primitive expExtValue = getCertprofile().extensions().masaUrl().value().x509();
      if (expExtValue == null) {
        Extension rExtn = getExtension(requestedExtns, ExtensionID.masaUrl);
        expExtValue = (rExtn == null) ? null : new Asn1IA5String(rExtn.masaUrl());
      }
      checkExpectedAsn1(failureMsg, extn.extnValue(), expExtValue);
    } catch (RuntimeException ex) {
      CheckerUtil.addViolation(failureMsg, "extension value",
          ex.getMessage(), "profile conform");
    }
  } // method checkExtnMasaUrl

  private void checkExtnMrtdDocumentTypeList(StringBuilder failureMsg, Extension extn) {
    try {
      Asn1Primitive expExtValue =
          getCertprofile().extensions().mrtdDocumentTypes().value().x509();
      checkExpectedAsn1(failureMsg, extn.extnValue(), expExtValue);
    } catch (RuntimeException ex) {
      CheckerUtil.addViolation(failureMsg, "extension value",
          ex.getMessage(), "profile conform");
    }
  } // method checkExtnMasaUrl

  private void checkExtnDiceUeid(
      StringBuilder failureMsg, Extension extn, Extensions requestedExtns) {
    try {
      Extension rExtn = getExtension(requestedExtns, ExtensionID.dice_ueid);
      checkExpectedValue(failureMsg, extn.extnValue(), rExtn.getTcgDiceUeid().getEncoded());
    } catch (RuntimeException ex) {
      CheckerUtil.addViolation(failureMsg, "extension value",
          ex.getMessage(), "profile conform");
    }
  } // method checkExtnRpkiIPAddrBlocks

  @Override
  void checkExtnSubjectInfoAccess(
      StringBuilder failureMsg, ExtensionVariant extn, ExtensionsVariant requestedExtns) {
    Map<AccessMethodID, Set<GeneralNameTag>> conf0 = getCertprofile().subjectInfoAccessModes();
    if (conf0 == null) {
      failureMsg.append("extension is present but not expected; ");
      return;
    }

    Map<Asn1Oid, Set<GeneralNameTag>> conf = new HashMap<>();
    for (Map.Entry<AccessMethodID, Set<GeneralNameTag>> m : conf0.entrySet()) {
      conf.put(m.getKey().id().nonNullOid(), m.getValue());
    }

    SubjectInfoAccessSyntax requestSeq = null;
    Extension extension = getExtension(
        requestedExtns == null ? null : requestedExtns.x509(), ExtensionID.subjectInfoAccess);
    if (extension != null) {
      requestSeq = extension.getSubjectInfoAccess();
    }

    if (requestSeq == null) {
      failureMsg.append("extension is present but not expected; ");
      return;
    }

    SubjectInfoAccessSyntax certSeq = extn.x509().getSubjectInfoAccess();
    int size = requestSeq.size();

    if (certSeq.size() != size) {
      addViolation(failureMsg, "size of GeneralNames", certSeq.size(), size);
      return;
    }

    for (int i = 0; i < size; i++) {
      AccessDescription ad = requestSeq.get(i);
      Asn1Oid accessMethod = ad.getAccessMethod();
      Set<GeneralNameTag> generalNameModes = conf.get(accessMethod);

      if (generalNameModes == null) {
        failureMsg.append("accessMethod in requestedExtension ")
            .append(accessMethod.getId()).append(" is not allowed; ");
        continue;
      }

      AccessDescription certAccessDesc = certSeq.get(i);
      Asn1Oid certAccessMethod = certAccessDesc.getAccessMethod();

      boolean bo = Objects.equals(accessMethod, certAccessMethod);

      if (!bo) {
        addViolation(failureMsg, "accessMethod",
            (certAccessMethod == null) ? "null" : certAccessMethod.getId(),
            (accessMethod == null) ? "null" : accessMethod.getId());
        continue;
      }

      GeneralName accessLocation;
      try {
        accessLocation = createGeneralName(ad.getAccessLocation(), generalNameModes);
      } catch (BadCertTemplateException | CodecException ex) {
        failureMsg.append("invalid requestedExtension: ").append(ex.getMessage()).append("; ");
        continue;
      }

      GeneralName certAccessLocation = certAccessDesc.getAccessLocation();
      if (!certAccessLocation.equals(accessLocation)) {
        failureMsg.append("accessLocation does not match the requested one; ");
      }
    }
  } // method checkExtnSUbjectInfoAccess

  private static void checkExpectedAsn1(
      StringBuilder failureMsg, byte[] extnValue, Asn1Primitive expectedAsn1) {
    checkExpectedValue(failureMsg, extnValue, expectedAsn1.getEncoded());
  }

  private static GeneralName createGeneralName(GeneralName reqName, Set<GeneralNameTag> modes)
      throws BadCertTemplateException, CodecException {
    int tag = reqName.getTagNo();
    GeneralNameTag mode = null;
    if (modes != null) {
      if (tag == GeneralName.tag_otherName) {
        OtherName on = reqName.getOtherName();
        Asn1Oid onType = on.getTypeID();
        for (GeneralNameTag m : modes) {
          if (!m.isOtherName()) {
            continue;
          }

          Asn1Oid oid = m.id().oid();
          if (oid == null || oid.equals(onType)) {
            mode = m;
            break;
          }
        }
      } else {
        for (GeneralNameTag m : modes) {
          if (!m.isX509Tag()) {
            continue;
          }

          if (m.id().hasLongId() && m.id().nonNullLongId() == (long) tag) {
            mode = m;
            break;
          }
        }
      }

      if (mode == null) {
        throw new BadCertTemplateException("generalName tag " + tag + " is not allowed");
      }
    }

    switch (tag) {
      case GeneralName.tag_rfc822Name:
        return GeneralName.ofRfc822Name(reqName.getRfc822Name());
      case GeneralName.tag_dNSName:
        return GeneralName.ofDnsName(reqName.getDNSName());
      case GeneralName.tag_uri:
        return GeneralName.ofUri(reqName.getUri());
      case GeneralName.tag_iPAddress:
        return GeneralName.ofIPAddress(reqName.getIPAddress());
      case GeneralName.tag_registeredID:
        return GeneralName.ofRegisteredID(reqName.getRegisteredID());
      case GeneralName.tag_directoryName:
        return GeneralName.ofDirectoryName(reqName.getDirectoryName());
      case GeneralName.tag_otherName: {
        OtherName reqSeq = reqName.getOtherName();
        reqSeq.parseValue();
        OtherName newOtherName = OtherName.create(reqSeq.getTypeID(), reqSeq.getValue());
        return GeneralName.ofOtherName(newOtherName);
      }
      case GeneralName.tag_ediPartyName: {
        EDIPartyName reqSeq = reqName.getEdiPartyName();
        return GeneralName.ofEdiPartyName(new EDIPartyName(
            reqSeq.nameAssigner(), reqSeq.partyName()));
      }
      default:
        throw new IllegalStateException("should not reach here, unknown GeneralName tag " + tag);
    } // end switch
  } // method createGeneralName

}
