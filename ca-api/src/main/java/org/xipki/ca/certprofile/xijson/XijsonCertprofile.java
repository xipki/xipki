// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.ca.certprofile.xijson;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.xipki.asn1.rpki.ASIdentifiers;
import org.xipki.asn1.rpki.IPAddrBlocks;
import org.xipki.asn1.stir.TNAuthorizationList;
import org.xipki.asn1.x509.Attribute;
import org.xipki.asn1.x509.GeneralNames;
import org.xipki.asn1.x509.PrivateKeyUsagePeriod;
import org.xipki.asn1.x509.SubjectDirectoryAttributes;
import org.xipki.asn1.x509.qualified.BiometricData;
import org.xipki.asn1.x509.qualified.BiometricSyntax;
import org.xipki.asn1.x509.qualified.Iso4217CurrencyCode;
import org.xipki.asn1.x509.qualified.MonetaryValue;
import org.xipki.asn1.x509.qualified.QCStatement;
import org.xipki.asn1.x509.qualified.QCStatements;
import org.xipki.asn1.x509.qualified.TypeOfBiometricData;
import org.xipki.c509.attr.C509Attribute;
import org.xipki.c509.attr.C509Attributes;
import org.xipki.c509.ext.C509ASIdentifiers;
import org.xipki.c509.ext.C509IPAddrBlocks;
import org.xipki.c509.ext.C509SubjectDirectoryAttributes;
import org.xipki.ca.api.PublicCaInfo;
import org.xipki.ca.api.profile.BadCertTemplateException;
import org.xipki.ca.api.profile.Certprofile;
import org.xipki.ca.api.profile.CertprofileException;
import org.xipki.ca.api.profile.ExtensionValueBundle;
import org.xipki.ca.api.profile.ExtensionValues;
import org.xipki.ca.api.profile.ProfileUtil;
import org.xipki.ca.api.profile.ctrl.*;
import org.xipki.ca.certprofile.xijson.conf.ExtensionValueConf;
import org.xipki.ca.certprofile.xijson.conf.RdnType;
import org.xipki.ca.certprofile.xijson.conf.XijsonCertprofileType;
import org.xipki.codec.asn1.Asn1Encodable;
import org.xipki.codec.asn1.Asn1IA5String;
import org.xipki.codec.asn1.Asn1Null;
import org.xipki.codec.asn1.Asn1OctetString;
import org.xipki.codec.exception.CodecException;
import org.xipki.codec.json.JsonMap;
import org.xipki.codec.json.JsonParser;
import org.xipki.codec.util.Args;
import org.xipki.codec.util.StringUtil;
import org.xipki.codec.util.TripleState;
import org.xipki.asn1.x509.id.QCStatementOIDs;
import org.xipki.crypto.core.CertFormat;
import org.xipki.crypto.core.HashAlgo;
import org.xipki.crypto.core.KeySpec;
import org.xipki.crypto.core.SignAlgo;
import org.xipki.pkix.cert.AltNameVariant;
import org.xipki.pkix.cert.AttributeVariant;
import org.xipki.pkix.cert.CertificatePoliciesVariant;
import org.xipki.pkix.cert.ExtensionValueVariant;
import org.xipki.pkix.cert.ExtensionVariant;
import org.xipki.pkix.cert.NameVariant;
import org.xipki.pkix.cert.id.AccessMethodID;
import org.xipki.pkix.cert.id.AttributeType;
import org.xipki.pkix.cert.id.ExtensionID;
import org.xipki.pkix.cert.id.GeneralNameTag;
import org.xipki.pkix.cert.id.QCStatementID;
import org.xipki.pkix.cert.id.RDNAttributeType;
import org.xipki.util.conf.Validity;
import org.xipki.util.misc.CollectionUtil;
import org.xipki.util.misc.LogUtil;

import java.security.NoSuchAlgorithmException;
import java.time.Instant;
import java.time.ZoneId;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedList;
import java.util.List;
import java.util.Map;
import java.util.Map.Entry;
import java.util.Set;

/**
 * XiJSON certificate profile definition.
 *
 * @author Lijun Liao (xipki)
 */
public class XijsonCertprofile extends Certprofile {

  private static final Logger LOG = LoggerFactory.getLogger(XijsonCertprofile.class);

  private CertFormat certFormat;

  private CertDomain certDomain;

  private CertLevel certLevel;

  private KeypairGenControl keypairGenControl;

  private PublicKeyControl publicKeyControl;

  private Integer maxSize;

  private NotBeforeOption notBeforeOption;

  private List<SignAlgo> signatureAlgorithms;

  private SubjectControl subjectControl;

  private Validity validity;

  private boolean hasNoWellDefinedExpirationDate;

  private ValidityMode notAfterMode;

  private XijsonExtensions extensions;

  private void reset() {
    certDomain = null;
    certLevel = null;
    keypairGenControl = null;
    publicKeyControl = null;
    maxSize = null;
    signatureAlgorithms = null;
    notBeforeOption = null;
    subjectControl = null;
    validity = null;
    hasNoWellDefinedExpirationDate = false;
    notAfterMode = null;
    extensions = null;
  } // method reset

  public XijsonCertprofile() {
  }

  @Override
  public CertFormat certFormat() {
    return certFormat == null ? CertFormat.X509 : certFormat;
  }

  @Override
  public PublicKeyControl publicKeyControl() {
    return publicKeyControl;
  }

  @Override
  public Set<KeySingleUsage> keyUsage(KeySpec keySpec) {
    return extensions.getKeyUsage(keySpec);
  }

  @Override
  public void initialize(CertFormat certFormat, String data) throws CertprofileException {
    this.certFormat = Args.notNull(certFormat, "certFormat");
    byte[] bytes = StringUtil.toUtf8Bytes(Args.notBlank(data, "data"));

    XijsonCertprofileType conf;
    try {
      JsonMap json = JsonParser.parseMap(bytes, true);
      conf = XijsonCertprofileType.parse(json);
    } catch (CodecException | RuntimeException ex) {
      LogUtil.error(LOG, ex);
      throw new CertprofileException("caught RuntimeException while parsing certprofile: " +
          ex.getMessage());
    }

    initialize(conf);
  } // method initialize

  public void initialize(XijsonCertprofileType conf) throws CertprofileException {
    Args.notNull(conf, "conf");

    reset();
    try {
      initialize0(conf);
    } catch (RuntimeException ex) {
      LogUtil.error(LOG, ex);
      throw new CertprofileException("caught RuntimeException while initializing certprofile: " +
          ex.getMessage());
    }
  } // method initialize

  private void initialize0(XijsonCertprofileType conf) throws CertprofileException {
    if (conf.signatureAlgorithms() != null) {
      List<SignAlgo> algoNames = conf.signatureAlgorithms();
      if (algoNames.isEmpty()) {
        throw new CertprofileException("none of the signature algorithms is supported: " +
            conf.signatureAlgorithms());
      }

      this.signatureAlgorithms = List.copyOf(algoNames);
    }

    this.maxSize = conf.maxSize();

    if ("99991231235959Z".equalsIgnoreCase(conf.validity())
        || "UNDEFINED".equalsIgnoreCase(conf.validity())) {
      this.hasNoWellDefinedExpirationDate = true;
      this.validity = null;
    } else {
      this.hasNoWellDefinedExpirationDate = false;
      this.validity = Validity.getInstance(conf.validity());
    }
    this.notAfterMode = conf.notAfterMode();
    this.certLevel = conf.certLevel();
    if (this.certLevel == null) {
      throw new CertprofileException("invalid CertLevel");
    }

    this.certDomain = conf.certDomain() == null ? CertDomain.RFC5280 : conf.certDomain();

    // KeypairGenControl
    KeypairGenControl kg = conf.keypairGeneration();
    this.keypairGenControl = (kg == null) ? KeypairGenControl.FORBIDDEN : kg;

    String str = conf.notBeforeTime().toLowerCase().trim();
    Long offsetSeconds = null;
    ZoneId midnightTimeZone = null;
    if (str.startsWith("midnight")) {
      int separatorIdx = str.indexOf(':');
      String timezoneId = (separatorIdx == -1) ? "GMT+0"
          : str.substring(separatorIdx + 1).toUpperCase();
      final List<String> validIds = new ArrayList<>();
      for (int i = 0; i <= 12; i++) {
        validIds.add("GMT+" + i);
        validIds.add("GMT-" + i);
      }

      if (!validIds.contains(timezoneId)) {
        throw new CertprofileException("invalid time zone id " + timezoneId);
      }

      midnightTimeZone = ZoneId.of(timezoneId);
    } else if ("current".equalsIgnoreCase(str)) {
      offsetSeconds = 0L;
    } else if (str.length() > 1) {
      char c0 = str.charAt(0);

      boolean negative = '-' == c0;
      char suffix = str.charAt(str.length() - 1);
      final long unitSeconds;
      if (suffix == 'd') {
        unitSeconds = 24L * 60 * 60;
      } else if (suffix == 'h') {
        unitSeconds = 60L * 60;
      } else if (suffix == 'm') {
        unitSeconds = 60L;
      } else if (suffix == 's') {
        unitSeconds = 1L;
      } else {
        throw new CertprofileException("invalid notBefore " + str);
      }

      String digitStr = str.substring((c0 == '+' || c0 == '-') ? 1 : 0, str.length() - 1);
      if (!StringUtil.isNumber(digitStr)) {
        throw new CertprofileException("invalid notBefore '" + str + "'");
      }

      offsetSeconds = Long.parseLong(digitStr) * unitSeconds;
      if (negative) {
        offsetSeconds *= -1;
      }
    } else {
      throw new CertprofileException("invalid notBefore '" + str + "'");
    }

    notBeforeOption = (offsetSeconds != null)
        ? NotBeforeOption.getOffsetOption(offsetSeconds)
        : NotBeforeOption.getMidNightOption(midnightTimeZone);

    // KeyAlgorithms
    this.publicKeyControl = new PublicKeyControl(conf.keyAlgorithms());

    // Subject
    List<RdnControl> subjectDnControls = new LinkedList<>();
    for (RdnType rdn : conf.subject()) {
      subjectDnControls.add(rdn.toRdnControl());
    }

    Boolean b = conf.keepSubjectOrder();
    this.subjectControl = new SubjectControl(subjectDnControls, b != null && b);

    // Extensions
    this.extensions = new XijsonExtensions(this, conf, subjectControl);
  } // method initialize0

  @Override
  public boolean hasNoWellDefinedExpirationDate() {
    return this.hasNoWellDefinedExpirationDate;
  }

  @Override
  public Validity validity() {
    return validity;
  }

  @Override
  public ValidityMode notAfterMode() {
    return notAfterMode != null ? notAfterMode : super.notAfterMode();
  }

  @Override
  protected void verifySubjectDnOccurrence(NameVariant requestedSubject)
      throws BadCertTemplateException {
    Args.notNull(requestedSubject, "requestedSubject");
    Set<RDNAttributeType> types = requestedSubject.attributeTypes();

    for (RDNAttributeType type : types) {
      RdnControl control = subjectControl.getControl(type);
      if (control == null) {
        throw new BadCertTemplateException(String.format(
            "subject DN of type %s is not allowed", type));
      }

      if (control.value() != null) {
        throw new BadCertTemplateException(String.format(
            "subject DN of type %s is not allowed in the request", type));
      }

      int numRdns = requestedSubject.attributeCount(type);

      if (control.toSAN() == null) {
        if (numRdns > control.maxOccurs() || numRdns < control.minOccurs()) {
          throw new BadCertTemplateException(String.format(
              "occurrence of subject DN of type %s not within the allowed range. %d is not " +
              "within [%d, %d]", type,numRdns, control.minOccurs(), control.maxOccurs()));
        }
      }
    }

    for (RDNAttributeType m : subjectControl.types()) {
      RdnControl occurrence = subjectControl.getControl(m);
      if (occurrence.value() != null) {
        continue;
      }

      if (occurrence.minOccurs() == 0) {
        continue;
      }

      boolean present = false;
      for (RDNAttributeType type : types) {
        if (occurrence.type().equals(type)) {
          present = true;
          break;
        }
      }

      if (!present) {
        throw new BadCertTemplateException(String.format(
            "required subject DN of type %s is not present", occurrence.type()));
      }
    }
  } // method verifySubjectDnOccurrence

  private boolean isCritical(ExtensionID type) {
    ExtensionControl control = extensionsControl().getControl(type);
    return control != null && control.isCritical();
  }

  @Override
  public ExtensionValues getExtensions(
      List<ExtensionID> extensionsToProcess,
      NameVariant requestedSubject, NameVariant grantedSubject,
      Map<ExtensionID, ExtensionVariant> requestedExtensions,
      Instant notBefore, Instant notAfter, PublicCaInfo caInfo)
      throws CertprofileException, BadCertTemplateException {
    ExtensionValues values = new ExtensionValues();
    if (CollectionUtil.isEmpty(extensionsToProcess)) {
      return values;
    }

    List<ExtensionID> tmpExtnTypes = new ArrayList<>(extensionsToProcess);
    Args.notNull(requestedSubject, "requestedSubject");
    Args.notNull(notBefore, "notBefore");
    Args.notNull(notAfter, "notAfter");

    // AuthorityKeyIdentifier
    // processed by the CA

    // SubjectKeyIdentifier
    // processed by the CA

    // KeyUsage
    // processed by the CA

    // CertificatePolicies
    // processed by the CA

    // Policy Mappings
    ExtensionID type = ExtensionID.policyMappings;
    ExtensionValueBundle policyMappings = extensions.policyMappings();
    if (policyMappings != null) {
      if (tmpExtnTypes.remove(type)) {
        values.addExtension(type, policyMappings);
      }
    }

    // SubjectAltName
    type = ExtensionID.subjectAlternativeName;
    if (tmpExtnTypes.contains(type)) {
      ExtensionVariant extn = requestedExtensions.get(ExtensionID.subjectAlternativeName);
      AltNameVariant sanExtnValue = null;
      if (extn != null) {
        sanExtnValue = extn.subjectAltName();
      }

      AltNameVariant genNames =
          XijsonExtensions.createRequestedSubjectAltNames(
              requestedSubject, sanExtnValue, subjectAltNameModes(),
              extensions.subjectToSubjectAltNameModes());

      if (genNames != null) {
        ExtensionValueBundle value =
            ExtensionValueBundle.build(isCritical(type), genNames.toExtensionValue());
        values.addExtension(type, value);
        tmpExtnTypes.remove(type);
      }
    }

    // IssuerAltName
    // processed by the CA

    // Basic Constraints
    // processed by the CA

    // Name Constraints
    type = ExtensionID.nameConstraints;
    ExtensionValueBundle nameConstraints = extensions.nameConstraints();
    if (nameConstraints != null) {
      if (tmpExtnTypes.remove(type)) {
        values.addExtension(type, nameConstraints);
      }
    }

    // PolicyConstrains
    type = ExtensionID.policyConstraints;
    ExtensionValueBundle policyConstraints = extensions.policyConstraints();
    if (policyConstraints != null) {
      if (tmpExtnTypes.remove(type)) {
        values.addExtension(type, policyConstraints);
      }
    }

    // ExtendedKeyUsage
    // processed by CA

    // CRL Distribution Points
    // processed by the CA

    // Inhibit anyPolicy
    type = ExtensionID.inhibitAnyPolicy;
    ExtensionValueBundle inhibitAnyPolicy = extensions.inhibitAnyPolicy();
    if (inhibitAnyPolicy != null) {
      if (tmpExtnTypes.remove(type)) {
        values.addExtension(type, inhibitAnyPolicy);
      }
    }

    // Freshest CRL
    // processed by the CA

    // Authority Information Access
    // processed by the CA

    // Subject Information Access
    // processed by the CA

    // OCSP NoCheck
    // processed by the CA

    // PrivateKeyUsagePeriod, X509 only
    type = ExtensionID.privateKeyUsagePeriod;
    if (tmpExtnTypes.contains(type)) {
      Instant tmpNotAfter;
      Validity privateKeyUsagePeriod = extensions.privateKeyUsagePeriod();
      if (privateKeyUsagePeriod == null) {
        tmpNotAfter = notAfter;
      } else {
        tmpNotAfter = privateKeyUsagePeriod.add(notBefore);
        if (tmpNotAfter.isAfter(notAfter)) {
          tmpNotAfter = notAfter;
        }
      }

      PrivateKeyUsagePeriod asn1 = new PrivateKeyUsagePeriod(notBefore, tmpNotAfter);
      ExtensionValueBundle extValue = new ExtensionValueBundle(isCritical(type),
          ExtensionValueVariant.ofX509(asn1.toAsn1Primitive()));

      values.addExtension(type, extValue);
      tmpExtnTypes.remove(type);
    }

    // SubjectDirectoryAttributes
    type = ExtensionID.subjectDirectoryAttributes;
    if (tmpExtnTypes.contains(type)) {
      ExtensionValueVariant extnValue = validateSubjectDirectoryAttributes(requestedExtensions);
      values.addExtension(type, new ExtensionValueBundle(isCritical(type), extnValue));
      tmpExtnTypes.remove(type);
    }

    // QCStatements, X509 only
    type = ExtensionID.qcStatements;
    ExtensionValueBundle qcStatements = extensions.qcStatements();
    List<QcStatementOption> qcStatementsOption = extensions.qcStatementsOption();
    if (tmpExtnTypes.contains(type) && (qcStatements != null || qcStatementsOption != null)) {
      if (qcStatements != null) {
        values.addExtension(type, qcStatements);
        tmpExtnTypes.remove(type);
      } else if (requestedExtensions != null) {
        // extract the data from request
        ExtensionVariant extension = requestedExtensions.get(type);
        if (extension == null) {
          throw new BadCertTemplateException("No QCStatement extension is in the request");
        }

        QCStatements statements = extension.x509().getQCStatements();

        Map<String, int[]> qcEuLimits = new HashMap<>();
        final int n = statements.size();
        for (int i = 0; i < n; i++) {
          QCStatement stmt = statements.get(i);
          if (!QCStatementID.etsi_qcs_QcLimitValue.id().nonNullOid()
                .equals(stmt.getStatementId())) {
            continue;
          }

          MonetaryValue monetaryValue = stmt.getQcLimitValue();

          int amount = monetaryValue.amount();
          int exponent = monetaryValue.exponent();
          Iso4217CurrencyCode currency = monetaryValue.getCurrency();
          String currencyS = currency.isAlphabetic()
              ? currency.alphabetic().toUpperCase()
              : currency.getNumeric().toString();
          qcEuLimits.put(currencyS, new int[]{amount, exponent});
        }

        List<QCStatement> vec = new LinkedList<>();
        for (QcStatementOption m : qcStatementsOption) {
          if (m.statement() != null) {
            vec.add(m.statement());
            continue;
          }

          if (m.isFromRequest()) {
            QCStatement reqStmt = null;
            for (int i = 0; i < n; i++) {
              QCStatement stmt = statements.get(i);
              if (m.statementId().equals(stmt.getStatementId())) {
                if (reqStmt != null) {
                  throw new BadCertTemplateException("duplicated QCStatement "
                      + m.statementId().getId() + " in the request");
                }
                reqStmt = stmt;
              }
            }

            if (reqStmt == null) {
              throw new BadCertTemplateException("no QCStatement " + m.statementId().getId()
                  + " is in the request");
            }

            Asn1Encodable statementInfo = reqStmt.getStatementInfo();
            if (QCStatementOIDs.id_etsi_qcs_QcPSB.equals(m.statementId())) {
              // validate the QcPSB in the request
              statementInfo = ProfileUtil.checkQcPsb(statementInfo);
            }

            vec.add(QCStatement.createNoParse(m.statementId(), statementInfo));
            continue;
          }

          MonetaryValueOption monetaryOption = m.monetaryValueOption();
          String currencyS = monetaryOption.currencyString();
          int[] limit = qcEuLimits.get(currencyS);
          if (limit == null) {
            throw new BadCertTemplateException(
                "no EuLimitValue is specified for currency '" + currencyS + "'");
          }

          int amount = limit[0];
          ExtensionValueConf.Range2Type range = monetaryOption.amountRange();
          if (amount < range.min() || amount > range.max()) {
            throw new BadCertTemplateException("amount for currency '" +
                currencyS + "' is not within [" + range.min() + ", " + range.max() + "]");
          }

          int exponent = limit[1];
          range = monetaryOption.exponentRange();
          if (exponent < range.min() || exponent > range.max()) {
            throw new BadCertTemplateException("exponent for currency '" +
                currencyS + "' is not within [" + range.min() + ", " + range.max() + "]");
          }

          MonetaryValue monetaryVale =
              new MonetaryValue(monetaryOption.currency(), amount, exponent);
          vec.add(QCStatement.ofQcLimitValue(monetaryVale));
        }

        ExtensionValueBundle extValue = new ExtensionValueBundle(isCritical(type),
            ExtensionValueVariant.ofX509(new QCStatements(vec).toAsn1Primitive()));

        values.addExtension(type, extValue);
        tmpExtnTypes.remove(type);
      }
    }

    // BiometricData, X.509 only
    type = ExtensionID.biometricInfo;
    ExtensionVariant extension = (requestedExtensions == null)
        ? null : requestedExtensions.get(type);
    ExtensionValueConf.BiometricInfo biometricInfo = extensions.biometricInfo();
    if (tmpExtnTypes.contains(type) && biometricInfo != null && extension != null) {
      BiometricSyntax seq = extension.x509().getBiometricInfo();
      final int n = seq.size();
      if (n < 1) {
        throw new BadCertTemplateException(
            "biometricInfo extension in request contains empty sequence");
      }

      List<BiometricData> vec = new LinkedList<>();

      for (int i = 0; i < n; i++) {
        BiometricData bd = seq.get(i);
        TypeOfBiometricData bdType = bd.getTypeOfBiometricData();

        boolean typePermitted = bdType.isPredefined()
            && biometricInfo.allowsType(bdType.predefinedBiometricType());

        if (!typePermitted) {
          throw new BadCertTemplateException("biometricInfo[" + i +
              "].typeOfBiometricData is not permitted");
        }

        HashAlgo hashAlgo;
        try {
          hashAlgo = HashAlgo.getInstance(bd.getHashAlgorithm());
        } catch (NoSuchAlgorithmException ex) {
          throw new CertprofileException("biometricInfo[" + i + "].hashAlgorithm: " +
              ex.getMessage());
        }

        if (!biometricInfo.allowsHashAlgo(hashAlgo)) {
          throw new BadCertTemplateException("biometricInfo[" + i +
              "].hashAlgorithm is not permitted");
        }

        int expHashValueSize = hashAlgo.length();
        byte[] hashValue = bd.biometricDataHash();
        if (hashValue.length != expHashValueSize) {
          throw new BadCertTemplateException("biometricInfo[" + i +
              "].biometricDataHash has incorrect length");
        }

        Asn1IA5String ia5 = bd.getSourceDataUriIA5();
        String sourceDataUri = (ia5 == null) ? null : ia5.getString();

        TripleState occurrence = biometricInfo.includeSourceDataUri();
        if (occurrence == TripleState.forbidden) {
          sourceDataUri = null;
        } else if (occurrence == TripleState.required) {
          if (sourceDataUri == null) {
            throw new BadCertTemplateException("biometricInfo[" + i +
                "].sourceDataUri is not specified in request but is required");
          }
        }

        BiometricData newBiometricData = new BiometricData(
            bdType, hashAlgo.algorithmIdentifier(), new Asn1OctetString(hashValue),
            sourceDataUri == null ? null : new Asn1IA5String(sourceDataUri));

        vec.add(newBiometricData);
      }

      ExtensionValueBundle extValue = new ExtensionValueBundle(isCritical(type),
          ExtensionValueVariant.ofX509(new BiometricSyntax(vec).toAsn1Primitive()));

      values.addExtension(type, extValue);
      tmpExtnTypes.remove(type);
    }

    // TlsFeature
    type = ExtensionID.tlsFeature;
    ExtensionValueBundle tlsFeature = extensions.tlsFeature();
    if (tlsFeature != null) {
      if (tmpExtnTypes.remove(type)) {
        values.addExtension(type, tlsFeature);
      }
    }

    // SMIME, X509 Only
    type = ExtensionID.smimeCapabilities;
    ExtensionValueBundle smimeCapabilities = extensions.smimeCapabilities();
    if (smimeCapabilities != null) {
      if (tmpExtnTypes.remove(type)) {
        values.addExtension(type, smimeCapabilities);
      }
    }

    // CCC, X509 Only
    type = extensions.cccExtensionSchemaType();
    if (type != null && tmpExtnTypes.remove(type)) {
      if (extensions.cccSimpleExtensionSchemaValue() != null) {
        values.addExtension(type, extensions.cccSimpleExtensionSchemaValue());
      } else if (type.equals(ExtensionID.CCC_E_Instance_CACert)
          || type.equals(ExtensionID.CCC_H_EndpointCert)
          || type.equals(ExtensionID.CCC_T_SBxDKisEndpointCert)){
        if (requestedExtensions != null) {
          extension = requestedExtensions.get(type);
        }

        Asn1Encodable ccc = null;
        if (extension != null) {
          if (type.equals(ExtensionID.CCC_E_Instance_CACert)) {
            ccc = extension.x509().getCCC_E_Instance_CACert();
          } else if (type.equals(ExtensionID.CCC_H_EndpointCert)) {
            ccc = extension.x509().getCCC_H_EndpointCert();
          } else {
            ccc = extension.x509().getCCC_T_SBxDKisEndpointCert();
          }
        }

        if (ccc == null) {
          throw new BadCertTemplateException("no extension value is provided in the request for "
              + type);
        }

        values.addExtension(type, ExtensionValueBundle.build(true,
            ExtensionValueVariant.ofX509(ccc.toAsn1Primitive())));
      }
    }

    // Microsoft Certificate Template Name, X509 Only
    type = ExtensionID.microsoft_CertificateTemplateName;
    ExtensionValueBundle msTemplateName = extensions.microsoftCertTemplateName();
    if (msTemplateName != null) {
      if (tmpExtnTypes.remove(type)) {
        values.addExtension(type, msTemplateName);
      }
    }

    // Microsoft Certificate Template Information, X509 Only
    type = ExtensionID.microsoft_CertificateTemplateInformation;
    ExtensionValueBundle msTemplateInformation = extensions.microsoftCertTemplateInformation();
    if (msTemplateInformation != null) {
      if (tmpExtnTypes.remove(type)) {
        values.addExtension(type, msTemplateInformation);
      }
    }

    // Microsoft Security Identifier, X509 Only
    type = ExtensionID.microsoft_SID;
    ExtensionValueConf.MicrosoftSID microsoftSID = extensions.microsoftSID();
    if (tmpExtnTypes.contains(type) && requestedExtensions != null) {
      ExtensionVariant extn = requestedExtensions.get(type);
      if (extn != null) {
        GeneralNames sid = extn.x509().getMicrosoftSecurityIdentifier();
        GeneralNames extnValue = microsoftSID.checkExtensionValue(sid);

        ExtensionValueBundle value = new ExtensionValueBundle(isCritical(type),
            ExtensionValueVariant.ofX509(extnValue.toAsn1Primitive()));
        values.addExtension(type, value);
        tmpExtnTypes.remove(type);
      }
    }

    // SPDM Cert OIDs, X509 Only
    type = ExtensionID.SPDM_Extension;
    if (tmpExtnTypes.contains(type)) {
      ExtensionValueBundle spdm = extensions.spdmCertOids();
      if (spdm != null) {
        values.addExtension(type, spdm);
        tmpExtnTypes.remove(type);
      }
    }

    // STIR, X509 Only
    type = ExtensionID.STIR_JWTClaimConstraints;
    if (tmpExtnTypes.contains(type)) {
      ExtensionValueBundle stir = extensions.stirJWTClaimPermittedValues();
      if (stir != null) {
        values.addExtension(type, stir);
        tmpExtnTypes.remove(type);
      }
    }

    // STIR TNAuthList, X509 Only
    type = ExtensionID.STIR_TNAuthList;
    if (tmpExtnTypes.contains(type) && requestedExtensions != null) {
      ExtensionVariant extn = requestedExtensions.get(type);
      if (extn != null) {
        TNAuthorizationList tnList = extn.x509().getTNAuthList();
        ExtensionValueBundle value = ExtensionValueBundle.build(isCritical(type),
            ExtensionValueVariant.ofX509(tnList.toAsn1Primitive()));
        values.addExtension(type, value);
        tmpExtnTypes.remove(type);
      }
    }

    // RPKI
    for (ExtensionID extnType : new ExtensionID[]{
        ExtensionID.ASIdentifiers, ExtensionID.ASIdentifiersV2}) {
      type = extnType;
      if (tmpExtnTypes.contains(type) && requestedExtensions != null) {
        ExtensionVariant extn = requestedExtensions.get(type);
        if (extn != null) {
          ExtensionValueVariant extnValue;
          if (certFormat() == CertFormat.C509) {
            C509ASIdentifiers asIds = (C509ASIdentifiers) extn.c509().value();
            extnValue = ExtensionValueVariant.ofC509(asIds);
          } else {
            ASIdentifiers asIds =  ExtensionID.ASIdentifiers.equals(extnType)
                ? extn.x509().getASIdentifiers() : extn.x509().getASIdentifiersV2();
            extnValue = ExtensionValueVariant.ofX509(asIds.toAsn1Primitive());
          }

          values.addExtension(type, new ExtensionValueBundle(isCritical(type), extnValue));
          tmpExtnTypes.remove(type);
        }
      }
    }

    // BRSKI (RFC8995), X509 only
    type = ExtensionID.masaUrl;
    if (tmpExtnTypes.remove(type)) {
      ExtensionValueBundle extnValue;
      if (extensions.masaUrl() != null) {
        extnValue = extensions.masaUrl();
      } else {
        String url = null;
        if (requestedExtensions != null) {
          ExtensionVariant extn = requestedExtensions.get(type);
          if (extn != null) {
            url = extn.x509().masaUrl();
          }
        }

        if (url == null) {
          throw new BadCertTemplateException("no masa url is specified in the requested extension");
        }

        extnValue = new ExtensionValueBundle(isCritical(type),
                      ExtensionValueVariant.ofX509(new Asn1IA5String(url)));
      }

      values.addExtension(type, extnValue);
    }

    // ICAO MRTD, X509 only
    type = ExtensionID.MRTD_NameChange;
    if (tmpExtnTypes.remove(type)) {
      values.addExtension(type, new ExtensionValueBundle(isCritical(type),
          ExtensionValueVariant.ofX509(Asn1Null.INSTANCE)));
    }

    // MRTD DocumentTypeList, X509 only
    type = ExtensionID.MRTD_DocumentTypeList;
    if (tmpExtnTypes.remove(type)) {
      values.addExtension(type, extensions.mrtdDocumentTypes());
    }

    // RPKI
    for (ExtensionID extnType : new ExtensionID[]{
        ExtensionID.IPAddrBlocks, ExtensionID.IPAddrBlocksV2}) {
      type = extnType;
      if (tmpExtnTypes.contains(type) && requestedExtensions != null) {
        ExtensionVariant extn = requestedExtensions.get(type);
        if (extn != null) {
          ExtensionValueVariant extnValue;
          if (certFormat() == CertFormat.C509) {
            C509IPAddrBlocks asIds = (C509IPAddrBlocks) extn.c509().value();
            extnValue = ExtensionValueVariant.ofC509(asIds);
          } else {
            IPAddrBlocks asIds = ExtensionID.IPAddrBlocks.equals(extnType)
                ? extn.x509().getIPAddrBlocks() : extn.x509().getIPAddrBlocksV2();
            extnValue = ExtensionValueVariant.ofX509(asIds.toAsn1Primitive());
          }

          ExtensionValueBundle value = ExtensionValueBundle.build(isCritical(type), extnValue);
          values.addExtension(type, value);
          tmpExtnTypes.remove(type);
        }
      }
    }

    // TCG DICE, X509 only
    type = ExtensionID.dice_ueid;
    if (tmpExtnTypes.remove(type)) {
      ExtensionVariant extn = requestedExtensions == null ? null : requestedExtensions.get(type);
      if (extn == null) {
        throw new BadCertTemplateException(type + ": request extension is not a present");
      }

      values.addExtension(type,
          new ExtensionValueBundle(isCritical(type),
              ExtensionValueVariant.ofX509(extn.x509().getTcgDiceUeid().toAsn1Primitive())));
    }

    // GM/T 0015 extensions, X509 only
    type = ExtensionID.CN_residentIdCardNumber;
    if (tmpExtnTypes.contains(type) && requestedExtensions != null) {
      ExtensionVariant extn = requestedExtensions.get(type);
      if (extn != null) {
        ExtensionValueBundle value = new ExtensionValueBundle(isCritical(type),
            ExtensionValueVariant.ofX509(extn.x509().getCN_ResidentIdCardNumber()));
        values.addExtension(type, value);
        tmpExtnTypes.remove(type);
      }
    }

    // GM/T 0015, X509 only
    type = ExtensionID.CN_passportNumber;
    if (tmpExtnTypes.contains(type) && requestedExtensions != null) {
      ExtensionVariant extn = requestedExtensions.get(type);
      if (extn != null) {
        ExtensionValueBundle value = new ExtensionValueBundle(isCritical(type),
            ExtensionValueVariant.ofX509(extn.x509().getCN_PassportNumber()));
        values.addExtension(type, value);
        tmpExtnTypes.remove(type);
      }
    }

    // GM/T 0015, X509 only
    type = ExtensionID.CN_socialInsuranceNumber;
    if (tmpExtnTypes.contains(type) && requestedExtensions != null) {
      ExtensionVariant extn = requestedExtensions.get(type);
      if (extn != null) {
        ExtensionValueBundle value = new ExtensionValueBundle(isCritical(type),
            ExtensionValueVariant.ofX509(extn.x509().getCN_SocialInsuranceNumber()));
        values.addExtension(type, value);
        tmpExtnTypes.remove(type);
      }
    }

    // GM/T 0015, X509 only
    type = ExtensionID.CN_UnifiedSocialCreditCode;
    if (tmpExtnTypes.contains(type) && requestedExtensions != null) {
      ExtensionVariant extn = requestedExtensions.get(type);
      if (extn != null) {
        ExtensionValueBundle value = new ExtensionValueBundle(isCritical(type),
            ExtensionValueVariant.ofX509(extn.x509().getCN_UnifiedSocialCreditCode()));
        values.addExtension(type, value);
        tmpExtnTypes.remove(type);
      }
    }

    // constant extensions
    Map<ExtensionID, ExtensionValueBundle> constantExtensions = extensions.constantExtensions();
    if (constantExtensions != null) {
      for (Entry<ExtensionID, ExtensionValueBundle> entry : constantExtensions.entrySet()) {
        ExtensionID m = entry.getKey();
        if (!tmpExtnTypes.remove(m)) {
          continue;
        }

        ExtensionValueBundle extensionValue = entry.getValue();
        if (extensionValue != null) {
          values.addExtension(m, extensionValue);
        }
      }
    }

    return values;
  } // method getExtensions

  public Map<ExtensionID, ExtensionValueBundle> constantExtensions() {
    return extensions.constantExtensions();
  }

  @Override
  public Set<ExtKeyUsageControl> extendedKeyUsages() {
    return extensions.extendedKeyusages();
  }

  @Override
  public CertLevel certLevel() {
    return certLevel;
  }

  @Override
  public CertDomain certDomain() {
    return certDomain;
  }

  @Override
  public KeypairGenControl keypairGenControl() {
    return keypairGenControl;
  }

  @Override
  public Integer pathLenBasicConstraint() {
    return extensions.pathLen();
  }

  @Override
  public AuthorityInfoAccessControl aiaControl() {
    return extensions.aiaControl();
  }

  @Override
  public ExtensionsControl extensionsControl() {
    return extensions.extensionControls();
  }

  @Override
  public int maxCertSize() {
    return (maxSize == null) ? super.maxCertSize() : maxSize;
  }

  @Override
  public SubjectControl subjectControl() {
    return subjectControl;
  }

  public NotBeforeOption notBeforeOption() {
    return notBeforeOption;
  }

  @Override
  public Instant notBefore(Instant requestedNotBefore) {
    return notBeforeOption.getNotBefore(requestedNotBefore);
  }

  @Override
  public Map<AccessMethodID, Set<GeneralNameTag>> subjectInfoAccessModes() {
    return extensions.subjectInfoAccessModes();
  }

  public XijsonExtensions extensions() {
    return extensions;
  }

  @Override
  public List<SignAlgo> signatureAlgorithms() {
    return signatureAlgorithms;
  }

  @Override
  public Set<GeneralNameTag> subjectAltNameModes() {
    return extensions.subjectAltNameModes();
  }

  public Integer maxSize() {
    return maxSize;
  }

  @Override
  public SubjectKeyIdControl subjectKeyIdentifierControl() {
    return extensions.subjectKeyIdentifier();
  }

  @Override
  public CertificatePoliciesVariant certificatePolicies() {
    return extensions.certificatePolicies();
  }

  private ExtensionValueVariant validateSubjectDirectoryAttributes(
      Map<ExtensionID, ExtensionVariant> requestedExtensions) throws BadCertTemplateException {
    // attrTypes is either null or non-empty
    List<AttributeType> attrTypes = extensions.subjectDirectoryAttributes();
    // extract the data from request
    ExtensionVariant extension = requestedExtensions.get(ExtensionID.subjectDirectoryAttributes);
    if (extension == null) {
      throw new BadCertTemplateException(
          "No SubjectDirectoryAttributes extension is in the request");
    }

    List<AttributeType> reqAttrTypes = new ArrayList<>(2);
    Map<AttributeType, AttributeVariant> reqAttrsMap = new HashMap<>(2);

    if (certFormat() == CertFormat.C509) {
      C509Attributes reqAttrs =
          ((C509SubjectDirectoryAttributes) extension.c509().value()).attributes();
      int size = reqAttrs.size();
      for (int i = 0; i < size; i++) {
        C509Attribute attr = reqAttrs.asList().get(i);
        AttributeType attrType = AttributeType.ofId(attr.type());
        reqAttrTypes.add(attrType);
        reqAttrsMap.put(attrType, AttributeVariant.ofC509(attr));
      }
    } else {
      SubjectDirectoryAttributes reqAttrs = extension.x509().getSubjectDirectoryAttributes();
      for (Attribute attr : reqAttrs) {
        AttributeType attrType = AttributeType.ofOid(attr.getAttrType());
        reqAttrTypes.add(attrType);
        reqAttrsMap.put(attrType, AttributeVariant.ofX509(attr));
      }
    }

    if (attrTypes != null) {
      for (AttributeType reqAttrType : reqAttrTypes) {
        if (!attrTypes.contains(reqAttrType)) {
          throw new BadCertTemplateException("SubjectDirectoryAttributes: " +
              reqAttrType + " is requested but not permitted");
        }
      }

      for (AttributeType attrType : attrTypes) {
        if (!reqAttrTypes.contains(attrType)) {
          throw new BadCertTemplateException("SubjectDirectoryAttributes: " +
              attrType + " is required but not in the request");
        }
      }
    } else {
      attrTypes = reqAttrTypes;
    }

    try {
      if (certFormat() == CertFormat.C509) {
        List<C509Attribute> attrsRes = new ArrayList<>(attrTypes.size());
        for (AttributeType attrType : attrTypes) {
          AttributeVariant reqAttr = reqAttrsMap.get(attrType);
          attrsRes.add(ProfileUtil.canonicalizeSubjectDirectoryAttribute(reqAttr).c509());
        }
        return ExtensionValueVariant.ofC509(
            new C509SubjectDirectoryAttributes(new C509Attributes(attrsRes)));
      } else {
        List<Attribute> attrsRes = new ArrayList<>(attrTypes.size());
        for (AttributeType attrType : attrTypes) {
          AttributeVariant reqAttr = reqAttrsMap.get(attrType);
          attrsRes.add(ProfileUtil.canonicalizeSubjectDirectoryAttribute(reqAttr).x509());
        }
        return ExtensionValueVariant.ofX509(
            new SubjectDirectoryAttributes(attrsRes).toAsn1Primitive());
      }
    } catch (RuntimeException e) {
      throw new BadCertTemplateException("request not correctly encoded", e);
    }
  }

}
