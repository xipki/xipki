// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.ca.certprofile.demo;

import org.xipki.ca.api.profile.ctrl.CertLevel;
import org.xipki.ca.certprofile.xijson.conf.ConstantExtnValue;
import org.xipki.ca.certprofile.xijson.conf.ExtensionType;
import org.xipki.ca.certprofile.xijson.conf.ExtensionValueConf;
import org.xipki.ca.certprofile.xijson.conf.GeneralNameType;
import org.xipki.ca.certprofile.xijson.conf.RdnType;
import org.xipki.ca.certprofile.xijson.conf.XijsonCertprofileType;
import org.xipki.codec.Base64;
import org.xipki.codec.asn1.Asn1Null;
import org.xipki.codec.asn1.Asn1Oid;
import org.xipki.codec.util.TripleState;
import org.xipki.asn1.x509.id.ExtensionOIDs;
import org.xipki.crypto.core.CertFormat;
import org.xipki.pkix.cert.KeyUsage;
import org.xipki.pkix.cert.TlsExtensionType;
import org.xipki.pkix.cert.id.AccessMethodID;
import org.xipki.pkix.cert.id.CertificatePolicyID;
import org.xipki.pkix.cert.id.ExtendedKeyUsageID;
import org.xipki.pkix.cert.id.ExtensionID;
import org.xipki.pkix.cert.id.GeneralNameTag;
import org.xipki.pkix.cert.id.QCStatementID;
import org.xipki.pkix.cert.id.RDNAttributeType;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.LinkedList;
import java.util.List;
import java.util.Map;

/**
 * Demo the creation of json configuration for complex certificates.
 *
 * @author Lijun Liao (xipki)
 */

public class ComplexProfileConfDemo extends ProfileConfBuilder {

  public static void main(String[] args) {
    for (CertFormat certFormat : new CertFormat[]{CertFormat.X509, CertFormat.C509}) {
      generate(certFormat);
    }
  } // method main

  private static void generate(CertFormat certFormat) {
    String qaDir = qaDir(certFormat);

    certprofileSubCaComplex(certFormat, qaDir + "certprofile-subca-complex.json");
    certprofileEeComplex(certFormat, qaDir + "certprofile-ee-complex.json");
    certprofileMultipleOus(certFormat, qaDir + "certprofile-multiple-ous.json");
    certprofileConstantExt(certFormat, qaDir + "certprofile-constant-ext.json");
    certprofileFixedPartialSubject(certFormat, qaDir + "certprofile-fixed-partial-subject.json");
    if (certFormat == CertFormat.X509) {
      // QCStatements is not defined for C509
      certprofileQc(certFormat, qaDir + "certprofile-qc.json");
    }
  } // method generate

  private static void certprofileSubCaComplex(
      CertFormat certFormat, String destFilename) {
    XijsonCertprofileType profile = getBaseProfile(
        "certprofile subca-complex (with most extensions)",
        CertLevel.SubCA, "8y", KeypairGenMode.INHERITCA, AllowKeyMode.ALL_SIGN);

    // Subject
    addRdns(profile, rdn(RDNAttributeType.C), rdn(RDNAttributeType.O), rdn01(RDNAttributeType.OU),
        rdn01(RDNAttributeType.SN), rdn(RDNAttributeType.CN, 1, 1, null));

    // Extensions
    List<ExtensionType> list = profile.extensions();

    list.add(createExtension(ExtensionID.subjectKeyIdentifier, true, false));
    list.add(createExtension(ExtensionID.crlDistributionPoints, false, false));
    list.add(createExtension(ExtensionID.freshestCRL, false, false));

    // Extensions - basicConstraints
    list.add(createExtension(ExtensionID.basicConstraints, true, true));
    last(list).setBasicConstraints(createBasicConstraints(1));

    // Extensions - AuthorityInfoAccess
    list.add(createExtension(ExtensionID.authorityInfoAccess, true, false));
    last(list).setAuthorityInfoAccess(createAuthorityInfoAccess());

    // Extensions - AuthorityKeyIdentifier
    list.add(createExtension(ExtensionID.authorityKeyIdentifier, true, false));

    // Extensions - keyUsage
    list.add(createExtension(ExtensionID.keyUsage, true, true));
    last(list).setKeyUsage(createKeyUsage(
        new KeyUsage[]{KeyUsage.keyCertSign, KeyUsage.cRLSign}, null, profile.keyAlgorithms()));

    // Certificate Policies
    list.add(createExtension(ExtensionID.certificatePolicies, true, false));

    // C509: policies with C509 id, 32768 and 32769 are for private use
    boolean c509 = certFormat == CertFormat.C509;
    Map<CertificatePolicyID, String> policies = new HashMap<>();
    policies.put(CertificatePolicyID.ofText(c509 ? "32768" : "1.2.3.4.5"),
        "http://myorg.org/ca1-cps");
    policies.put(CertificatePolicyID.ofText(c509 ? "32769" : "2.4.3.2.1"), null);
    last(list).setCertificatePolicies(createCertificatePolicies(policies));

    // Policy Mappings
    list.add(createExtension(ExtensionID.policyMappings, true, true));

    List<ExtensionValueConf.PolicyIdMappingType> policyMappings = new ArrayList<>(2);
    policyMappings.add(createPolicyIdMapping(
        CertificatePolicyID.ofText(c509 ? "DomainValidation" : "1.1.1.1.1"),
        CertificatePolicyID.ofText(c509 ? "OrganizationValidation" : "2.1.1.1.1")));
    policyMappings.add(createPolicyIdMapping(
        CertificatePolicyID.ofText(c509 ? "IndividualValidation" : "1.1.1.1.2"),
        CertificatePolicyID.ofText(c509 ? "ExtendedValidation" : "2.1.1.1.2")));

    last(list).setPolicyMappings(new ExtensionValueConf.PolicyMappings(policyMappings));

    // Policy Constraints
    list.add(createExtension(ExtensionID.policyConstraints, true, true));
    last(list).setPolicyConstraints(createPolicyConstraints(2, 2));

    // Name Constraints
    list.add(createExtension(ExtensionID.nameConstraints, true, true));
    last(list).setNameConstraints(createNameConstraints());

    // Inhibit anyPolicy
    list.add(createExtension(ExtensionID.inhibitAnyPolicy, true, true));
    last(list).setInhibitAnyPolicy(createInhibitAnyPolicy(1));

    // SubjectAltName
    list.add(createExtension(ExtensionID.subjectAltName, true, true));
    GeneralNameType gn = createAllGeneralNames(certFormat);
    last(list).setSubjectAltName(gn);

    // SubjectInfoAccess
    list.add(createExtension(ExtensionID.subjectInfoAccess, true, false));

    ExtensionValueConf.Access access = new ExtensionValueConf.Access(
        AccessMethodID.caRepository, new GeneralNameType(
            certFormat == CertFormat.C509 ? List.of(GeneralNameTag.uri)
                : List.of(GeneralNameTag.directoryName, GeneralNameTag.uri)));

    last(list).setSubjectInfoAccess(new ExtensionValueConf.SubjectInfoAccess(List.of(access)));

    if (certFormat == CertFormat.X509) {
      // PrivateKeyUsagePeriod
      list.add(createExtension(ExtensionID.privateKeyUsagePeriod, true, false));
      last(list).setPrivateKeyUsagePeriod(new ExtensionValueConf.PrivateKeyUsagePeriod("10y"));
    }

    // BiometricInfo
    /*
    list.add(createExtension(ExtensionID.biometricInfo, true, false));
    BiometricInfo biometricInfo = new BiometricInfo();
    // TODO
    last(list).setBiometricInfo(biometricInfo);
     */

    // QCStatements
    /*
    list.add(createExtension(ExtensionID.qcStatements, true, false));
    QcStatements qcStatements = new QcStatements();
    // TODO
    last(list).setQcStatements(qcStatements);
     */

    marshall(certFormat, profile, destFilename, true);
  } // method certprofileSubCaComplex

  private static void certprofileMultipleOus(
      CertFormat certFormat, String destFilename) {
    XijsonCertprofileType profile = getBaseProfile("certprofile multiple-ous",
        CertLevel.EndEntity, "5y", KeypairGenMode.INHERITCA, AllowKeyMode.ALL);

    // Subject
    addRdns(profile, rdn(RDNAttributeType.country), rdn(RDNAttributeType.O),
        rdn(RDNAttributeType.OU, 2, 2),
        rdn01(RDNAttributeType.serialNumber), rdn(RDNAttributeType.commonName));

    // Extensions
    // Extensions - general
    List<ExtensionType> list = profile.extensions();

    list.add(createExtension(ExtensionID.subjectKeyIdentifier, true, false));
    list.add(createExtension(ExtensionID.crlDistributionPoints, false, false));
    list.add(createExtension(ExtensionID.freshestCRL, false, false));

    // Extensions - basicConstraints
    list.add(createExtension(ExtensionID.basicConstraints, true, true));

    // Extensions - AuthorityInfoAccess
    list.add(createExtension(ExtensionID.authorityInfoAccess, true, false));
    last(list).setAuthorityInfoAccess(createAuthorityInfoAccess());

    // Extensions - AuthorityKeyIdentifier
    list.add(createExtension(ExtensionID.authorityKeyIdentifier, true, false));

    // Extensions - keyUsage
    list.add(createExtension(ExtensionID.keyUsage, true, true));
    last(list).setKeyUsage(createKeyUsage(
        new KeyUsage[]{KeyUsage.contentCommitment, KeyUsage.digitalSignature,
            KeyUsage.keyAgreement, KeyUsage.keyEncipherment, KeyUsage.dataEncipherment}, null,
        profile.keyAlgorithms()));

    marshall(certFormat, profile, destFilename, true);
  } // method certprofileMultipleOus

  private static void certprofileEeComplex(
      CertFormat certFormat, String destFilename) {
    XijsonCertprofileType profile = getBaseProfile(
        "certprofile ee-complex", CertLevel.EndEntity,
        "5y", KeypairGenMode.INHERITCA, AllowKeyMode.RSA, AllowKeyMode.ALL);
    profile.setNotBeforeTime("midnight");
    // Subject
    addRdns(profile, rdn(RDNAttributeType.commonName),
        rdn(RDNAttributeType.country),
        rdn(RDNAttributeType.O), rdn01(RDNAttributeType.OU),
        rdn01(RDNAttributeType.serialNumber),
        rdn(RDNAttributeType.userid),
        rdn(RDNAttributeType.jurIncorporationCountry),
        rdn(RDNAttributeType.jurIncorporationLocality),
        rdn(RDNAttributeType.jurIncorporationState));

    // Extensions
    // Extensions - general
    List<ExtensionType> list = profile.extensions();

    // Extensions - controls
    list.add(createExtension(ExtensionID.subjectKeyIdentifier, true, false));
    list.add(createExtension(ExtensionID.crlDistributionPoints, false, false));
    list.add(createExtension(ExtensionID.freshestCRL, false, false));

    // Extensions - basicConstraints
    list.add(createExtension(ExtensionID.basicConstraints, true, false));

    // Extensions - AuthorityInfoAccess
    list.add(createExtension(ExtensionID.authorityInfoAccess, true, false));
    last(list).setAuthorityInfoAccess(createAuthorityInfoAccess());

    // Extensions - AuthorityKeyIdentifier
    list.add(createExtension(ExtensionID.authorityKeyIdentifier, true, false));

    // Extensions - keyUsage
    list.add(createExtension(ExtensionID.keyUsage, true, true));
    last(list).setKeyUsage(createKeyUsage(
        new KeyUsage[]{KeyUsage.digitalSignature, KeyUsage.dataEncipherment,
            KeyUsage.keyEncipherment, KeyUsage.keyAgreement}, null, profile.keyAlgorithms()));

    // Extensions - extendedKeyUsage
    list.add(createExtension(ExtensionID.extKeyUsage, true, false));
    last(list).setExtendedKeyUsage(createExtendedKeyUsage(
        new ExtendedKeyUsageID[]{ExtendedKeyUsageID.serverAuth},
        new ExtendedKeyUsageID[]{ExtendedKeyUsageID.clientAuth}));

    // Extensions - tlsFeature
    list.add(createExtension(ExtensionID.tlsFeature, true, false));
    last(list).setTlsFeature(createTlsFeature(TlsExtensionType.STATUS_REQUEST,
        TlsExtensionType.CLIENT_CERTIFICATE_URL));

    // SubjectAltName
    list.add(createExtension(ExtensionID.subjectAltName, true, true));
    GeneralNameType gn = createAllGeneralNames(certFormat);
    last(list).setSubjectAltName(gn);

    // SubjectInfoAccess
    list.add(createExtension(ExtensionID.subjectInfoAccess, true, false));

    List<Asn1Oid> accessMethods = new LinkedList<>();
    accessMethods.add(ExtensionOIDs.id_ad_caRepository);
    if (certFormat == CertFormat.X509) {
      // C509: only the access methods with C509 id
      for (int i = 0; i < 10; i++) {
        accessMethods.add(new Asn1Oid("2.3.4." + (i + 1)));
      }
    }

    List<ExtensionValueConf.Access> accesses =
        new ArrayList<>(accessMethods.size());
    for (Asn1Oid accessMethod : accessMethods) {
      GeneralNameType accessLocation = certFormat == CertFormat.C509
          ? new GeneralNameType(List.of(GeneralNameTag.uri)) : createAllGeneralNames(certFormat);
      accesses.add(new ExtensionValueConf.Access(
          AccessMethodID.ofOid(accessMethod), accessLocation));
    }

    ExtensionValueConf.SubjectInfoAccess subjectInfoAccess =
        new ExtensionValueConf.SubjectInfoAccess(accesses);
    last(list).setSubjectInfoAccess(subjectInfoAccess);

    if (certFormat == CertFormat.X509) {
      // qcStatements
      list.add(createExtension(ExtensionID.qcStatements, true, false));
      last(list).setInRequest(TripleState.required);

      List<ExtensionValueConf.QcStatementType> qcsTypes = new ArrayList<>();
      qcsTypes.add(new ExtensionValueConf.QcStatementType(
          QCStatementID.etsi_qcs_QcCompliance, null));

      qcsTypes.add(new ExtensionValueConf.QcStatementType(
          QCStatementID.etsi_qcs_QcSSCD, null));

      ExtensionValueConf.QcStatementValueType valueType =
          new ExtensionValueConf.QcStatementValueType(null, 10, null, null);
      qcsTypes.add(new ExtensionValueConf.QcStatementType(
          QCStatementID.etsi_qcs_QcRetentionPeriod, valueType));

      valueType = new ExtensionValueConf.QcStatementValueType(null, null,
          new ExtensionValueConf.QcEuLimitValueType("EUR",
              new ExtensionValueConf.Range2Type(100, 200),
              new ExtensionValueConf.Range2Type(10, 20)), null);
      qcsTypes.add(new ExtensionValueConf.QcStatementType(
          QCStatementID.etsi_qcs_QcLimitValue, valueType));

      valueType = new ExtensionValueConf.QcStatementValueType(null, null, null,
          Arrays.asList(
              new ExtensionValueConf.PdsLocationType("http://pki.myorg.org/pds/en", "en"),
              new ExtensionValueConf.PdsLocationType("http://pki.myorg.org/pds/de", "de")));
      qcsTypes.add(new ExtensionValueConf.QcStatementType(
          QCStatementID.ofOid(new Asn1Oid("0.4.0.1862.1.5")),
          valueType));

      valueType = new ExtensionValueConf.QcStatementValueType(
          new ConstantExtnValue(ConstantExtnValue.Type.RAW, Asn1Null.INSTANCE.getEncoded()),
          null, null, null);
      qcsTypes.add(new ExtensionValueConf.QcStatementType(
          QCStatementID.ofOid(new Asn1Oid("1.2.3.4.5")),
          valueType));

      ExtensionValueConf.QcStatements qcStatements = new ExtensionValueConf.QcStatements(qcsTypes);
      last(list).setQcStatements(qcStatements);
    }

    marshall(certFormat, profile, destFilename, true);
  } // method certprofileEeComplex

  private static void certprofileConstantExt(
      CertFormat certFormat, String destFilename) {
    XijsonCertprofileType profile = getBaseProfile("certprofile constant-extension",
        CertLevel.EndEntity, "5y", KeypairGenMode.INHERITCA, AllowKeyMode.ALL);

    // Subject
    profile.setKeepSubjectOrder(true);
    addRdns(profile, rdn(RDNAttributeType.CN), rdn(RDNAttributeType.C), rdn(RDNAttributeType.O),
        rdn01(RDNAttributeType.OU));

    // Extensions
    // Extensions - general
    List<ExtensionType> list = profile.extensions();

    // Extensions - controls
    list.add(createExtension(ExtensionID.subjectKeyIdentifier, true, false));
    list.add(createExtension(ExtensionID.crlDistributionPoints, false, false));
    list.add(createExtension(ExtensionID.freshestCRL, false, false));

    // Extensions - basicConstraints
    list.add(createExtension(ExtensionID.basicConstraints, true, false));

    // Extensions - AuthorityInfoAccess
    list.add(createExtension(ExtensionID.authorityInfoAccess, true, false));
    last(list).setAuthorityInfoAccess(createAuthorityInfoAccess());

    // Extensions - AuthorityKeyIdentifier
    list.add(createExtension(ExtensionID.authorityKeyIdentifier, true, false));

    // Extensions - keyUsage
    list.add(createExtension(ExtensionID.keyUsage, true, true));
    last(list).setKeyUsage(createKeyUsage(
        new KeyUsage[]{KeyUsage.digitalSignature, KeyUsage.dataEncipherment,
            KeyUsage.keyEncipherment, KeyUsage.keyAgreement}, null, profile.keyAlgorithms()));

    // Extensions - extendedKeyUsage
    list.add(createExtension(ExtensionID.extKeyUsage, true, false));
    last(list).setExtendedKeyUsage(createExtendedKeyUsage(
        new ExtendedKeyUsageID[]{ExtendedKeyUsageID.serverAuth},
        new ExtendedKeyUsageID[]{ExtendedKeyUsageID.clientAuth}));

    // Custom Constant Extension Value
    list.addAll(createConstantExtensions(certFormat));

    marshall(certFormat, profile, destFilename, true);
  } // method certprofileConstantExt

  private static void certprofileFixedPartialSubject(
      CertFormat certFormat, String destFilename) {
    XijsonCertprofileType profile = getBaseProfile( "certprofile fixed subject O and C",
        CertLevel.EndEntity, "365d", KeypairGenMode.INHERITCA, AllowKeyMode.ALL);

    // Subject
    List<RdnType> subject = profile.subject();

    subject.add(rdn01(RDNAttributeType.C));
    subject.add(rdn  (RDNAttributeType.O,  null, "fixed myorg.org"));
    subject.add(rdn01(RDNAttributeType.OU));
    subject.add(rdn01(RDNAttributeType.SN));
    subject.add(rdn  (RDNAttributeType.CN));

    // Extensions
    List<ExtensionType> list = profile.extensions();

    list.add(createExtension(ExtensionID.subjectKeyIdentifier, true, false));
    list.add(createExtension(ExtensionID.crlDistributionPoints, false, false));
    list.add(createExtension(ExtensionID.freshestCRL, false, false));

    // Extensions - basicConstraints
    list.add(createExtension(ExtensionID.basicConstraints, true, true));

    // Extensions - AuthorityInfoAccess
    list.add(createExtension(ExtensionID.authorityInfoAccess, true, false));
    last(list).setAuthorityInfoAccess(createAuthorityInfoAccess());

    // Extensions - AuthorityKeyIdentifier
    list.add(createExtension(ExtensionID.authorityKeyIdentifier, true, false));

    // Extensions - keyUsage
    list.add(createExtension(ExtensionID.keyUsage, true, true));
    last(list).setKeyUsage(createKeyUsage(
        new KeyUsage[]{KeyUsage.digitalSignature, KeyUsage.dataEncipherment,
            KeyUsage.keyEncipherment, KeyUsage.keyAgreement}, null, profile.keyAlgorithms()));

    marshall(certFormat, profile, destFilename, true);
  } // method certprofileFixedPartialSubject

  private static void certprofileQc(
      CertFormat certFormat, String destFilename) {
    XijsonCertprofileType profile = getBaseProfile("certprofile QC",
        CertLevel.EndEntity, "1000d", KeypairGenMode.INHERITCA, AllowKeyMode.ALL);

    // Subject
    addRdns(profile, rdn(RDNAttributeType.country), rdn(RDNAttributeType.O),
        rdn01(RDNAttributeType.organizationIdentifier), rdn01(RDNAttributeType.OU),
        rdn01(RDNAttributeType.serialNumber), rdn(RDNAttributeType.commonName));

    // Extensions
    // Extensions - general

    // Extensions - controls
    List<ExtensionType> list = profile.extensions();
    list.add(createExtension(ExtensionID.subjectKeyIdentifier, true, false));
    list.add(createExtension(ExtensionID.crlDistributionPoints, false, false));
    list.add(createExtension(ExtensionID.freshestCRL, false, false));

    // Extensions - basicConstraints
    list.add(createExtension(ExtensionID.basicConstraints, true, true));

    // Extensions - AuthorityInfoAccess
    list.add(createExtension(ExtensionID.authorityInfoAccess, true, false));
    last(list).setAuthorityInfoAccess(createAuthorityInfoAccess());

    // Extensions - AuthorityKeyIdentifier
    list.add(createExtension(ExtensionID.authorityKeyIdentifier, true, false));

    // Extensions - keyUsage
    list.add(createExtension(ExtensionID.keyUsage, true, true));
    last(list).setKeyUsage(createKeyUsage(
        new KeyUsage[]{KeyUsage.digitalSignature, KeyUsage.dataEncipherment,
            KeyUsage.keyEncipherment, KeyUsage.keyAgreement}, null, profile.keyAlgorithms()));

    // Extensions - extendedKeyUsage
    list.add(createExtension(ExtensionID.extKeyUsage, true, true));
    last(list).setExtendedKeyUsage(createExtendedKeyUsage(
        new ExtendedKeyUsageID[]{ExtendedKeyUsageID.timestamping}, null));

    // Extensions - PrivateKeyUsage
    list.add(createExtension(ExtensionID.privateKeyUsagePeriod, true, false));
    last(list).setPrivateKeyUsagePeriod(new ExtensionValueConf.PrivateKeyUsagePeriod("3y"));

    // Extensions - QCStatements
    list.add(createExtension(ExtensionID.qcStatements, true, false));
    last(list).setInRequest(TripleState.optional);

    List<ExtensionValueConf.QcStatementType> types = new LinkedList<>();
    ExtensionValueConf.QcStatementType type = new ExtensionValueConf.QcStatementType(
        QCStatementID.etsi_qcs_QcCompliance, null);
    types.add(type);

    type = new ExtensionValueConf.QcStatementType( QCStatementID.etsi_qcs_QcSSCD, null);
    types.add(type);

    type = new ExtensionValueConf.QcStatementType( QCStatementID.etsi_qcs_QcRetentionPeriod,
        new ExtensionValueConf.QcStatementValueType(null, 10, null, null));
    types.add(type);

    ExtensionValueConf.QcEuLimitValueType limitValue =
        new ExtensionValueConf.QcEuLimitValueType("EUR",
            new ExtensionValueConf.Range2Type(100, 100), new ExtensionValueConf.Range2Type(10, 10));
    type = new ExtensionValueConf.QcStatementType( QCStatementID.etsi_qcs_QcLimitValue,
        new ExtensionValueConf.QcStatementValueType(null, null, limitValue, null));
    types.add(type);

    List<ExtensionValueConf.PdsLocationType> locations = new LinkedList<>();
    locations.add(new ExtensionValueConf.PdsLocationType( "http://pki.myorg.org/pds/en", "en"));
    locations.add(new ExtensionValueConf.PdsLocationType( "http://pki.myorg.org/pds/de", "de"));
    type = new ExtensionValueConf.QcStatementType( QCStatementID.etsi_qcs_QcPDS,
        new ExtensionValueConf.QcStatementValueType( null, null, null, locations));
    types.add(type);

    ConstantExtnValue constValue = new ConstantExtnValue(
        ConstantExtnValue.Type.RAW, Base64.decode("BQA="));
    type = new ExtensionValueConf.QcStatementType(
        QCStatementID.ofOid(new Asn1Oid("1.2.3.4.5")),
        new ExtensionValueConf.QcStatementValueType(constValue, null, null, null));
    types.add(type);

    ExtensionValueConf.QcStatements qcStatements = new ExtensionValueConf.QcStatements(types);
    last(list).setQcStatements(qcStatements);

    // cannot validate due to some additional customized extensions.
    marshall(certFormat, profile, destFilename, false);
  } // method certprofileQc

  private static GeneralNameType createAllGeneralNames(CertFormat certFormat) {
    List<GeneralNameTag> tags = new ArrayList<>(Arrays.asList(
        GeneralNameTag.rfc822Name, GeneralNameTag.DNSName, GeneralNameTag.directoryName,
        GeneralNameTag.uri, GeneralNameTag.IPAddress, GeneralNameTag.registeredID,
        GeneralNameTag.otherName));
    if (certFormat == CertFormat.X509) {
      tags.add(GeneralNameTag.ediPartyName);
    }
    return new GeneralNameType(tags);
  } // method createAllGeneralNames

}
