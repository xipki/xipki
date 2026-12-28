// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.pkix.cert.id;

import org.xipki.c509.registry.ConstExtensionId;
import org.xipki.codec.asn1.Asn1Oid;
import org.xipki.codec.util.Args;
import org.xipki.asn1.x509.id.DiceOIDs;
import org.xipki.asn1.x509.id.ExtensionOIDs;
import org.xipki.asn1.x509.id.MrtdOIDs;
import org.xipki.asn1.x509.id.MtcOIDs;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/**
 * Extension ID.
 *
 * @author Lijun Liao (xipki)
 */
public class ExtensionID extends AbstractID {

  private static final Map<String, ExtensionID> typeMap = new HashMap<>();

  public static final ExtensionID subjectDirectoryAttributes = initOf(
      ConstExtensionId.subjectDirectoryAttributes, ExtensionOIDs.subjectDirectoryAttributes,
      "subjectDirectoryAttributes");

  public static final ExtensionID subjectKeyIdentifier = initOf(
      ConstExtensionId.subjectKeyIdentifier, ExtensionOIDs.subjectKeyIdentifier,
      "SubjectKeyIdentifier");

  public static final ExtensionID keyUsage = initOf(
      ConstExtensionId.keyUsage, ExtensionOIDs.keyUsage, "KeyUsage");

  public static final ExtensionID subjectAltName = initOf(
      ConstExtensionId.subjectAltName, ExtensionOIDs.subjectAlternativeName,
      "SubjectAlternativeName", "SubjectAltName");

  public static final ExtensionID subjectAlternativeName = subjectAltName;

  public static final ExtensionID basicConstraints = initOf(
      ConstExtensionId.basicConstraints, ExtensionOIDs.basicConstraints, "BasicConstraints");

  public static final ExtensionID biometricInfo = initOf(
      null, ExtensionOIDs.biometricInfo, "BiometricInfo");

  public static final ExtensionID crlDistributionPoints = initOf(
      ConstExtensionId.cRLDistributionPoints, ExtensionOIDs.cRLDistributionPoints,
      "CRLDistributionPoints", "CRLDPs");

  public static final ExtensionID certificatePolicies = initOf(
      ConstExtensionId.certificatePolicies, ExtensionOIDs.certificatePolicies,
      "CertificatePolicies");

  public static final ExtensionID authorityKeyIdentifier = initOf(
      ConstExtensionId.authorityKeyIdentifier, ExtensionOIDs.authorityKeyIdentifier,
      "AuthorityKeyIdentifier");

  public static final ExtensionID extKeyUsage = initOf(
      ConstExtensionId.extKeyUsage, ExtensionOIDs.extendedKeyUsage, "ExtendedKeyUsage",
      "ExtKeyUsage");

  public static final ExtensionID extendedKeyUsage = extKeyUsage;

  public static final ExtensionID authorityInfoAccess = initOf(
      ConstExtensionId.authorityInfoAccess, ExtensionOIDs.authorityInfoAccess,
      "AuthorityInfoAccess");

  public static final ExtensionID signedCertificateTimestampList = initOf(
      null, ExtensionOIDs.id_SignedCertificateTimestampList, "SignedCertificateTimestampList",
      "SCTL");

  public static final ExtensionID issuerAltName = initOf(
      ConstExtensionId.issuerAltName, ExtensionOIDs.issuerAlternativeName, "IssuerAlternativeName",
      "IssuerAltName");

  public static final ExtensionID nameConstraints = initOf(
      ConstExtensionId.nameConstraints, ExtensionOIDs.nameConstraints, "NameConstraints");

  public static final ExtensionID policyMappings = initOf(
      ConstExtensionId.policyMappings, ExtensionOIDs.policyMappings, "PolicyMappings");

  public static final ExtensionID policyConstraints = initOf(
      ConstExtensionId.policyConstraints, ExtensionOIDs.policyConstraints, "PolicyConstrains");

  public static final ExtensionID privateKeyUsagePeriod = initOf(
      null, ExtensionOIDs.privateKeyUsagePeriod, "PrivateKeyUsagePeriod");

  public static final ExtensionID freshestCRL = initOf(
      ConstExtensionId.freshestCRL, ExtensionOIDs.freshestCRL, "FreshestCRL");

  public static final ExtensionID inhibitAnyPolicy = initOf(
      ConstExtensionId.inhibitAnyPolicy, ExtensionOIDs.inhibitAnyPolicy, "InhibitAnyPolicy");

  public static final ExtensionID subjectInfoAccess = initOf(
      ConstExtensionId.subjectInfoAccess, ExtensionOIDs.subjectInfoAccess, "SubjectInfoAccess");

  public static final ExtensionID preCertificate = initOf(
      null, ExtensionOIDs.id_precertificate, "PreCertificate");

  public static final ExtensionID ocspNoCheck = initOf(
      ConstExtensionId.ocsp_nocheck, ExtensionOIDs.id_pkix_ocsp_nocheck, "OCSPNoCheck");

  public static final ExtensionID noRevAvail = initOf(
      ConstExtensionId.noRevAvail, ExtensionOIDs.noRevAvail, "noRevAvail");

  public static final ExtensionID smimeCapabilities = initOf(
      null, ExtensionOIDs.id_smimeCapabilities, "SMIMECapabilities");

  public static final ExtensionID qcStatements = initOf(
      null, ExtensionOIDs.qCStatements, "QCStatements");

  public static final ExtensionID tlsFeature = initOf(
      ConstExtensionId.tlsfeature, ExtensionOIDs.id_pe_tlsfeature, "TLSFeature");

  public static final ExtensionID CCC_K_VehicleCert = initOf(
      null, ExtensionOIDs.id_ccc_K_Vehicle_Cert, "CCC-K-VehicleCert");

  public static final ExtensionID CCC_F_External_CACert = initOf(
      null, ExtensionOIDs.id_ccc_F_External_CA_Cert, "CCC-F-ExternalCACert");

  public static final ExtensionID CCC_E_Instance_CACert = initOf(
      null, ExtensionOIDs.id_ccc_E_Instance_CA_Cert, "CCC-E-InstanceCACert");

  public static final ExtensionID CCC_H_EndpointCert = initOf(
      null, ExtensionOIDs.id_ccc_H_Endpoint_Cert, "CCC-H-EndpointCert");

  public static final ExtensionID CCC_P_VehicleOEMEncCert = initOf(
      null, ExtensionOIDs.id_ccc_P_VehicleOEM_Enc_Cert, "CCC-P-VehicleOEMEncCert");

  public static final ExtensionID CCC_Q_VehicleOEMSigCert = initOf(
      null, ExtensionOIDs.id_ccc_Q_VehicleOEM_Sig_Cert, "CCC-Q-VehicleOEMSigCert");

  public static final ExtensionID CCC_DeviceEncCert = initOf(
      null, ExtensionOIDs.id_ccc_Device_Enc_Cert, "CCC-DeviceEncCert");

  public static final ExtensionID CCC_VehicleIntermediateCert = initOf(
      null, ExtensionOIDs.id_ccc_Vehicle_Intermediate_Cert, "CCC-VehicleIntermediateCert");

  public static final ExtensionID CCC_J_VehicleOEMCACert = initOf(
      null, ExtensionOIDs.id_ccc_J_VehicleOEM_CA_Cert, "CCC-J-VehicleOEMCACert");

  public static final ExtensionID CCC_M_VehicleOEMCACert = initOf(
      null, ExtensionOIDs.id_ccc_M_VehicleOEM_CA_Cert, "CCC-M-VehicleOEMCACert");

  public static final ExtensionID CCC_R_CertificationBodyCert = initOf(
      null, ExtensionOIDs.id_ccc_R_CertificationBody_Cert, "CCC-R-CertificationBodyCert");

  public static final ExtensionID CCC_S_SBxDKisIntermediateCACert = initOf(
      null, ExtensionOIDs.id_ccc_S_SBxDKis_Intermediate_CA_Cert, "CCC-S-SBxDKisIntermediateCACert");

  public static final ExtensionID CCC_T_SBxDKisEndpointCert = initOf(
      null, ExtensionOIDs.id_ccc_T_SBxDKis_Endpoint_Cert, "CCC-T-SBxDKisEndpointCert");

  public static final ExtensionID CCC_U_SBxDKisRootCACert = initOf(
      null, ExtensionOIDs.id_ccc_U_SBxDKis_RootCA_Cert, "CCC-U-SBxDKisRootCACert");

  public static final ExtensionID microsoft_CertificateTemplateName = initOf(
      null, ExtensionOIDs.id_microsoft_CertificateTemplateName,
      "Microsoft-CertificateTemplateName");

  public static final ExtensionID microsoft_CertificateTemplateInformation = initOf(
      null, ExtensionOIDs.id_microsoft_CertificateTemplateInformation,
      "Microsoft-CertificateTemplateInformation");

  public static final ExtensionID microsoft_SID = initOf(
      null, ExtensionOIDs.id_microsoft_SecurityIdentifier, "Microsoft-SID");

  public static final ExtensionID CN_residentIdCardNumber = initOf(
      null, ExtensionOIDs.id_cn_residentIdCardNumber, "CN-ResidentIdCardNumber");

  public static final ExtensionID CN_passportNumber = initOf(
      null, ExtensionOIDs.id_cn_passportNumber, "CN-PassportNumber");

  public static final ExtensionID CN_socialInsuranceNumber = initOf(
      null, ExtensionOIDs.id_cn_socialInsuranceNumber, "CN-SocialInsuranceNumber");

  public static final ExtensionID CN_UnifiedSocialCreditCode = initOf(
      null, ExtensionOIDs.id_cn_unifiedSocialCreditCode, "CN-UnifiedSocialCreditCode");

  public static final ExtensionID SPDM_Extension = initOf(
      null, ExtensionOIDs.id_dmtf_spdm_extension, "SPDM-Extension");

  public static final ExtensionID STIR_JWTClaimConstraints = initOf(
      null, ExtensionOIDs.id_pe_JWTClaimConstraints, "STIR-JWTClaimConstraints");

  public static final ExtensionID STIR_TNAuthList = initOf(
      null, ExtensionOIDs.id_pe_TNAuthList, "STIR-TNAuthList");

  // RPKI
  public static final ExtensionID IPAddrBlocks = initOf(
      ConstExtensionId.ipAddrBlocks, ExtensionOIDs.IPAddrBlocks, "IPAddrBlocks");

  public static final ExtensionID IPAddrBlocksV2 = initOf(
      ConstExtensionId.ipAddrBlocks_v2, ExtensionOIDs.IPAddrBlocksV2, "IPAddrBlocksV2");

  public static final ExtensionID ASIdentifiers = initOf(
      ConstExtensionId.autonomousSysIds, ExtensionOIDs.ASIdentifiers, "ASIdentifiers");

  public static final ExtensionID ASIdentifiersV2 = initOf(
      ConstExtensionId.autonomousSysIds_v2, ExtensionOIDs.ASIdentifiersV2, "ASIdentifiersV2");

  // BRSKI (RFC 8995)
  public static final ExtensionID masaUrl = initOf(
      null, ExtensionOIDs.id_pe_masa_url, "MASA-URL");

  // ICAO MRTD
  public static final ExtensionID MRTD_NameChange = initOf(
      null, MrtdOIDs.id_icao_mrtd_security_extensions_nameChange, "MRTD-NameChange");

  public static final ExtensionID MRTD_DocumentTypeList = initOf(
      null, MrtdOIDs.id_icao_mrtd_security_extensions_documentTypeList, "MRTD-DocumentTypeList");

  // DICE
  public static final ExtensionID dice_ueid = initOf(
      null, DiceOIDs.tcg_dice_ueid, "dice-ueid");

  // MTC
  public static final ExtensionID mtcCertificationAuthority_SHA256 = initOf(
      ConstExtensionId.mtcCertificationAuthority_SHA256,
      ExtensionOIDs.id_pe_mtcCertificationAuthority_SHA256,
      "mtcCertificationAuthority-SHA256", "MTC-CA-SHA256");

  public static final ExtensionID mtcTlogPrefixURLs = initOf(
      ConstExtensionId.mtcTlogPrefixURLs, MtcOIDs.id_mtcTlogPrefixURLs, "mtcTlogPrefixURLs");

  private ExtensionID(ExtendedId id, List<String> aliases) {
    super(id, aliases);
  }

  private static ExtensionID initOf(Long id, Asn1Oid oid, String... aliases) {
    if (id == null && oid == null) {
      throw new IllegalArgumentException("id and oid must not be both null");
    }

    List<String> l = new ArrayList<>();
    if (aliases != null) {
      l.addAll(Arrays.asList(aliases));
    }

    if (id != null) {
      l.add(Long.toString(id));
    }

    if (oid != null) {
      l.add(oid.getId());
    }

    return addToMap(new ExtensionID(new ExtendedId(oid, id), l), typeMap);
  }

  public static ExtensionID ofOid(Asn1Oid oid) {
    Args.notNull(oid, "oid");
    ExtensionID attr = typeMap.get(oid.getId());
    if (attr == null) {
      attr = new ExtensionID(new ExtendedId(oid, null),
          Collections.singletonList(oid.getId()));
    }
    return attr;
  }

  public static ExtensionID ofId(long id) {
    ExtensionID attr = typeMap.get(Long.toString(id));
    if (attr == null) {
      attr = new ExtensionID(new ExtendedId(null, id),
          Collections.singletonList(Long.toString(id)));
    }
    return attr;
  }

  public static ExtensionID ofText(String text) {
    String c14n = canonicalizeAlias(Args.notNull(text, "text"));
    ExtensionID id = ofIdOrName(typeMap, c14n);
    if (id != null) {
      return id;
    }

    try {
      if (text.contains(".")) {
        return ofOid(new Asn1Oid(c14n));
      } else {
        return ofId(Long.parseLong(c14n));
      }
    } catch (RuntimeException e) {
      throw new RuntimeException("unknown ExtensionID " + text);
    }
  }

}
