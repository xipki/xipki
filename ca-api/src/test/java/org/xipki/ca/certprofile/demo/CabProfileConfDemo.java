// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.ca.certprofile.demo;

import org.xipki.ca.api.profile.ctrl.CertLevel;
import org.xipki.ca.certprofile.xijson.conf.ExtensionType;
import org.xipki.ca.certprofile.xijson.conf.XijsonCertprofileType;
import org.xipki.crypto.core.CertFormat;
import org.xipki.pkix.cert.KeyUsage;
import org.xipki.pkix.cert.id.CertificatePolicyID;
import org.xipki.pkix.cert.id.ExtensionID;
import org.xipki.pkix.cert.id.GeneralNameTag;
import org.xipki.pkix.cert.id.RDNAttributeType;

import java.util.HashMap;
import java.util.List;
import java.util.Map;

/**
 * Demo the creation of json configuration for CA/Browser Forum certificates.
 *
 * @author Lijun Liao (xipki)
 */

public class CabProfileConfDemo extends ProfileConfBuilder {

  public static void main(String[] args) {
    try {
      // CA/Browser Forum
      certprofileCabRootCa(qa_cab_dir + "/certprofile-cab-rootca.json");
      certprofileCabSubCa (qa_cab_dir + "/certprofile-cab-subca.json");
      certprofileCabDomainValidatedTls(qa_cab_dir + "/certprofile-cab-domain-validated.json");
      certprofileCabOrganizationValidatedTls(qa_cab_dir + "/certprofile-cab-org-validated.json");
      certprofileCabIndividualValidatedTls  (
          qa_cab_dir + "/certprofile-cab-individual-validated.json");
    } catch (Exception ex) {
      ex.printStackTrace();
    }
  } // method main

  private static void certprofileCabRootCa(String destFilename) {
    XijsonCertprofileType profile = getBaseCabProfile(
        "certprofile RootCA (CA/Browser Forum BR)", CertLevel.RootCA, "10y");

    // Subject
    addRdns(profile, rdn  (RDNAttributeType.C),
        rdn  (RDNAttributeType.O), rdn01(RDNAttributeType.OU),
        rdn01(RDNAttributeType.SN), rdn  (RDNAttributeType.CN));

    // Extensions
    List<ExtensionType> list = profile.extensions();

    list.add(createExtension(ExtensionID.subjectKeyIdentifier, true, false));

    // Extensions - basicConstraints
    list.add(createExtension(ExtensionID.basicConstraints, true, true));

    // Extensions - keyUsage
    list.add(createExtension(ExtensionID.keyUsage, true, true));
    last(list).setKeyUsage(createKeyUsage(
        new KeyUsage[]{KeyUsage.keyCertSign, KeyUsage.cRLSign}, null, profile.keyAlgorithms()));

    marshall(CertFormat.X509, profile, destFilename, true);
  } // method certprofileCabRootCa

  private static void certprofileCabSubCa(String destFilename) {
    XijsonCertprofileType profile = getBaseCabProfile(
        "certprofile SubCA (CA/Browser Forum BR)", CertLevel.SubCA, "8y");

    // Subject
    addRdns(profile, rdn  (RDNAttributeType.C),
        rdn  (RDNAttributeType.O), rdn01(RDNAttributeType.OU),
        rdn01(RDNAttributeType.SN), rdn  (RDNAttributeType.CN));

    // Extensions
    List<ExtensionType> list = profile.extensions();

    // Extensions - controls
    list.add(createExtension(ExtensionID.subjectKeyIdentifier, true, false));
    list.add(createExtension(ExtensionID.crlDistributionPoints, true, false));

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

    // Extensions - CertificatePolicies
    list.add(createExtension(ExtensionID.certificatePolicies, true, false));
    Map<CertificatePolicyID, String> policiesIdAndCpsMap = new HashMap<>();
    policiesIdAndCpsMap.put(CertificatePolicyID.ofText("1.2.3.4"), "http://abc.def.de/cfp");
    last(list).setCertificatePolicies( createCertificatePolicies(policiesIdAndCpsMap));

    marshall(CertFormat.X509, profile, destFilename, true);
  } // method certprofileCabSubCa

  private static void certprofileCabDomainValidatedTls(String destFilename) {
    XijsonCertprofileType profile = getBaseCabSubscriberProfile(
        "certprofile TLS (CA/Browser Forum BR, Domain Validated)");

    // Subject
    addRdns(profile, rdn  (RDNAttributeType.C),
        rdn01(RDNAttributeType.OU), rdn01(RDNAttributeType.SN),
        rdn  (RDNAttributeType.CN, 1, 1, REGEX_FQDN, null, GeneralNameTag.DNSName));
    List<ExtensionType> list = profile.extensions();
    // Extensions - CertificatePolicies
    list.add(createExtension(ExtensionID.certificatePolicies, true, false));
    Map<CertificatePolicyID, String> policiesIdAndCpsMap = new HashMap<>();
    policiesIdAndCpsMap.put(CertificatePolicyID.domainValidated, null);
    last(list).setCertificatePolicies(createCertificatePolicies(policiesIdAndCpsMap));

    marshall(CertFormat.X509, profile, destFilename, true);
  } // method certprofileCabDomainValidatedTls

  private static void certprofileCabOrganizationValidatedTls( String destFilename) {
    XijsonCertprofileType profile = getBaseCabSubscriberProfile(
        "certprofile TLS (CA/Browser Forum BR, Organization Validated)");

    // Subject
    addRdns(profile, rdn(RDNAttributeType.C), rdn01(RDNAttributeType.ST),
        rdn01(RDNAttributeType.locality), rdn(RDNAttributeType.O),
        rdn01(RDNAttributeType.OU), rdn01(RDNAttributeType.SN),
        rdn(RDNAttributeType.CN, 1, 1, REGEX_FQDN, null, GeneralNameTag.DNSName));

    List<ExtensionType> list = profile.extensions();
    // Extensions - CertificatePolicies
    list.add(createExtension(ExtensionID.certificatePolicies, true, false));
    Map<CertificatePolicyID, String> policiesIdAndCpsMap = new HashMap<>();
    policiesIdAndCpsMap.put(CertificatePolicyID.organizationValidated, null);
    last(list).setCertificatePolicies(createCertificatePolicies(policiesIdAndCpsMap));

    marshall(CertFormat.X509, profile, destFilename, true);
  } // method certprofileCabOrganizationValidatedTls

  private static void certprofileCabIndividualValidatedTls( String destFilename) {
    XijsonCertprofileType profile = getBaseCabSubscriberProfile(
        "certprofile TLS (CA/Browser Forum BR, Individual Validated)");

    // Subject
    addRdns(profile, rdn(RDNAttributeType.C), rdn01(RDNAttributeType.ST),
        rdn01(RDNAttributeType.locality), rdn(RDNAttributeType.givenName),
        rdn(RDNAttributeType.surname), rdn01(RDNAttributeType.SN),
        rdn(RDNAttributeType.CN, 1, 1, REGEX_FQDN, null, GeneralNameTag.DNSName));

    List<ExtensionType> list = profile.extensions();
    // Extensions - CertificatePolicies
    list.add(createExtension(ExtensionID.certificatePolicies, true, false));
    Map<CertificatePolicyID, String> policiesIdAndCpsMap = new HashMap<>();
    policiesIdAndCpsMap.put(CertificatePolicyID.individualValidated, null);
    last(list).setCertificatePolicies(createCertificatePolicies(policiesIdAndCpsMap));

    marshall(CertFormat.X509, profile, destFilename, true);
  } // method certprofileCabOrganizationValidatedTls
}
