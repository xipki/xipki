// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.ca.certprofile.demo;

import org.xipki.ca.api.profile.ctrl.CertLevel;
import org.xipki.ca.api.profile.ctrl.SubjectKeyIdControl;
import org.xipki.ca.certprofile.xijson.conf.ExtensionType;
import org.xipki.ca.certprofile.xijson.conf.ExtensionValueConf;
import org.xipki.ca.certprofile.xijson.conf.GeneralNameType;
import org.xipki.ca.certprofile.xijson.conf.RdnType;
import org.xipki.ca.certprofile.xijson.conf.XijsonCertprofileType;
import org.xipki.codec.asn1.Asn1Oid;
import org.xipki.codec.util.TripleState;
import org.xipki.crypto.core.CertFormat;
import org.xipki.crypto.core.HashAlgo;
import org.xipki.pkix.cert.KeyUsage;
import org.xipki.pkix.cert.id.AttributeType;
import org.xipki.pkix.cert.id.ExtendedKeyUsageID;
import org.xipki.pkix.cert.id.ExtensionID;
import org.xipki.pkix.cert.id.GeneralNameTag;
import org.xipki.pkix.cert.id.RDNAttributeType;

import java.util.Arrays;
import java.util.List;

/**
 * Demo the creation of json configuration.
 *
 * @author Lijun Liao (xipki)
 */

public class ProfileConfDemo extends ProfileConfBuilder {

  public static void main(String[] args) {
    for (CertFormat certFormat : new CertFormat[]{CertFormat.X509, CertFormat.C509}) {
      generate(certFormat);
    }
  } // method main

  private static void generate(CertFormat certFormat) {
    String qaDir = qaDir(certFormat);
    String mgmtDir = mgmtDir(certFormat);

    certprofileCross(certFormat, qaDir + "certprofile-cross.json");
    certprofileRootCa(certFormat, mgmtDir + "certprofile-rootca.json",
        qaDir + "certprofile-rootca.json");
    certprofileSubCa(certFormat, mgmtDir + "certprofile-subca.json",
        qaDir + "certprofile-subca.json");
    certprofileOcsp(certFormat, mgmtDir + "certprofile-ocsp.json", qaDir + "certprofile-ocsp.json");
    certprofileSmime(certFormat, false, mgmtDir + "certprofile-smime.json",
        qaDir + "certprofile-smime.json");
    certprofileSmime(certFormat, true, qaDir + "certprofile-smime-legacy.json");
    certprofileTls(certFormat, new String[]{mgmtDir + "certprofile-tls.json",
        qaDir + "certprofile-tls.json"}, KeyUsageMode.DEFAULT, KeypairGenMode.FIRST_ALLOWED_KEY,
        AllowKeyMode.ALL);

    certprofileTlsC(certFormat, mgmtDir + "certprofile-tls-c.json",
        qaDir + "certprofile-tls-c.json");

    certprofileMaxTime(certFormat, qaDir + "certprofile-max-time.json");

    certprofileTls(certFormat, qaDir + "certprofile-tls-rsa.json", KeyUsageMode.DEFAULT,
        KeypairGenMode.FIRST_ALLOWED_KEY, AllowKeyMode.RSA);

    certprofileTls(certFormat, qaDir + "certprofile-tls-ec.json", KeyUsageMode.DEFAULT,
        KeypairGenMode.FIRST_ALLOWED_KEY, AllowKeyMode.EC);

    certprofileTls(certFormat, qaDir + "certprofile-tls-ed25519.json", KeyUsageMode.SIGN_ONLY,
        KeypairGenMode.FIRST_ALLOWED_KEY, AllowKeyMode.ED25519);

    certprofileTls(certFormat, qaDir + "certprofile-tls-mldsa.json", KeyUsageMode.DEFAULT,
        KeypairGenMode.FIRST_ALLOWED_KEY, AllowKeyMode.MLDSA);

    certprofileTls(certFormat, qaDir + "certprofile-tls-mlkem.json", KeyUsageMode.DEFAULT,
        KeypairGenMode.FIRST_ALLOWED_KEY, AllowKeyMode.MLKEM);

    certprofileTls(certFormat, qaDir + "certprofile-tls-edwards.json", KeyUsageMode.DEFAULT,
        KeypairGenMode.FIRST_ALLOWED_KEY, AllowKeyMode.EDDSA);

    certprofileTls(certFormat, qaDir + "certprofile-tls-montgomery.json", KeyUsageMode.DEFAULT,
        KeypairGenMode.FIRST_ALLOWED_KEY, AllowKeyMode.XDH);

    certprofileTls(certFormat, qaDir + "certprofile-tls-compsig.json", KeyUsageMode.DEFAULT,
        KeypairGenMode.FIRST_ALLOWED_KEY, AllowKeyMode.COMPSIG);

    certprofileTls(certFormat, qaDir + "certprofile-tls-compkem.json", KeyUsageMode.DEFAULT,
        KeypairGenMode.FIRST_ALLOWED_KEY, AllowKeyMode.COMPKEM);

    certprofileTls(certFormat, qaDir + "certprofile-tls-enc.json", KeyUsageMode.ENC_ONLY,
        KeypairGenMode.FIRST_ALLOWED_KEY, AllowKeyMode.ALL_ENC);

    certprofileTls(certFormat, new String[]{mgmtDir + "certprofile-tls-sm2.json",
        qaDir + "certprofile-tls-sm2.json"}, KeyUsageMode.SIGN_ONLY,
        KeypairGenMode.FIRST_ALLOWED_KEY, AllowKeyMode.SM2);

    certprofileTls(certFormat, new String[]{mgmtDir + "certprofile-tls-sm2-enc.json",
        qaDir + "certprofile-tls-sm2-enc.json"}, KeyUsageMode.ENC_ONLY,
        KeypairGenMode.FIRST_ALLOWED_KEY, AllowKeyMode.SM2);

    certprofileTlsEdwardsOrMontgomery(certFormat, qaDir + "certprofile-ed25519.json", true, true);
    certprofileTlsEdwardsOrMontgomery(certFormat, qaDir + "certprofile-ed448.json", true, false);
    certprofileTlsEdwardsOrMontgomery(certFormat, qaDir + "certprofile-x25519.json", false, true);
    certprofileTlsEdwardsOrMontgomery(certFormat, qaDir + "certprofile-x448.json", false, false);

    certprofileRfc3739(certFormat, qaDir + "certprofile-rfc3739.json");

    certprofileRfc9608(certFormat, qaDir + "certprofile-rfc9608.json");

    certprofileOthernames(certFormat, qaDir + "certprofile-othernames.json");

    if (certFormat == CertFormat.X509) {
      // SCEP and the extensions of these profiles are not defined for C509
      // SCEP responder with separate keys for signature and encryption
      certprofileScep(certFormat, "certprofile scep-sign",
          new KeyUsage[]{KeyUsage.digitalSignature}, qaDir + "certprofile-scep-sign.json");
      certprofileScep(certFormat, "certprofile scep-enc",
          new KeyUsage[]{KeyUsage.keyEncipherment}, qaDir + "certprofile-scep-enc.json");
      certprofileMicrosoft(certFormat, qaDir + "certprofile-microsoft.json");
      certprofileGMT0015(certFormat, qaDir + "certprofile-gmt0015.json");
      certprofileSpdm(certFormat, qaDir + "certprofile-spdm.json");
      certprofileTcg(certFormat, qaDir + "certprofile-tcg.json");
      certprofileCaliptra(certFormat, qaDir + "certprofile-caliptra.json");
    }
  } // method generate

  private static void certprofileRootCa(
      CertFormat certFormat, String... destFilenames) {
    XijsonCertprofileType profile = getBaseProfile(
        "certprofile rootca", CertLevel.RootCA, "10y",
        KeypairGenMode.FORBIDDEM, AllowKeyMode.ALL_SIGN);

    // Subject
    addRdns(profile, rdn01(RDNAttributeType.C), rdn(RDNAttributeType.O), rdn01(RDNAttributeType.OU),
        rdn01(RDNAttributeType.SN), rdn(RDNAttributeType.CN));

    // Extensions
    List<ExtensionType> list = profile.extensions();

    list.add(createExtension(ExtensionID.subjectKeyIdentifier, true, false));

    // Extensions - basicConstraints
    list.add(createExtension(ExtensionID.basicConstraints, true, true));

    // Extensions - keyUsage
    list.add(createExtension(ExtensionID.keyUsage, true, true));
    last(list).setKeyUsage(createKeyUsage(
        new KeyUsage[]{KeyUsage.keyCertSign, KeyUsage.cRLSign},  null, profile.keyAlgorithms()));

    for (String destFilename : destFilenames) {
      marshall(certFormat, profile, destFilename, true);
    }
  } // method certprofileRootCa

  private static void certprofileCross(
      CertFormat certFormat, String... destFilenames) {
    XijsonCertprofileType profile = getBaseProfile("certprofile cross",
        CertLevel.CROSS, "10y", KeypairGenMode.FORBIDDEM, AllowKeyMode.ALL_SIGN);

    // Subject
    addRdns(profile, rdn01(RDNAttributeType.C), rdn01(RDNAttributeType.O),
        rdn01(RDNAttributeType.OU), rdn01(RDNAttributeType.SN), rdn(RDNAttributeType.CN));

    // Extensions
    List<ExtensionType> list = profile.extensions();
    ExtensionType extensionType = createExtension(
        ExtensionID.subjectKeyIdentifier, true, false);
    extensionType.setInRequest(TripleState.optional);
    list.add(extensionType);
    list.add(createExtension(ExtensionID.crlDistributionPoints, false, false));
    list.add(createExtension(ExtensionID.freshestCRL, false, false));

    // Extensions - basicConstraints
    extensionType = createExtension(ExtensionID.basicConstraints, true, true);
    extensionType.setInRequest(TripleState.optional);
    list.add(extensionType);

    // Extensions - AuthorityInfoAccess
    list.add(createExtension(ExtensionID.authorityInfoAccess, true, false));
    last(list).setAuthorityInfoAccess(createAuthorityInfoAccess());

    // Extensions - AuthorityKeyIdentifier
    list.add(createExtension(ExtensionID.authorityKeyIdentifier, true, false));

    // Extensions - keyUsage
    list.add(createExtension(ExtensionID.keyUsage, true, true));
    last(list).setKeyUsage(createKeyUsage(
        new KeyUsage[]{KeyUsage.keyCertSign, KeyUsage.cRLSign}, null, profile.keyAlgorithms()));

    for (String destFilename : destFilenames) {
      marshall(certFormat, profile, destFilename, true);
    }
  } // method certprofileCross

  private static void certprofileSubCa(
      CertFormat certFormat, String... destFilenames) {
    XijsonCertprofileType profile = getBaseProfile( "certprofile subca", CertLevel.SubCA, "8y",
        KeypairGenMode.FORBIDDEM, AllowKeyMode.ALL_SIGN);

    // Subject
    addRdns(profile, rdn01(RDNAttributeType.C), rdn(RDNAttributeType.O), rdn01(RDNAttributeType.OU),
        rdn01(RDNAttributeType.SN), rdn(RDNAttributeType.CN));

    // Extensions
    List<ExtensionType> list = profile.extensions();

    // Extensions - controls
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

    for (String destFilename : destFilenames) {
      marshall(certFormat, profile, destFilename, true);
    }
  } // method certprofileSubCa

  private static void certprofileOcsp(
      CertFormat certFormat, String... destFilenames) {
    XijsonCertprofileType profile = getBaseProfile(
        "certprofile ocsp", CertLevel.EndEntity, "5y",
        KeypairGenMode.INHERITCA, AllowKeyMode.ALL_SIGN);

    // Subject
    addRdns(profile, rdn01(RDNAttributeType.C), rdn01(RDNAttributeType.O),
        rdn01(RDNAttributeType.organizationIdentifier), rdn01(RDNAttributeType.OU),
        rdn01(RDNAttributeType.SN), rdn(RDNAttributeType.CN));

    // Extensions
    List<ExtensionType> list = profile.extensions();

    list.add(createExtension(ExtensionID.subjectKeyIdentifier, true, false));
    list.add(createExtension(ExtensionID.crlDistributionPoints, false, false));
    list.add(createExtension(ExtensionID.freshestCRL, false, false));
    list.add(createExtension(ExtensionID.ocspNoCheck, true, false));

    // Extensions - basicConstraints
    list.add(createExtension(ExtensionID.basicConstraints, true, true));

    // Extensions - AuthorityInfoAccess
    list.add(createExtension(ExtensionID.authorityInfoAccess, true, false));
    last(list).setAuthorityInfoAccess(createAuthorityInfoAccess());

    // Extensions - AuthorityKeyIdentifier
    list.add(createExtension(ExtensionID.authorityKeyIdentifier, true, false));

    // Extensions - keyUsage
    list.add(createExtension(ExtensionID.keyUsage, true, true));
    last(list).setKeyUsage(createKeyUsage( new KeyUsage[]{KeyUsage.contentCommitment}, null,
        profile.keyAlgorithms()));

    // Extensions - extendedKeyUsage
    list.add(createExtension(ExtensionID.extendedKeyUsage, true, false));
    last(list).setExtendedKeyUsage(createExtendedKeyUsage(
        new ExtendedKeyUsageID[]{ExtendedKeyUsageID.OCSPSigning}, null));

    for (String destFilename : destFilenames) {
      marshall(certFormat, profile, destFilename, true);
    }
  } // method certprofileOcsp

  private static void certprofileScep(
      CertFormat certFormat, String desc, KeyUsage[] keyUsages, String... destFilenames) {
    XijsonCertprofileType profile = getBaseProfile(desc,
        CertLevel.EndEntity, "5y", KeypairGenMode.FIRST_ALLOWED_KEY, AllowKeyMode.RSA);

    // Subject
    addRdns(profile, rdn01(RDNAttributeType.C), rdn01(RDNAttributeType.O),
        rdn01(RDNAttributeType.OU), rdn01(RDNAttributeType.SN), rdn(RDNAttributeType.CN));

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
    last(list).setKeyUsage(createKeyUsage(keyUsages, null, profile.keyAlgorithms()));

    for (String destFilename : destFilenames) {
      marshall(certFormat, profile, destFilename, true);
    }
  } // method certprofileScep

  private static void certprofileSmime(
      CertFormat certFormat, boolean legacy, String... destFilenames) {
    String desc = legacy ? "certprofile s/mime legacy" : "certprofile s/mime";
    XijsonCertprofileType profile = getBaseProfile(desc, CertLevel.EndEntity,
        "5y", KeypairGenMode.INHERITCA, AllowKeyMode.ALL);

    // Subject
    addRdns(profile, rdn(RDNAttributeType.C), rdn(RDNAttributeType.O), rdn01(RDNAttributeType.OU));

    RdnType emailRdn = rdn(RDNAttributeType.emailAddress, legacy ? 1 : 0,
        legacy ? 1 : 0, null, null, GeneralNameTag.rfc822Name);
    addRdns(profile, emailRdn);

    addRdns(profile, rdn01(RDNAttributeType.SN), rdn(RDNAttributeType.CN));

    // Extensions
    // Extensions - controls
    List<ExtensionType> list = profile.extensions();
    list.add(createExtension(ExtensionID.subjectKeyIdentifier, true, false));
    list.add(createExtension(ExtensionID.crlDistributionPoints, false, false));
    list.add(createExtension(ExtensionID.freshestCRL, false, false));

    // Extensions - SubjectAltNames
    list.add(createExtension(ExtensionID.subjectAlternativeName, true, false));
    last(list).setInRequest(TripleState.optional);
    GeneralNameType san = new GeneralNameType(List.of(GeneralNameTag.rfc822Name));
    last(list).setSubjectAltName(san);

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
    list.add(createExtension(ExtensionID.extendedKeyUsage, true, false));
    last(list).setExtendedKeyUsage(createExtendedKeyUsage(
        new ExtendedKeyUsageID[]{ExtendedKeyUsageID.emailProtection}, null));

    if (certFormat == CertFormat.X509) {
      // Extensions - SMIMECapabilities
      list.add(createExtension(ExtensionID.smimeCapabilities, true, false));
      last(list).setSmimeCapabilities(createSmimeCapabilities());
    }

    for (String destFilename : destFilenames) {
      marshall(certFormat, profile, destFilename, true);
    }
  } // method certprofileSmime

  private static void certprofileTlsEdwardsOrMontgomery(
      CertFormat certFormat, String destFilename, boolean edwards, boolean curve25519) {
    String desc = "certprofile tls with " + (edwards ? "edwards " : "montmomery ") +
        (curve25519 ? "25519" : "448") + " curves";

    XijsonCertprofileType profile =
        getEeBaseProfileForEdwardsOrMontgomeryCurves( desc, "2y", edwards, curve25519);

    // Subject
    addRdns(profile, rdn01(RDNAttributeType.C), rdn01(RDNAttributeType.O),
        rdn01(RDNAttributeType.OU), rdn01(RDNAttributeType.SN),
        rdn(RDNAttributeType.CN, 1, 1, REGEX_FQDN, null, GeneralNameTag.DNSName));

    // Extensions
    // Extensions - controls
    List<ExtensionType> list = profile.extensions();
    list.add(createExtension(ExtensionID.subjectKeyIdentifier, true, false));
    list.add(createExtension(ExtensionID.crlDistributionPoints, false, false));
    list.add(createExtension(ExtensionID.freshestCRL, false, false));

    // Extensions - SubjectAltNames
    list.add(createExtension(ExtensionID.subjectAlternativeName, true, false));
    last(list).setInRequest(TripleState.optional);
    GeneralNameType san = new GeneralNameType(Arrays.asList(
        GeneralNameTag.DNSName, GeneralNameTag.IPAddress));
    last(list).setSubjectAltName(san);

    // Extensions - basicConstraints
    list.add(createExtension(ExtensionID.basicConstraints, true, true));

    // Extensions - AuthorityInfoAccess
    list.add(createExtension(ExtensionID.authorityInfoAccess, true, false));
    last(list).setAuthorityInfoAccess(createAuthorityInfoAccess());

    // Extensions - AuthorityKeyIdentifier
    list.add(createExtension(ExtensionID.authorityKeyIdentifier, true, false));

    // Extensions - extendedKeyUsage
    list.add(createExtension(ExtensionID.extendedKeyUsage, true, false));
    last(list).setExtendedKeyUsage(createExtendedKeyUsage(
        new ExtendedKeyUsageID[]{ExtendedKeyUsageID.serverAuth, ExtendedKeyUsageID.clientAuth},
        null));

    marshall(certFormat, profile, destFilename, true);
  } // method certprofileTlsEdwardsOrMontgomery

  private static void certprofileTls(
      CertFormat certFormat, String destFilename, KeyUsageMode keyUsageMode,
      KeypairGenMode keypairGenMode, AllowKeyMode... modes) {
    certprofileTls(certFormat, new String[]{destFilename}, keyUsageMode, keypairGenMode, modes);
  }

  private static void certprofileTls(
      CertFormat certFormat, String[] destFilenames, KeyUsageMode keyUsageMode,
      KeypairGenMode keypairGenMode, AllowKeyMode... modes) {
    String desc = "certprofile tls";
    if (keyUsageMode == KeyUsageMode.SIGN_ONLY) {
      desc += " sign";
    } else if (keyUsageMode == KeyUsageMode.ENC_ONLY) {
      desc += " enc";
    }

    XijsonCertprofileType profile = getBaseProfile(desc, CertLevel.EndEntity,
        "5y", keypairGenMode, modes);

    // Subject
    addRdns(profile, rdn01(RDNAttributeType.C), rdn01(RDNAttributeType.O),
        rdn01(RDNAttributeType.OU), rdn01(RDNAttributeType.SN),
        rdn(RDNAttributeType.CN, 1, 1, REGEX_FQDN, null, GeneralNameTag.DNSName));

    // Extensions
    // Extensions - controls
    List<ExtensionType> list = profile.extensions();
    list.add(createExtension(ExtensionID.subjectKeyIdentifier, true, false));
    list.add(createExtension(ExtensionID.crlDistributionPoints, false, false));
    list.add(createExtension(ExtensionID.freshestCRL, false, false));

    // Extensions - SubjectAltNames
    list.add(createExtension(ExtensionID.subjectAlternativeName, true, false));
    last(list).setInRequest(TripleState.optional);
    GeneralNameType san = new GeneralNameType(Arrays.asList(
        GeneralNameTag.DNSName, GeneralNameTag.IPAddress));
    last(list).setSubjectAltName(san);

    // Extensions - basicConstraints
    list.add(createExtension(ExtensionID.basicConstraints, true, true));

    // Extensions - AuthorityInfoAccess
    list.add(createExtension(ExtensionID.authorityInfoAccess, true, false));
    last(list).setAuthorityInfoAccess(createAuthorityInfoAccess());

    // Extensions - AuthorityKeyIdentifier
    list.add(createExtension(ExtensionID.authorityKeyIdentifier, true, false));

    // Extensions - keyUsage
    KeyUsage[] usages;
    if (keyUsageMode == KeyUsageMode.ENC_ONLY) {
      usages = new KeyUsage[] {KeyUsage.dataEncipherment, KeyUsage.keyEncipherment};
    } else if (keyUsageMode == KeyUsageMode.SIGN_ONLY) {
      usages = new KeyUsage[] {KeyUsage.digitalSignature};
    } else {
      usages = new KeyUsage[] {KeyUsage.digitalSignature,
          KeyUsage.dataEncipherment, KeyUsage.keyEncipherment, KeyUsage.keyAgreement};
    }

    list.add(createExtension(ExtensionID.keyUsage, true, true));
    last(list).setKeyUsage(createKeyUsage(usages, null, profile.keyAlgorithms()));

    // Extensions - extendedKeyUsage
    list.add(createExtension(ExtensionID.extendedKeyUsage, true, false));
    last(list).setExtendedKeyUsage(createExtendedKeyUsage(
        new ExtendedKeyUsageID[]{ExtendedKeyUsageID.serverAuth},
        new ExtendedKeyUsageID[]{ExtendedKeyUsageID.clientAuth}));

    for (String destFilename : destFilenames) {
      marshall(certFormat, profile, destFilename, true);
    }
  } // method certprofileTls

  private static void certprofileTlsC(
      CertFormat certFormat, String... destFilenames) {
    XijsonCertprofileType profile = getBaseProfile(
        "certprofile tls-c", CertLevel.EndEntity, "5y",
        KeypairGenMode.FIRST_ALLOWED_KEY, AllowKeyMode.ALL);

    // Subject
    addRdns(profile, rdn01(RDNAttributeType.C), rdn01(RDNAttributeType.O),
        rdn01(RDNAttributeType.OU), rdn01(RDNAttributeType.SN), rdn(RDNAttributeType.CN));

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

    // Extensions - extendedKeyUsage
    list.add(createExtension(ExtensionID.extendedKeyUsage, true, false));
    last(list).setExtendedKeyUsage(createExtendedKeyUsage(
        new ExtendedKeyUsageID[]{ExtendedKeyUsageID.clientAuth}, null));

    for (String destFilename : destFilenames) {
      marshall(certFormat, profile, destFilename, true);
    }
  } // method certprofileTlsC

  private static void certprofileMaxTime(
      CertFormat certFormat, String destFilename) {
    XijsonCertprofileType profile = getBaseProfile( "certprofile max-time", CertLevel.EndEntity,
        "UNDEFINED", KeypairGenMode.INHERITCA, AllowKeyMode.ALL);

    // Subject
    addRdns(profile, rdn01(RDNAttributeType.C), rdn01(RDNAttributeType.O),
        rdn01(RDNAttributeType.OU), rdn01(RDNAttributeType.SN),
        rdn(RDNAttributeType.CN, 1, 1, ":FQDN", null));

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
  } // method certprofileMaxTime

  private static void certprofileMicrosoft(
      CertFormat certFormat, String... destFilenames) {
    XijsonCertprofileType profile = getBaseProfile(
        "certprofile microsoft", CertLevel.EndEntity, "5y",
        KeypairGenMode.INHERITCA, AllowKeyMode.ALL);

    // Subject
    addRdns(profile, rdn01(RDNAttributeType.C), rdn01(RDNAttributeType.O),
        rdn01(RDNAttributeType.OU), rdn01(RDNAttributeType.SN), rdn(RDNAttributeType.CN));

    // Extensions
    List<ExtensionType> list = profile.extensions();

    list.add(createExtension(ExtensionID.subjectKeyIdentifier, true, false));
    list.add(createExtension(ExtensionID.crlDistributionPoints, false, false));
    list.add(createExtension(ExtensionID.freshestCRL, false, false));
    list.add(createExtension(ExtensionID.ocspNoCheck, true, false));

    // Extensions - basicConstraints
    list.add(createExtension(ExtensionID.basicConstraints, true, true));

    // Extensions - AuthorityInfoAccess
    list.add(createExtension(ExtensionID.authorityInfoAccess, true, false));
    last(list).setAuthorityInfoAccess(createAuthorityInfoAccess());

    // Extensions - AuthorityKeyIdentifier
    list.add(createExtension(ExtensionID.authorityKeyIdentifier, true, false));

    // Extensions - Microsoft Certificate Template Name
    list.add(createExtension(ExtensionID.microsoft_CertificateTemplateName, true, false));
    last(list).setMicrosoftCertificateTemplateName(
        new ExtensionValueConf.MicrosoftCertificateTemplateName(
            ExtensionValueConf.MicrosoftCertificateTemplateName.NameType.BMPString,
            "MyCertTemplateName"));

    // Extensions - Microsoft Certificate Template Information
    list.add(createExtension(ExtensionID.microsoft_CertificateTemplateInformation, true, false));
    last(list).setMicrosoftCertificateTemplateInformation(
        new ExtensionValueConf.MicrosoftCertificateTemplateInformation(
            new Asn1Oid("1.2.3.4.5"), null, null));

    // Extensions - Microsoft SID
    list.add(createExtension(ExtensionID.microsoft_SID, true, false));
    last(list).setMicrosoftSID(new ExtensionValueConf.MicrosoftSID(
        List.of(1L), List.of(5L)));

    for (String destFilename : destFilenames) {
      marshall(certFormat, profile, destFilename, true);
    }
  } // method certprofileMicrosoft

  private static void certprofileGMT0015(
      CertFormat certFormat, String... destFilenames) {
    XijsonCertprofileType profile = getBaseProfile(
        "certprofile GM/T 0015-2023", CertLevel.EndEntity, "5y",
        KeypairGenMode.INHERITCA, AllowKeyMode.ALL);

    // Subject
    addRdns(profile, rdn01(RDNAttributeType.C), rdn01(RDNAttributeType.O),
        rdn01(RDNAttributeType.OU), rdn01(RDNAttributeType.SN), rdn(RDNAttributeType.CN));

    // Extensions
    List<ExtensionType> list = profile.extensions();

    list.add(createExtension(ExtensionID.subjectKeyIdentifier, true, false));
    list.add(createExtension(ExtensionID.crlDistributionPoints, false, false));
    list.add(createExtension(ExtensionID.freshestCRL, false, false));
    list.add(createExtension(ExtensionID.ocspNoCheck, true, false));

    // Extensions - basicConstraints
    list.add(createExtension(ExtensionID.basicConstraints, true, true));

    // Extensions - AuthorityInfoAccess
    list.add(createExtension(ExtensionID.authorityInfoAccess, true, false));
    last(list).setAuthorityInfoAccess(createAuthorityInfoAccess());

    // Extensions - AuthorityKeyIdentifier
    list.add(createExtension(ExtensionID.authorityKeyIdentifier, true, false));

    // Extensions - CN
    list.add(createExtension(ExtensionID.CN_residentIdCardNumber, true, false));
    list.add(createExtension(ExtensionID.CN_passportNumber, true, false));
    list.add(createExtension(ExtensionID.CN_socialInsuranceNumber, true, false));
    list.add(createExtension(ExtensionID.CN_UnifiedSocialCreditCode, true, false));

    for (String destFilename : destFilenames) {
      marshall(certFormat, profile, destFilename, true);
    }
  } // method certprofileGMT0015

  private static void certprofileRfc3739(
      CertFormat certFormat, String... destFilenames) {
    XijsonCertprofileType profile = getBaseProfile(
        "certprofile RFC 3739", CertLevel.EndEntity, "5y",
        KeypairGenMode.FIRST_ALLOWED_KEY, AllowKeyMode.ALL);

    // Subject
    addRdns(profile, rdn01(RDNAttributeType.C), rdn01(RDNAttributeType.O),
        rdn01(RDNAttributeType.OU), rdn01(RDNAttributeType.SN), rdn(RDNAttributeType.CN));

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

    if (certFormat == CertFormat.X509) {
      // Extensions - Biometric Info
      list.add(createExtension(ExtensionID.biometricInfo, true, false));
      ExtensionValueConf.BiometricInfo bInfo = new ExtensionValueConf.BiometricInfo(
          Arrays.asList(ExtensionValueConf.BiometricInfo.BiometricType.picture,
              ExtensionValueConf.BiometricInfo.BiometricType.handwrittenSignature),
          Arrays.asList(HashAlgo.SHA256, HashAlgo.SHA384),
          TripleState.required);
      last(list).setInRequest(TripleState.required);
      last(list).setBiometricInfo(bInfo);
    }

    // Extensions - SubjectDirectoryAttributes
    list.add(createExtension(ExtensionID.subjectDirectoryAttributes, true, false));
    last(list).setInRequest(TripleState.required);
    ExtensionValueConf.SubjectDirectoryAttributes sdAttrs =
        new ExtensionValueConf.SubjectDirectoryAttributes(
            Arrays.asList(
                AttributeType.gender.mainAlias(),
                AttributeType.dateOfBirth.mainAlias(),
                AttributeType.placeOfBirth.mainAlias(),
                AttributeType.countryOfResidence.mainAlias(),
                AttributeType.countryOfCitizenship.mainAlias()
        ));
    last(list).setSubjectDirectoryAttributes(sdAttrs);

    for (String destFilename : destFilenames) {
      marshall(certFormat, profile, destFilename, true);
    }
  } // method certprofileRfc3739

  private static void certprofileRfc9608(
      CertFormat certFormat, String... destFilenames) {
    XijsonCertprofileType profile = getBaseProfile(
        "certprofile RFC 9608", CertLevel.EndEntity, "5y",
        KeypairGenMode.FIRST_ALLOWED_KEY, AllowKeyMode.ALL);

    // Subject
    addRdns(profile, rdn01(RDNAttributeType.C), rdn01(RDNAttributeType.O),
        rdn01(RDNAttributeType.OU), rdn01(RDNAttributeType.SN), rdn(RDNAttributeType.CN));

    // Extensions
    List<ExtensionType> list = profile.extensions();

    list.add(createExtension(ExtensionID.subjectKeyIdentifier, true, false));

    // Extensions - basicConstraints
    list.add(createExtension(ExtensionID.basicConstraints, true, true));

    // Extensions - AuthorityKeyIdentifier
    list.add(createExtension(ExtensionID.authorityKeyIdentifier, true, false));

    // Extensions - keyUsage
    list.add(createExtension(ExtensionID.keyUsage, true, true));
    last(list).setKeyUsage(createKeyUsage(
        new KeyUsage[]{KeyUsage.digitalSignature, KeyUsage.dataEncipherment,
            KeyUsage.keyEncipherment, KeyUsage.keyAgreement}, null, profile.keyAlgorithms()));

    // Extensions - noRevAvail
    list.add(createExtension(ExtensionID.noRevAvail, true, false));

    for (String destFilename : destFilenames) {
      marshall(certFormat, profile, destFilename, true);
    }
  } // method certprofileRfc3739

  private static void certprofileSpdm(
      CertFormat certFormat, String... destFilenames) {
    XijsonCertprofileType profile = getBaseProfile(
        "certprofile SPDM", CertLevel.EndEntity, "5y",
        KeypairGenMode.FIRST_ALLOWED_KEY, AllowKeyMode.ALL);

    // Subject
    addRdns(profile, rdn01(RDNAttributeType.C), rdn01(RDNAttributeType.O),
        rdn01(RDNAttributeType.OU), rdn01(RDNAttributeType.SN), rdn(RDNAttributeType.CN));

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

    // Extensions - extendedKeyUsage
    list.add(createExtension(ExtensionID.extendedKeyUsage, true, false));
    last(list).setExtendedKeyUsage(createExtendedKeyUsage(
        new ExtendedKeyUsageID[]{ExtendedKeyUsageID.DMTF_eku_requestor_auth,
            ExtendedKeyUsageID.DMTF_eku_responder_auth}, null));

    // SubjectAltNames
    list.add(createExtension(ExtensionID.subjectAltName, true, false));
    GeneralNameType gn = new GeneralNameType(List.of(GeneralNameTag.DMTFDeviceInfo));
    last(list).setSubjectAltName(gn);

    // SPDM extension
    list.add(createExtension(ExtensionID.SPDM_Extension, true, false));
    ExtensionValueConf.SpdmCertOids spdmCertOids = new ExtensionValueConf.SpdmCertOids(
        List.of(new ExtensionValueConf.SpdmCertOid("DMTF-hardware-identity"),
            new ExtensionValueConf.SpdmCertOid("DMTF-mutable-certificate"),
            new ExtensionValueConf.SpdmCertOid("1.2.3.4")));

    last(list).setSpdmCertOids(spdmCertOids);

    for (String destFilename : destFilenames) {
      marshall(certFormat, profile, destFilename, true);
    }
  } // method certprofileSpdm

  private static void certprofileTcg(
      CertFormat certFormat, String... destFilenames) {
    XijsonCertprofileType profile = getBaseProfile(
        "certprofile TCG", CertLevel.EndEntity, "5y",
        KeypairGenMode.FIRST_ALLOWED_KEY, AllowKeyMode.ALL);
    profile.setMaxSize(12000);

    // Subject
    addRdns(profile, rdn01(RDNAttributeType.C), rdn01(RDNAttributeType.O),
        rdn01(RDNAttributeType.OU), rdn01(RDNAttributeType.SN), rdn(RDNAttributeType.CN));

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

    // SubjectAltNames
    list.add(createExtension(ExtensionID.subjectAltName, true, false));
    GeneralNameType gn = new GeneralNameType(List.of(GeneralNameTag.tcgPlatformIdentifier));
    last(list).setSubjectAltName(gn);

    // Extensions - SubjectDirectoryAttributes
    list.add(createExtension(ExtensionID.subjectDirectoryAttributes, true, false));
    last(list).setInRequest(TripleState.required);
    ExtensionValueConf.SubjectDirectoryAttributes sdAttrs =
        new ExtensionValueConf.SubjectDirectoryAttributes(List.of(
            AttributeType.tcg_at_tcgPlatformSpecification.mainAlias(),
            AttributeType.tcg_at_tcgCredentialSpecification.mainAlias(),
            AttributeType.tcg_at_tcgCredentialType.mainAlias(),
            AttributeType.tcg_at_platformConfiguration_v3.mainAlias(),
            AttributeType.tcg_at_platformConfigUri_v3.mainAlias(),
            AttributeType.tcg_at_previousPlatformCertificates.mainAlias(),
            AttributeType.tcg_at_tbbSecurityAssertions_v3.mainAlias(),
            AttributeType.tcg_at_cryptographicAnchors.mainAlias(),
            AttributeType.tcg_at_platformOwnership.mainAlias(),
            AttributeType.tcg_at_manufacturingAssertions.mainAlias()
        ));
    last(list).setSubjectDirectoryAttributes(sdAttrs);

    for (String destFilename : destFilenames) {
      marshall(certFormat, profile, destFilename, true);
    }
  } // method certprofileTcg

  private static void certprofileCaliptra(
      CertFormat certFormat, String... destFilenames) {
    XijsonCertprofileType profile = getBaseProfile( "certprofile Caliptra IDEVID",
        CertLevel.SubCA, "UNDEFINED", KeypairGenMode.FORBIDDEM, AllowKeyMode.ALL_SIGN);

    // Subject
    // TODO: compute serial number over public key
    addRdns(profile, rdn01(RDNAttributeType.SN), rdn(RDNAttributeType.CN));

    // Extensions
    List<ExtensionType> list = profile.extensions();

    // Extensions - controls
    ExtensionType extensionType =
        createExtension(ExtensionID.subjectKeyIdentifier, true, false);
    SubjectKeyIdControl skControl = new SubjectKeyIdControl(
        SubjectKeyIdControl.SubjectKeyIdentifierMethod.METHOD1,
        "SHA256", SubjectKeyIdControl.TruncateMethod.RIGHT, 20);
    extensionType.setSubjectKeyId(skControl);
    list.add(extensionType);

    // Extensions - basicConstraints
    list.add(createExtension(ExtensionID.basicConstraints, true, true));
    last(list).setBasicConstraints(createBasicConstraints(4));

    // Extensions - AuthorityKeyIdentifier
    list.add(createExtension(ExtensionID.authorityKeyIdentifier, true, false));

    // Extensions - keyUsage
    list.add(createExtension(ExtensionID.keyUsage, true, true));
    last(list).setKeyUsage(createKeyUsage(
        new KeyUsage[]{KeyUsage.keyCertSign}, null, profile.keyAlgorithms()));

    // Extensions - DICE ueid
    list.add(createExtension(ExtensionID.dice_ueid, true, false));
    last(list).setInRequest(TripleState.required);

    for (String destFilename : destFilenames) {
      marshall(certFormat, profile, destFilename, true);
    }
  } // method certprofileCaliptra

  private static void certprofileOthernames(
      CertFormat certFormat, String... destFilenames) {
    XijsonCertprofileType profile = getBaseProfile(
        "certprofile OtherNames", CertLevel.EndEntity, "5y",
        KeypairGenMode.FIRST_ALLOWED_KEY, AllowKeyMode.ALL);

    // Subject
    addRdns(profile, rdn01(RDNAttributeType.C), rdn01(RDNAttributeType.O),
        rdn01(RDNAttributeType.OU), rdn01(RDNAttributeType.SN), rdn(RDNAttributeType.CN));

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

    // Extensions - SubjectAltNames
    list.add(createExtension(ExtensionID.subjectAlternativeName, true, false));
    last(list).setInRequest(TripleState.required);

    GeneralNameType san = new GeneralNameType(
        List.of(GeneralNameTag.smtpUTF8Mailbox, GeneralNameTag.MACAddress,
            GeneralNameTag.hardwareModuleName,
            GeneralNameTag.ofOid(new Asn1Oid("1.2.3.4.5"))));
    last(list).setSubjectAltName(san);

    for (String destFilename : destFilenames) {
      marshall(certFormat, profile, destFilename, true);
    }
  } // method certprofileOthernames
}
