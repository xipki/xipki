// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.ca.certprofile.demo;

import org.xipki.ca.api.profile.CertprofileValidator;
import org.xipki.ca.api.profile.ctrl.CertDomain;
import org.xipki.ca.api.profile.ctrl.CertLevel;
import org.xipki.ca.certprofile.xijson.XijsonCertprofile;
import org.xipki.ca.certprofile.xijson.conf.ExtensionType;
import org.xipki.ca.certprofile.xijson.conf.GeneralNameType;
import org.xipki.ca.certprofile.xijson.conf.RdnType;
import org.xipki.ca.certprofile.xijson.conf.XijsonCertprofileType;
import org.xipki.codec.json.JsonTxtBuilder;
import org.xipki.codec.util.IoUtil;
import org.xipki.crypto.core.CertFormat;
import org.xipki.crypto.core.SignAlgo;
import org.xipki.pkix.cert.KeyUsage;
import org.xipki.pkix.cert.id.ExtendedKeyUsageID;
import org.xipki.pkix.cert.id.ExtensionID;
import org.xipki.pkix.cert.id.GeneralNameTag;
import org.xipki.pkix.cert.id.RDNAttributeType;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.Locale;

/**
 * Builder to create json configuration.
 *
 * @author Lijun Liao (xipki)
 */

public class ProfileConfBuilder extends ExtensionConfBuilder {

  protected static final String qa_cab_dir  =
      "assemblies/xipki-qa/src/assembly/unfiltered/x509/xipki-qa-cli/qa/cab/certprofile/";
  protected static final String REGEX_FQDN = ":FQDN";

  /** Directory of the certificate profiles in the QA assembly, ends with '/'. */
  protected static String qaDir(CertFormat certFormat) {
    return "assemblies/xipki-qa/src/assembly/unfiltered/" + lowerName(certFormat)
        + "/xipki-qa-cli/qa/certprofile/";
  }

  /** Directory of the certificate profiles in the setup assembly, ends with '/'. */
  protected static String mgmtDir(CertFormat certFormat) {
    return "assemblies/xipki-setup/src/assembly/unfiltered/" + lowerName(certFormat)
        + "/xipki-mgmt-cli/xipki/ca-setup/certprofile/";
  }

  private static String lowerName(CertFormat certFormat) {
    return certFormat.name().toLowerCase(Locale.ROOT);
  }

  /**
   * Validates the profile and writes it to the file. A profile which is not valid for the given
   * format is not written.
   */
  protected static void marshall(
      CertFormat certFormat, XijsonCertprofileType profile, String filename, boolean validate) {
    try {
      String json = new JsonTxtBuilder(80).doToJson(profile.toCodec()) + "\n";

      if (validate) {
        XijsonCertprofile profileObj = new XijsonCertprofile();
        profileObj.initialize(certFormat, json);
        CertprofileValidator.validate(profileObj);
      }

      Path path = Paths.get(filename);
      IoUtil.mkdirsParent(path);
      Files.write(path, json.getBytes(StandardCharsets.UTF_8));
      System.out.println("Generated certprofile in " + filename);
    } catch (Exception ex) {
      throw new IllegalStateException("error while generating certprofile in " + filename, ex);
    }
  } // method marshal

  protected static XijsonCertprofileType getBaseCabSubscriberProfile(String desc) {
    XijsonCertprofileType profile = getBaseCabProfile(desc, CertLevel.EndEntity, "397d");

    //profile.setNotAfterMode(NotAfterMode.BY_CA);

    // Extensions
    // Extensions - controls
    List<ExtensionType> list = profile.extensions();
    list.add(createExtension(ExtensionID.subjectKeyIdentifier, true, false));
    list.add(createExtension(ExtensionID.crlDistributionPoints, false, false));

    // Extensions - SubjectAltNames
    list.add(createExtension(ExtensionID.subjectAltName, true, false));
    GeneralNameType san = new GeneralNameType(
        Arrays.asList(GeneralNameTag.DNSName, GeneralNameTag.IPAddress));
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
            KeyUsage.keyEncipherment}, null, profile.keyAlgorithms()));

    // Extensions - extendedKeyUsage
    list.add(createExtension(ExtensionID.extKeyUsage, true, false));
    last(list).setExtendedKeyUsage(createExtendedKeyUsage(
        new ExtendedKeyUsageID[]{ExtendedKeyUsageID.serverAuth},
        new ExtendedKeyUsageID[]{ExtendedKeyUsageID.clientAuth}));

    // Extensions - CTLog
    list.add(createExtension(ExtensionID.signedCertificateTimestampList, true, false));

    return profile;
  } // method getBaseCabSubscriberProfile

  protected static RdnType rdn(RDNAttributeType type) {
    return rdn(type, 1, 1, null, null);
  }

  protected static RdnType rdn01(RDNAttributeType type) {
    return rdn(type, 0, 1, null, null);
  }

  protected static RdnType rdn(RDNAttributeType type, int min, int max) {
    return rdn(type, min, max, null, null);
  }

  protected static RdnType rdn(RDNAttributeType type, int min, int max, String regex) {
    return rdn(type, min, max, regex, null);
  }

  protected static RdnType rdn(
      RDNAttributeType type, int min, int max, String regex, String value) {
    return rdn(type, min, max, regex, value, null);
  }

  protected static RdnType rdn(
      RDNAttributeType type, int min, int max, String regex, String value, GeneralNameTag toSAN) {
    RdnType ret = new RdnType(type, value, min, max);
    ret.setRegex(regex);
    ret.setToSAN(toSAN);
    return ret;
  } // method createRdn

  protected static RdnType rdn(RDNAttributeType type, String regex, String value) {
    RdnType ret = new RdnType(type, value, null, null);
    ret.setRegex(regex);
    return ret;
  } // method createRdn

  protected static XijsonCertprofileType getBaseCabProfile(
      String description, CertLevel certLevel, String validity) {
    XijsonCertprofileType profile = new XijsonCertprofileType();

    profile.setMetadata(createDescription(description));

    profile.setCertDomain(CertDomain.CABForumBR);
    profile.setCertLevel(certLevel);
    profile.setMaxSize(8400);
    profile.setValidity(validity);
    profile.setNotBeforeTime("current");

    if (certLevel == CertLevel.EndEntity) {
      profile.setKeypairGeneration(BuilderUtil.createKeypairGenControl(
          KeypairGenMode.INHERITCA, null));
    }

    // SignatureAlgorithms
    List<SignAlgo> algos = Arrays.asList(SignAlgo.RSA_SHA256, SignAlgo.RSA_SHA384,
        SignAlgo.RSA_SHA512, SignAlgo.ECDSA_SHA256, SignAlgo.ECDSA_SHA384, SignAlgo.ECDSA_SHA512,
        SignAlgo.RSAPSS_SHA256, SignAlgo.RSAPSS_SHA384, SignAlgo.RSAPSS_SHA512);
    profile.setSignatureAlgorithms(algos);

    // Subject
    profile.setSubject(new ArrayList<>());

    // Key
    profile.setKeyAlgorithms(BuilderUtil.createKeyAlgorithmTypes(
        AllowKeyMode.RSA, AllowKeyMode.EC_SECP));

    return profile;
  } // method getBaseCabProfile

  protected static XijsonCertprofileType getBaseProfile(
      String description, CertLevel certLevel, String validity,
      KeypairGenMode keypairGenMode, AllowKeyMode... allowedKeyMode) {
    return getBaseProfile(description, certLevel, validity,
        false, keypairGenMode, allowedKeyMode);
  }

  protected static XijsonCertprofileType getBaseProfile(
      String description, CertLevel certLevel, String validity, boolean useMidnightNotBefore,
      KeypairGenMode keypairGenMode, AllowKeyMode... allowedKeyModes) {
    XijsonCertprofileType profile = new XijsonCertprofileType();

    profile.setMetadata(createDescription(description));

    profile.setCertLevel(certLevel);
    profile.setMaxSize(8400);
    profile.setValidity(validity);
    profile.setNotBeforeTime(useMidnightNotBefore ? "midnight" : "current");

    if (certLevel == CertLevel.EndEntity) {
      profile.setKeypairGeneration(BuilderUtil.createKeypairGenControl( keypairGenMode,
          allowedKeyModes == null || allowedKeyModes.length == 0
              ? AllowKeyMode.RSA : allowedKeyModes[0]));
    }

    // SignatureAlgorithms
    List<SignAlgo> algos = Arrays.asList( SignAlgo.RSA_SHA256,
        SignAlgo.RSA_SHA384, SignAlgo.RSA_SHA512, SignAlgo.ECDSA_SHA256, SignAlgo.ECDSA_SHA384,
        SignAlgo.ECDSA_SHA512, SignAlgo.RSAPSS_SHA256, SignAlgo.RSAPSS_SHA384,
        SignAlgo.RSAPSS_SHA512, SignAlgo.ECDSA_SHAKE128, SignAlgo.ECDSA_SHAKE256,
        SignAlgo.RSAPSS_SHAKE128, SignAlgo.RSAPSS_SHAKE256,
        SignAlgo.ED25519, SignAlgo.ED448, SignAlgo.SM2_SM3);

    // profile.setSignatureAlgorithms(algos);

    // Subject
    profile.setSubject(new ArrayList<>());

    // Key
    profile.setKeyAlgorithms(BuilderUtil.createKeyAlgorithmTypes(allowedKeyModes));

    return profile;
  } // method getBaseProfile

  protected static XijsonCertprofileType getEeBaseProfileForEdwardsOrMontgomeryCurves(
      String description, String validity, boolean edwards, boolean curve25519) {
    XijsonCertprofileType profile = new XijsonCertprofileType();

    profile.setMetadata(createDescription(description));

    profile.setCertLevel(CertLevel.EndEntity);
    profile.setMaxSize(8400);
    profile.setValidity(validity);
    profile.setNotBeforeTime("current");

    AllowKeyMode allowKeyMode;
    if (edwards) {
      allowKeyMode = curve25519 ? AllowKeyMode.ED25519 : AllowKeyMode.ED448;
    } else {
      allowKeyMode = curve25519 ? AllowKeyMode.X25519 : AllowKeyMode.X448;
    }

    profile.setKeypairGeneration(BuilderUtil.createKeypairGenControl(
        KeypairGenMode.FIRST_ALLOWED_KEY, allowKeyMode));

    // SignatureAlgorithm
    List<SignAlgo> algos = Arrays.asList( SignAlgo.ED25519, SignAlgo.ED448);

    profile.setSignatureAlgorithms(algos);

    // Subject
    profile.setSubject(new ArrayList<>());

    // public key
    profile.setKeyAlgorithms(BuilderUtil.createKeyAlgorithmTypes(allowKeyMode));

    // KeyUsage
    KeyUsage[] usages = edwards
        ? new KeyUsage[]{KeyUsage.digitalSignature, KeyUsage.contentCommitment}
        : new KeyUsage[]{KeyUsage.keyAgreement};

    List<ExtensionType> extensions = profile.extensions();
    extensions.add(createExtension(ExtensionID.keyUsage, true, true));
    last(extensions).setKeyUsage(createKeyUsage(usages, null, profile.keyAlgorithms()));

    return profile;
  } // method getEeBaseProfileForEdwardsOrMontgomeryCurves

  protected static <T> T last(List<T> list) {
    if (list == null || list.isEmpty()) {
      return null;
    } else {
      return list.get(list.size() - 1);
    }
  } // method last

  protected static void addRdns(XijsonCertprofileType profile, RdnType... rdns) {
    List<RdnType> list = profile.subject();
    Collections.addAll(list, rdns);
  }

}
