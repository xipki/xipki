// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.ca.server;

import org.xipki.asn1.x509.AccessDescription;
import org.xipki.asn1.x509.SubjectInfoAccessSyntax;
import org.xipki.c509.ext.C509AccessDescription;
import org.xipki.c509.ext.C509InfoAccess;
import org.xipki.c509.name.C509GeneralName;
import org.xipki.c509.registry.ConstAccessMethod;
import org.xipki.ca.api.profile.BadCertTemplateException;
import org.xipki.ca.api.profile.Certprofile;
import org.xipki.ca.api.profile.CertprofileException;
import org.xipki.ca.api.profile.ExtensionValueBundle;
import org.xipki.ca.api.profile.ExtensionValues;
import org.xipki.ca.api.profile.ProfileUtil;
import org.xipki.ca.api.profile.SubjectInfo;
import org.xipki.ca.api.profile.ctrl.CertDomain;
import org.xipki.ca.api.profile.ctrl.CertLevel;
import org.xipki.ca.api.profile.ctrl.ExtKeyUsageControl;
import org.xipki.ca.api.profile.ctrl.ExtensionControl;
import org.xipki.ca.api.profile.ctrl.KeySingleUsage;
import org.xipki.ca.api.profile.ctrl.SubjectDnSpec;
import org.xipki.codec.asn1.Asn1Oid;
import org.xipki.crypto.core.CertFormat;
import org.xipki.pkix.cert.CertificatePoliciesVariant;
import org.xipki.pkix.cert.ExtensionValueVariant;
import org.xipki.pkix.cert.ExtensionVariant;
import org.xipki.pkix.cert.GeneralNameVariant;
import org.xipki.pkix.cert.KeyUsage;
import org.xipki.pkix.cert.NameVariant;
import org.xipki.pkix.cert.id.AccessMethodID;
import org.xipki.pkix.cert.id.CertificatePolicyID;
import org.xipki.pkix.cert.id.ExtendedKeyUsageID;
import org.xipki.pkix.cert.id.ExtensionID;
import org.xipki.pkix.cert.id.GeneralNameTag;
import org.xipki.pkix.cert.id.RDNAttributeType;
import org.xipki.util.misc.CollectionUtil;

import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Certprofile Util.
 *
 * @author Lijun Liao (xipki)
 */
public class CertprofileUtil {

  public static SubjectInfo getSubject(Certprofile certprofile, NameVariant requestedSubject)
      throws BadCertTemplateException {
    SubjectInfo subjectInfo = certprofile.subject(requestedSubject);

    if (certprofile.certDomain() == CertDomain.CABForumBR) {
      checkCABForumBR(certprofile, subjectInfo.grantedSubject());
    }

    // check the country
    RDNAttributeType[] countryOids = new RDNAttributeType[] {
        RDNAttributeType.country, RDNAttributeType.jurIncorporationCountry};

    RDNAttributeType errorOid = null;
    String errorCountry = null;
    for (RDNAttributeType oid : countryOids) {
      NameVariant gs = subjectInfo.grantedSubject();

      for (String textValue : gs.attributeTexts(oid)) {
        if (!SubjectDnSpec.isValidCountryAreaCode(textValue)) {
          errorOid = oid;
          errorCountry = textValue;
          break;
        }
      }

      if (errorOid != null) {
        break;
      }
    }

    if (errorOid != null) {
      throw new BadCertTemplateException("invalid country/area code '" +
          errorCountry + "' in subject attribute " + errorOid);
    }

    return subjectInfo;
  } // method getSubject

  private static void checkCABForumBR(Certprofile certprofile, NameVariant subject)
      throws BadCertTemplateException {
    if (certprofile.certLevel() == CertLevel.EndEntity) {
      // extract the policyIdentifier
      CertificatePoliciesVariant policies = certprofile.certificatePolicies();
      CertificatePolicyID policyId = null;
      if (policies != null) {
        for (CertificatePolicyID m : new CertificatePolicyID[] {
            CertificatePolicyID.domainValidated, CertificatePolicyID.organizationValidated,
            CertificatePolicyID.individualValidated}) {
          if (policies.contains(m)) {
            policyId = m;
            break;
          }
        }
      }

      // subject:street
      if (subject.hasAttribute(RDNAttributeType.street)) {
        if (!subject.hasAttribute(RDNAttributeType.organization)
            && !subject.hasAttribute(RDNAttributeType.givenName)
            && !subject.hasAttribute(RDNAttributeType.surname)) {
          throw new BadCertTemplateException(
              "subject:street is prohibited if the subject:organizationName field, " +
              "subject:givenName, and subject:surname field are absent.");
        }
      }

      // subject:localityName
      if (subject.hasAttribute(RDNAttributeType.locality)) {
        if (!subject.hasAttribute(RDNAttributeType.organization)
            && !subject.hasAttribute(RDNAttributeType.givenName)
            && !subject.hasAttribute(RDNAttributeType.surname)) {
          throw new BadCertTemplateException(
              "subject:localityName is prohibited if the subject:organizationName field, " +
                  "subject:givenName, and subject:surname field are absent.");
        }
      } else {
        if (!subject.hasAttribute(RDNAttributeType.state) &&
            (subject.hasAttribute(RDNAttributeType.organization)
                || subject.hasAttribute(RDNAttributeType.givenName)
                || subject.hasAttribute(RDNAttributeType.surname))) {
          throw new BadCertTemplateException(
              "subject:localityName is required if the subject:organizationName field, " +
                  "subject:givenName field, or subject:surname field are present and the " +
                  "subject:stateOrProvinceName field is absent.");
        }
      }

      // subject:stateOrProvinceName
      if (subject.hasAttribute(RDNAttributeType.state)) {
        if (!subject.hasAttribute(RDNAttributeType.organization)
            && !subject.hasAttribute(RDNAttributeType.givenName)
            && !subject.hasAttribute(RDNAttributeType.surname)) {
          throw new BadCertTemplateException(
              "subject:stateOrProvinceName is prohibited if the subject:organizationName field, " +
                  "subject:givenName, and subject:surname field are absent.");
        }
      } else {
        if (!subject.hasAttribute(RDNAttributeType.locality) &&
            (subject.hasAttribute(RDNAttributeType.organization)
                || subject.hasAttribute(RDNAttributeType.givenName)
                || subject.hasAttribute(RDNAttributeType.surname))) {
          throw new BadCertTemplateException(
              "subject:stateOrProvinceName is required if the subject:organizationName field, " +
                  "subject:givenName field, or subject:surname field are present and the " +
                  "subject:localityName field is absent.");
        }
      }

      // subject:postalCode
      if (subject.hasAttribute(RDNAttributeType.postalCode)) {
        if (!subject.hasAttribute(RDNAttributeType.organization)
            && !subject.hasAttribute(RDNAttributeType.givenName)
            && !subject.hasAttribute(RDNAttributeType.surname)) {
          throw new BadCertTemplateException(
              "subject:postalCode is prohibited if the subject:organizationName field, " +
                  "subject:givenName, and subject:surname field are absent.");
        }
      }

      // subject:countryCode
      if (!subject.hasAttribute(RDNAttributeType.country)) {
        if (subject.hasAttribute(RDNAttributeType.organization)
            || subject.hasAttribute(RDNAttributeType.givenName)
            || subject.hasAttribute(RDNAttributeType.surname)) {
          throw new BadCertTemplateException(
              "subject:countryCode is required if the subject:organizationName field, " +
                  "subject:givenName, and subject:surname field are present");
        }
      }

      if (CertificatePolicyID.domainValidated.equals(policyId)) {
        RDNAttributeType[] excludeSubjectFields =
            new RDNAttributeType[] {
                RDNAttributeType.organization, RDNAttributeType.givenName, RDNAttributeType.surname,
                RDNAttributeType.street,       RDNAttributeType.locality,  RDNAttributeType.state,
                RDNAttributeType.postalCode};
        for (RDNAttributeType m : excludeSubjectFields) {
          if (subject.hasAttribute(m)) {
            throw new BadCertTemplateException("subject " + m
                + " is prohibited in domain validated certificate");
          }
        }
      } else if (CertificatePolicyID.organizationValidated.equals(policyId)) {
        RDNAttributeType[] includeSubjectFields =
            new RDNAttributeType[] {RDNAttributeType.organization, RDNAttributeType.country};

        for (RDNAttributeType m : includeSubjectFields) {
          if (!subject.hasAttribute(m)) {
            throw new BadCertTemplateException("subject " + m
                + " is required in organization validated certificate");
          }
        }

        if (!(subject.hasAttribute(RDNAttributeType.locality)
            || subject.hasAttribute(RDNAttributeType.state))) {
          throw new BadCertTemplateException("at least one of subject:localityName and " +
              "subject:stateOrProvinceName is required in organization validated certificate");
        }
      } else if (CertificatePolicyID.individualValidated.equals(policyId)) {
        RDNAttributeType[] includeSubjectFields = new RDNAttributeType[] {RDNAttributeType.country};
        for (RDNAttributeType m : includeSubjectFields) {
          if (!subject.hasAttribute(m)) {
            throw new BadCertTemplateException("subject " + m
                + " is required in individual validated certificate");
          }
        }

        if (!(subject.hasAttribute(RDNAttributeType.organization)
            || (subject.hasAttribute(RDNAttributeType.givenName)
                  && subject.hasAttribute(RDNAttributeType.surname)))) {
          throw new BadCertTemplateException("at least one of subject:organizationName and " +
            "(subject:givenName, subject:surName) is required in individual validated certificate");
        }

        if (!(subject.hasAttribute(RDNAttributeType.locality)
            || subject.hasAttribute(RDNAttributeType.state))) {
          throw new BadCertTemplateException("at least one of subject:localityName and " +
              "subject:stateOrProvinceName is required in individual validated certificate");
        }
      }
    } else {
      RDNAttributeType[] requiredTypes = new RDNAttributeType[] {
          RDNAttributeType.commonName, RDNAttributeType.organization, RDNAttributeType.country};
      for (RDNAttributeType m : requiredTypes) {
        if (!subject.hasAttribute(m)) {
          throw new BadCertTemplateException("missing " + m + " in subject");
        }
      }
    }
  }

  static void addRequestedKeyusage(
      Set<KeyUsage> usages, Map<ExtensionID, ExtensionVariant> requestedExtensions,
      Set<KeySingleUsage> usageOccs) {
    ExtensionVariant extension = requestedExtensions.get(ExtensionID.keyUsage);
    if (extension == null) {
      return;
    }

    for (KeySingleUsage k : usageOccs) {
      if (!k.isRequired() && extension.hasKeyUsage(k.keyUsage())) {
        usages.add(k.keyUsage());
      }
    }
  } // method addRequestedKeyusage

  static void addRequestedExtKeyusage(
      List<ExtendedKeyUsageID> usages, Map<ExtensionID, ExtensionVariant> requestedExtensions,
      Set<ExtKeyUsageControl> usageOccs) {
    ExtensionVariant extension = requestedExtensions.get(ExtensionID.extendedKeyUsage);
    if (extension == null) {
      return;
    }

    for (ExtKeyUsageControl k : usageOccs) {
      if (!k.isRequired() && extension.hasExtKeyUsage(k.extKeyUsage())) {
        usages.add(k.extKeyUsage());
      }
    }
  } // method addRequestedExtKeyusage

  static ExtensionValueVariant createSubjectInfoAccess(
      CertFormat certFormat, Map<ExtensionID, ExtensionVariant> requestedExtensions,
      Map<AccessMethodID, Set<GeneralNameTag>> modes)
      throws BadCertTemplateException {
    if (modes == null) {
      return null;
    }

    ExtensionVariant extn = requestedExtensions.get(ExtensionID.subjectInfoAccess);
    if (extn == null) {
      return null;
    }

    if (certFormat == CertFormat.C509) {
      C509InfoAccess sia = (C509InfoAccess) extn.c509().value();
      for (C509AccessDescription ad : sia.entries()) {
        int accessMethod = ad.method();
        checkAccessLocation(modes.get(AccessMethodID.ofId(accessMethod)),
            ConstAccessMethod.describe(accessMethod),
            GeneralNameVariant.ofC509(C509GeneralName.uri(ad.uri())));
      }
      return ExtensionValueVariant.ofC509(sia);
    } else {
      SubjectInfoAccessSyntax sia = extn.x509().getSubjectInfoAccess();
      for (AccessDescription ad : sia) {
        Asn1Oid accessMethod = ad.getAccessMethod();
        checkAccessLocation(modes.get(AccessMethodID.ofOid(accessMethod)),
            accessMethod.getId(), GeneralNameVariant.ofX509(ad.getAccessLocation()));
      }

      return ExtensionValueVariant.ofX509(sia.toAsn1Primitive());
    }
  }

  private static void checkAccessLocation(
      Set<GeneralNameTag> modes, String accessMethod, GeneralNameVariant accessLocation)
      throws BadCertTemplateException {
    if (modes == null) {
      throw new BadCertTemplateException("subjectInfoAccess.accessMethod "
          + accessMethod + " is not allowed");
    }

    try {
      // throws an exception if the type of the name is not allowed
      ProfileUtil.createGeneralName(accessLocation, modes);
    } catch (BadCertTemplateException ex) {
      throw new BadCertTemplateException("subjectInfoAccess.accessLocation of accessMethod "
          + accessMethod + ": " + ex.getMessage(), ex);
    }
  }

  static void addExtension(
      ExtensionValues values, ExtensionID extType,
      ExtensionControl extControl, ExtensionValueVariant extValue) throws CertprofileException {
    if (extValue != null) {
      values.addExtension(extType, ExtensionValueBundle.build(extControl.isCritical(), extValue));
    } else if (extControl.isRequired()) {
      throw new CertprofileException("could not add required extension " + extType);
    }
  } // method addExtension

  static String toString(Set<Asn1Oid> oids) {
    if (oids == null) {
      return "null";
    }

    StringBuilder sb = new StringBuilder();
    sb.append("[");

    for (Asn1Oid oid : oids) {
      sb.append(getExtensionIDDesc(oid)).append(", ");
    }

    if (CollectionUtil.isNotEmpty(oids)) {
      int len = sb.length();
      sb.delete(len - 2, len);
    }
    sb.append("]");

    return sb.toString();
  } // method toString

  private static String getExtensionIDDesc(Asn1Oid oid) {
    return ExtensionID.ofOid(oid).mainAlias();
  }

}
