// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.qa.ca;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.xipki.c509.registry.ConstExtensionId;
import org.xipki.ca.api.profile.CertprofileException;
import org.xipki.ca.api.profile.ExtensionValueBundle;
import org.xipki.ca.api.profile.ctrl.ExtKeyUsageControl;
import org.xipki.ca.api.profile.ctrl.ExtensionControl;
import org.xipki.ca.api.profile.ctrl.ExtensionsControl;
import org.xipki.ca.certprofile.xijson.XijsonCertprofile;
import org.xipki.ca.certprofile.xijson.conf.ExtensionType;
import org.xipki.ca.certprofile.xijson.conf.ExtensionValueConf;
import org.xipki.ca.certprofile.xijson.conf.XijsonCertprofileType;
import org.xipki.codec.Hex;
import org.xipki.codec.asn1.Asn1Oid;
import org.xipki.codec.util.Args;
import org.xipki.codec.x509.OIDs;
import org.xipki.crypto.core.CertFormat;
import org.xipki.crypto.core.KeySpec;
import org.xipki.pkix.cert.CertVariant;
import org.xipki.pkix.cert.ExtensionVariant;
import org.xipki.pkix.cert.ExtensionsVariant;
import org.xipki.pkix.cert.NameVariant;
import org.xipki.pkix.cert.id.ExtensionID;
import org.xipki.pkix.cert.id.GeneralNameTag;
import org.xipki.pkix.cert.id.RDNAttributeType;
import org.xipki.qa.CheckerUtil;
import org.xipki.qa.ValidationIssue;
import org.xipki.util.misc.CollectionUtil;

import java.util.Arrays;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedList;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Extensions Checker.
 *
 * @author Lijun Liao (xipki)
 */
public class ExtensionsChecker {

  private static final Logger LOG = LoggerFactory.getLogger(ExtensionsChecker.class);

  private ExtensionValueConf.CertificatePolicies certificatePolicies;

  private ExtensionValueConf.PolicyMappings policyMappings;

  private ExtensionValueConf.NameConstraints nameConstraints;

  private ExtensionValueConf.PolicyConstraints policyConstraints;

  private ExtensionValueConf.InhibitAnyPolicy inhibitAnyPolicy;

  private ExtensionValueConf.TlsFeature tlsFeature;

  private final CertFormat certFormat;

  private final Map<ExtensionID, QaExtensionValue> constantExtensions;

  private final XijsonCertprofile certprofile;

  private final ExtensionChecker extnChecker;

  public ExtensionsChecker(
      CertFormat certFormat, XijsonCertprofileType conf, XijsonCertprofile certprofile)
      throws CertprofileException {
    this.certFormat = Args.notNull(certFormat, "certFormat");
    this.certprofile = Args.notNull(certprofile, "certprofile");

    // Extensions
    Map<ExtensionID, ExtensionType> extensions = Args.notNull(conf, "conf").buildExtensions();

    // Extension controls
    ExtensionsControl extensionControls = certprofile.extensionsControl();

    // Certificate Policies
    ExtensionID type = ExtensionID.certificatePolicies;
    if (extensionControls.containsID(type)) {
      this.certificatePolicies = extensions.get(type).certificatePolicies();
    }

    // Policy Mappings
    type = ExtensionID.policyMappings;
    if (extensionControls.containsID(type)) {
      this.policyMappings = extensions.get(type).policyMappings();
    }

    // Name Constraints
    type = ExtensionID.nameConstraints;
    if (extensionControls.containsID(type)) {
      this.nameConstraints = extensions.get(type).nameConstraints();
    }

    // Policy Constraints
    type = ExtensionID.policyConstraints;
    if (extensionControls.containsID(type)) {
      this.policyConstraints = extensions.get(type).policyConstraints();
    }

    // Inhibit anyPolicy
    type = ExtensionID.inhibitAnyPolicy;
    if (extensionControls.containsID(type)) {
      this.inhibitAnyPolicy = extensions.get(type).inhibitAnyPolicy();
    }

    // tlsFeature
    type = ExtensionID.tlsFeature;
    if (extensionControls.containsID(type)) {
      this.tlsFeature = extensions.get(type).tlsFeature();
    }

    // constant extensions
    Map<ExtensionID, ExtensionValueBundle> constExtns = certprofile.constantExtensions();
    this.constantExtensions = new HashMap<>();
    if (constExtns != null) {
      for (Map.Entry<ExtensionID, ExtensionValueBundle> m : constExtns.entrySet()) {
        ExtensionValueBundle v = m.getValue();
        this.constantExtensions.put(m.getKey(),
            new QaExtensionValue(v.isCritical(), v.value().getEncoded()));
      }
    }

    this.extnChecker = certFormat == CertFormat.C509 ? new C509ExtensionChecker(this)
        : new X509ExtensionChecker(this, extensions, extensionControls);
  } // constructor

  ExtensionValueConf.CertificatePolicies getCertificatePolicies() {
    return certificatePolicies;
  }

  ExtensionValueConf.PolicyMappings getPolicyMappings() {
    return policyMappings;
  }

  ExtensionValueConf.NameConstraints getNameConstraints() {
    return nameConstraints;
  }

  ExtensionValueConf.PolicyConstraints getPolicyConstraints() {
    return policyConstraints;
  }

  ExtensionValueConf.InhibitAnyPolicy getInhibitAnyPolicy() {
    return inhibitAnyPolicy;
  }

  ExtensionValueConf.TlsFeature getTlsFeature() {
    return tlsFeature;
  }

  XijsonCertprofile getCertprofile() {
    return certprofile;
  }

  public List<ValidationIssue> checkExtensions(
      CertVariant cert, IssuerInfo issuerInfo, ExtensionsVariant requestedExtns,
      NameVariant requestedSubject, KeySpec keySpec) {
    Args.notNull(cert, "cert");
    Args.notNull(issuerInfo, "issuerInfo");

    List<ValidationIssue> result = new LinkedList<>();

    ExtensionsVariant extensions = cert.getExtensions();
    if (extensions == null) {
      ValidationIssue issue = new ValidationIssue(certFormat + ".EXT.GEN", "extension general");
      result.add(issue);
      issue.setFailureMessage("no extension is present");
      return result;
    }

    // detect the list of extension types in certificate
    Set<ExtensionID> expectedExtensionTypes = getExtensionTypes(
        cert, issuerInfo, requestedExtns, requestedSubject, keySpec);

    List<ExtensionID> certExtnTypes = extensions.getExtensionIDs();

    for (ExtensionID extType : expectedExtensionTypes) {
      if (!certExtnTypes.contains(extType)) {
        ValidationIssue issue = createExtensionIssue(extType);
        result.add(issue);
        issue.setFailureMessage("extension is absent but is required");
      }
    }

    ExtensionsControl extnControls = certprofile.extensionsControl();
    for (ExtensionID type : certExtnTypes) {
      ValidationIssue issue = createExtensionIssue(type);
      result.add(issue);
      if (!expectedExtensionTypes.contains(type)) {
        issue.setFailureMessage("extension is present but is not permitted");
        continue;
      }

      ExtensionVariant ext = extensions.getExtension(type);
      StringBuilder failureMsg = new StringBuilder();
      ExtensionControl extnControl = extnControls.getControl(type);

      if (extnControl.isCritical() != ext.isCritical()) {
        CheckerUtil.addViolation(failureMsg, "critical",
            ext.isCritical(), extnControl.isCritical());
      }

      try {
        if (ExtensionID.authorityKeyIdentifier.equals(type)) {
          extnChecker.checkExtnAuthorityKeyId(failureMsg, ext, issuerInfo);
        } else if (ExtensionID.subjectKeyIdentifier.equals(type)) {
          extnChecker.checkExtnSubjectKeyIdentifier(failureMsg, ext, cert.subjectPublicKeyInfo());
        } else if (ExtensionID.keyUsage.equals(type)) {
          extnChecker.checkExtnKeyUsage(failureMsg, ext, requestedExtns, extnControl, keySpec);
        } else if (ExtensionID.certificatePolicies.equals(type)) {
          extnChecker.checkExtnCertificatePolicies(failureMsg, ext, requestedExtns, extnControl);
        } else if (ExtensionID.policyMappings.equals(type)) {
          extnChecker.checkExtnPolicyMappings(failureMsg, ext, requestedExtns, extnControl);
        } else if (ExtensionID.subjectAlternativeName.equals(type)) {
          extnChecker.checkExtnSubjectAltNames(failureMsg, ext, requestedExtns, extnControl,
              requestedSubject);
        } else if (ExtensionID.subjectDirectoryAttributes.equals(type)) {
          extnChecker.checkExtnSubjectDirectoryAttributes(failureMsg, ext, requestedExtns);
        } else if (ExtensionID.issuerAltName.equals(type)) {
          extnChecker.checkExtnIssuerAltNames(failureMsg, ext, issuerInfo);
        } else if (ExtensionID.basicConstraints.equals(type)) {
          extnChecker.checkExtnBasicConstraints(failureMsg, ext);
        } else if (ExtensionID.nameConstraints.equals(type)) {
          extnChecker.checkExtnNameConstraints(failureMsg, ext, requestedExtns, extnControl);
        } else if (ExtensionID.policyConstraints.equals(type)) {
          extnChecker.checkExtnPolicyConstraints(failureMsg, ext, requestedExtns, extnControl);
        } else if (ExtensionID.extendedKeyUsage.equals(type)) {
          extnChecker.checkExtnExtendedKeyUsage(failureMsg, ext, requestedExtns, extnControl);
        } else if (ExtensionID.crlDistributionPoints.equals(type)) {
          extnChecker.checkExtnCrlDistributionPoints(false, failureMsg, ext, issuerInfo);
        } else if (ExtensionID.inhibitAnyPolicy.equals(type)) {
          extnChecker.checkExtnInhibitAnyPolicy(failureMsg, ext, requestedExtns, extnControl);
        } else if (ExtensionID.freshestCRL.equals(type)) {
          extnChecker.checkExtnCrlDistributionPoints(true, failureMsg, ext, issuerInfo);
        } else if (ExtensionID.authorityInfoAccess.equals(type)) {
          extnChecker.checkExtnAuthorityInfoAccess(failureMsg, ext, issuerInfo);
        } else if (ExtensionID.subjectInfoAccess.equals(type)) {
          extnChecker.checkExtnSubjectInfoAccess(failureMsg, ext, requestedExtns);
        } else if (ExtensionID.ocspNoCheck.equals(type) || ExtensionID.noRevAvail.equals(type)) {
          extnChecker.checkExtnNullValue(failureMsg, ext);
        } else if (ExtensionID.tlsFeature.equals(type)) {
          extnChecker.checkExtnTlsFeature(failureMsg, ext, requestedExtns, extnControl);
        } else if (ExtensionID.ASIdentifiers.equals(type)
            || ExtensionID.ASIdentifiersV2.equals(type)
            || ExtensionID.IPAddrBlocks.equals(type)
            || ExtensionID.IPAddrBlocksV2.equals(type)) {
          extnChecker.checkExtnRpki(failureMsg, type, ext, requestedExtns);
        } else if (!extnChecker.checkFormatSpecificExtn(
            failureMsg, type, ext, requestedExtns, extnControl, cert)) {
          checkExtnValue("extension value", type, failureMsg, ext, requestedExtns, extnControl);
        }

        if (failureMsg.length() > 0) {
          issue.setFailureMessage(failureMsg.toString());
        }
      } catch (RuntimeException ex) {
        LOG.debug("extension value does not have correct syntax", ex);
        issue.setFailureMessage("extension value does not have correct syntax");
      }
    }

    return result;
  } // method checkExtensions

  private Set<ExtensionID> getExtensionTypes(
      CertVariant cert, IssuerInfo issuerInfo, ExtensionsVariant requestedExtns,
      NameVariant requestedSubject, KeySpec keySpec) {
    Set<ExtensionID> types = new HashSet<>();
    ExtensionsControl extensionControls = certprofile.extensionsControl();

    for (ExtensionID type : extensionControls.types()) {
      if (extensionControls.getControl(type).isRequired()
          || (requestedExtns != null && requestedExtns.getExtension(type) != null)
          || isImplied(type, cert, issuerInfo, requestedSubject, keySpec)) {
        types.add(type);
      }
    }

    return types;
  } // method getExtensionTypes

  /** Whether the CA adds the permitted extension, even if it is neither required nor requested. */
  private boolean isImplied(
      ExtensionID type, CertVariant cert, IssuerInfo issuerInfo, NameVariant requestedSubject,
      KeySpec keySpec) {
    if (ExtensionID.authorityKeyIdentifier.equals(type)
        || ExtensionID.subjectKeyIdentifier.equals(type)
        || ExtensionID.basicConstraints.equals(type)
        || ExtensionID.ocspNoCheck.equals(type)
        || ExtensionID.noRevAvail.equals(type)) {
      return true;
    } else if (ExtensionID.keyUsage.equals(type)) {
      return CollectionUtil.isNotEmpty(extnChecker.getKeyusage(true, keySpec));
    } else if (ExtensionID.extendedKeyUsage.equals(type)) {
      return CollectionUtil.isNotEmpty(getExtKeyusage(true));
    } else if (ExtensionID.certificatePolicies.equals(type)) {
      return certificatePolicies != null;
    } else if (ExtensionID.policyMappings.equals(type)) {
      return policyMappings != null;
    } else if (ExtensionID.nameConstraints.equals(type)) {
      return nameConstraints != null;
    } else if (ExtensionID.policyConstraints.equals(type)) {
      return policyConstraints != null;
    } else if (ExtensionID.inhibitAnyPolicy.equals(type)) {
      return inhibitAnyPolicy != null;
    } else if (ExtensionID.crlDistributionPoints.equals(type)) {
      return issuerInfo.getCrlUrls() != null;
    } else if (ExtensionID.freshestCRL.equals(type)) {
      return issuerInfo.getDeltaCrlUrls() != null;
    } else if (ExtensionID.authorityInfoAccess.equals(type)) {
      return extnChecker.expectsAuthorityInfoAccess(issuerInfo);
    } else if (ExtensionID.issuerAltName.equals(type)) {
      // the CA adds the SubjectAltName of the issuer
      return issuerInfo.getSubjectAltName() != null;
    } else if (ExtensionID.subjectAlternativeName.equals(type)) {
      Map<RDNAttributeType, GeneralNameTag> toSanModes =
          certprofile.extensions().subjectToSubjectAltNameModes();
      if (toSanModes != null && requestedSubject != null) {
        for (RDNAttributeType rdnType : requestedSubject.attributeTypes()) {
          if (toSanModes.containsKey(rdnType)) {
            return true;
          }
        }
      }
    }
    return false;
  } // method isImplied

  private ValidationIssue createExtensionIssue(ExtensionID type) {
    if (certFormat == CertFormat.C509) {
      long extId = type.id().nonNullLongId();
      String extName = ConstExtensionId.name(extId);
      return new ValidationIssue("C509.EXT." + extName,
          "extension " + extName + " (" + extId + ")");
    }

    Asn1Oid extId = type.id().nonNullOid();
    String extName = OIDs.getName(extId);
    return new ValidationIssue("X509.EXT." + extName,
        "extension " + extName + " (" + extId.getId() + ")");
  } // method createExtensionIssue

  Set<ExtKeyUsageControl> getExtKeyusage(boolean required) {
    Set<ExtKeyUsageControl> ret = new HashSet<>();

    Set<ExtKeyUsageControl> controls = certprofile.extensions().extendedKeyusages();
    if (controls != null) {
      for (ExtKeyUsageControl control : controls) {
        if (control.isRequired() == required) {
          ret.add(control);
        }
      }
    }
    return ret;
  } // method getExtKeyusage

  byte[] getConstantExtensionValue(ExtensionID type) {
    QaExtensionValue value = constantExtensions.get(type);
    return value == null ? null : value.getValue();
  }

  private byte[] getExpectedExtValue(
      ExtensionID type, ExtensionsVariant requestedExtns, ExtensionControl extControl) {
    if (constantExtensions.containsKey(type)) {
      return constantExtensions.get(type).getValue();
    } else if (requestedExtns != null && extControl.isPermittedInRequest()) {
      ExtensionVariant reqExt = requestedExtns.getExtension(type);
      if (reqExt != null) {
        return extnChecker.expectedValue(type, reqExt);
      }
    }

    return null;
  } // getExpectedExtValue

  void checkConstantExtnValue(
      ExtensionID type, StringBuilder failureMsg,
      ExtensionVariant extn, ExtensionsVariant requestedExtns, ExtensionControl extControl) {
    checkExtnValue("extension values", type, failureMsg, extn, requestedExtns, extControl);
  }

  private void checkExtnValue(
      String field, ExtensionID type, StringBuilder failureMsg,
      ExtensionVariant extn, ExtensionsVariant requestedExtns, ExtensionControl extControl) {
    byte[] expected = getExpectedExtValue(type, requestedExtns, extControl);
    byte[] extnValue = extn.encodedValue();
    if (!Arrays.equals(expected, extnValue)) {
      CheckerUtil.addViolation(failureMsg, field, Hex.encode(extnValue),
          (expected == null) ? "not present" : Hex.encode(expected));
    }
  } // method checkExtnValue

}
