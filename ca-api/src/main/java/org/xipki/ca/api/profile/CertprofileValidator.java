// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.ca.api.profile;

import org.xipki.ca.api.profile.ctrl.AuthorityInfoAccessControl;
import org.xipki.ca.api.profile.ctrl.CertDomain;
import org.xipki.ca.api.profile.ctrl.CertLevel;
import org.xipki.ca.api.profile.ctrl.ExtKeyUsageControl;
import org.xipki.ca.api.profile.ctrl.ExtensionControl;
import org.xipki.ca.api.profile.ctrl.ExtensionSpec;
import org.xipki.ca.api.profile.ctrl.ExtensionsControl;
import org.xipki.ca.api.profile.ctrl.RdnControl;
import org.xipki.ca.api.profile.ctrl.SubjectControl;
import org.xipki.codec.util.TripleState;
import org.xipki.crypto.core.CertFormat;
import org.xipki.crypto.core.HashAlgo;
import org.xipki.crypto.core.SignAlgo;
import org.xipki.pkix.cert.CertificatePoliciesVariant;
import org.xipki.pkix.cert.id.ExtendedKeyUsageID;
import org.xipki.pkix.cert.id.ExtensionID;
import org.xipki.pkix.cert.id.RDNAttributeType;
import org.xipki.util.conf.Validity;
import org.xipki.util.conf.Validity.Unit;
import org.xipki.util.misc.CollectionUtil;

import java.time.Instant;
import java.util.Arrays;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

/**
 * Certprofile Validator.
 *
 * @author Lijun Liao (xipki)
 */
public class CertprofileValidator {

  // CA/Browser Forum Baseline Requirements, section 6.3.2 (ballot SC-081): maximal validity
  // period of subscriber certificates issued on or after the given dates.
  private static final Instant CAB_EE_100D_FROM = Instant.parse("2027-03-15T00:00:00Z");

  private static final Instant CAB_EE_47D_FROM = Instant.parse("2029-03-15T00:00:00Z");

  private static Validity maxCabEeValidity() {
    Instant now = Instant.now();
    int days = now.isBefore(CAB_EE_100D_FROM) ? 200
        : now.isBefore(CAB_EE_47D_FROM) ? 100 : 47;
    return new Validity(days, Unit.DAY);
  }

  public static void validate(Certprofile certprofile)
      throws CertprofileException {
    StringBuilder msg = new StringBuilder();

    ExtensionsControl controls = certprofile.extensionsControl();

    CertLevel certLevel = certprofile.certLevel();
    CertDomain certDomain = certprofile.certDomain();

    ExtensionSpec spec = ExtensionSpec.getExtensionSpec(certDomain, certLevel);

    // make sure that non-request extensions are not permitted in requests
    Set<ExtensionID> set = new HashSet<>();
    for (ExtensionID type : controls.types()) {
      if (certprofile.certFormat() == CertFormat.X509) {
        if (!type.id().hasOid()) {
          throw new CertprofileException("Extension ID does not have OID " + type);
        }
      } else {
        if (!type.id().hasLongId()) {
          throw new CertprofileException("Extension ID does not have long ID " + type);
        }
      }

      ExtensionControl control = controls.getControl(type);
      if (control.isPermittedInRequest() && spec.isNonRequest(type)) {
        set.add(type);
      }
    }

    if (CollectionUtil.isNotEmpty(set)) {
      msg.append("extensions ").append(set).append(" must not be contained in request, ");
    }

    // make sure that non-permitted extensions are not configured
    set.clear();
    for (ExtensionID type : controls.types()) {
      if (spec.isNotPermitted(type)) {
        set.add(type);
      }
    }

    if (CollectionUtil.isNotEmpty(set)) {
      msg.append("extensions ").append(set).append(" must not be contained, ");
    }

    // make sure that non-critical only extensions are not marked as critical.
    set.clear();
    for (ExtensionID type : controls.types()) {
      ExtensionControl control = controls.getControl(type);
      if (control.isCritical() && spec.isNonCriticalOnly(type)) {
        set.add(type);
      }
    }

    if (CollectionUtil.isNotEmpty(set)) {
      msg.append("non-critical only extensions are marked as critical ")
          .append(set).append(", ");
    }

    // make sure that critical only extensions are not marked as non-critical.
    set.clear();
    for (ExtensionID type : controls.types()) {
      ExtensionControl control = controls.getControl(type);
      if (!control.isCritical() && spec.isCriticalOnly(type)) {
        set.add(type);
      }
    }

    if (CollectionUtil.isNotEmpty(set)) {
      msg.append("critical only extensions are marked as non-critical ").append(set).append(", ");
    }

    // make sure that required extensions are present
    set.clear();
    Set<ExtensionID> requiredTypes = spec.requiredExtensions();

    for (ExtensionID type : requiredTypes) {
      ExtensionControl extCtrl = controls.getControl(type);
      if (extCtrl == null || !extCtrl.isRequired()) {
        set.add(type);
      }
    }

    if (!set.isEmpty()) {
      msg.append("required extensions are not configured or not marked as required ")
        .append(set).append(", ");
    }

    if (certLevel == CertLevel.CROSS) {
      ExtensionsControl extnControls = certprofile.extensionsControl();
      ExtensionID[] extnTypes = { ExtensionID.subjectKeyIdentifier, ExtensionID.basicConstraints };
      for (ExtensionID extnType : extnTypes) {
        ExtensionControl control = extnControls.getControl(extnType);
        if (control == null) {
          msg.append("Mandatory extension ").append(extnType).append(" is not set, ");
        } else {
          TripleState inRequest = control.inRequest();
          if (inRequest != TripleState.required && inRequest != TripleState.optional) {
            msg.append("Extension ").append(extnType)
                .append(" must be allowed in the request, ");
          }
        }
      }
    }

    // BasicConstraints
    if (certLevel == CertLevel.RootCA) {
      Integer pathLen = certprofile.pathLenBasicConstraint();
      if (pathLen != null) {
        msg.append("Root CA must not set PathLen, ");
      }
    }

    if (certDomain == CertDomain.CABForumBR) {
      validateCABForumBR(certprofile, msg);
    }

    final int len = msg.length();
    if (len > 2) {
      msg.delete(len - 2, len);
      throw new CertprofileException(msg.toString());
    }

  } // method validate

  private static void validateCABForumBR(Certprofile certprofile, StringBuilder msg) {
    // Subject with only one entry in a RDN is allowed
    SubjectControl subjectCtl = certprofile.subjectControl();

    for (RDNAttributeType m : subjectCtl.types()) {
      RdnControl ctl = subjectCtl.getControl(m);
      if (ctl.maxOccurs() > 1) {
        msg.append("multiple RDNs of the same type are not permitted, ");
      }
    }

    CertLevel certLevel = certprofile.certLevel();

    // validity
    if (certLevel == CertLevel.EndEntity) {
      Validity validity = certprofile.validity();
      Validity maxValidity = maxCabEeValidity();
      if (validity.compareTo(maxValidity) > 0) {
        msg.append("validity exceeds the maximal validity ").append(maxValidity)
            .append(" of subscriber certificate, ");
      }
    }

    // Signature/hash algorithm
    List<SignAlgo> sigAlgos = certprofile.signatureAlgorithms();
    if (sigAlgos == null) {
      msg.append("signature algorithms not defined, ");
    } else {
      List<HashAlgo> allowedHashAlgos =
          Arrays.asList(HashAlgo.SHA256, HashAlgo.SHA384, HashAlgo.SHA512);
      for (SignAlgo signAlgo : sigAlgos) {
        HashAlgo hashAlgo = signAlgo.hashAlgo();
        if (!allowedHashAlgos.contains(hashAlgo)) {
          msg.append("unpermitted hash algorithm ").append(hashAlgo).append(", ");
        }
      }
    }

    // CRLDistributionPoints
    if (certLevel != CertLevel.RootCA) {
      // AuthorityInfoAccess*
      AuthorityInfoAccessControl aiaControl = certprofile.aiaControl();
      if (aiaControl != null) {
        if (!aiaControl.isIncludesOcsp()) {
          msg.append("access method id-ad-ocsp is not configured, ");
        }

        if (!aiaControl.isIncludesCaIssuers()) {
          msg.append("access method id-ad-caIssuers is not configured, ");
        }
      }
    }

    // Certificate Policies
    if (certLevel == CertLevel.SubCA || certLevel == CertLevel.EndEntity) {
      CertificatePoliciesVariant certPolicyValue = certprofile.certificatePolicies();
      if (certPolicyValue == null) {
        msg.append("CertificatePolicies is not configured, ");
      }
    }

    // ExtendedKeyUsage
    Set<ExtKeyUsageControl> ekuControls = certprofile.extendedKeyUsages();
    if (certLevel == CertLevel.EndEntity) {
      // ekuControls could not be null here.
      boolean xkuTlsServerRequired = false;
      boolean xkuTlsClientRequired = false;
      for (ExtKeyUsageControl m : ekuControls) {
        ExtendedKeyUsageID oid = m.extKeyUsage();
        if (m.isRequired()) {
          if (ExtendedKeyUsageID.serverAuth.equals(oid)) {
            xkuTlsServerRequired = true;
          } else if (ExtendedKeyUsageID.clientAuth.equals(oid)) {
            xkuTlsClientRequired = true;
          }
        }

        if (!(ExtendedKeyUsageID.serverAuth.equals(oid)
            || ExtendedKeyUsageID.clientAuth.equals(oid)
            || ExtendedKeyUsageID.emailProtection.equals(oid))) {
          msg.append("extendedKeyUsage ").append(oid).append(" is not permitted, ");
        }
      }

      if (!(xkuTlsClientRequired | xkuTlsServerRequired)) {
        msg.append("none of ").append(ExtendedKeyUsageID.clientAuth).append(" and ")
          .append(ExtendedKeyUsageID.serverAuth).append(" is not configured, ");
      }
    } else {
      if (ekuControls != null) {
        for (ExtKeyUsageControl m : ekuControls) {
          if (m.extKeyUsage().equals(ExtendedKeyUsageID.any)) {
            msg.append(ExtendedKeyUsageID.clientAuth).append(" is not allowed, ");
          }
        }
      }
    }

  } // method validateCABForumBR

}
