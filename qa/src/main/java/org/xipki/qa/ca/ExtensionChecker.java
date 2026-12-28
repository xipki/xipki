// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.qa.ca;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.xipki.ca.api.profile.BadCertTemplateException;
import org.xipki.ca.api.profile.ProfileUtil;
import org.xipki.ca.api.profile.ctrl.AuthorityInfoAccessControl;
import org.xipki.ca.api.profile.ctrl.CertLevel;
import org.xipki.ca.api.profile.ctrl.ExtKeyUsageControl;
import org.xipki.ca.api.profile.ctrl.ExtensionControl;
import org.xipki.ca.api.profile.ctrl.KeySingleUsage;
import org.xipki.ca.certprofile.xijson.XijsonCertprofile;
import org.xipki.ca.certprofile.xijson.XijsonExtensions;
import org.xipki.ca.certprofile.xijson.conf.ExtensionValueConf;
import org.xipki.ca.certprofile.xijson.conf.GeneralSubtreeType;
import org.xipki.codec.Hex;
import org.xipki.codec.exception.CodecException;
import org.xipki.crypto.core.KeySpec;
import org.xipki.crypto.core.SubjectPublicKeyInfoVariant;
import org.xipki.pkix.cert.AltNameVariant;
import org.xipki.pkix.cert.AttributeVariant;
import org.xipki.pkix.cert.CertVariant;
import org.xipki.pkix.cert.ExtensionVariant;
import org.xipki.pkix.cert.ExtensionsVariant;
import org.xipki.pkix.cert.KeyUsage;
import org.xipki.pkix.cert.NameVariant;
import org.xipki.pkix.cert.id.AbstractID;
import org.xipki.pkix.cert.id.AccessMethodID;
import org.xipki.pkix.cert.id.AttributeType;
import org.xipki.pkix.cert.id.ExtensionID;
import org.xipki.qa.CheckerUtil;
import org.xipki.util.misc.CollectionUtil;
import org.xipki.util.misc.LogUtil;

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
 * Extension checker: the rules which are common to X.509 and C509. The subclasses read the values
 * from the extensions, and check the extensions which exist only in one format.
 *
 * @author Lijun Liao (xipki)
 */
abstract class ExtensionChecker {

  /** A policy of the extension CertificatePolicies. */
  static class Policy {

    final String id;

    final List<String> cpsUris = new LinkedList<>();

    final List<String> userNotices = new LinkedList<>();

    Policy(String id) {
      this.id = id;
    }

  } // class Policy

  private static final Logger LOG = LoggerFactory.getLogger(ExtensionChecker.class);

  protected final ExtensionsChecker caller;

  protected ExtensionChecker(ExtensionsChecker caller) {
    this.caller = caller;
  }

  /** Returns the text of the ID as in the messages, e.g. the OID for X.509. */
  protected abstract String idText(AbstractID id);

  /**
   * Returns the URIs of the given access method. An access location which is not a URI is added to
   * the failureMsg and is null in the list.
   */
  protected abstract List<String> accessUris(
      ExtensionVariant extn, AccessMethodID accessMethod, StringBuilder failureMsg);

  protected abstract byte[] authorityKeyId(ExtensionVariant extn);

  protected abstract byte[] subjectKeyId(ExtensionVariant extn);

  protected abstract boolean isCa(ExtensionVariant extn);

  protected abstract Integer pathLen(ExtensionVariant extn);

  protected abstract List<Policy> policies(ExtensionVariant extn);

  protected abstract Map<String, String> policyMappings(ExtensionVariant extn);

  protected abstract Integer requireExplicitPolicy(ExtensionVariant extn);

  protected abstract Integer inhibitPolicyMapping(ExtensionVariant extn);

  protected abstract int skipCerts(ExtensionVariant extn);

  /**
   * Returns the URLs of each distribution point. What is not a URL is added to the failureMsg; a
   * distribution point without fullName is null in the list.
   */
  protected abstract List<Set<String>> distributionPointUrls(
      boolean deltaCrl, ExtensionVariant extn, String type, StringBuilder failureMsg);

  protected abstract Set<String> extKeyUsages(ExtensionVariant extn);

  protected abstract Set<String> extKeyUsages(byte[] extensionValue) throws CodecException;

  protected abstract void checkKeyUsageSyntax(StringBuilder failureMsg, ExtensionVariant extn);

  protected abstract Set<String> keyUsages(byte[] extensionValue);

  /** Returns the base names of the subtrees of the extension NameConstraints, or null. */
  protected abstract List<?> subtrees(ExtensionVariant extn, boolean permitted);

  protected abstract Object generalName(GeneralSubtreeType subtree);

  protected abstract Map<AttributeType, AttributeVariant> subjectDirectoryAttributes(
      ExtensionVariant extn);

  protected abstract byte[] encodedValue(AttributeVariant attribute);

  protected abstract Set<Integer> tlsFeatures(ExtensionVariant extn);

  protected abstract boolean isNullValue(ExtensionVariant extn);

  abstract void checkExtnSubjectInfoAccess(
      StringBuilder failureMsg, ExtensionVariant extn, ExtensionsVariant requestedExtns);

  /**
   * Checks an extension which exists only in one format.
   *
   * @return whether the extension has been checked.
   */
  boolean checkFormatSpecificExtn(
      StringBuilder failureMsg, ExtensionID type, ExtensionVariant extn,
      ExtensionsVariant requestedExtns, ExtensionControl extnControl, CertVariant cert) {
    return false;
  }

  /** Returns the expected encoded value of the requested extension. */
  byte[] expectedValue(ExtensionID type, ExtensionVariant requestedExtn) {
    return requestedExtn.encodedValue();
  }

  protected XijsonCertprofile getCertprofile() {
    return caller.getCertprofile();
  }

  private static ExtensionVariant getExtension(ExtensionsVariant extensions, ExtensionID type) {
    return extensions == null ? null : extensions.getExtension(type);
  }

  void checkExtnAuthorityInfoAccess(
      StringBuilder failureMsg, ExtensionVariant extn, IssuerInfo issuerInfo) {
    Set<String> expCaIssuerUris = expectedCaIssuerUris(issuerInfo);
    Set<String> expOcspUris = expectedOcspUris(issuerInfo);
    if (expCaIssuerUris.isEmpty() && expOcspUris.isEmpty()) {
      failureMsg.append("AIA is present but expected is 'none'; ");
      return;
    }

    checkAia(failureMsg, "caIssuer",
        accessUris(extn, AccessMethodID.caIssuers, failureMsg), expCaIssuerUris);
    checkAia(failureMsg, "OCSP",
        accessUris(extn, AccessMethodID.ocsp, failureMsg), expOcspUris);
  } // method checkExtnAuthorityInfoAccess

  private Set<String> expectedCaIssuerUris(IssuerInfo issuerInfo) {
    AuthorityInfoAccessControl control = getCertprofile().aiaControl();
    Set<String> uris = issuerInfo.getCaIssuerUrls();
    return uris == null || (control != null && !control.isIncludesCaIssuers()) ? Set.of() : uris;
  }

  private Set<String> expectedOcspUris(IssuerInfo issuerInfo) {
    AuthorityInfoAccessControl control = getCertprofile().aiaControl();
    Set<String> uris = issuerInfo.getOcspUrls();
    return uris == null || (control != null && !control.isIncludesOcsp()) ? Set.of() : uris;
  }

  /** Whether the CA adds the extension AuthorityInfoAccess, if it is in the profile. */
  boolean expectsAuthorityInfoAccess(IssuerInfo issuerInfo) {
    return !(expectedCaIssuerUris(issuerInfo).isEmpty() && expectedOcspUris(issuerInfo).isEmpty());
  }

  private static void checkAia(
      StringBuilder failureMsg, String typeDesc, List<String> uris, Set<String> expectedUris) {
    int size = uris.size();
    if (size != expectedUris.size()) {
      addViolation(failureMsg, "number of AIA " + typeDesc + " URIs", size, expectedUris.size());
      return;
    }

    Set<String> isUris = new HashSet<>(uris);
    isUris.remove(null);

    Set<String> diffs = CheckerUtil.elementInBnotInA(expectedUris, isUris);
    if (CollectionUtil.isNotEmpty(diffs)) {
      failureMsg.append(typeDesc).append(" URIs ").append(diffs);
      failureMsg.append(" are present but not expected; ");
    }

    diffs = CheckerUtil.elementInBnotInA(isUris, expectedUris);
    if (CollectionUtil.isNotEmpty(diffs)) {
      failureMsg.append(typeDesc).append(" URIs ").append(diffs);
      failureMsg.append(" are absent but are required; ");
    }
  } // method checkAia

  void checkExtnAuthorityKeyId(StringBuilder failureMsg, ExtensionVariant extn,
                               IssuerInfo issuerInfo) {
    byte[] keyIdentifier = authorityKeyId(extn);

    if (keyIdentifier == null) {
      failureMsg.append("keyIdentifier is 'absent', but expected 'present'; ");
    } else {
      if (!Arrays.equals(issuerInfo.getSubjectKeyIdentifier(), keyIdentifier)) {
        addViolation(failureMsg, "keyIdentifier",
            Hex.encode(keyIdentifier), Hex.encode(issuerInfo.getSubjectKeyIdentifier()));
      }
    }
  } // method checkExtnAuthorityKeyId

  void checkExtnBasicConstraints(StringBuilder failureMsg, ExtensionVariant extn) {
    XijsonCertprofile certprofile = getCertprofile();

    CertLevel certLevel = certprofile.certLevel();
    boolean ca = CertLevel.EndEntity != certLevel;
    boolean isCa = isCa(extn);
    if (ca != isCa) {
      addViolation(failureMsg, "ca", isCa, ca);
    }

    if (!isCa) {
      return;
    }

    Integer tmpPathLen = pathLen(extn);
    Integer pathLen = certprofile.extensions().pathLen();
    if (pathLen == null) {
      if (tmpPathLen != null) {
        addViolation(failureMsg, "pathLen", tmpPathLen, "absent");
      }
    } else {
      if (tmpPathLen == null) {
        addViolation(failureMsg, "pathLen", "null", pathLen);
      } else if (!Objects.equals(pathLen, tmpPathLen)) {
        addViolation(failureMsg, "pathLen", tmpPathLen, pathLen);
      }
    }
  } // method checkExtnBasicConstraints

  void checkExtnCertificatePolicies(
      StringBuilder failureMsg, ExtensionVariant extn,
      ExtensionsVariant requestedExtns, ExtensionControl extnControl) {
    ExtensionValueConf.CertificatePolicies certificatePolicies = caller.getCertificatePolicies();
    if (certificatePolicies == null) {
      caller.checkConstantExtnValue(ExtensionID.certificatePolicies, failureMsg,
          extn, requestedExtns, extnControl);
      return;
    }

    Map<String, ExtensionValueConf.CertificatePolicyInformationType> expPoliciesMap =
        new HashMap<>();

    for (ExtensionValueConf.CertificatePolicyInformationType cp
        : certificatePolicies.certificatePolicyInformations()) {
      expPoliciesMap.put(idText(cp.policyIdentifier()), cp);
    }

    Set<String> expPolicyIds = new HashSet<>(expPoliciesMap.keySet());

    for (Policy isPolicy : policies(extn)) {
      String isPolicyId = isPolicy.id;
      expPolicyIds.remove(isPolicyId);
      ExtensionValueConf.CertificatePolicyInformationType expCp = expPoliciesMap.get(isPolicyId);
      if (expCp == null) {
        failureMsg.append("certificate policy '").append(isPolicyId).append("' is not expected; ");
        continue;
      }

      List<ExtensionValueConf.PolicyQualifier> expCpPq = expCp.policyQualifiers();
      if (CollectionUtil.isEmpty(expCpPq)) {
        continue;
      }

      for (ExtensionValueConf.PolicyQualifier qualifierInfo : expCpPq) {
        String value = qualifierInfo.value();
        switch (qualifierInfo.type()) {
          case cpsUri:
            if (!isPolicy.cpsUris.contains(value)) {
              failureMsg.append("CPSUri '").append(value).append("' is absent but is required; ");
            }
            continue;
          case userNotice:
            if (!isPolicy.userNotices.contains(value)) {
              failureMsg.append("userNotice '").append(value)
                  .append("' is absent but is required; ");
            }
            continue;
          default:
            throw new IllegalStateException("should not reach here");
        }
      }
    }

    for (String policyId : expPolicyIds) {
      failureMsg.append("certificate policy '").append(policyId)
          .append("' is absent but is required; ");
    }
  } // method checkExtnCertificatePolicies

  void checkExtnCrlDistributionPoints(
      boolean deltaCrl, StringBuilder failureMsg, ExtensionVariant extn, IssuerInfo issuerInfo) {
    String type = deltaCrl ? "deltaCRL" : "CRL";

    List<Set<String>> distributionPoints = distributionPointUrls(deltaCrl, extn, type, failureMsg);
    int len = distributionPoints.size();
    if (len != 1) {
      addViolation(failureMsg, "size of DistributionPoints of " + type, len, 1);
      return;
    }

    Set<String> isCrlUrls = distributionPoints.get(0);
    if (isCrlUrls == null) {
      return;
    }

    Set<String> expCrlUrls = deltaCrl ? issuerInfo.getDeltaCrlUrls()
        : issuerInfo.getCrlUrls();

    Set<String> diffs = CheckerUtil.elementInBnotInA(expCrlUrls, isCrlUrls);
    if (CollectionUtil.isNotEmpty(diffs)) {
      failureMsg.append("URLs of ").append(type).append(" ").append(diffs)
          .append(" are present but not expected; ");
    }

    diffs = CheckerUtil.elementInBnotInA(isCrlUrls, expCrlUrls);
    if (CollectionUtil.isNotEmpty(diffs)) {
      failureMsg.append("URLs of ").append(type).append(" ").append(diffs)
          .append(" are absent but are required; ");
    }
  }

  void checkExtnExtendedKeyUsage(
      StringBuilder failureMsg, ExtensionVariant extn, ExtensionsVariant requestedExtns,
      ExtensionControl extnControl) {
    Set<String> isUsages = extKeyUsages(extn);

    Set<String> expectedUsages = new HashSet<>();
    Set<ExtKeyUsageControl> requiredExtKeyusage = caller.getExtKeyusage(true);
    if (requiredExtKeyusage != null) {
      for (ExtKeyUsageControl usage : requiredExtKeyusage) {
        expectedUsages.add(idText(usage.extKeyUsage()));
      }
    }

    Set<ExtKeyUsageControl> optionalExtKeyusage = caller.getExtKeyusage(false);
    if (requestedExtns != null && extnControl.isPermittedInRequest()
        && CollectionUtil.isNotEmpty(optionalExtKeyusage)) {
      ExtensionVariant extension = requestedExtns.getExtension(ExtensionID.extendedKeyUsage);

      if (extension != null) {
        for (ExtKeyUsageControl k : optionalExtKeyusage) {
          if (extension.hasExtKeyUsage(k.extKeyUsage())) {
            expectedUsages.add(idText(k.extKeyUsage()));
          }
        }
      }
    }

    if (CollectionUtil.isEmpty(expectedUsages)) {
      byte[] constantExtValue = caller.getConstantExtensionValue(ExtensionID.extendedKeyUsage);
      if (constantExtValue != null) {
        try {
          expectedUsages = extKeyUsages(constantExtValue);
        } catch (CodecException e) {
          failureMsg.append("error parsing the expected extendedKeyUsage " +
              "from encoded constant extension value; ");
          return;
        }
      }
    }

    Set<String> diffs = CheckerUtil.elementInBnotInA(expectedUsages, isUsages);
    if (CollectionUtil.isNotEmpty(diffs)) {
      failureMsg.append("usages ").append(diffs).append(" are present but not expected; ");
    }

    diffs = CheckerUtil.elementInBnotInA(isUsages, expectedUsages);
    if (CollectionUtil.isNotEmpty(diffs)) {
      failureMsg.append("usages ").append(diffs).append(" are absent but are required; ");
    }
  } // method checkExtnExtendedKeyUsage

  void checkExtnInhibitAnyPolicy(
      StringBuilder failureMsg, ExtensionVariant extn,
      ExtensionsVariant requestedExtns, ExtensionControl extControl) {
    ExtensionValueConf.InhibitAnyPolicy conf = caller.getInhibitAnyPolicy();
    if (conf == null) {
      caller.checkConstantExtnValue(ExtensionID.inhibitAnyPolicy, failureMsg,
          extn, requestedExtns, extControl);
      return;
    }

    int isSkipCerts = skipCerts(extn);
    if (isSkipCerts != conf.skipCerts()) {
      addViolation(failureMsg, "skipCerts", isSkipCerts, conf.skipCerts());
    }
  } // method checkExtnInhibitAnyPolicy

  void checkExtnIssuerAltNames(
      StringBuilder failureMsg, ExtensionVariant extn, IssuerInfo issuerInfo) {
    byte[] caSubjectAltExtensionValue = issuerInfo.getSubjectAltName();
    if (caSubjectAltExtensionValue == null) {
      failureMsg.append("issuerAlternativeName is present but expected 'none'; ");
      return;
    }

    byte[] extnValue = extn.encodedValue();
    if (!Arrays.equals(caSubjectAltExtensionValue, extnValue)) {
      addViolation(failureMsg, "issuerAltNames",
          Hex.encode(extnValue), Hex.encode(caSubjectAltExtensionValue));
    }
  } // method checkExtnIssuerAltNames

  void checkExtnKeyUsage(
      StringBuilder failureMsg, ExtensionVariant extn, ExtensionsVariant requestedExtns,
      ExtensionControl extnControl, KeySpec keySpec) {
    checkKeyUsageSyntax(failureMsg, extn);

    Set<String> isUsages = new HashSet<>();
    for (KeyUsage usage : KeyUsage.values()) {
      if (extn.hasKeyUsage(usage)) {
        isUsages.add(usage.getName());
      }
    }

    Set<String> expectedUsages = new HashSet<>();
    Set<KeySingleUsage> requiredKeyusage = getKeyusage(true, keySpec);
    for (KeySingleUsage usage : requiredKeyusage) {
      expectedUsages.add(usage.keyUsage().getName());
    }

    Set<KeySingleUsage> optionalKeyusage = getKeyusage(false, keySpec);
    if (requestedExtns != null && extnControl.isPermittedInRequest()
        && CollectionUtil.isNotEmpty(optionalKeyusage)) {
      ExtensionVariant extension = requestedExtns.getExtension(ExtensionID.keyUsage);
      if (extension != null) {
        for (KeySingleUsage k : optionalKeyusage) {
          if (extension.hasKeyUsage(k.keyUsage())) {
            expectedUsages.add(k.keyUsage().getName());
          }
        }
      }
    }

    if (CollectionUtil.isEmpty(expectedUsages)) {
      byte[] constantExtValue = caller.getConstantExtensionValue(ExtensionID.keyUsage);
      if (constantExtValue != null) {
        expectedUsages = keyUsages(constantExtValue);
      }
    }

    Set<String> diffs = CheckerUtil.elementInBnotInA(expectedUsages, isUsages);
    if (CollectionUtil.isNotEmpty(diffs)) {
      failureMsg.append("usages ").append(diffs).append(" are present but not expected; ");
    }

    diffs = CheckerUtil.elementInBnotInA(isUsages, expectedUsages);
    if (CollectionUtil.isNotEmpty(diffs)) {
      failureMsg.append("usages ").append(diffs).append(" are absent but are required; ");
    }
  } // method checkExtnKeyUsage

  Set<KeySingleUsage> getKeyusage(boolean required, KeySpec keySpec) {
    Set<KeySingleUsage> ret = new HashSet<>();

    Set<KeySingleUsage> controls = getCertprofile().extensions().getKeyUsage(keySpec);
    if (controls != null) {
      for (KeySingleUsage control : controls) {
        if (control.isRequired() == required) {
          ret.add(control);
        }
      }
    }
    return ret;
  } // method getKeyusage

  void checkExtnNameConstraints(
      StringBuilder failureMsg, ExtensionVariant extn, ExtensionsVariant requestedExtns,
      ExtensionControl extnControl) {
    ExtensionValueConf.NameConstraints nameConstraints = caller.getNameConstraints();

    if (nameConstraints == null) {
      caller.checkConstantExtnValue(ExtensionID.nameConstraints,
          failureMsg, extn, requestedExtns, extnControl);
      return;
    }

    checkExtnNameConstraintsSubtrees(failureMsg, "PermittedSubtrees",
        subtrees(extn, true), nameConstraints.permittedSubtrees());
    checkExtnNameConstraintsSubtrees(failureMsg, "ExcludedSubtrees",
        subtrees(extn, false), nameConstraints.excludedSubtrees());
  } // method checkExtnNameConstraints

  private void checkExtnNameConstraintsSubtrees(
      StringBuilder failureMsg, String description, List<?> subtrees,
      List<GeneralSubtreeType> expectedSubtrees) {
    int isSize = (subtrees == null) ? 0 : subtrees.size();
    int expSize = (expectedSubtrees == null) ? 0 : expectedSubtrees.size();
    if (isSize != expSize) {
      addViolation(failureMsg, "size of " + description, isSize, expSize);
      return;
    }

    if (subtrees == null || expectedSubtrees == null) {
      return;
    }

    for (int i = 0; i < isSize; i++) {
      GeneralSubtreeType expSubtree = expectedSubtrees.get(i);
      String desc = description + " [" + i + "]";

      Object isBase = subtrees.get(i);
      Object expBase = generalName(expSubtree);
      if (!isBase.equals(expBase)) {
        addViolation(failureMsg, "base of " + desc, isBase, expBase);
      }
    }
  } // method checkExtnNameConstraintsSubtrees

  void checkExtnPolicyConstraints(
      StringBuilder failureMsg, ExtensionVariant extn, ExtensionsVariant requestedExtns,
      ExtensionControl extnControl) {
    ExtensionValueConf.PolicyConstraints conf = caller.getPolicyConstraints();
    if (conf == null) {
      caller.checkConstantExtnValue(ExtensionID.policyConstraints,
          failureMsg, extn, requestedExtns, extnControl);
      return;
    }

    Integer expRequireExplicitPolicy = conf.requireExplicitPolicy();
    Integer isRequireExplicitPolicy = requireExplicitPolicy(extn);

    if (!Objects.equals(expRequireExplicitPolicy, isRequireExplicitPolicy)) {
      addViolation(failureMsg, "requireExplicitPolicy",
          isRequireExplicitPolicy, expRequireExplicitPolicy);
    }

    Integer expInhibitPolicyMapping = conf.inhibitPolicyMapping();
    Integer isInhibitPolicyMapping = inhibitPolicyMapping(extn);

    if (!Objects.equals(expInhibitPolicyMapping, isInhibitPolicyMapping)) {
      addViolation(failureMsg, "inhibitPolicyMapping",
          isInhibitPolicyMapping, expInhibitPolicyMapping);
    }
  } // method checkExtnPolicyConstraints

  void checkExtnPolicyMappings(
      StringBuilder failureMsg, ExtensionVariant extn, ExtensionsVariant requestedExtns,
      ExtensionControl extnControl) {
    ExtensionValueConf.PolicyMappings conf = caller.getPolicyMappings();
    if (conf == null) {
      caller.checkConstantExtnValue(ExtensionID.policyMappings, failureMsg,
          extn, requestedExtns, extnControl);
      return;
    }

    Map<String, String> isMap = policyMappings(extn);

    for (ExtensionValueConf.PolicyIdMappingType m : conf.mappings()) {
      String expIssuerDomainPolicy = idText(m.issuerDomainPolicy());
      String expSubjectDomainPolicy = idText(m.subjectDomainPolicy());

      String isSubjectDomainPolicy = isMap.remove(expIssuerDomainPolicy);
      if (isSubjectDomainPolicy == null) {
        failureMsg.append("issuerDomainPolicy '").append(expIssuerDomainPolicy)
            .append("' is absent but is required; ");
      } else if (!isSubjectDomainPolicy.equals(expSubjectDomainPolicy)) {
        addViolation(failureMsg, "subjectDomainPolicy for issuerDomainPolicy",
            isSubjectDomainPolicy, expSubjectDomainPolicy);
      }
    }

    if (CollectionUtil.isNotEmpty(isMap)) {
      failureMsg.append("issuerDomainPolicies '").append(isMap.keySet())
          .append("' are present but not expected; ");
    }
  } // method checkExtnMappings

  void checkExtnSubjectAltNames(
      StringBuilder failureMsg, ExtensionVariant extn, ExtensionsVariant requestedExtns,
      ExtensionControl extnControl, NameVariant requestedSubject) {
    XijsonCertprofile certprofile = getCertprofile();

    AltNameVariant requested;
    try {
      // the CA ignores the requested extension if it is not permitted in the request
      ExtensionVariant rExtn = extnControl.isPermittedInRequest()
          ? getExtension(requestedExtns, ExtensionID.subjectAlternativeName) : null;
      AltNameVariant sanExtnValue = (rExtn == null) ? null : rExtn.subjectAltName();
      requested = XijsonExtensions.createRequestedSubjectAltNames(
          requestedSubject, sanExtnValue, certprofile.subjectAltNameModes(),
          certprofile.extensions().subjectToSubjectAltNameModes());
    } catch (BadCertTemplateException ex) {
      String msg = "error while derive grantedSubject from requestedSubject";
      LogUtil.warn(LOG, ex, msg);
      failureMsg.append(msg);
      return;
    }

    if (requested == null) {
      if (caller.getConstantExtensionValue(ExtensionID.subjectAlternativeName) != null) {
        caller.checkConstantExtnValue(ExtensionID.subjectAlternativeName, failureMsg, extn,
            requestedExtns, extnControl);
      } else {
        failureMsg.append("extension is present but not expected; ");
      }
      return;
    }

    AltNameVariant is = extn.subjectAltName();

    if (is.size() != requested.size()) {
      addViolation(failureMsg, "size of GeneralNames", is.size(), requested.size());
      return;
    }

    for (int i = 0; i < is.size(); i++) {
      if (!is.get(i).equals(requested.get(i))) {
        failureMsg.append(i + 1).append("-th name does not match the requested one; ");
      }
    }
  } // method checkExtnSubjectAltNames

  void checkExtnSubjectDirectoryAttributes(
      StringBuilder failureMsg, ExtensionVariant extn, ExtensionsVariant requestedExtns) {
    XijsonCertprofile certprofile = getCertprofile();
    List<AttributeType> profileAttrTypes = certprofile.extensions().subjectDirectoryAttributes();
    Map<AttributeType, AttributeVariant> certAttrsMap = subjectDirectoryAttributes(extn);

    List<String> unpermittedAttrTypes = new ArrayList<>();
    for (AttributeType attrTypeInCert : certAttrsMap.keySet()) {
      if (profileAttrTypes != null && !profileAttrTypes.contains(attrTypeInCert)) {
        unpermittedAttrTypes.add(idText(attrTypeInCert));
      }
    }

    List<String> missingAttrTypes = new ArrayList<>();
    if (profileAttrTypes != null) {
      for (AttributeType profileAttrType : profileAttrTypes) {
        if (!certAttrsMap.containsKey(profileAttrType)) {
          missingAttrTypes.add(idText(profileAttrType));
        }
      }
    }

    if (! (unpermittedAttrTypes.isEmpty() && missingAttrTypes.isEmpty())) {
      if (!unpermittedAttrTypes.isEmpty()) {
        failureMsg.append("attributes ").append(unpermittedAttrTypes)
            .append(" present but not permitted; ");
      }

      if (!missingAttrTypes.isEmpty()) {
        failureMsg.append("attributes ").append(missingAttrTypes)
            .append(" required but not present; ");
      }
      return;
    }

    ExtensionVariant reqExtn = getExtension(requestedExtns, ExtensionID.subjectDirectoryAttributes);
    if (reqExtn == null) {
      failureMsg.append("extension is required in request but not present; ");
      return;
    }

    Map<AttributeType, AttributeVariant> reqCertAttrsMap = subjectDirectoryAttributes(reqExtn);

    for (Map.Entry<AttributeType, AttributeVariant> m : certAttrsMap.entrySet()) {
      AttributeVariant reqAttr = reqCertAttrsMap.get(m.getKey());
      String attrType = idText(m.getKey());
      if (reqAttr == null) {
        failureMsg.append("attribute ").append(attrType)
            .append(" is present in cert but not in request; ");
      } else {
        byte[] expected, is;
        try {
          expected = encodedValue(ProfileUtil.canonicalizeSubjectDirectoryAttribute(reqAttr));
          is = encodedValue(m.getValue());
        } catch (Exception e) {
          failureMsg.append("attribute ").append(attrType)
              .append(" error encoding attribute value; ");
          continue;
        }

        if (!Arrays.equals(expected, is)) {
          CheckerUtil.addViolation(failureMsg, "attribute value", Hex.encode(is),
              Hex.encode(expected));
        }
      }
    }
  } // method checkExtnSubjectDirectoryAttributes

  void checkExtnSubjectKeyIdentifier(
      StringBuilder failureMsg, ExtensionVariant extn, SubjectPublicKeyInfoVariant publicKeyInfo) {
    byte[] ski = subjectKeyId(extn);
    byte[] expectedSki = getCertprofile().subjectKeyIdentifier(publicKeyInfo);

    if (!Arrays.equals(expectedSki, ski)) {
      addViolation(failureMsg, "SKI", Hex.encode(ski), Hex.encode(expectedSki));
    }
  } // method checkExtnSubjectKeyIdentifier

  void checkExtnTlsFeature(
      StringBuilder failureMsg, ExtensionVariant extn, ExtensionsVariant requestedExtns,
      ExtensionControl extnControl) {
    ExtensionValueConf.TlsFeature tlsFeature = caller.getTlsFeature();
    if (tlsFeature == null) {
      caller.checkConstantExtnValue(ExtensionID.tlsFeature,
          failureMsg, extn, requestedExtns, extnControl);
      return;
    }

    Set<Integer> isFeatures = tlsFeatures(extn);
    Set<Integer> expFeatures = new HashSet<>(tlsFeature.features());

    Set<Integer> diffs = CheckerUtil.elementInBnotInA(expFeatures, isFeatures);
    if (CollectionUtil.isNotEmpty(diffs)) {
      failureMsg.append("features ").append(diffs).append(" are present but not expected; ");
    }

    diffs = CheckerUtil.elementInBnotInA(isFeatures, expFeatures);
    if (CollectionUtil.isNotEmpty(diffs)) {
      failureMsg.append("features ").append(diffs).append(" are absent but are required; ");
    }
  } // method checkExtnTlsFeature

  void checkExtnRpki(
      StringBuilder failureMsg, ExtensionID type, ExtensionVariant extn,
      ExtensionsVariant requestedExtns) {
    try {
      ExtensionVariant rExtn = getExtension(requestedExtns, type);
      checkExpectedValue(failureMsg, extn.encodedValue(),
          (rExtn == null) ? null : rExtn.encodedValue());
    } catch (RuntimeException ex) {
      addViolation(failureMsg, "extension value", ex.getMessage(), "profile conform");
    }
  } // method checkExtnRpki

  void checkExtnNullValue(StringBuilder failureMsg, ExtensionVariant extn) {
    if (!isNullValue(extn)) {
      failureMsg.append("value is not DER NULL; ");
    }
  }

  static void checkExpectedValue(
      StringBuilder failureMsg, byte[] extnValue, byte[] expectedEncoded) {
    if (!Arrays.equals(expectedEncoded, extnValue)) {
      addViolation(failureMsg, "extension values", Hex.encode(extnValue),
          Hex.encode(expectedEncoded));
    }
  }

}
