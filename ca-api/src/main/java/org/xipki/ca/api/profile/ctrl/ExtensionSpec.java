// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.ca.api.profile.ctrl;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.xipki.asn1.x509.id.ExtensionOIDs;
import org.xipki.pkix.cert.id.ExtensionID;

import java.io.BufferedReader;
import java.io.IOException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * Extension Spec.
 *
 * @author Lijun Liao (xipki)
 */
public abstract class ExtensionSpec {

  private static final Logger LOG = LoggerFactory.getLogger(ExtensionSpec.class);

  private static final Set<String> specialUseDomains =
      new HashSet<>(Arrays.asList(
          "in-addr.arpa",  // [RFC6761]
          "ip6.arpa",      // [RFC6762]
          "home.arpa",     // [RFC8375]
          "example",       // [RFC6761]
          "example.com",   // [RFC6761]
          "example.net",   // [RFC6761]
          "example.org",   // [RFC6761]
          "invalid",       // [RFC6761]
          "local",         // [RFC6762]
          "localhost",     // [RFC6761]
          "onion",         // [RFC7686]
          "test"           // [RFC6761]
      ));

  private static final Map<CertLevel, ExtensionSpec> rfc5280Instances = new HashMap<>();

  private static final Map<CertLevel, ExtensionSpec> browserForumInstances = new HashMap<>();

  private static final AtomicBoolean instancesInitialized = new AtomicBoolean(false);

  private static final List<ExtensionID> FORWARD_IDS;

  static {
    // ----- RDN order -----
    BufferedReader reader = SubjectDnSpec.getReader(
        "org.xipki.ca.extnorder.cfg", "/conf/extnorder.cfg");
    List<ExtensionID> tmpForwardIDs = new ArrayList<>(25);
    String line;
    try {
      while ((line = reader.readLine()) != null) {
        line = line.trim();
        if (line.isEmpty() || line.startsWith("#")) {
          continue;
        }

        ExtensionID id = ExtensionID.ofText(line);
        if (id == null) {
          throw new IllegalArgumentException("invalid extension ID " + line);
        }
        tmpForwardIDs.add(id);
      }
    } catch (Exception ex) {
      throw new ExceptionInInitializerError(new Exception(
          "could not load extension ID order: " + ex.getMessage(), ex));
    } finally {
      try {
        reader.close();
      } catch (IOException ex) {
      }
    }

    FORWARD_IDS = Collections.unmodifiableList(tmpForwardIDs);
    if (LOG.isInfoEnabled()) {
      StringBuilder sb = new StringBuilder(500);
      sb.append("forward extension IDs: ");
      for (ExtensionID type : FORWARD_IDS) {
        sb.append(type).append(", ");
      }

      if (!FORWARD_IDS.isEmpty()) {
        sb.delete(sb.length() - 2, sb.length());
      }

      LOG.info(sb.toString());
    }
  }

  public abstract Set<ExtensionID> requiredExtensions();

  public abstract boolean isNotPermitted(ExtensionID type);

  public abstract boolean isCriticalOnly(ExtensionID type);

  public abstract boolean isNonCriticalOnly(ExtensionID type);

  public abstract boolean isNonRequest(ExtensionID type);

  public static boolean isValidPublicDomain(String domain) {
    if (!DomainValidator.getInstance().isValid(domain)) {
      return false;
    }

    String loDomain = domain.toLowerCase();
    for (String m : specialUseDomains) {
      // complete labels only: myexample.com is not a subdomain of example.com
      if (loDomain.equals(m) || loDomain.endsWith("." + m)) {
        return false;
      }
    }

    return true;
  } // method isValidPublicDomain

  public static boolean isValidPublicIPv4Address(byte[] ipv4Address) {
    if (ipv4Address == null || ipv4Address.length != 4) {
      return false;
    }

    int byte0 = 0xFF & ipv4Address[0];
    int byte1 = 0xFF & ipv4Address[1];

    if (byte0 == 10) {
      return false;
    } else if (byte0 == 172) {
      return !(byte1 >= 16 && byte1 <= 31);
    } else if (byte0 == 192) {
      return byte1 != 168;
    } else {
      return true;
    }
  } // method isValidPublicIPv4Address

  public static ExtensionSpec getExtensionSpec(CertDomain domain, CertLevel certLevel) {
    if (!instancesInitialized.get()) {
      synchronized (instancesInitialized) {
        rfc5280Instances.put(CertLevel.RootCA, new Rfc5280RootCA());
        Rfc5280SubCA subCA = new Rfc5280SubCA();
        rfc5280Instances.put(CertLevel.SubCA, subCA);
        rfc5280Instances.put(CertLevel.CROSS, subCA);
        rfc5280Instances.put(CertLevel.EndEntity, new Rfc5280EndEntity());

        browserForumInstances.put(CertLevel.RootCA, new BrowserForumBRRootCA());
        BrowserForumBRSubCA brSubCA = new BrowserForumBRSubCA();
        browserForumInstances.put(CertLevel.SubCA, brSubCA);
        browserForumInstances.put(CertLevel.CROSS, brSubCA);
        browserForumInstances.put(CertLevel.EndEntity, new BrowserForumBREndEntity());

        instancesInitialized.set(true);
      }
    }

    return domain == CertDomain.CABForumBR
        ? browserForumInstances.get(certLevel) : rfc5280Instances.get(certLevel);
  } // method getExtensionSpec

  public static List<ExtensionID> getForwardIDs() {
    return FORWARD_IDS;
  }

  private static class Rfc5280 extends ExtensionSpec {

    private static final Set<ExtensionID> REQUIRED_EXTENSIONS =
        Collections.emptySet();

    private static final Set<ExtensionID> CRITICAL_ONLY_EXTENSIONS =
        Set.of(
            ExtensionID.keyUsage,
            ExtensionID.policyMappings,
            ExtensionID.nameConstraints,
            ExtensionID.policyConstraints,
            ExtensionID.inhibitAnyPolicy,
            ExtensionID.CCC_K_VehicleCert,
            ExtensionID.CCC_F_External_CACert,
            ExtensionID.CCC_E_Instance_CACert,
            ExtensionID.CCC_H_EndpointCert,
            ExtensionID.CCC_P_VehicleOEMEncCert,
            ExtensionID.CCC_Q_VehicleOEMSigCert,
            ExtensionID.CCC_DeviceEncCert,
            ExtensionID.CCC_VehicleIntermediateCert,
            ExtensionID.CCC_J_VehicleOEMCACert,
            ExtensionID.CCC_M_VehicleOEMCACert,
            ExtensionID.CCC_R_CertificationBodyCert,
            ExtensionID.CCC_S_SBxDKisIntermediateCACert,
            ExtensionID.CCC_T_SBxDKisEndpointCert,
            ExtensionID.CCC_U_SBxDKisRootCACert,
            ExtensionID.mtcCertificationAuthority_SHA256);

    private static final Set<ExtensionID>
        NON_CRITICAL_ONLY_EXTENSIONS = Set.of(
            ExtensionID.authorityKeyIdentifier,
            ExtensionID.subjectKeyIdentifier,
            ExtensionID.issuerAltName,
            ExtensionID.subjectDirectoryAttributes,
            ExtensionID.freshestCRL,
            ExtensionID.authorityInfoAccess,
            ExtensionID.subjectInfoAccess,
            ExtensionID.tlsFeature,
            ExtensionID.noRevAvail,
            ExtensionID.mtcTlogPrefixURLs,
            ExtensionID.signedCertificateTimestampList,
            ExtensionID.microsoft_CertificateTemplateName,
            ExtensionID.microsoft_CertificateTemplateInformation,
            ExtensionID.microsoft_SID,
            ExtensionID.CN_residentIdCardNumber,
            ExtensionID.CN_passportNumber,
            ExtensionID.CN_socialInsuranceNumber,
            ExtensionID.CN_UnifiedSocialCreditCode,
            ExtensionID.SPDM_Extension,
            ExtensionID.STIR_TNAuthList,
            ExtensionID.STIR_JWTClaimConstraints,
            ExtensionID.MRTD_DocumentTypeList
        );

    private static final Set<ExtensionID> NON_REQUEST_EXTENSIONS =
        Set.of(ExtensionID.authorityKeyIdentifier,
            ExtensionID.issuerAltName,
            ExtensionID.crlDistributionPoints,
            ExtensionID.authorityInfoAccess,
            ExtensionID.freshestCRL,
            ExtensionID.signedCertificateTimestampList,
            ExtensionID.inhibitAnyPolicy,
            ExtensionID.ocspNoCheck,
            ExtensionID.microsoft_CertificateTemplateName,
            ExtensionID.microsoft_CertificateTemplateInformation,
            ExtensionID.CCC_K_VehicleCert,
            ExtensionID.CCC_F_External_CACert,
            ExtensionID.CCC_P_VehicleOEMEncCert,
            ExtensionID.CCC_Q_VehicleOEMSigCert,
            ExtensionID.CCC_DeviceEncCert,
            ExtensionID.CCC_VehicleIntermediateCert,
            ExtensionID.CCC_J_VehicleOEMCACert,
            ExtensionID.CCC_M_VehicleOEMCACert,
            ExtensionID.CCC_R_CertificationBodyCert,
            ExtensionID.CCC_S_SBxDKisIntermediateCACert,
            ExtensionID.CCC_U_SBxDKisRootCACert,
            ExtensionID.STIR_JWTClaimConstraints,
            ExtensionID.MRTD_NameChange,
            ExtensionID.MRTD_DocumentTypeList
            );

    @Override
    public Set<ExtensionID> requiredExtensions() {
      return REQUIRED_EXTENSIONS;
    }

    @Override
    public boolean isCriticalOnly(ExtensionID type) {
      if (CRITICAL_ONLY_EXTENSIONS.contains(type)) {
        return true;
      }

      return type.id().hasOid() && type.id().oid().on(ExtensionOIDs.id_ccc_extn);
    }

    @Override
    public boolean isNonCriticalOnly(ExtensionID type) {
      return NON_CRITICAL_ONLY_EXTENSIONS.contains(type);
    }

    @Override
    public boolean isNonRequest(ExtensionID type) {
      return NON_REQUEST_EXTENSIONS.contains(type);
    }

    @Override
    public boolean isNotPermitted(ExtensionID type) {
      return false;
    }

  } // class Rfc5280

  private static class Rfc5280RootCA extends Rfc5280 {

    private static final Set<ExtensionID> REQUIRED_EXTENSIONS =
        Set.of(ExtensionID.basicConstraints,
            ExtensionID.subjectKeyIdentifier,
            ExtensionID.keyUsage);

    private static final Set<ExtensionID> NON_PERMITTED_EXTENSIONS =
        Set.of(ExtensionID.certificatePolicies,
            ExtensionID.extendedKeyUsage,
            // not required in RFC5280, forbidden by several national standards,
            // e.g. chinese GM/T 0015 and German Gematik.
            ExtensionID.authorityKeyIdentifier);

    private static final Set<ExtensionID> CRITICAL_ONLY_EXTENSIONS =
        Set.of(ExtensionID.basicConstraints, ExtensionID.keyUsage);

    private static final Set<ExtensionID> NON_CRITICAL_ONLY_EXTENSIONS
        = Collections.emptySet();

    private final Set<ExtensionID> requiredExtensions;

    private Rfc5280RootCA() {
      Set<ExtensionID> set = new HashSet<>();
      set.addAll(REQUIRED_EXTENSIONS);
      set.addAll(super.requiredExtensions());
      this.requiredExtensions = Collections.unmodifiableSet(set);
    }

    @Override
    public Set<ExtensionID> requiredExtensions() {
      return requiredExtensions;
    }

    @Override
    public boolean isNotPermitted(ExtensionID type) {
      return NON_PERMITTED_EXTENSIONS.contains(type) || super.isNotPermitted(type);
    }

    @Override
    public boolean isCriticalOnly(ExtensionID type) {
      return CRITICAL_ONLY_EXTENSIONS.contains(type) || super.isCriticalOnly(type);
    }

    @Override
    public boolean isNonCriticalOnly(ExtensionID type) {
      return NON_CRITICAL_ONLY_EXTENSIONS.contains(type) || super.isNonCriticalOnly(type);
    }

  } // class Rfc5280RootCA

  private static class Rfc5280SubCA extends Rfc5280 {

    private static final Set<ExtensionID> REQUIRED_EXTENSIONS =
        Set.of(ExtensionID.basicConstraints,
            ExtensionID.subjectKeyIdentifier, ExtensionID.keyUsage);

    private static final Set<ExtensionID> NON_PERMITTED_EXTENSIONS
        = Collections.emptySet();

    private static final Set<ExtensionID> CRITICAL_ONLY_EXTENSIONS =
        Set.of(ExtensionID.basicConstraints, // BR
            ExtensionID.keyUsage, // BR
            ExtensionID.nameConstraints); // BR

    private static final Set<ExtensionID>
        NON_CRITICAL_ONLY_EXTENSIONS = Set.of(
            ExtensionID.certificatePolicies, // BR
            ExtensionID.crlDistributionPoints, // BR
            ExtensionID.authorityInfoAccess, // BR
            ExtensionID.extendedKeyUsage); // BR

    private final Set<ExtensionID> requiredExtensions;

    private Rfc5280SubCA() {
      Set<ExtensionID> set = new HashSet<>();
      set.addAll(REQUIRED_EXTENSIONS);
      set.addAll(super.requiredExtensions());
      this.requiredExtensions = Collections.unmodifiableSet(set);
    }

    @Override
    public Set<ExtensionID> requiredExtensions() {
      return requiredExtensions;
    }

    @Override
    public boolean isNotPermitted(ExtensionID type) {
      return NON_PERMITTED_EXTENSIONS.contains(type) || super.isNotPermitted(type);
    }

    @Override
    public boolean isCriticalOnly(ExtensionID type) {
      return CRITICAL_ONLY_EXTENSIONS.contains(type) || super.isCriticalOnly(type);
    }

    @Override
    public boolean isNonCriticalOnly(ExtensionID type) {
      return NON_CRITICAL_ONLY_EXTENSIONS.contains(type) || super.isNonCriticalOnly(type);
    }

  } // class Rfc5280SubCA

  private static class Rfc5280EndEntity extends Rfc5280 {

    private static final Set<ExtensionID> REQUIRED_EXTENSIONS =
        Set.copyOf(Collections.singletonList(ExtensionID.subjectKeyIdentifier));

    private static final Set<ExtensionID> NON_PERMITTED_EXTENSIONS =
        Set.of(ExtensionID.policyMappings,
            ExtensionID.nameConstraints,
            ExtensionID.policyConstraints);

    private static final Set<ExtensionID> CRITICAL_ONLY_EXTENSIONS
        = Collections.emptySet();

    private static final Set<ExtensionID> NON_CRITICAL_ONLY_EXTENSIONS
        = Collections.emptySet();

    @Override
    public Set<ExtensionID> requiredExtensions() {
      return REQUIRED_EXTENSIONS;
    }

    @Override
    public boolean isNotPermitted(ExtensionID type) {
      return NON_PERMITTED_EXTENSIONS.contains(type) || super.isNotPermitted(type);
    }

    @Override
    public boolean isCriticalOnly(ExtensionID type) {
      return CRITICAL_ONLY_EXTENSIONS.contains(type) || super.isCriticalOnly(type);
    }

    @Override
    public boolean isNonCriticalOnly(ExtensionID type) {
      return NON_CRITICAL_ONLY_EXTENSIONS.contains(type) || super.isNonCriticalOnly(type);
    }

  } // class Rfc5280EndEntity

  private static class BrowserForumBRRootCA extends Rfc5280RootCA {

  } // class BrowserForumBRRootCA

  private static class BrowserForumBRSubCA extends Rfc5280SubCA {

    private static final Set<ExtensionID> REQUIRED_EXTENSIONS =
        Set.of(ExtensionID.certificatePolicies, // BR
            ExtensionID.crlDistributionPoints, // BR
            ExtensionID.authorityInfoAccess, // BR
            ExtensionID.basicConstraints, // BR
            ExtensionID.keyUsage); // BR

    private static final Set<ExtensionID> NON_PERMITTED_EXTENSIONS =
        Collections.emptySet();

    private static final Set<ExtensionID> CRITICAL_ONLY_EXTENSIONS =
        Set.of(ExtensionID.basicConstraints, // BR
            ExtensionID.keyUsage, // BR
            ExtensionID.nameConstraints); // BR

    private static final Set<ExtensionID>
        NON_CRITICAL_ONLY_EXTENSIONS = Set.of(
            ExtensionID.certificatePolicies, // BR
            ExtensionID.crlDistributionPoints, // BR
            ExtensionID.authorityInfoAccess, // BR
            ExtensionID.extendedKeyUsage); // BR

    private final Set<ExtensionID> requiredExtensions;

    private BrowserForumBRSubCA() {
      Set<ExtensionID> set = new HashSet<>();
      set.addAll(REQUIRED_EXTENSIONS);
      set.addAll(super.requiredExtensions());
      this.requiredExtensions = Collections.unmodifiableSet(set);
    }

    @Override
    public Set<ExtensionID> requiredExtensions() {
      return requiredExtensions;
    }

    @Override
    public boolean isNotPermitted(ExtensionID type) {
      return NON_PERMITTED_EXTENSIONS.contains(type) || super.isNotPermitted(type);
    }

    @Override
    public boolean isCriticalOnly(ExtensionID type) {
      return CRITICAL_ONLY_EXTENSIONS.contains(type) || super.isCriticalOnly(type);
    }

    @Override
    public boolean isNonCriticalOnly(ExtensionID type) {
      return NON_CRITICAL_ONLY_EXTENSIONS.contains(type) || super.isNonCriticalOnly(type);
    }

  } // class BrowserForumBRSubCA

  private static class BrowserForumBREndEntity extends Rfc5280EndEntity {

    private static final Set<ExtensionID> REQUIRED_EXTENSIONS =
        Set.of(ExtensionID.certificatePolicies, // BR
            ExtensionID.authorityInfoAccess, // BR
            ExtensionID.extendedKeyUsage, // BR
            ExtensionID.subjectAlternativeName); // BR

    private static final Set<ExtensionID> NON_PERMITTED_EXTENSIONS =
        Collections.emptySet();

    private static final Set<ExtensionID> CRITICAL_ONLY_EXTENSIONS =
        Collections.emptySet();

    private static final Set<ExtensionID>
        NON_CRITICAL_ONLY_EXTENSIONS = Set.of(
            ExtensionID.certificatePolicies, // BR
            ExtensionID.crlDistributionPoints, // BR
            ExtensionID.authorityInfoAccess); // BR

    private final Set<ExtensionID> requiredExtensions;

    private BrowserForumBREndEntity() {
      Set<ExtensionID> set = new HashSet<>();
      set.addAll(REQUIRED_EXTENSIONS);
      set.addAll(super.requiredExtensions());
      this.requiredExtensions = Collections.unmodifiableSet(set);
    }

    @Override
    public Set<ExtensionID> requiredExtensions() {
      return requiredExtensions;
    }

    @Override
    public boolean isNotPermitted(ExtensionID type) {
      return NON_PERMITTED_EXTENSIONS.contains(type) || super.isNotPermitted(type);
    }

    @Override
    public boolean isCriticalOnly(ExtensionID type) {
      return CRITICAL_ONLY_EXTENSIONS.contains(type) || super.isCriticalOnly(type);
    }

    @Override
    public boolean isNonCriticalOnly(ExtensionID type) {
      return NON_CRITICAL_ONLY_EXTENSIONS.contains(type) || super.isNonCriticalOnly(type);
    }

  } // class BrowserForumBREndEntity

}
