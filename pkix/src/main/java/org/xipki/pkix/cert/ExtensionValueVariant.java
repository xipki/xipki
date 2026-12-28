// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.pkix.cert;

import org.xipki.asn1.cert.TLSFeatures;
import org.xipki.asn1.x509.*;
import org.xipki.c509.ext.*;
import org.xipki.c509.registry.ConstAccessMethod;
import org.xipki.codec.asn1.Asn1Integer;
import org.xipki.codec.asn1.Asn1Null;
import org.xipki.codec.asn1.Asn1Oid;
import org.xipki.codec.asn1.Asn1Primitive;
import org.xipki.codec.util.Args;
import org.xipki.asn1.x509.id.X509OIDs;
import org.xipki.crypto.core.CertFormat;
import org.xipki.pkix.cert.id.CertificatePolicyID;
import org.xipki.pkix.cert.id.ExtendedKeyUsageID;
import org.xipki.pkix.util.C509Util;
import org.xipki.pkix.util.X509Util;
import org.xipki.util.misc.CollectionUtil;

import java.math.BigInteger;
import java.util.ArrayList;
import java.util.Collection;
import java.util.List;
import java.util.Objects;
import java.util.Set;
import java.util.stream.Collectors;

/**
 * X.509 or C509 extension value.
 *
 * @author Lijun Liao (xipki)
 */

public class ExtensionValueVariant {

  private final Asn1Primitive x509;

  private final C509ExtnValue c509;

  private ExtensionValueVariant(Asn1Primitive x509, C509ExtnValue c509) {
    this.x509 = x509;
    this.c509 = c509;
  }

  public static ExtensionValueVariant ofX509(Asn1Primitive policies) {
    return policies == null ? null : new ExtensionValueVariant(policies, null);
  }

  public static ExtensionValueVariant ofC509(C509ExtnValue policies) {
    return policies == null ? null : new ExtensionValueVariant(null, policies);
  }

  public static ExtensionValueVariant ofNull(CertFormat format) {
    return format == CertFormat.C509 ? ofC509(C509NullExtnValue.INSTANCE)
        : ofX509(Asn1Null.INSTANCE);
  }

  public static ExtensionValueVariant ofSubjectKeyIdentifier(CertFormat format, byte[] keyId) {
    return format == CertFormat.C509 ? ofC509(new C509SubjectKeyIdentifier(keyId))
        : ofX509(new SubjectKeyIdentifier(keyId).toAsn1Primitive());
  }

  public static ExtensionValueVariant ofKeyUsage(CertFormat format, Set<KeyUsage> usages) {
    return format == CertFormat.C509 ? ofC509(C509Util.createKeyUsage(usages))
        : ofX509(X509Util.createKeyUsage(usages).toAsn1Primitive());
  }

  public static ExtensionValueVariant ofExtendedKeyUsage(
      CertFormat format, Collection<ExtendedKeyUsageID> usages) {
    if (format == CertFormat.C509) {
      List<Long> ids = usages.stream().map(u -> u.id().nonNullLongId())
          .collect(Collectors.toList());
      return ofC509(C509Util.createExtendedUsage(ids));
    } else {
      List<Asn1Oid> oids = usages.stream().map(u -> u.id().nonNullOid())
          .collect(Collectors.toList());
      return ofX509(X509Util.createExtendedUsage(oids).toAsn1Primitive());
    }
  }

  /**
   * Returns the BasicConstraints.
   *
   * @param pathLen the path length constraint, or null for none. Ignored if not a CA.
   */
  public static ExtensionValueVariant ofBasicConstraints(
      CertFormat format, boolean ca, Integer pathLen) {
    if (format == CertFormat.C509) {
      return ofC509(ca ? C509BasicConstraints.ca(pathLen) : C509BasicConstraints.END_ENTITY);
    } else {
      BasicConstraints bc = (ca && pathLen != null)
          ? new BasicConstraints(pathLen) : new BasicConstraints(ca);
      return ofX509(bc.toAsn1Primitive());
    }
  }

  /** Returns the AuthorityInfoAccess. One of the two lists may be null or empty. */
  public static ExtensionValueVariant ofAuthorityInfoAccess(
      CertFormat format, List<String> caIssuerUris, List<String> ocspUris) {
    if (CollectionUtil.isEmpty(caIssuerUris) && CollectionUtil.isEmpty(ocspUris)) {
      throw new IllegalArgumentException("caIssuerUris and ocspUris may not be both empty");
    }

    caIssuerUris = caIssuerUris == null ? List.of() : caIssuerUris;
    ocspUris = ocspUris == null ? List.of() : ocspUris;

    if (format == CertFormat.C509) {
      List<C509AccessDescription> list = new ArrayList<>();
      for (String uri : caIssuerUris) {
        list.add(new C509AccessDescription(ConstAccessMethod.caIssuers, uri));
      }
      for (String uri : ocspUris) {
        list.add(new C509AccessDescription(ConstAccessMethod.ocsp, uri));
      }
      return ofC509(new C509InfoAccess(list));
    } else {
      List<AccessDescription> list = new ArrayList<>();
      for (String uri : caIssuerUris) {
        list.add(new AccessDescription(X509OIDs.id_ad_caIssuers, GeneralName.ofUri(uri)));
      }
      for (String uri : ocspUris) {
        list.add(new AccessDescription(X509OIDs.id_ad_ocsp, GeneralName.ofUri(uri)));
      }
      return ofX509(new AuthorityInfoAccessSyntax(list).toAsn1Primitive());
    }
  }

  /**
   * Returns the CRLDistributionPoints (or FreshestCRL) with one distribution point. The cRLIssuer
   * is set if the CRL signer is not the CA.
   *
   * @param crlSignerSubject the subject of the CRL signer, or null if it is the CA.
   */
  public static ExtensionValueVariant ofCrlDistributionPoints(
      CertFormat format, List<String> crlUris, NameVariant caSubject,
      NameVariant crlSignerSubject) {
    int size = Args.notEmpty(crlUris, "crlUris").size();
    NameVariant crlIssuer = (crlSignerSubject == null || crlSignerSubject.equals(caSubject))
        ? null : crlSignerSubject;

    if (format == CertFormat.C509) {
      return ofC509(new C509CRLDistributionPoints(List.of(new C509DistributionPointName(
          crlUris, null, crlIssuer == null ? null : crlIssuer.c509()))));
    } else {
      GeneralName[] names = new GeneralName[size];
      for (int i = 0; i < size; i++) {
        names[i] = GeneralName.ofUri(crlUris.get(i));
      }

      DistributionPoint point = new DistributionPoint(
          DistributionPointName.ofName(new GeneralNames(names)), null, crlIssuer == null ? null
              : new GeneralNames(GeneralName.ofDirectoryName(crlIssuer.x509())));
      return ofX509(new CRLDistributionPoints(
          new DistributionPoint[] {point}).toAsn1Primitive());
    }
  }

  public static ExtensionValueVariant ofInhibitAnyPolicy(CertFormat format, int skipCerts) {
    return format == CertFormat.C509 ? ofC509(new C509InhibitAnyPolicy(skipCerts))
        : ofX509(new Asn1Integer(BigInteger.valueOf(skipCerts)));
  }

  /**
   * Returns the value of the extension policyConstraints.
   * @param format the certificate format.
   * @param require requireExplicitPolicy, or null.
   * @param inhibit inhibitPolicyMapping, or null.
   * @return the extension value.
   */
  public static ExtensionValueVariant ofPolicyConstraints(
      CertFormat format, Integer require, Integer inhibit) {
    return format == CertFormat.C509 ? ofC509(new C509PolicyConstraints(require, inhibit))
        : ofX509(new PolicyConstraints(require == null ? null : BigInteger.valueOf(require),
            inhibit == null ? null : BigInteger.valueOf(inhibit)).toAsn1Primitive());
  }

  /**
   * Returns the value of the extension policyMappings.
   * @param format the certificate format.
   * @param issuerDomainPolicies the issuerDomainPolicy of each mapping.
   * @param subjectDomainPolicies the subjectDomainPolicy of each mapping, same size as
   *        issuerDomainPolicies.
   * @return the extension value.
   */
  public static ExtensionValueVariant ofPolicyMappings(
      CertFormat format, List<CertificatePolicyID> issuerDomainPolicies,
      List<CertificatePolicyID> subjectDomainPolicies) {
    int size = issuerDomainPolicies.size();
    Args.equals(subjectDomainPolicies.size(), "subjectDomainPolicies.size()", size);
    if (format == CertFormat.C509) {
      List<C509PolicyMappings.Mapping> mappings = new ArrayList<>(size);
      for (int i = 0; i < size; i++) {
        mappings.add(new C509PolicyMappings.Mapping(
            issuerDomainPolicies.get(i).id().nonNullLongId(),
            subjectDomainPolicies.get(i).id().nonNullLongId()));
      }
      return ofC509(new C509PolicyMappings(mappings));
    } else {
      List<PolicyMapping> mappings = new ArrayList<>(size);
      for (int i = 0; i < size; i++) {
        mappings.add(new PolicyMapping(issuerDomainPolicies.get(i).id().nonNullOid(),
            subjectDomainPolicies.get(i).id().nonNullOid()));
      }
      return ofX509(new PolicyMappings(mappings).toAsn1Primitive());
    }
  }

  public static ExtensionValueVariant ofTlsFeatures(CertFormat format, int[] features) {
    return format == CertFormat.C509 ? ofC509(new C509TLSFeatures(features))
        : ofX509(new TLSFeatures(features).toAsn1Primitive());
  }

  public boolean hasX509() {
    return x509 != null;
  }

  public boolean hasC509() {
    return c509 != null;
  }

  public Asn1Primitive x509() {
    if (x509 == null) {
      throw new IllegalStateException("x509 is not set");
    }
    return x509;
  }

  public C509ExtnValue c509() {
    if (c509 == null) {
      throw new IllegalStateException("c509 is not set");
    }
    return c509;
  }

  public byte[] getEncoded() {
    return x509 != null ? x509.getEncoded() : c509.getEncoded();
  }

  @Override
  public int hashCode() {
    return x509 != null ? x509.hashCode() : c509.hashCode();
  }

  @Override
  public String toString() {
    return x509 != null ? x509.toString() : c509.toString();
  }

  @Override
  public boolean equals(Object obj) {
    if (this == obj) {
      return true;
    }

    if (!(obj instanceof ExtensionValueVariant)) {
      return false;
    }

    ExtensionValueVariant b = (ExtensionValueVariant) obj;
    return Objects.equals(x509, b.x509)
        && Objects.equals(c509, b.c509);
  }

}
