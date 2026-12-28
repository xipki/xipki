// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.qa.ca;

import org.xipki.c509.attr.C509Attribute;
import org.xipki.c509.ext.*;
import org.xipki.c509.name.C509GeneralName;
import org.xipki.c509.name.C509GeneralNames;
import org.xipki.c509.name.C509Name;
import org.xipki.c509.registry.ConstAccessMethod;
import org.xipki.c509.registry.ConstPolicyQualifier;
import org.xipki.ca.certprofile.xijson.conf.GeneralSubtreeType;
import org.xipki.codec.cbor.ByteArrayCborDecoder;
import org.xipki.codec.cbor.CborDecoder;
import org.xipki.codec.exception.CodecException;
import org.xipki.pkix.cert.AttributeVariant;
import org.xipki.pkix.cert.ExtensionVariant;
import org.xipki.pkix.cert.ExtensionsVariant;
import org.xipki.pkix.cert.KeyUsage;
import org.xipki.pkix.cert.id.AbstractID;
import org.xipki.pkix.cert.id.AccessMethodID;
import org.xipki.pkix.cert.id.AttributeType;
import org.xipki.pkix.cert.id.ExtensionID;
import org.xipki.pkix.cert.id.GeneralNameTag;

import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedList;
import java.util.List;
import java.util.Map;
import java.util.Set;

import static org.xipki.qa.CheckerUtil.addViolation;

/**
 * Extension checker for C509 certificates.
 *
 * @author Lijun Liao (xipki)
 */
class C509ExtensionChecker extends ExtensionChecker {

  C509ExtensionChecker(ExtensionsChecker caller) {
    super(caller);
  }

  @Override
  protected String idText(AbstractID id) {
    return Long.toString(id.id().nonNullLongId());
  }

  @Override
  protected List<String> accessUris(
      ExtensionVariant extn, AccessMethodID accessMethod, StringBuilder failureMsg) {
    List<String> uris = new LinkedList<>();
    for (C509AccessDescription m : extn.c509().value(C509InfoAccess.class).entries()) {
      if (accessMethod.matchId(m.method())) {
        uris.add(m.uri());
      }
    }
    return uris;
  }

  @Override
  protected byte[] authorityKeyId(ExtensionVariant extn) {
    return extn.c509().value(C509AuthorityKeyIdentifier.class).keyId();
  }

  @Override
  protected byte[] subjectKeyId(ExtensionVariant extn) {
    return extn.c509().value(C509SubjectKeyIdentifier.class).keyId();
  }

  @Override
  protected boolean isCa(ExtensionVariant extn) {
    return extn.c509().value(C509BasicConstraints.class).isCA();
  }

  @Override
  protected Integer pathLen(ExtensionVariant extn) {
    return extn.c509().value(C509BasicConstraints.class).pathLen();
  }

  @Override
  protected List<Policy> policies(ExtensionVariant extn) {
    List<Policy> ret = new LinkedList<>();
    for (C509CertificatePolicies.Policy info
        : extn.c509().value(C509CertificatePolicies.class).policies()) {
      Policy policy = new Policy(Long.toString(info.id()));
      ret.add(policy);
      if (info.qualifiers() == null) {
        continue;
      }

      for (C509PolicyQualifierInfo isPolicyQualifierInfo : info.qualifiers()) {
        int isPolicyQualifierId = isPolicyQualifierInfo.id();
        if (ConstPolicyQualifier.cps == isPolicyQualifierId) {
          String isCpsUri = isPolicyQualifierInfo.text();
          policy.cpsUris.add(isCpsUri);
        } else if (ConstPolicyQualifier.unotice == isPolicyQualifierId) {
          String isUserNotice = isPolicyQualifierInfo.text();
          if (isUserNotice != null) {
            policy.userNotices.add(isUserNotice);
          }
        }
      }
    }
    return ret;
  }

  @Override
  protected Map<String, String> policyMappings(ExtensionVariant extn) {
    Map<String, String> ret = new HashMap<>();
    for (C509PolicyMappings.Mapping m : extn.c509().value(C509PolicyMappings.class).mappings()) {
      ret.put(Long.toString(m.issuerPolicy()), Long.toString(m.subjectPolicy()));
    }
    return ret;
  }

  @Override
  protected Integer requireExplicitPolicy(ExtensionVariant extn) {
    return extn.c509().value(C509PolicyConstraints.class).requireExplicitPolicy();
  }

  @Override
  protected Integer inhibitPolicyMapping(ExtensionVariant extn) {
    return extn.c509().value(C509PolicyConstraints.class).inhibitPolicyMapping();
  }

  @Override
  protected int skipCerts(ExtensionVariant extn) {
    return extn.c509().value(C509InhibitAnyPolicy.class).skipCerts();
  }

  @Override
  protected List<Set<String>> distributionPointUrls(
      boolean deltaCrl, ExtensionVariant extn, String type, StringBuilder failureMsg) {
    List<Set<String>> ret = new LinkedList<>();
    C509CRLDistributionPoints points = extn.c509().value(C509CRLDistributionPoints.class);
    for (C509DistributionPointName entry : points.points()) {
      ret.add(new HashSet<>(entry.uris()));
    }
    return ret;
  }

  @Override
  protected Set<String> extKeyUsages(ExtensionVariant extn) {
    return toTexts(extn.c509().value(C509ExtKeyUsageSyntax.class));
  }

  @Override
  protected Set<String> extKeyUsages(byte[] extensionValue) throws CodecException {
    try (CborDecoder decoder = new ByteArrayCborDecoder(extensionValue)) {
      return toTexts(C509ExtKeyUsageSyntax.read(decoder));
    }
  }

  private static Set<String> toTexts(C509ExtKeyUsageSyntax usages) {
    Set<String> ret = new HashSet<>();
    for (long usage : usages.usages()) {
      ret.add(Long.toString(usage));
    }
    return ret;
  }

  @Override
  protected void checkKeyUsageSyntax(StringBuilder failureMsg, ExtensionVariant extn) {
    int bits = extn.c509().value(C509KeyUsage.class).bits();
    if (bits >= (1 << 9)) {
      failureMsg.append("invalid syntax: size of bits out of range [0, 511]: ")
          .append(bits).append("; ");
    }
  }

  @Override
  protected Set<String> keyUsages(byte[] extensionValue) {
    Set<String> usages = new HashSet<>();
    C509KeyUsage reqKeyUsage;
    try (CborDecoder decoder = new ByteArrayCborDecoder(extensionValue)) {
      reqKeyUsage = new C509KeyUsage(decoder.readInt());
    } catch (CodecException e) {
      throw new RuntimeException("could not parse key usage");
    }

    for (KeyUsage k : KeyUsage.values()) {
      if (reqKeyUsage.hasUsage(k.c509())) {
        usages.add(k.getName());
      }
    }

    return usages;
  } // method getKeyUsage

  @Override
  protected List<?> subtrees(ExtensionVariant extn, boolean permitted) {
    C509NameConstraints nameConstraints = extn.c509().value(C509NameConstraints.class);
    C509GeneralNames names = permitted ? nameConstraints.permitted() : nameConstraints.excluded();
    return names == null ? null : names.asList();
  }

  @Override
  protected Object generalName(GeneralSubtreeType subtree) {
    if (subtree.directoryName() != null) {
      return C509GeneralName.directory(new C509Name(subtree.directoryName()));
    } else if (subtree.dnsName() != null) {
      return C509GeneralName.dns(subtree.dnsName());
    } else if (subtree.ipAddress() != null) {
      return C509GeneralName.ip(subtree.ipAddress());
    } else if (subtree.rfc822Name() != null) {
      return C509GeneralName.rfc822(subtree.rfc822Name());
    } else if (subtree.uri() != null) {
      return C509GeneralName.uri(subtree.uri());
    } else {
      throw new IllegalStateException("should not reach here, unknown child of GeneralName");
    }
  }

  @Override
  protected Map<AttributeType, AttributeVariant> subjectDirectoryAttributes(
      ExtensionVariant extn) {
    Map<AttributeType, AttributeVariant> ret = new HashMap<>();
    for (C509Attribute m
        : extn.c509().value(C509SubjectDirectoryAttributes.class).attributes().asList()) {
      AttributeVariant attr = AttributeVariant.ofC509(m);
      ret.put(attr.type(), attr);
    }
    return ret;
  }

  @Override
  protected byte[] encodedValue(AttributeVariant attribute) {
    return attribute.c509().value().getEncoded();
  }

  @Override
  protected Set<Integer> tlsFeatures(ExtensionVariant extn) {
    Set<Integer> ret = new HashSet<>();
    for (int feature : extn.c509().value(C509TLSFeatures.class).features()) {
      ret.add(feature);
    }
    return ret;
  }

  @Override
  protected boolean isNullValue(ExtensionVariant extn) {
    return C509NullExtnValue.INSTANCE.equals(extn.c509().value());
  }

  @Override
  void checkExtnSubjectInfoAccess(
      StringBuilder failureMsg, ExtensionVariant extn, ExtensionsVariant requestedExtns) {
    Map<AccessMethodID, Set<GeneralNameTag>> conf0 = getCertprofile().subjectInfoAccessModes();
    if (conf0 == null) {
      failureMsg.append("extension is present but not expected; ");
      return;
    }

    Map<Long, Set<GeneralNameTag>> conf = new HashMap<>();
    for (Map.Entry<AccessMethodID, Set<GeneralNameTag>> m : conf0.entrySet()) {
      conf.put(m.getKey().id().nonNullLongId(), m.getValue());
    }

    List<C509AccessDescription> requestSeq = null;
    ExtensionVariant extension = requestedExtns == null ? null
        : requestedExtns.getExtension(ExtensionID.subjectInfoAccess);
    if (extension != null) {
      requestSeq = extension.c509().value(C509InfoAccess.class).entries();
    }

    if (requestSeq == null) {
      failureMsg.append("extension is present but not expected; ");
      return;
    }

    List<C509AccessDescription> certSeq = extn.c509().value(C509InfoAccess.class).entries();
    int size = requestSeq.size();

    if (certSeq.size() != size) {
      addViolation(failureMsg, "size of GeneralNames", certSeq.size(), size);
      return;
    }

    for (int i = 0; i < size; i++) {
      C509AccessDescription ad = requestSeq.get(i);
      int accessMethod = ad.method();
      Set<GeneralNameTag> generalNameModes = conf.get((long) accessMethod);

      if (generalNameModes == null) {
        failureMsg.append("accessMethod in requestedExtension ")
            .append(ConstAccessMethod.name(accessMethod)).append(" is not allowed; ");
        continue;
      }

      C509AccessDescription certAccessDesc = certSeq.get(i);
      int certAccessMethod = certAccessDesc.method();

      boolean bo = accessMethod == certAccessMethod;

      if (!bo) {
        addViolation(failureMsg, "accessMethod",
            ConstAccessMethod.name(certAccessMethod),
            ConstAccessMethod.name(accessMethod));
        continue;
      }

      String accessLocation = ad.uri();
      String certAccessLocation = certAccessDesc.uri();
      if (!certAccessLocation.equals(accessLocation)) {
        failureMsg.append("accessLocation does not match the requested one; ");
      }
    }
  } // method checkExtnSUbjectInfoAccess

}
