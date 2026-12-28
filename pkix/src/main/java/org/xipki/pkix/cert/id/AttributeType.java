// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.pkix.cert.id;

import org.xipki.c509.registry.ConstAttributeType;
import org.xipki.codec.asn1.Asn1Oid;
import org.xipki.codec.util.Args;
import org.xipki.asn1.x509.id.AttributeOIDs;
import org.xipki.asn1.x509.id.TcgOIDs;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/**
 * Subject Directory Attribute Type definition.
 *
 * @author Lijun Liao (xipki)
 */
public class AttributeType extends AbstractID {

  private static final Map<String, AttributeType> typeMap = new HashMap<>();

  public static final AttributeType dateOfBirth = initOf(
      ConstAttributeType.dateOfBirth, AttributeOIDs.dateOfBirth, "dateOfBirth");

  public static final AttributeType placeOfBirth = initOf(
      ConstAttributeType.placeOfBirth, AttributeOIDs.placeOfBirth, "placeOfBirth");

  public static final AttributeType gender = initOf(
      ConstAttributeType.gender, AttributeOIDs.gender, "gender");

  public static final AttributeType countryOfCitizenship = initOf(
      ConstAttributeType.countryOfCitizenship, AttributeOIDs.countryOfCitizenship,
      "countryOfCitizenship");

  public static final AttributeType countryOfResidence = initOf(
      ConstAttributeType.countryOfResidence, AttributeOIDs.countryOfResidence,
      "countryOfResidence");

  public static final AttributeType tcg_at_tcgPlatformSpecification = initOf(
      null, TcgOIDs.tcg_at_tcgPlatformSpecification, "TCG-PlatformSpecification");

  public static final AttributeType tcg_at_tcgCredentialSpecification = initOf(
      null, TcgOIDs.tcg_at_tcgCredentialSpecification, "TCG-CredentialSpecification");

  public static final AttributeType tcg_at_tcgCredentialType = initOf(
      null, TcgOIDs.tcg_at_tcgCredentialType, "TCG-CredentialType");

  public static final AttributeType tcg_at_platformConfiguration_v3 = initOf(
      null, TcgOIDs.tcg_at_platformConfiguration_v3, "TCG-PlatformConfiguration-v3");

  public static final AttributeType tcg_at_platformConfigUri_v3 = initOf(
      null, TcgOIDs.tcg_at_platformConfigUri_v3, "TCG-PlatformConfigUri-v3");

  public static final AttributeType tcg_at_previousPlatformCertificates = initOf(
      null, TcgOIDs.tcg_at_previousPlatformCertificates, "TCG-PreviousPlatformCertificates");

  public static final AttributeType tcg_at_tbbSecurityAssertions_v3 = initOf(
      null, TcgOIDs.tcg_at_tbbSecurityAssertions_v3, "TCG-TbbSecurityAssertions-v3");

  public static final AttributeType tcg_at_cryptographicAnchors = initOf(
      null, TcgOIDs.tcg_at_cryptographicAnchors, "TCG-CryptographicAnchors");

  public static final AttributeType tcg_at_platformOwnership = initOf(
      null, TcgOIDs.tcg_at_platformOwnership, "TCG-PlatformOwnership");

  public static final AttributeType tcg_at_manufacturingAssertions = initOf(
      null, TcgOIDs.tcg_at_manufacturingAssertions, "TCG-ManufacturingAssertions");

  private AttributeType(ExtendedId id, List<String> aliases) {
    super(id, aliases);
  }

  private static AttributeType initOf(Long id, Asn1Oid oid, String... aliases) {
    if (id == null && oid == null) {
      throw new IllegalArgumentException("id and oid must not be both null");
    }

    List<String> l = new ArrayList<>();
    if (aliases != null) {
      l.addAll(Arrays.asList(aliases));
    }

    if (id != null) {
      l.add(Long.toString(id));
    }

    if (oid != null) {
      l.add(oid.getId());
    }

    return addToMap(new AttributeType(new ExtendedId(oid, id), l), typeMap);
  }

  public static AttributeType ofOid(Asn1Oid oid) {
    Args.notNull(oid, "oid");
    AttributeType attr = typeMap.get(oid.getId());
    if (attr == null) {
      attr = new AttributeType(new ExtendedId(oid, null),
          Collections.singletonList(oid.getId()));
    }
    return attr;
  }

  public static AttributeType ofId(long id) {
    AttributeType attr = typeMap.get(Long.toString(id));
    if (attr == null) {
      attr = new AttributeType(new ExtendedId(null, id),
          Collections.singletonList(Long.toString(id)));
    }
    return attr;
  }

  public static AttributeType ofText(String text) {
    String c14n = canonicalizeAlias(Args.notNull(text, "text"));
    AttributeType id = ofIdOrName(typeMap, c14n);
    if (id != null) {
      return id;
    }

    try {
      if (text.contains(".")) {
        return ofOid(new Asn1Oid(c14n));
      } else {
        return ofId(Long.parseLong(c14n));
      }
    } catch (RuntimeException e) {
      throw new RuntimeException("unknown AttributeType " + text);
    }
  }

}
