// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.pkix.cert.id;

import org.xipki.c509.registry.ConstRDNAttributeType;
import org.xipki.codec.asn1.Asn1Oid;
import org.xipki.codec.util.Args;
import org.xipki.asn1.x509.id.AttributeOIDs;
import org.xipki.asn1.x509.id.MatterOIDs;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/**
 * Attribute Type definition.
 *
 * @author Lijun Liao (xipki)
 */
public class RDNAttributeType extends AbstractID {

  private static final Map<String, RDNAttributeType> typeMap = new HashMap<>();

  public static final RDNAttributeType emailAddress = initOf(
      ConstRDNAttributeType.emailAddress, AttributeOIDs.emailAddress, "emailAddress", "E", "email");

  public static final RDNAttributeType email = emailAddress;

  public static final RDNAttributeType commonName = initOf(
      ConstRDNAttributeType.commonName, AttributeOIDs.commonName, "commonName", "CN");

  public static final RDNAttributeType CN = commonName;

  public static final RDNAttributeType surname = initOf(
      ConstRDNAttributeType.surname, AttributeOIDs.surname, "surname");

  public static final RDNAttributeType serialNumber = initOf(
      ConstRDNAttributeType.serialNumber, AttributeOIDs.serialNumber, "serialNumber", "SN");

  public static final RDNAttributeType SN = serialNumber;

  public static final RDNAttributeType country = initOf(
      ConstRDNAttributeType.country, AttributeOIDs.country, "country", "C");

  public static final RDNAttributeType C = country;

  public static final RDNAttributeType locality = initOf(
      ConstRDNAttributeType.locality, AttributeOIDs.locality, "locality", "L");

  public static final RDNAttributeType L = locality;

  public static final RDNAttributeType state = initOf(
      ConstRDNAttributeType.state, AttributeOIDs.state, "state", "S");

  public static final RDNAttributeType ST = state;

  public static final RDNAttributeType street = initOf(
      ConstRDNAttributeType.street, AttributeOIDs.street, "street");

  public static final RDNAttributeType organization = initOf(
      ConstRDNAttributeType.organization, AttributeOIDs.organization, "organization", "O");

  public static final RDNAttributeType O = organization;

  public static final RDNAttributeType organizationalUnit = initOf(
      ConstRDNAttributeType.organizationalUnit, AttributeOIDs.organizationalUnit,
      "organizationalUnit", "organizationUnit", "OU");

  public static final RDNAttributeType OU = organizationalUnit;

  public static final RDNAttributeType title = initOf(
      ConstRDNAttributeType.title, AttributeOIDs.title, "title", "T");

  public static final RDNAttributeType businessCategory = initOf(
      ConstRDNAttributeType.businessCategory, AttributeOIDs.businessCategory, "businessCategory");

  public static final RDNAttributeType postalCode = initOf(
      ConstRDNAttributeType.postalCode, AttributeOIDs.postalCode, "postalCode");

  public static final RDNAttributeType givenName = initOf(
      ConstRDNAttributeType.givenName, AttributeOIDs.givenName, "givenName", "GN");

  public static final RDNAttributeType initials = initOf(
      ConstRDNAttributeType.initials, AttributeOIDs.initials, "initials", "I");

  public static final RDNAttributeType generationQualifier = initOf(
      ConstRDNAttributeType.generationQualifier, AttributeOIDs.generationQualifier,
      "generationQualifier");

  public static final RDNAttributeType dnQualifier = initOf(
      ConstRDNAttributeType.dnQualifier, AttributeOIDs.dnQualifier, "dnQualifier", "DNQ");

  public static final RDNAttributeType pseudonym = initOf(
      ConstRDNAttributeType.pseudonym, AttributeOIDs.pseudonym, "pseudonym");

  public static final RDNAttributeType organizationIdentifier = initOf(
      ConstRDNAttributeType.organizationIdentifier, AttributeOIDs.organizationIdentifier,
      "organizationIdentifier", "OI");

  public static final RDNAttributeType jurIncorporationLocality = initOf(
      ConstRDNAttributeType.jurisdictionLocalityName, AttributeOIDs.jurIncorporationLocality,
      "jurIncorporationLocality", "jurisdictionLocalityName", "JIL");

  public static final RDNAttributeType jurIncorporationState = initOf(
      ConstRDNAttributeType.jurisdictionStateOrProvinceName, AttributeOIDs.jurIncorporationState,
      "jurIncorporationState", "jurisdictionStateOrProvinceName", "JIS");

  public static final RDNAttributeType jurIncorporationCountry = initOf(
      ConstRDNAttributeType.jurisdictionCountryName, AttributeOIDs.jurIncorporationCountry,
      "jurIncorporationCountry", "jurisdictionCountryName", "JIC");

  public static final RDNAttributeType domainComponent = initOf(
      ConstRDNAttributeType.domainComponent, AttributeOIDs.domainComponent,
      "domainComponent", "DC");

  public static final RDNAttributeType name = initOf(
      ConstRDNAttributeType.name, AttributeOIDs.name, "name");

  public static final RDNAttributeType telephone = initOf(
      ConstRDNAttributeType.telephoneNumber, AttributeOIDs.telephoneNumber,
      "telephoneNumber", "telephone");

  public static final RDNAttributeType dmdName = initOf(
      ConstRDNAttributeType.dmdName, AttributeOIDs.dmdName, "dmdname");

  public static final RDNAttributeType userid = initOf(
      ConstRDNAttributeType.userid, AttributeOIDs.userid, "userid", "UID");

  public static final RDNAttributeType UID = userid;

  public static final RDNAttributeType unstructuredName = initOf(
      ConstRDNAttributeType.unstructuredName, AttributeOIDs.unstructuredName, "unstructuredName");

  public static final RDNAttributeType unstructuredAddress = initOf(
      ConstRDNAttributeType.unstructuredAddress, AttributeOIDs.unstructuredAddress,
      "unstructuredAddress");

  public static final RDNAttributeType trustAnchorID = initOf(
      ConstRDNAttributeType.trustAnchorID, AttributeOIDs.trustAnchorID, "trustAnchorID");

  public static final RDNAttributeType matter_node_id = initOf(
      null, MatterOIDs.matter_node_id, "matter-node-id");

  public static final RDNAttributeType matter_firmware_signing_id = initOf(
      null, MatterOIDs.matter_firmware_signing_id, "matter-firmware-signing-id");

  public static final RDNAttributeType matter_icac_id = initOf(
      null, MatterOIDs.matter_icac_id, "matter-icac-id");

  public static final RDNAttributeType matter_rcac_id = initOf(
      null, MatterOIDs.matter_rcac_id, "matter-rcac-id");

  public static final RDNAttributeType matter_fabric_id = initOf(
      null, MatterOIDs.matter_fabric_id, "matter-fabric-id");

  public static final RDNAttributeType matter_noc_cat = initOf(
      null, MatterOIDs.matter_noc_cat, "matter-noc_cat");

  public static final RDNAttributeType matter_vvs_id = initOf(
      null, MatterOIDs.matter_vvs_id, "matter-vvs-id");

  public static final RDNAttributeType matter_oid_vid = initOf(
      null, MatterOIDs.matter_oid_vid, "matter-oid-vid");

  public static final RDNAttributeType matter_oid_pid = initOf(
      null, MatterOIDs.matter_oid_pid, "matter-oid-pid");

  private RDNAttributeType(ExtendedId id, List<String> aliases) {
    super(id, aliases);
  }

  private static RDNAttributeType initOf(Long id, Asn1Oid oid, String... aliases) {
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

    return addToMap(new RDNAttributeType(new ExtendedId(oid, id), l), typeMap);
  }

  public static RDNAttributeType ofOid(Asn1Oid oid) {
    Args.notNull(oid, "oid");
    RDNAttributeType attr = typeMap.get(oid.getId());
    if (attr == null) {
      attr = new RDNAttributeType(new ExtendedId(oid, null),
          Collections.singletonList(oid.getId()));
    }
    return attr;
  }

  public static RDNAttributeType ofId(long id) {
    RDNAttributeType attr = typeMap.get(Long.toString(id));
    if (attr == null) {
      attr = new RDNAttributeType(new ExtendedId(null, id),
          Collections.singletonList(Long.toString(id)));
    }
    return attr;
  }

  public static RDNAttributeType ofText(String text) {
    String c14n = canonicalizeAlias(Args.notNull(text, "text"));
    RDNAttributeType id = ofIdOrName(typeMap, c14n);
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
      throw new RuntimeException("unknown RDNAttributeType " + text);
    }
  }

}
