// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.pkix.cert.id;

import org.xipki.c509.registry.ConstGeneralNameTag;
import org.xipki.codec.asn1.Asn1Oid;
import org.xipki.codec.util.Args;
import org.xipki.asn1.x509.id.SpdmOIDs;
import org.xipki.asn1.x509.id.TcgOIDs;
import org.xipki.asn1.x509.id.X509OIDs;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/**
 * Access Method ID.
 *
 * @author Lijun Liao (xipki)
 */
public class GeneralNameTag extends AbstractID {

  private static final Map<String, GeneralNameTag> typeMap = new HashMap<>();

  public static final GeneralNameTag otherName = initOf(
      ConstGeneralNameTag.otherName, null, "otherName");

  public static final GeneralNameTag rfc822Name = initOf(
      ConstGeneralNameTag.rfc822Name, null, "rfc822Name");

  public static final GeneralNameTag DNSName = initOf(
      ConstGeneralNameTag.dNSName, null, "DNSName");

  public static final GeneralNameTag x400Address = initOf(
      3, null, "x400Address");

  public static final GeneralNameTag directoryName = initOf(
      ConstGeneralNameTag.directoryName, null, "directoryName");

  public static final GeneralNameTag ediPartyName = initOf(
      5, null, "ediPartyName");

  public static final GeneralNameTag uri = initOf(
      ConstGeneralNameTag.uniformResourceIdentifier, null, "uri", "uniformResourceIdentifier");

  public static final GeneralNameTag IPAddress = initOf(
      ConstGeneralNameTag.iPAddress, null, "IPAddress");

  public static final GeneralNameTag registeredID = initOf(
      ConstGeneralNameTag.registeredID, null, "registeredID");

  public static final GeneralNameTag smtpUTF8Mailbox = initOf(
      ConstGeneralNameTag.smtpUTF8Mailbox, X509OIDs.id_on_SmtpUTF8Mailbox, "smtpUTF8Mailbox");

  public static final GeneralNameTag hardwareModuleName = initOf(
      ConstGeneralNameTag.hardwareModuleName, X509OIDs.id_on_hardwareModuleName,
      "hardwareModuleName");

  public static final GeneralNameTag MACAddress = initOf(
      ConstGeneralNameTag.MACAddress, X509OIDs.id_on_MACAddress, "MACAddress");

  public static final GeneralNameTag tcgPlatformIdentifier = initOf(
      null, TcgOIDs.tcg_at_platformIdentifier, "tcgPlatformIdentifier", "tcgPlatformId");

  public static final GeneralNameTag DMTFDeviceInfo = initOf(
      null, SpdmOIDs.id_DMTF_device_info, "DMTFDeviceInfo");

  private GeneralNameTag(ExtendedId id, List<String> aliases) {
    super(id, aliases);
  }

  public boolean isC509Tag() {
    if (id().hasLongId()) {
      int tag = (int) id().nonNullLongId();
      return tag != 3 && tag != 5;
    } else {
      return true; // otherName
    }
  }

  public boolean isX509Tag() {
    if (id().hasLongId()) {
      int tag = (int) id().nonNullLongId();
      if (tag >= 0 && tag <= 8) {
        return true;
      } else {
        return id().hasOid();
      }
    } else {
      return id().hasOid();
    }
  }

  public boolean isOtherName() {
    if (id().hasOid()) {
      return true;
    } else {
      return id().nonNullLongId() == 0;
    }
  }

  private static GeneralNameTag initOf(Integer id, Asn1Oid oid, String... aliases) {
    if (id == null && oid == null) {
      throw new IllegalArgumentException("id and oid must not be both null");
    }

    List<String> l = new ArrayList<>();
    if (aliases != null) {
      l.addAll(Arrays.asList(aliases));
    }

    if (id != null) {
      l.add(Integer.toString(id));
    }

    if (oid != null) {
      l.add(oid.getId());
    }

    Long lId = (id == null) ? null : (long) ((int) id);
    return addToMap(new GeneralNameTag(new ExtendedId(oid, lId), l), typeMap);
  }

  public static GeneralNameTag ofOid(Asn1Oid oid) {
    Args.notNull(oid, "oid");
    GeneralNameTag attr = typeMap.get(oid.getId());
    if (attr == null) {
      attr = new GeneralNameTag(new ExtendedId(oid, null),
                Collections.singletonList(oid.getId()));
    }
    return attr;
  }

  public static GeneralNameTag ofId(int id) {
    GeneralNameTag attr = typeMap.get(Integer.toString(id));
    if (attr == null) {
      attr = new GeneralNameTag(new ExtendedId(null, (long) id),
          Collections.singletonList(Integer.toString(id)));
    }
    return attr;
  }

  public static GeneralNameTag ofText(String text) {
    String c14n = canonicalizeAlias(Args.notNull(text, "text"));
    GeneralNameTag id = ofIdOrName(typeMap, c14n);
    if (id != null) {
      return id;
    }

    try {
      if (text.contains(".")) {
        return ofOid(new Asn1Oid(c14n));
      } else {
        return ofId(Integer.parseInt(c14n));
      }
    } catch (RuntimeException e) {
      throw new RuntimeException("unknown AccessMethodID " + text);
    }
  }

}
