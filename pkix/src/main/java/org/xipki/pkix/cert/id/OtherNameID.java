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
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/**
 * OtherName Type definition.
 *
 * @author Lijun Liao (xipki)
 */
public class OtherNameID extends AbstractID {

  private static final Map<String, OtherNameID> typeMap = new HashMap<>();

  public static final OtherNameID DMTF_device_info = initOf(
      null, SpdmOIDs.id_DMTF_device_info, "DMTFDeviceInfo");

  public static final OtherNameID tcg_platformIdentifier = initOf(
      null, TcgOIDs.tcg_at_platformIdentifier, "TCGPlatformIdentifier");

  public static final OtherNameID hardwareModuleName = initOf(
      ConstGeneralNameTag.hardwareModuleName, X509OIDs.id_on_hardwareModuleName,
      "HardwareModuleName");

  public static final OtherNameID smtpUTF8Mailbox = initOf(
      ConstGeneralNameTag.smtpUTF8Mailbox, X509OIDs.id_on_SmtpUTF8Mailbox,
      "SmtpUTF8Mailbox");

  public static final OtherNameID macAddress = initOf(
      ConstGeneralNameTag.MACAddress, X509OIDs.id_on_MACAddress, "MACAddress");

  private OtherNameID(ExtendedId id, List<String> aliases) {
    super(id, aliases);
  }

  private static OtherNameID initOf(Integer id, Asn1Oid oid, String... aliases) {
    if (id == null && oid == null) {
      throw new IllegalArgumentException("id and oid must not be both null");
    }

    List<String> l = new ArrayList<>();
    if (aliases != null) {
      for (String alias : aliases) {
        l.add(canonicalizeAlias(Args.notNull(alias, "alias")));
      }
    }

    if (id != null) {
      l.add(Long.toString(id));
    }

    if (oid != null) {
      l.add(oid.getId());
    }

    Long lId = id == null ? null : (long) id;

    return addToMap(new OtherNameID(new ExtendedId(oid, lId), l), typeMap);
  }

  public static OtherNameID ofOid(Asn1Oid oid) {
    Args.notNull(oid, "oid");
    OtherNameID attr = typeMap.get(oid.getId());
    if (attr == null) {
      attr = new OtherNameID(new ExtendedId(oid, null),
          Collections.singletonList(oid.getId()));
    }
    return attr;
  }

  public static OtherNameID ofId(int id) {
    OtherNameID attr = typeMap.get(Long.toString(id));
    if (attr == null) {
      attr = new OtherNameID(new ExtendedId(null, (long) id),
          Collections.singletonList(Long.toString(id)));
    }
    return attr;
  }

  public static OtherNameID ofText(String text) {
    String c14n = canonicalizeAlias(Args.notNull(text, "text"));
    OtherNameID id = ofIdOrName(typeMap, c14n);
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
      return null;
    }
  }

}
