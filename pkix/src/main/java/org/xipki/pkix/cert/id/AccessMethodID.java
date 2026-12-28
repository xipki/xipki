// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.pkix.cert.id;

import org.xipki.c509.registry.ConstAccessMethod;
import org.xipki.codec.asn1.Asn1Oid;
import org.xipki.codec.util.Args;
import org.xipki.asn1.x509.id.ExtensionOIDs;
import org.xipki.asn1.x509.id.OcspOIDs;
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
public class AccessMethodID extends AbstractID {

  private static final Map<String, AccessMethodID> typeMap = new HashMap<>();

  // 1.3.6.1.5.5.7.48.1, id-ad-ocsp, id-pkix-ocsp
  public static final AccessMethodID ocsp = initOf(
      ConstAccessMethod.ocsp, OcspOIDs.id_pkix_ocsp, "OCSP", "pkix-ocsp");

  // 1.3.6.1.5.5.7.48.2, CA Issuers, id-ad-caIssuers, caIssuers
  public static final AccessMethodID caIssuers = initOf(
      ConstAccessMethod.caIssuers, X509OIDs.id_ad_caIssuers, "CAIssuers");

  // 1.3.6.1.5.5.7.48.3, Time Stamping, id-ad-timeStamping, timeStamping
  public static final AccessMethodID timeStamping = initOf(
      ConstAccessMethod.timeStamping, ExtensionOIDs.id_ad_timeStamping, "timeStamping");

  // 1.3.6.1.5.5.7.48.5, CA Repository, id-ad-caRepository
  public static final AccessMethodID caRepository = initOf(
      ConstAccessMethod.caRepository, ExtensionOIDs.id_ad_caRepository, "CARepository");

  private AccessMethodID(ExtendedId id, List<String> aliases) {
    super(id, aliases);
  }

  private static AccessMethodID initOf(Integer id, Asn1Oid oid, String... aliases) {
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
    return addToMap(new AccessMethodID(new ExtendedId(oid, lId), l), typeMap);
  }

  public static AccessMethodID ofOid(Asn1Oid oid) {
    Args.notNull(oid, "oid");
    AccessMethodID attr = typeMap.get(oid.getId());
    if (attr == null) {
      attr = new AccessMethodID(new ExtendedId(oid, null),
                Collections.singletonList(oid.getId()));
    }
    return attr;
  }

  public static AccessMethodID ofId(int id) {
    AccessMethodID attr = typeMap.get(Integer.toString(id));
    if (attr == null) {
      attr = new AccessMethodID(new ExtendedId(null, (long) id),
          Collections.singletonList(Integer.toString(id)));
    }
    return attr;
  }

  public static AccessMethodID ofText(String text) {
    String c14n = canonicalizeAlias(Args.notNull(text, "text"));
    AccessMethodID id = ofIdOrName(typeMap, c14n);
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
