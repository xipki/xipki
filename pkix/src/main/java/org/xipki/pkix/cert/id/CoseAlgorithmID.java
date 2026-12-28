// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.pkix.cert.id;

import org.xipki.codec.asn1.Asn1Oid;
import org.xipki.codec.util.Args;
import org.xipki.asn1.x509.id.AlgorithmOIDs;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/**
 * COSE Algorithm ID. Here just a subset of COSE algorithm.
 *
 * @author Lijun Liao (xipki)
 */
public class CoseAlgorithmID extends AbstractID {

  private static final Map<String, CoseAlgorithmID> typeMap = new HashMap<>();

  // 2.16.840.1.101.3.4.1.6
  public static final CoseAlgorithmID AES128GCM = initOf(
      1, AlgorithmOIDs.id_aes128_GCM, "AES128GCM", "A128GCM");

  // 2.16.840.1.101.3.4.1.26
  public static final CoseAlgorithmID AES192GCM = initOf(
      2, AlgorithmOIDs.id_aes192_GCM, "AES192GCM", "A192GCM");

  // 2.16.840.1.101.3.4.1.46
  public static final CoseAlgorithmID AES256GCM = initOf(
      3, AlgorithmOIDs.id_aes256_GCM, "AES256GCM", "A256GCM");

  private CoseAlgorithmID(ExtendedId id, List<String> aliases) {
    super(id, aliases);
  }

  private static CoseAlgorithmID initOf(Integer id, Asn1Oid oid, String... aliases) {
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
    return addToMap(new CoseAlgorithmID(new ExtendedId(oid, lId), l), typeMap);
  }

  public static CoseAlgorithmID ofOid(Asn1Oid oid) {
    Args.notNull(oid, "oid");
    CoseAlgorithmID attr = typeMap.get(oid.getId());
    if (attr == null) {
      attr = new CoseAlgorithmID(new ExtendedId(oid, null),
                Collections.singletonList(oid.getId()));
    }
    return attr;
  }

  public static CoseAlgorithmID ofId(int id) {
    CoseAlgorithmID attr = typeMap.get(Integer.toString(id));
    if (attr == null) {
      attr = new CoseAlgorithmID(new ExtendedId(null, (long) id),
          Collections.singletonList(Integer.toString(id)));
    }
    return attr;
  }

  public static CoseAlgorithmID ofText(String text) {
    String c14n = canonicalizeAlias(Args.notNull(text, "text"));
    CoseAlgorithmID id = ofIdOrName(typeMap, c14n);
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
