// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.pkix.mtc;

import org.xipki.codec.exception.CodecException;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;

/**
 * Certificate properties (draft-ietf-tls-trust-anchor-ids, section 7).
 * <pre>
 * enum {
 *     trust_anchor_id(0),
 *     trust_anchor_groups(1),
 *     (2^16-1)
 * } CertificatePropertyType;
 *
 * struct {
 *     CertificatePropertyType type;
 *     opaque data&lt;0..2^16-1&gt;;
 * } CertificateProperty;
 *
 * CertificateProperty CertificatePropertyList&lt;0..2^16-1&gt;;
 *
 * opaque TrustAnchorIDPattern&lt;0..2^8-1&gt;;
 * TrustAnchorIDPattern TrustAnchorIDPatternList&lt;1..2^16-1&gt;;
 * </pre>
 * Properties are sorted by type, without duplicates. Unknown properties are kept as is.
 *
 * @author Lijun Liao (xipki)
 */
public final class CertificatePropertyList {

  public static final int TYPE_TRUST_ANCHOR_ID = 0;

  public static final int TYPE_TRUST_ANCHOR_GROUPS = 1;

  private final TreeMap<Integer, byte[]> properties = new TreeMap<>();

  public CertificatePropertyList() {
  }

  public static CertificatePropertyList of(
      TrustAnchorId trustAnchorId, List<TrustAnchorIdPattern> groups) {
    CertificatePropertyList r = new CertificatePropertyList();
    if (trustAnchorId != null) {
      r.setTrustAnchorId(trustAnchorId);
    }
    if (groups != null && !groups.isEmpty()) {
      r.setTrustAnchorGroups(groups);
    }
    return r;
  }

  public void setTrustAnchorId(TrustAnchorId id) {
    properties.put(TYPE_TRUST_ANCHOR_ID, id.binary());
  }

  public void setTrustAnchorGroups(List<TrustAnchorIdPattern> groups) {
    if (groups.isEmpty()) {
      throw new IllegalArgumentException("groups must not be empty");
    }

    MtcTls.Writer inner = new MtcTls.Writer();
    for (TrustAnchorIdPattern p : groups) {
      inner.writeOpaque(1, p.encode());
    }
    properties.put(TYPE_TRUST_ANCHOR_GROUPS,
        new MtcTls.Writer().writeOpaque(2, inner.toByteArray()).toByteArray());
  }

  public void setProperty(int type, byte[] data) {
    if (type < 0 || type > 0xFFFF || data.length > 0xFFFF) {
      throw new IllegalArgumentException("invalid property");
    }
    properties.put(type, data.clone());
  }

  public byte[] getProperty(int type) {
    byte[] v = properties.get(type);
    return v == null ? null : v.clone();
  }

  public TrustAnchorId trustAnchorId() throws CodecException {
    byte[] v = properties.get(TYPE_TRUST_ANCHOR_ID);
    return v == null ? null : TrustAnchorId.ofBinary(v);
  }

  public List<TrustAnchorIdPattern> trustAnchorGroups() throws CodecException {
    byte[] v = properties.get(TYPE_TRUST_ANCHOR_GROUPS);
    if (v == null) {
      return Collections.emptyList();
    }

    MtcTls.Reader r = new MtcTls.Reader(v);
    MtcTls.Reader inner = r.readVector(2);
    r.ensureEnd();
    if (!inner.hasMore()) {
      throw new CodecException("empty TrustAnchorIDPatternList");
    }

    List<TrustAnchorIdPattern> list = new ArrayList<>(2);
    while (inner.hasMore()) {
      list.add(TrustAnchorIdPattern.decode(inner.readOpaque(1, 0, 0xFF)));
    }
    return list;
  }

  public byte[] encode() {
    MtcTls.Writer inner = new MtcTls.Writer();
    for (Map.Entry<Integer, byte[]> e : properties.entrySet()) {
      inner.writeUint16(e.getKey()).writeOpaque(2, e.getValue());
    }
    return new MtcTls.Writer().writeOpaque(2, inner.toByteArray()).toByteArray();
  }

  public static CertificatePropertyList decode(byte[] encoded) throws CodecException {
    MtcTls.Reader r = new MtcTls.Reader(encoded);
    MtcTls.Reader inner = r.readVector(2);
    r.ensureEnd();

    CertificatePropertyList ret = new CertificatePropertyList();
    int prevType = -1;
    while (inner.hasMore()) {
      int type = inner.readUint16();
      if (type <= prevType) {
        throw new CodecException("properties are not sorted by type or contain duplicates");
      }
      prevType = type;
      ret.properties.put(type, inner.readOpaque(2, 0, 0xFFFF));
    }
    return ret;
  }

}
