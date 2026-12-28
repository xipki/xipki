// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.pkix.mtc;

import org.xipki.asn1.x500.AttributeTypeAndValue;
import org.xipki.asn1.x500.RDN;
import org.xipki.asn1.x500.X500Name;
import org.xipki.c509.name.C509Name;
import org.xipki.c509.name.C509RdnAttribute;
import org.xipki.c509.name.SpecialText;
import org.xipki.c509.name.TrustAnchorIdValue;
import org.xipki.c509.registry.ConstRDNAttributeType;
import org.xipki.codec.asn1.Asn1Primitive;
import org.xipki.codec.asn1.Asn1RelativeOid;
import org.xipki.codec.exception.CodecException;
import org.xipki.codec.util.Args;

import java.util.Arrays;

/**
 * Trust anchor ID (draft-ietf-tls-trust-anchor-ids-08, section 4): a relative OID under
 * 1.3.6.1.4.1 (the IANA PEN arc).
 * <ul>
 *   <li>Text form: the dotted decimal, e.g. {@code 32473.1}.</li>
 *   <li>Binary form ({@code opaque TrustAnchorID<1..32>}): the DER encoded RELATIVE-OID without
 *     the leading tag and length, 1 to 32 bytes.</li>
 *   <li>PKIX name: a DN with one RDN with one attribute of type id-rdna-trustAnchorID
 *     (1.3.6.1.5.5.7.25.3), whose value is the RELATIVE-OID, DER encoded 3 to 34 bytes.</li>
 *   <li>C509 name: one attribute trustAnchorID, whose value is {@code ~pen}: a byte string with
 *     the binary form.</li>
 * </ul>
 *
 * @author Lijun Liao (xipki)
 */
public final class TrustAnchorId implements Comparable<TrustAnchorId> {

  public static final int MAX_LEN = TrustAnchorIdValue.MAX_LEN;

  /** Optional prefix accepted by {@link #ofText(String)}. */
  private static final String TEXT_PREFIX = "trustAnchorId=";

  private static final String PEN_PREFIX = "oid/1.3.6.1.4.1.";

  private final Asn1RelativeOid oid;

  private TrustAnchorId(Asn1RelativeOid oid) {
    this.oid = oid;
  }

  /**
   * Parses a trust anchor ID.
   * @param text the relative OID in dotted decimal, e.g. {@code 32473.1}, optionally with the
   *        case-insensitive prefix {@code trustAnchorId=}.
   * @return the trust anchor ID.
   * @throws IllegalArgumentException if the text is invalid.
   */
  public static TrustAnchorId ofText(String text) {
    String str = Args.notBlank(text, "text").trim();
    if (str.regionMatches(true, 0, TEXT_PREFIX, 0, TEXT_PREFIX.length())) {
      str = str.substring(TEXT_PREFIX.length());
    }
    return new TrustAnchorId(TrustAnchorIdValue.ofText(str));
  }

  public static TrustAnchorId ofArcs(long... arcs) {
    return new TrustAnchorId(TrustAnchorIdValue.ofOctets(Asn1RelativeOid.encodeArcs(arcs)));
  }

  /**
   * Returns the trust anchor ID with the given binary form.
   * @param binary the contents octets of the relative OID, 1 to 32 bytes.
   * @return the trust anchor ID.
   * @throws CodecException if the bytes are not a relative OID or if the length is invalid.
   */
  public static TrustAnchorId ofBinary(byte[] binary) throws CodecException {
    try {
      return new TrustAnchorId(TrustAnchorIdValue.ofOctets(binary));
    } catch (IllegalArgumentException e) {
      throw new CodecException(e.getMessage(), e);
    }
  }

  /**
   * Returns the trust anchor ID with the given arcs appended.
   * @param subArcs the arcs to append.
   * @return the child trust anchor ID.
   * @throws IllegalArgumentException if the ID is longer than 32 bytes.
   */
  public TrustAnchorId child(long... subArcs) {
    byte[] sub = Asn1RelativeOid.encodeArcs(subArcs);
    byte[] octets = oid.getOctets();
    byte[] r = Arrays.copyOf(octets, octets.length + sub.length);
    System.arraycopy(sub, 0, r, octets.length, sub.length);
    return new TrustAnchorId(TrustAnchorIdValue.ofOctets(r));
  }

  /**
   * Log ID {@code caID.0.logNumber}.
   * @param logNumber the log number.
   * @return the log ID.
   * @throws IllegalArgumentException if the ID is longer than 32 bytes.
   */
  public TrustAnchorId logId(int logNumber) {
    return child(0, logNumber);
  }

  /**
   * Landmark ID {@code caID.1.logNumber.landmarkNumber}.
   * @param logNumber the log number.
   * @param landmarkNumber the landmark number.
   * @return the landmark ID.
   * @throws IllegalArgumentException if the ID is longer than 32 bytes.
   */
  public TrustAnchorId landmarkId(int logNumber, long landmarkNumber) {
    return child(1, logNumber, landmarkNumber);
  }

  /**
   * Returns the relative OID.
   * @return the relative OID under 1.3.6.1.4.1.
   */
  public Asn1RelativeOid oid() {
    return oid;
  }

  public byte[] binary() {
    return oid.getOctets().clone();
  }

  public int binaryLength() {
    return oid.getOctets().length;
  }

  /**
   * Returns the arcs.
   * @return the arcs.
   * @throws IllegalArgumentException if an arc does not fit in a long.
   */
  public long[] arcs() {
    byte[] octets = oid.getOctets();
    return Asn1RelativeOid.decodeArcs(octets, 0, octets.length);
  }

  /**
   * Returns the text form, e.g. {@code 32473.1}. It is also used in the MTC database, the URLs of
   * the published logs and the MTC control.
   * @return the relative OID in dotted decimal.
   */
  public String text() {
    return oid.getId();
  }

  /**
   * The name used as cosigner_name and log_origin: {@code oid/1.3.6.1.4.1.} followed by the
   * text form.
   * @return the name.
   */
  public String originName() {
    return PEN_PREFIX + text();
  }

  /**
   * Returns the PKIX name, whose value is the RELATIVE-OID.
   * @return the name.
   */
  public X500Name toX500Name() {
    return new X500Name(new RDN(X500Name.TRUST_ANCHOR_ID, oid));
  }

  /**
   * Returns the C509 name, whose value is {@code ~pen}.
   * @return the name.
   */
  public C509Name toC509Name() {
    return new C509Name(new C509RdnAttribute(ConstRDNAttributeType.trustAnchorID,
        SpecialText.ofBytes(binary())));
  }

  /**
   * Extracts the trust anchor ID from a name.
   * @param name the name.
   * @return the trust anchor ID if the name consists of exactly one RDN with one
   *         trustAnchorID attribute, {@code null} otherwise.
   * @throws CodecException if the attribute value is invalid.
   */
  public static TrustAnchorId fromX500Name(X500Name name) throws CodecException {
    if (name == null || name.size() != 1) {
      return null;
    }

    RDN rdn = name.getRDNs().get(0);
    if (rdn.size() != 1) {
      return null;
    }

    AttributeTypeAndValue atv = rdn.getFirst();
    if (!X500Name.TRUST_ANCHOR_ID.equals(atv.getType())) {
      return null;
    }

    // section 4.1: the attribute value is a RELATIVE-OID. The binary form is its contents octets,
    // without the leading tag and length.
    Asn1Primitive value = atv.getValue();
    if (!(value instanceof Asn1RelativeOid)) {
      throw new CodecException("value of trustAnchorID is not a RELATIVE-OID");
    }
    return ofBinary(((Asn1RelativeOid) value).getOctets());
  }

  /**
   * Extracts the trust anchor ID from a name.
   * @param name the name.
   * @return the trust anchor ID if the name consists of exactly one trustAnchorID attribute,
   *         {@code null} otherwise.
   * @throws CodecException if the attribute value is invalid.
   */
  public static TrustAnchorId fromC509Name(C509Name name) throws CodecException {
    if (name == null || name.size() != 1) {
      return null;
    }

    C509RdnAttribute attr = name.getAttributeAt(0);
    if (attr.attributeType() != ConstRDNAttributeType.trustAnchorID) {
      return null;
    }

    return ofBinary(attr.attributeValue().bytes());
  }

  /**
   * Order of draft-ietf-plants-merkle-tree-certs, section 6.2: shorter first, then
   * lexicographic.
   */
  @Override
  public int compareTo(TrustAnchorId o) {
    byte[] a = oid.getOctets();
    byte[] b = o.oid.getOctets();
    return a.length != b.length ? Integer.compare(a.length, b.length)
        : Arrays.compareUnsigned(a, b);
  }

  @Override
  public boolean equals(Object obj) {
    return obj instanceof TrustAnchorId && oid.equals(((TrustAnchorId) obj).oid);
  }

  @Override
  public int hashCode() {
    return oid.hashCode();
  }

  /**
   * Returns the text form, see {@link #text()}.
   */
  @Override
  public String toString() {
    return text();
  }

}
