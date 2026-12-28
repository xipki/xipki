// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.c509.name;

import org.xipki.codec.asn1.Asn1RelativeOid;

import java.math.BigInteger;

/**
 * The value of the C509 RDN attribute trustAnchorID: {@code ~pen} (RFC 9090), a byte string with
 * the contents octets (1 to 32 bytes) of the DER encoded RELATIVE-OID under 1.3.6.1.4.1, e.g.
 * {@code h'81fd5901'} for 32473.1. In an X.509 name the value is the complete DER encoding (3 to
 * 34 bytes).
 * <p>
 * The arcs may be arbitrarily large (draft-ietf-tls-trust-anchor-ids-08, sections 4 and 8).
 *
 * @author Lijun Liao (xipki)
 */
public final class TrustAnchorIdValue {

  /** Maximal length of the contents octets. */
  public static final int MAX_LEN = 32;

  /** 32 bytes have at most 127 characters in dotted decimal. */
  private static final int MAX_TEXT_LEN = 255;

  private TrustAnchorIdValue() {
  }

  /**
   * Parses the contents octets.
   * @param octets the contents octets.
   * @return the relative OID.
   * @throws IllegalArgumentException if the octets are not a relative OID of 1 to 32 bytes.
   */
  public static Asn1RelativeOid ofOctets(byte[] octets) {
    if (octets == null || octets.length == 0 || octets.length > MAX_LEN) {
      throw new IllegalArgumentException("invalid length of trust anchor ID");
    }

    boolean start = true;
    for (byte b : octets) {
      if (start && b == (byte) 0x80) {
        throw new IllegalArgumentException(
            "trust anchor ID is not a relative OID: arc not minimally encoded");
      }
      start = b >= 0; // last byte of an arc
    }

    if (!start) {
      throw new IllegalArgumentException("trust anchor ID is not a relative OID: truncated arc");
    }
    return new Asn1RelativeOid(octets.clone());
  }

  /**
   * Parses the dotted decimal form, e.g. {@code 32473.1}. Leading zeros of the arcs are ignored.
   * @param text the dotted decimal form.
   * @return the relative OID.
   * @throws IllegalArgumentException if the text is not a relative OID, or if its contents octets
   *         are longer than 32 bytes.
   */
  public static Asn1RelativeOid ofText(String text) {
    if (text.length() > MAX_TEXT_LEN || !text.matches("[0-9]+(\\.[0-9]+)*")) {
      throw new IllegalArgumentException("invalid trust anchor ID '" + text + "'");
    }

    StringBuilder sb = new StringBuilder(text.length());
    for (String arc : text.split("\\.")) {
      if (sb.length() > 0) {
        sb.append('.');
      }
      sb.append(new BigInteger(arc)); // without leading zeros
    }
    return ofOctets(new Asn1RelativeOid(sb.toString()).getOctets());
  }

}
