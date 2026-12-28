// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.pkix.mtc;

import org.xipki.codec.asn1.Asn1RelativeOid;
import org.xipki.codec.exception.CodecException;

import java.io.ByteArrayOutputStream;
import java.math.BigInteger;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

/**
 * Trust anchor ID pattern (draft-ietf-tls-trust-anchor-ids, section 5.3.1), e.g.
 * {@code 32473.{123-456}.{789-}}.
 * <p>
 * Binary form: for each component the pair (min, max), each as base-128 integer (written and
 * read with {@link Asn1RelativeOid#encodeArc} and {@link Asn1RelativeOid#decodeArcs}, values up
 * to {@link Long#MAX_VALUE}); the maximum infinity is encoded as the single byte 0x80.
 *
 * @author Lijun Liao (xipki)
 */
public final class TrustAnchorIdPattern {

  /**
   * Value of max for infinity.
   */
  public static final long INFINITY = -1;

  private final long[] mins;

  private final long[] maxs;

  private TrustAnchorIdPattern(long[] mins, long[] maxs) {
    this.mins = mins;
    this.maxs = maxs;
  }

  public static TrustAnchorIdPattern of(long[] mins, long[] maxs) {
    if (mins.length == 0 || mins.length != maxs.length) {
      throw new IllegalArgumentException("invalid mins and maxs");
    }

    for (int i = 0; i < mins.length; i++) {
      if (mins[i] < 0 || (maxs[i] != INFINITY && maxs[i] < mins[i])) {
        throw new IllegalArgumentException("invalid range at component " + i);
      }
    }
    return new TrustAnchorIdPattern(mins.clone(), maxs.clone());
  }

  /**
   * Parses the text form, e.g. {@code 32473.{123-456}.{789-}}.
   * @param text the text.
   * @return the pattern.
   */
  public static TrustAnchorIdPattern ofText(String text) {
    String[] tokens = text.trim().split("\\.");
    long[] mins = new long[tokens.length];
    long[] maxs = new long[tokens.length];
    for (int i = 0; i < tokens.length; i++) {
      String t = tokens[i];
      try {
        if (t.startsWith("{") && t.endsWith("}")) {
          String inner = t.substring(1, t.length() - 1);
          int idx = inner.indexOf('-');
          if (idx < 0) {
            throw new IllegalArgumentException("invalid pattern '" + text + "'");
          }
          mins[i] = Long.parseLong(inner.substring(0, idx));
          String maxStr = inner.substring(idx + 1);
          maxs[i] = maxStr.isEmpty() ? INFINITY : Long.parseLong(maxStr);
        } else {
          mins[i] = maxs[i] = Long.parseLong(t);
        }
      } catch (NumberFormatException e) {
        throw new IllegalArgumentException("invalid pattern '" + text + "'");
      }
    }
    return of(mins, maxs);
  }

  /**
   * Pattern that matches exactly the given trust anchor ID, followed by ranges.
   * @param prefix the fixed prefix.
   * @param ranges pairs (min, max) appended after the prefix.
   * @return the pattern.
   */
  public static TrustAnchorIdPattern ofPrefix(TrustAnchorId prefix, long... ranges) {
    if (ranges.length % 2 != 0) {
      throw new IllegalArgumentException("ranges must be pairs");
    }

    long[] arcs = prefix.arcs();
    int n = arcs.length + ranges.length / 2;
    long[] mins = new long[n];
    long[] maxs = new long[n];
    for (int i = 0; i < arcs.length; i++) {
      mins[i] = maxs[i] = arcs[i];
    }

    for (int i = 0; i < ranges.length / 2; i++) {
      mins[arcs.length + i] = ranges[2 * i];
      maxs[arcs.length + i] = ranges[2 * i + 1];
    }
    return of(mins, maxs);
  }

  public static TrustAnchorIdPattern decode(byte[] encoded) throws CodecException {
    List<Long> values = new ArrayList<>();
    int off = 0;
    while (off < encoded.length) {
      // 0x80 cannot start a minimally encoded integer: infinity, only allowed as max
      if ((encoded[off] & 0xFF) == 0x80) {
        if (values.size() % 2 == 0) {
          throw new CodecException("infinity is only allowed as max");
        }
        values.add(INFINITY);
        off++;
        continue;
      }

      int end = off;
      while (end < encoded.length && (encoded[end] & 0x80) != 0) {
        end++;
      }

      if (end == encoded.length) {
        throw new CodecException("truncated integer in pattern");
      }

      try {
        values.add(Asn1RelativeOid.decodeArcs(encoded, off, end + 1)[0]);
      } catch (IllegalArgumentException e) {
        throw new CodecException("invalid integer in pattern: " + e.getMessage());
      }
      off = end + 1;
    }

    if (values.isEmpty() || values.size() % 2 != 0) {
      throw new CodecException("invalid pattern");
    }

    int n = values.size() / 2;
    long[] mins = new long[n];
    long[] maxs = new long[n];
    for (int i = 0; i < n; i++) {
      mins[i] = values.get(2 * i);
      maxs[i] = values.get(2 * i + 1);
    }

    try {
      return of(mins, maxs);
    } catch (IllegalArgumentException e) {
      throw new CodecException(e.getMessage());
    }
  }

  public byte[] encode() {
    ByteArrayOutputStream out = new ByteArrayOutputStream(16);
    for (int i = 0; i < mins.length; i++) {
      Asn1RelativeOid.encodeArc(out, mins[i]);
      if (maxs[i] == INFINITY) {
        out.write(0x80);
      } else {
        Asn1RelativeOid.encodeArc(out, maxs[i]);
      }
    }
    return out.toByteArray();
  }

  public boolean matches(TrustAnchorId id) {
    // the arcs of the ID may be larger than a long
    String[] arcs = id.text().split("\\.");
    if (arcs.length != mins.length) {
      return false;
    }

    for (int i = 0; i < arcs.length; i++) {
      BigInteger arc = new BigInteger(arcs[i]);
      if (arc.compareTo(BigInteger.valueOf(mins[i])) < 0
          || (maxs[i] != INFINITY && arc.compareTo(BigInteger.valueOf(maxs[i])) > 0)) {
        return false;
      }
    }
    return true;
  }

  public String text() {
    StringBuilder sb = new StringBuilder();
    for (int i = 0; i < mins.length; i++) {
      if (i > 0) {
        sb.append('.');
      }

      if (mins[i] == maxs[i]) {
        sb.append(mins[i]);
      } else {
        sb.append('{').append(mins[i]).append('-');
        if (maxs[i] != INFINITY) {
          sb.append(maxs[i]);
        }
        sb.append('}');
      }
    }
    return sb.toString();
  }

  @Override
  public boolean equals(Object obj) {
    if (!(obj instanceof TrustAnchorIdPattern)) {
      return false;
    }
    TrustAnchorIdPattern b = (TrustAnchorIdPattern) obj;
    return Arrays.equals(mins, b.mins) && Arrays.equals(maxs, b.maxs);
  }

  @Override
  public int hashCode() {
    return Arrays.hashCode(mins) * 31 + Arrays.hashCode(maxs);
  }

  @Override
  public String toString() {
    return text();
  }

}
