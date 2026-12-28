// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.pkix.mtc;

import org.xipki.asn1.mtc.TBSCertificateLogEntry;
import org.xipki.codec.asn1.Asn1Encoding;
import org.xipki.codec.exception.CodecException;
import org.xipki.codec.util.Args;

import java.util.Collections;
import java.util.List;

/**
 * MTC log entry (draft-ietf-plants-merkle-tree-certs, section 5.2.1).
 * <pre>
 * enum {
 *     null_entry(0), tbs_cert_entry(1), c509_tbs_cert_entry(2), (2^16-1)
 * } MTCLogEntryType;
 *
 * struct {
 *     MTCLogEntryExtension extensions&lt;0..2^16-1&gt;;
 *     MTCLogEntryType type;
 *     select (type) {
 *        case null_entry: Empty;
 *        case tbs_cert_entry: opaque tbs_cert_entry_data[N];
 *        case c509_tbs_cert_entry: opaque c509_tbs_cert_entry_data[N];
 *     }
 * } MTCLogEntry;
 * </pre>
 * {@code tbs_cert_entry_data} is the contents octets (without tag and length) of the DER
 * encoded TBSCertificateLogEntry. {@code c509_tbs_cert_entry_data} is the CBOR Sequence
 * C509TBSCertificateLogEntry (draft-liao-cose-c509-additions). The whole entry must not exceed
 * 65535 bytes.
 *
 * @author Lijun Liao (xipki)
 */
public final class MtcLogEntry {

  public static final int TYPE_NULL_ENTRY = 0;

  public static final int TYPE_TBS_CERT_ENTRY = 1;

  /**
   * TODO: not registered yet; the value recommended for TBD30 in draft-liao-cose-c509-additions.
   */
  public static final int TYPE_C509_TBS_CERT_ENTRY = 2;

  public static final int MAX_SIZE = 0xFFFF;

  private final List<MtcLogEntryExtension> extensions;

  private final int type;

  private final byte[] tbsCertEntryData;

  private final byte[] encoded;

  private MtcLogEntry(List<MtcLogEntryExtension> extensions, int type,
                      byte[] tbsCertEntryData, byte[] encoded) {
    this.extensions = extensions == null ? Collections.emptyList() : extensions;
    this.type = type;
    this.tbsCertEntryData = tbsCertEntryData;
    this.encoded = encoded;
  }

  public static MtcLogEntry ofNullEntry() {
    return of(null, TYPE_NULL_ENTRY, null);
  }

  public static MtcLogEntry ofTbsCertEntry(
      List<MtcLogEntryExtension> extensions, TBSCertificateLogEntry tbsEntry) {
    Args.notNull(tbsEntry, "tbsEntry");
    byte[] der = tbsEntry.getEncoded(Asn1Encoding.DER);
    return of(extensions, TYPE_TBS_CERT_ENTRY, contentOctets(der));
  }

  /**
   * Creates the entry of a native C509 certificate.
   * @param extensions the extensions of the entry, may be {@code null}.
   * @param c509TbsEntry the encoded C509TBSCertificateLogEntry.
   * @return the entry.
   */
  public static MtcLogEntry ofC509TbsCertEntry(
      List<MtcLogEntryExtension> extensions, byte[] c509TbsEntry) {
    return of(extensions, TYPE_C509_TBS_CERT_ENTRY,
        Args.notNull(c509TbsEntry, "c509TbsEntry").clone());
  }

  private static MtcLogEntry of(
      List<MtcLogEntryExtension> extensions, int type, byte[] tbsCertEntryData) {
    MtcTls.Writer w = new MtcTls.Writer(
        16 + (tbsCertEntryData == null ? 0 : tbsCertEntryData.length));
    MtcLogEntryExtension.writeList(w, extensions);
    w.writeUint16(type);
    if (tbsCertEntryData != null) {
      w.writeBytes(tbsCertEntryData);
    }

    byte[] encoded = w.toByteArray();
    if (encoded.length > MAX_SIZE) {
      throw new IllegalArgumentException("MTCLogEntry too large: " + encoded.length + " bytes");
    }

    return new MtcLogEntry(extensions == null ? null : List.copyOf(extensions),
        type, tbsCertEntryData, encoded);
  }

  public static MtcLogEntry decode(byte[] encoded) throws CodecException {
    if (encoded.length > MAX_SIZE) {
      throw new CodecException("MTCLogEntry too large: " + encoded.length + " bytes");
    }

    MtcTls.Reader r = new MtcTls.Reader(encoded);
    List<MtcLogEntryExtension> extensions = MtcLogEntryExtension.readList(r);
    int type = r.readUint16();
    byte[] data = null;
    if (type == TYPE_NULL_ENTRY) {
      r.ensureEnd();
    } else if (type == TYPE_TBS_CERT_ENTRY || type == TYPE_C509_TBS_CERT_ENTRY) {
      data = r.readBytes(r.remaining());
    } else {
      throw new CodecException("unknown MTCLogEntryType " + type);
    }

    return new MtcLogEntry(extensions, type, data, encoded.clone());
  }

  /**
   * Returns the contents octets of a DER encoded TLV.
   * @param der the DER encoding.
   * @return the contents octets.
   */
  public static byte[] contentOctets(byte[] der) {
    if (der.length < 2) {
      throw new IllegalArgumentException("invalid DER encoding");
    }

    int off = 1;
    int lenByte = der[off++] & 0xFF;
    int len;
    if (lenByte < 0x80) {
      len = lenByte;
    } else {
      int n = lenByte & 0x7F;
      if (n == 0 || n > 4) {
        throw new IllegalArgumentException("invalid DER length");
      }
      len = 0;
      for (int i = 0; i < n; i++) {
        len = (len << 8) | (der[off++] & 0xFF);
      }
    }

    if (off + len != der.length) {
      throw new IllegalArgumentException("invalid DER length");
    }

    byte[] r = new byte[len];
    System.arraycopy(der, off, r, 0, len);
    return r;
  }

  public List<MtcLogEntryExtension> extensions() {
    return extensions;
  }

  public int type() {
    return type;
  }

  public boolean isNullEntry() {
    return type == TYPE_NULL_ENTRY;
  }

  /**
   * Returns the contents octets of the DER encoded TBSCertificateLogEntry, or for
   * {@link #TYPE_C509_TBS_CERT_ENTRY} the encoded C509TBSCertificateLogEntry.
   * @return the data, or {@code null} for null_entry.
   */
  public byte[] tbsCertEntryData() {
    return tbsCertEntryData == null ? null : tbsCertEntryData.clone();
  }

  public byte[] encoded() {
    return encoded.clone();
  }

}
