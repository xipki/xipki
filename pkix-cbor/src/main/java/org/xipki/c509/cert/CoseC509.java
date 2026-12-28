// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.c509.cert;

import org.xipki.c509.base.C509Cbor;
import org.xipki.c509.base.C509CborItem;
import org.xipki.c509.base.C509TextTree;
import org.xipki.codec.cbor.CborDecoder;
import org.xipki.codec.cbor.CborEncoder;
import org.xipki.codec.exception.CodecException;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

/**
 * COSE_C509: one certificate as a byte string, or several as an array of byte strings.
 *
 * @author Lijun Liao (xipki)
 */
public final class CoseC509 extends C509CborItem {

  private final List<C509Certificate> certificates;

  /** The certificates as received. */
  private final List<byte[]> encodedCertificates;

  public CoseC509(List<C509Certificate> certificates) {
    this(certificates, null);
  }

  private CoseC509(List<C509Certificate> certificates, List<byte[]> encodedCertificates) {
    this.certificates = C509Cbor.nonEmpty(C509Cbor.frozen(certificates, "certificates"),
        "certificates");
    if (encodedCertificates != null) {
      this.encodedCertificates = encodedCertificates;
    } else {
      this.encodedCertificates = new ArrayList<>(certificates.size());
      for (C509Certificate c : certificates) {
        this.encodedCertificates.add(c.getEncoded());
      }
    }
  }

  /**
   * Creates the chain of encoded certificates, their bytes are kept.
   */
  public static CoseC509 ofEncoded(List<byte[]> encodedCertificates) throws CodecException {
    List<C509Certificate> certs = new ArrayList<>(encodedCertificates.size());
    List<byte[]> bytes = new ArrayList<>(encodedCertificates.size());
    for (byte[] encoded : encodedCertificates) {
      certs.add(C509Certificate.parse(encoded));
      bytes.add(encoded.clone());
    }
    return new CoseC509(certs, bytes);
  }

  /**
   * Returns the encoded certificates, with the bytes as received.
   */
  public List<byte[]> encodedCertificates() {
    List<byte[]> ret = new ArrayList<>(encodedCertificates.size());
    for (byte[] encoded : encodedCertificates) {
      ret.add(encoded.clone());
    }
    return ret;
  }

  public static CoseC509 of(C509Certificate... certificates) {
    return new CoseC509(Arrays.asList(certificates));
  }

  public List<C509Certificate> certificates() {
    return certificates;
  }

  public C509Certificate first() {
    return certificates.get(0);
  }

  public C509Certificate getAtIndex(int index) {
    return certificates.get(index);
  }

  public int size() {
    return certificates.size();
  }

  public static CoseC509 parse(byte[] encoded) throws CodecException {
    return C509Cbor.parse(encoded, CoseC509::read);
  }

  public static CoseC509 read(CborDecoder in) throws CodecException {
    if (!in.peekType().isArray()) {
      return ofEncoded(List.of(in.readByteString()));
    }
    int n = in.readArrayLength();
    List<byte[]> list = new ArrayList<>(n);
    for (int i = 0; i < n; i++) {
      list.add(in.readByteString());
    }
    return ofEncoded(list);
  }

  @Override
  protected void writeTo(CborEncoder out) throws CodecException {
    if (certificates.size() > 1) {
      out.writeArrayStart(certificates.size());
    }
    for (byte[] encoded : encodedCertificates) {
      out.writeByteString(encoded);
    }
  }

  @Override
  protected void render(C509TextTree out) {
    for (C509Certificate c : certificates) {
      out.kv("certificate", c.subject().getNameText() + ", serial 0x"
          + c.serialNumber().toString(16));
    }
  }

}
