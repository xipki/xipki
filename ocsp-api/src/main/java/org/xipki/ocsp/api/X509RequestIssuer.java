// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.ocsp.api;

import org.xipki.codec.Hex;
import org.xipki.codec.asn1.Asn1Oid;
import org.xipki.codec.exception.CodecException;
import org.xipki.crypto.core.HashAlgo;
import org.xipki.util.misc.CompareUtil;

import java.security.NoSuchAlgorithmException;
import java.util.Arrays;

/**
 * Issuer in an X.509 OCSP request, identified by the hash values of its name and key.
 *
 * @author Lijun Liao (xipki)
 */
public class X509RequestIssuer extends RequestIssuer {

  private final byte[] data;

  private final int from;

  private final int nameHashFrom;

  private final int length;

  public X509RequestIssuer(HashAlgo hashAlgo, byte[] hashData) {
    super(hashAlgo);
    int algIdLen = 2 + hashAlgo.getEncodedLength() + 2;
    data = new byte[algIdLen + hashData.length];
    int offset = 0;
    data[offset++] = 0x30;
    data[offset++] = (byte) (hashAlgo.getEncodedLength() + 2);
    offset += hashAlgo.write(data, offset);
    data[offset++] = 0x05;
    data[offset++] = 0x00;

    this.nameHashFrom = offset;

    System.arraycopy(hashData, 0, data, offset, hashData.length);
    offset += hashData.length;

    this.from = 0;
    this.length = offset;
  } // constructor

  public X509RequestIssuer(byte[] data) throws NoSuchAlgorithmException {
    this(data, 0, data.length);
  } // constructor

  public X509RequestIssuer(byte[] data, int from, int length) throws NoSuchAlgorithmException {
    super(HashAlgo.getInstanceForEncoded(data, from + 2, 2 + data[from + 3]));
    this.data = data;
    this.from = from;
    this.length = length;

    int hashAlgoFieldLen = 0xFF & data[from + 1];
    this.nameHashFrom = from + 2 + hashAlgoFieldLen;
  } // constructor

  public static int arraycopy(byte[] hashData, byte[] data, int offset) {
    System.arraycopy(hashData, 0, data, offset, hashData.length);
    return hashData.length;
  }

  public String hashAlgorithmOID() {
    if (hashAlgo != null) {
      return hashAlgo.oid().getId();
    } else {
      final int start = from + 2;
      byte[] bytes = Arrays.copyOfRange(data, start, start + 2 + (0xFF & data[from + 3]));
      try {
        return Asn1Oid.fromEncoded(bytes).getId();
      } catch (CodecException e) {
        throw new RuntimeException(e);
      }
    }
  }

  public int from() {
    return from;
  }

  public byte[] data() {
    return data;
  }

  public int nameHashFrom() {
    return nameHashFrom;
  }

  public int length() {
    return length;
  }

  public int write(byte[] out, int offset) {
    System.arraycopy(data, from, out, offset, length);
    return length;
  }

  @Override
  public int hashCode() {
    return toString().hashCode();
  }

  @Override
  public boolean equals(Object obj) {
    if (this == obj) {
      return true;
    } else if (!(obj instanceof X509RequestIssuer)) {
      return false;
    }

    X509RequestIssuer other = (X509RequestIssuer) obj;
    return (this.length == other.length)
        && CompareUtil.areEqual(this.data, this.from, other.data, other.from, this.length);
  }

  @Override
  public String toString() {
    return Hex.encode(Arrays.copyOfRange(data, from, from + length));
  }

}
