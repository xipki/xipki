// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.ocsp.server.type;

import org.xipki.ocsp.api.X509RequestIssuer;

import java.math.BigInteger;

/**
 * Cert ID.
 *
 * @author Lijun Liao (xipki)
 */
public class CertID extends ASN1Type {

  private final X509RequestIssuer issuer;

  private final BigInteger serialNumber;

  private final int bodyLength;

  private final int encodedLength;

  public CertID(X509RequestIssuer issuer, BigInteger serialNumber) {
    this.issuer = issuer;
    this.serialNumber = serialNumber;

    this.bodyLength = issuer.length() + getLen(1 + serialNumber.bitLength() / 8);
    this.encodedLength = getLen(bodyLength);
  }

  public X509RequestIssuer issuer() {
    return issuer;
  }

  public BigInteger serialNumber() {
    return serialNumber;
  }

  @Override
  public int encodedLength() {
    return encodedLength;
  }

  @Override
  public int write(byte[] out, int offset) {
    int idx = offset;
    idx += writeHeader((byte) 0x30, bodyLength, out, idx);
    idx += issuer.write(out, idx);

    // serialNumbers
    byte[] snBytes = serialNumber.toByteArray();
    idx += writeHeader((byte) 0x02, snBytes.length, out, idx);
    idx += arraycopy(snBytes, out, idx);

    return idx - offset;
  }

}
