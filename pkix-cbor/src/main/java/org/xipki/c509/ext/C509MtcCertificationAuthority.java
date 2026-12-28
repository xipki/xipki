// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.c509.ext;

import org.xipki.c509.base.C509TextTree;
import org.xipki.c509.registry.ConstRegistry;
import org.xipki.codec.cbor.CborDecoder;
import org.xipki.codec.cbor.CborEncoder;
import org.xipki.codec.exception.CodecException;
import org.xipki.codec.util.Args;

import java.math.BigInteger;

/**
 * The extension id-pe-mtcCertificationAuthority-SHA256 of the certificate of a Merkle Tree CA
 * (draft-liao-cose-c509-additions). It must be critical.
 *
 * <pre>
 * MTCCertificationAuthority = [
 *   sigAlg:    AlgorithmIdentifier,
 *   minSerial: 281474976710656..18446744073709551615,
 *   maxSerial: 281474976710656..18446744073709551615,
 * ]
 * </pre>
 *
 * @author Lijun Liao (xipki)
 */
public final class C509MtcCertificationAuthority extends C509ExtnValue {

  /** 2^48, the minimum possible serial number. */
  public static final BigInteger MTC_MIN_SERIAL = BigInteger.ONE.shiftLeft(48);

  /** 2^64-1, the maximum possible serial number. */
  public static final BigInteger MTC_MAX_SERIAL =
      BigInteger.ONE.shiftLeft(64).subtract(BigInteger.ONE);

  private final int sigAlg;

  private final BigInteger minSerial;

  private final BigInteger maxSerial;

  /**
   * @param sigAlg the C509 signature algorithm of the CA cosigner.
   */
  public C509MtcCertificationAuthority(int sigAlg, BigInteger minSerial, BigInteger maxSerial) {
    this.sigAlg = sigAlg;
    this.minSerial = checked(minSerial, "minSerial");
    this.maxSerial = checked(maxSerial, "maxSerial");
  }

  private static BigInteger checked(BigInteger serial, String name) {
    Args.notNull(serial, name);
    if (serial.compareTo(MTC_MIN_SERIAL) < 0 || serial.compareTo(MTC_MAX_SERIAL) > 0) {
      throw new IllegalArgumentException(name + " is out of range: " + serial);
    }
    return serial;
  }

  /** Returns the C509 signature algorithm of the CA cosigner. */
  public int sigAlg() {
    return sigAlg;
  }

  public BigInteger minSerial() {
    return minSerial;
  }

  public BigInteger maxSerial() {
    return maxSerial;
  }

  public static C509MtcCertificationAuthority read(CborDecoder in) throws CodecException {
    in.readArrayLength(3);
    int sigAlg = in.readInt();
    BigInteger minSerial = in.readUint();
    BigInteger maxSerial = in.readUint();
    try {
      return new C509MtcCertificationAuthority(sigAlg, minSerial, maxSerial);
    } catch (IllegalArgumentException ex) {
      throw new CodecException("invalid MTCCertificationAuthority: " + ex.getMessage(), ex);
    }
  }

  @Override
  protected void writeTo(CborEncoder out) throws CodecException {
    out.writeArrayStart(3);
    out.writeInt(sigAlg);
    out.writeUint(minSerial);
    out.writeUint(maxSerial);
  }

  @Override
  protected void render(C509TextTree out) {
    out.kv("signature algorithm", ConstRegistry.SIGNATURE_ALGORITHM.describe(sigAlg))
        .number("min serial", minSerial).number("max serial", maxSerial);
  }

  @Override
  public String label() {
    return "MTC Certification Authority";
  }

}
