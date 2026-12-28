// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.asn1.mtc;

import org.xipki.codec.asn1.Asn1Encodable;
import org.xipki.codec.asn1.Asn1Integer;
import org.xipki.codec.asn1.Asn1Primitive;
import org.xipki.codec.asn1.Asn1Sequence;
import org.xipki.codec.exception.CodecException;
import org.xipki.codec.util.Args;
import org.xipki.codec.x509.AlgorithmIdentifier;

import java.math.BigInteger;

/**
 * The Merkle Tree CA extension (draft-ietf-plants-merkle-tree-certs, section 5.5).
 * <pre>
 * id-pe-mtcCertificationAuthority-SHA256 OBJECT IDENTIFIER ::= {
 *     iso(1) identified-organization(3) dod(6) internet(1) security(5)
 *     mechanisms(5) pkix(7) pe(1) 38 }
 *
 * ext-mtcCertificationAuthority-SHA256 EXTENSION ::= {
 *     SYNTAX MTCCertificationAuthority
 *     IDENTIFIED BY id-pe-mtcCertificationAuthority-SHA256
 *     CRITICALITY {TRUE}
 * }
 *
 * -- This is 2^48, the minimum possible serial number in this protocol.
 * mtcMinSerial INTEGER ::= 281474976710656
 * -- This is 2^64-1, the maximum possible serial number in this protocol.
 * mtcMaxSerial INTEGER ::= 18446744073709551615
 *
 * MTCCertificationAuthority ::= SEQUENCE {
 *     sigAlg    AlgorithmIdentifier{SIGNATURE-ALGORITHM, {...}},
 *     minSerial INTEGER (mtcMinSerial..mtcMaxSerial),
 *     maxSerial INTEGER (mtcMinSerial..mtcMaxSerial)
 * }
 * </pre>
 * TODO: ask Claude why there is no counterpart in C509.
 * @author Lijun Liao (xipki)
 */
public class MTCCertificationAuthority extends Asn1Encodable {

  /**
   * 2^48, the minimum possible serial number.
   */
  public static final BigInteger MTC_MIN_SERIAL = BigInteger.ONE.shiftLeft(48);

  /**
   * 2^64-1, the maximum possible serial number.
   */
  public static final BigInteger MTC_MAX_SERIAL =
      BigInteger.ONE.shiftLeft(64).subtract(BigInteger.ONE);

  private final AlgorithmIdentifier sigAlg;

  private final Asn1Integer minSerial;

  private final Asn1Integer maxSerial;

  public MTCCertificationAuthority(
      AlgorithmIdentifier sigAlg, BigInteger minSerial, BigInteger maxSerial) {
    this(sigAlg, new Asn1Integer(Args.notNull(minSerial, "minSerial")),
        new Asn1Integer(Args.notNull(maxSerial, "maxSerial")));
  }

  public MTCCertificationAuthority(
      AlgorithmIdentifier sigAlg, Asn1Integer minSerial, Asn1Integer maxSerial) {
    this.sigAlg = Args.notNull(sigAlg, "sigAlg");
    this.minSerial = Args.notNull(minSerial, "minSerial");
    this.maxSerial = Args.notNull(maxSerial, "maxSerial");
    if (!inRange(minSerial)) {
      throw new IllegalArgumentException("minSerial is out of range: " + minSerial.getValue());
    }

    if (!inRange(maxSerial)) {
      throw new IllegalArgumentException("maxSerial is out of range: " + maxSerial.getValue());
    }
  }

  public static MTCCertificationAuthority fromEncoded(byte[] encoded) throws CodecException {
    return fromAsn1(Asn1Sequence.fromEncoded(encoded));
  }

  public static MTCCertificationAuthority fromAsn1(Asn1Sequence seq) throws CodecException {
    Args.sequenceSizeEquals(seq, "seq", 3);
    AlgorithmIdentifier sigAlg = AlgorithmIdentifier.fromAsn1(seq.getSequenceAt(0));
    Asn1Integer minSerial = seq.getIntegerAt(1);
    Asn1Integer maxSerial = seq.getIntegerAt(2);

    if (!inRange(minSerial)) {
      throw new CodecException("minSerial is out of range: " + minSerial.getValue());
    }

    if (!inRange(maxSerial)) {
      throw new CodecException("maxSerial is out of range: " + maxSerial.getValue());
    }

    return new MTCCertificationAuthority(sigAlg, minSerial, maxSerial);
  }

  private static boolean inRange(Asn1Integer serial) {
    BigInteger v = serial.getValue();
    return v.compareTo(MTC_MIN_SERIAL) >= 0 && v.compareTo(MTC_MAX_SERIAL) <= 0;
  }

  public AlgorithmIdentifier getSigAlg() {
    return sigAlg;
  }

  public Asn1Integer getMinSerial() {
    return minSerial;
  }

  public Asn1Integer getMaxSerial() {
    return maxSerial;
  }

  public BigInteger minSerial() {
    return minSerial.getValue();
  }

  public BigInteger maxSerial() {
    return maxSerial.getValue();
  }

  @Override
  public Asn1Primitive toAsn1Primitive() {
    return new Asn1Sequence(sigAlg, minSerial, maxSerial);
  }

  @Override
  protected String getTitle() {
    return "MTCCertificationAuthority";
  }

  @Override
  public StringBuilder toString(StringBuilder buf, int indentLevel) {
    sigAlg.toStringWithLineSep(buf, indentLevel, "sigAlg", true);
    minSerial.toStringNoLineSep(buf, indentLevel, "minSerial", true);
    maxSerial.toStringNoLineSep(buf, indentLevel, "maxSerial", true);
    return deleteLastNewLine(buf);
  }

}
