// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.c509.ext;

import org.xipki.c509.base.C509Cbor;
import org.xipki.c509.base.C509TextTree;
import org.xipki.codec.cbor.CborDecoder;
import org.xipki.codec.cbor.CborEncoder;
import org.xipki.codec.exception.CodecException;

/**
 * The CRL extension issuingDistributionPoint (draft-liao-cose-c509-revocation, Section
 * "issuingDistributionPoint"). The fields indirectCRL and onlyContainsAttributeCerts of
 * RFC 5280 are not carried: an indirect CRL is represented by the per-issuer issuer field.
 *
 * <pre>
 * IssuingDistributionPoint = [
 *   distributionPoint     : tstr / null,
 *   onlyContainsUserCerts : bool,
 *   onlyContainsCACerts   : bool,
 *   onlySomeReasons       : ReasonFlags / null,
 * ]
 * </pre>
 *
 * <p>At most one of onlyContainsUserCerts and onlyContainsCACerts is true, and the value
 * must not be empty (no distribution point, no reasons, and neither flag set).
 *
 * @author Lijun Liao (xipki)
 */
public final class C509IssuingDistributionPoint extends C509ExtnValue {

  private final String distributionPoint;

  private final boolean onlyContainsUserCerts;

  private final boolean onlyContainsCACerts;

  private final C509ReasonFlags onlySomeReasons;

  public C509IssuingDistributionPoint(
      String distributionPoint, boolean onlyContainsUserCerts, boolean onlyContainsCACerts,
      C509ReasonFlags onlySomeReasons) {
    if (onlyContainsUserCerts && onlyContainsCACerts) {
      throw new IllegalArgumentException(
          "onlyContainsUserCerts and onlyContainsCACerts must not both be true");
    }
    if (distributionPoint == null && onlySomeReasons == null
        && !onlyContainsUserCerts && !onlyContainsCACerts) {
      throw new IllegalArgumentException("empty IssuingDistributionPoint");
    }

    this.distributionPoint = distributionPoint;
    this.onlyContainsUserCerts = onlyContainsUserCerts;
    this.onlyContainsCACerts = onlyContainsCACerts;
    this.onlySomeReasons = onlySomeReasons;
  }

  /** The URI of the distribution point, or null. */
  public String distributionPoint() {
    return distributionPoint;
  }

  public boolean onlyContainsUserCerts() {
    return onlyContainsUserCerts;
  }

  public boolean onlyContainsCACerts() {
    return onlyContainsCACerts;
  }

  /** The reasons this CRL is restricted to, or null if it covers all reasons. */
  public C509ReasonFlags onlySomeReasons() {
    return onlySomeReasons;
  }

  public static C509IssuingDistributionPoint read(CborDecoder in) throws CodecException {
    in.readArrayLength(4);
    String distributionPoint = C509Cbor.orNull(in, CborDecoder::readTextString);
    boolean onlyContainsUserCerts = in.readBoolean();
    boolean onlyContainsCACerts = in.readBoolean();
    C509ReasonFlags onlySomeReasons = C509Cbor.orNull(in, C509ReasonFlags::read);
    try {
      return new C509IssuingDistributionPoint(
          distributionPoint, onlyContainsUserCerts, onlyContainsCACerts, onlySomeReasons);
    } catch (IllegalArgumentException ex) {
      throw new CodecException("IssuingDistributionPoint: " + ex.getMessage());
    }
  }

  @Override
  protected void writeTo(CborEncoder out) throws CodecException {
    out.writeArrayStart(4);
    if (distributionPoint == null) {
      out.writeNull();
    } else {
      out.writeTextString(distributionPoint);
    }
    out.writeBoolean(onlyContainsUserCerts);
    out.writeBoolean(onlyContainsCACerts);
    out.writeObject(onlySomeReasons);
  }

  @Override
  protected void render(C509TextTree out) {
    out.kv("distribution point", distributionPoint)
        .kv("only contains user certs", onlyContainsUserCerts)
        .kv("only contains CA certs", onlyContainsCACerts)
        .item("only some reasons", onlySomeReasons);
  }

  @Override
  public String label() {
    return "Issuing Distribution Point";
  }

}
