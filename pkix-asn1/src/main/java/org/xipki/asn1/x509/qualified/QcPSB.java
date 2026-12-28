// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.asn1.x509.qualified;

import org.xipki.codec.asn1.Asn1Encodable;
import org.xipki.codec.asn1.Asn1Primitive;
import org.xipki.codec.asn1.Asn1PrintableString;
import org.xipki.codec.asn1.Asn1Sequence;
import org.xipki.codec.asn1.Asn1Utf8String;
import org.xipki.codec.asn1.Asn1Util;
import org.xipki.codec.exception.CodecException;
import org.xipki.codec.util.Args;

/**
 * ETSI TS 119 412-6 V1.2.1, Annex A:
 * <pre>
 * QcPSB ::= SEQUENCE {
 *     countryOfLegislation PrintableString (SIZE (2))
 *         (CONSTRAINED BY { -- ISO 3166 alpha-2 country codes or 'EU' -- }),
 *     -- this field shall contain the alpha-2 country code of the legislation framework
 *     -- of public sector body
 *     -- In the case of European Union law 'EU' shall be used in place of the country code
 *     authSourceIdentification UTF8String,
 *     -- this field is for the unique identification of authentic source
 *     legislationIdentification UTF8String
 * }
 * </pre>
 * Only the size of countryOfLegislation is checked here; whether it is an ISO 3166 alpha-2
 * country code or 'EU' is checked by the certificate profile.
 *
 * @author Lijun Liao (xipki)
 */
public class QcPSB extends Asn1Encodable {

  private final Asn1PrintableString countryOfLegislation;

  private final Asn1Utf8String authSourceIdentification;

  private final Asn1Utf8String legislationIdentification;

  public QcPSB(Asn1PrintableString countryOfLegislation,
               Asn1Utf8String authSourceIdentification,
               Asn1Utf8String legislationIdentification) {
    this.countryOfLegislation =
        Args.lengthRange(countryOfLegislation, "countryOfLegislation", 2, 2);
    this.authSourceIdentification =
        Args.notNull(authSourceIdentification, "authSourceIdentification");
    this.legislationIdentification =
        Args.notNull(legislationIdentification, "legislationIdentification");
  }

  public QcPSB(String countryOfLegislation, String authSourceIdentification,
               String legislationIdentification) {
    this(Asn1Util.toPrintableString(countryOfLegislation),
        Asn1Util.toUtf8String(authSourceIdentification),
        Asn1Util.toUtf8String(legislationIdentification));
  }

  public static QcPSB fromEncoded(byte[] encoded) throws CodecException {
    return fromAsn1(Asn1Sequence.fromEncoded(encoded));
  }

  public static QcPSB fromAsn1(Asn1Sequence seq) throws CodecException {
    Args.sequenceSizeEquals(seq, "seq", 3);
    try {
      return new QcPSB(seq.getPrintableStringAt(0), seq.getUtf8StringAt(1),
          seq.getUtf8StringAt(2));
    } catch (IllegalArgumentException ex) {
      throw new CodecException("invalid QcPSB: " + ex.getMessage(), ex);
    }
  }

  public Asn1PrintableString getCountryOfLegislation() {
    return countryOfLegislation;
  }

  public String countryOfLegislation() {
    return countryOfLegislation.getString();
  }

  public Asn1Utf8String getAuthSourceIdentification() {
    return authSourceIdentification;
  }

  public String authSourceIdentification() {
    return authSourceIdentification.getString();
  }

  public Asn1Utf8String getLegislationIdentification() {
    return legislationIdentification;
  }

  public String legislationIdentification() {
    return legislationIdentification.getString();
  }

  @Override
  public Asn1Primitive toAsn1Primitive() {
    return new Asn1Sequence(countryOfLegislation, authSourceIdentification,
        legislationIdentification);
  }

  @Override
  public StringBuilder toString(StringBuilder buf, int indentLevel) {
    countryOfLegislation.toStringNoLineSep(buf, indentLevel, "countryOfLegislation", true);
    authSourceIdentification.toStringNoLineSep(buf, indentLevel, "authSourceIdentification",
        true);
    return legislationIdentification.toStringNoLineSep(buf, indentLevel,
        "legislationIdentification");
  }

}
