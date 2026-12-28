// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.ocsp.server.store;

import org.xipki.asn1.ocsp.CrlID;
import org.xipki.codec.Base64;
import org.xipki.codec.exception.CodecException;
import org.xipki.codec.util.Args;
import org.xipki.codec.util.ConfPairs;
import org.xipki.codec.util.StringUtil;
import org.xipki.util.misc.DateUtil;

import java.math.BigInteger;
import java.time.Instant;

/**
 * Crl information.
 *
 * @author Lijun Liao (xipki)
 */
public class CrlInfo {

  public static final String BASE_CRL_NUMBER = "base-crl-number";

  public static final String CRL_ID = "crl-id";

  public static final String CRL_NUMBER = "crl-number";

  public static final String NEXT_UPDATE = "next-update";

  public static final String THIS_UPDATE = "this-update";

  private final BigInteger crlNumber;

  private BigInteger baseCrlNumber;

  private final Instant thisUpdate;

  private final Instant nextUpdate;

  private final CrlID crlId;

  private String encoded;

  public CrlInfo(String conf) {
    ConfPairs pairs = new ConfPairs(conf);
    String str = getNotBlankValue(pairs, CRL_NUMBER);
    this.crlNumber = new BigInteger(str, 16);

    str = pairs.value(BASE_CRL_NUMBER);
    if (StringUtil.isNotBlank(str)) {
      this.baseCrlNumber = new BigInteger(str, 16);
    }

    try {
      str = getNotBlankValue(pairs, THIS_UPDATE);
      this.thisUpdate = DateUtil.parseUtcTimeyyyyMMddhhmmss(str);

      str = getNotBlankValue(pairs, NEXT_UPDATE);
      this.nextUpdate = DateUtil.parseUtcTimeyyyyMMddhhmmss(str);

      // absent for C509 CRLs
      str = pairs.value(CRL_ID);
      this.crlId = StringUtil.isBlank(str) ? null : CrlID.fromEncoded(Base64.decodeFast(str));
    } catch (CodecException e) {
      throw new IllegalArgumentException("invalid CrlInfo " + str);
    }
    initEncoded();
  } // constructor

  private static String getNotBlankValue(ConfPairs pairs, String name) {
    String str = pairs.value(name);
    if (StringUtil.isBlank(str)) {
      throw new IllegalArgumentException(name + " is not specified");
    }
    return str;
  }

  public CrlInfo(BigInteger crlNumber, BigInteger baseCrlNumber,
                Instant thisUpdate, Instant nextUpdate, CrlID crlId) {
    this.crlNumber = Args.notNull(crlNumber, "crlNumber");
    this.baseCrlNumber = baseCrlNumber;
    this.thisUpdate = Args.notNull(thisUpdate, "thisUpdate");
    this.nextUpdate = Args.notNull(nextUpdate, "nextUpdate");
    this.crlId = crlId;
    initEncoded();
  }

  private void initEncoded() {
    ConfPairs pairs = new ConfPairs()
        .putPair(CRL_NUMBER, crlNumber.toString(16))
        .putPair(THIS_UPDATE, DateUtil.toUtcTimeyyyyMMddhhmmss(thisUpdate))
        .putPair(NEXT_UPDATE, DateUtil.toUtcTimeyyyyMMddhhmmss(nextUpdate));
    if (baseCrlNumber != null) {
      pairs.putPair(BASE_CRL_NUMBER, baseCrlNumber.toString(16));
    }

    if (crlId != null) {
      pairs.putPair(CRL_ID, Base64.getEncoder().encodeToString(crlId.getEncoded()));
    }
    this.encoded = pairs.getEncoded();
  } // method initEncoded

  public String getEncoded() {
    return encoded;
  }

  public BigInteger crlNumber() {
    return crlNumber;
  }

  public BigInteger baseCrlNumber() {
    return baseCrlNumber;
  }

  public Instant thisUpdate() {
    return thisUpdate;
  }

  public Instant nextUpdate() {
    return nextUpdate;
  }

  public CrlID crlId() {
    return crlId;
  }

  @Override
  public int hashCode() {
    return encoded.hashCode();
  }

  @Override
  public boolean equals(Object obj) {
    if (!(obj instanceof CrlInfo)) {
      return false;
    }
    return ((CrlInfo) obj).encoded.equals(encoded);
  }

}
