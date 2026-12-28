// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.ca.mgmt.db;

import java.math.BigInteger;
import java.time.Instant;

/**
 * The values of a CRL which are stored in the database.
 *
 * @author Lijun Liao (xipki)
 */
public final class CrlDbInfo {

  private final BigInteger crlNumber;

  private final BigInteger baseCrlNumber;

  private final Instant thisUpdate;

  private final Instant nextUpdate;

  private final byte[] crlInfo;

  /**
   * Constructor.
   *
   * @param crlNumber the CRL number, null if absent.
   * @param baseCrlNumber the base CRL number of a delta CRL, null for a full CRL.
   * @param thisUpdate the thisUpdate.
   * @param nextUpdate the nextUpdate, may be null.
   * @param crlInfo the encoded CRL info (column CRLINFO), null if the format has no such column.
   */
  public CrlDbInfo(BigInteger crlNumber, BigInteger baseCrlNumber, Instant thisUpdate,
                   Instant nextUpdate, byte[] crlInfo) {
    this.crlNumber = crlNumber;
    this.baseCrlNumber = baseCrlNumber;
    this.thisUpdate = thisUpdate;
    this.nextUpdate = nextUpdate;
    this.crlInfo = crlInfo;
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

  public byte[] crlInfo() {
    return crlInfo;
  }

}
