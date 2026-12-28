// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.ca.api.mgmt;

import org.xipki.pkix.mtc.TrustAnchorId;
import org.xipki.codec.exception.InvalidConfException;
import org.xipki.codec.json.JsonEncodable;
import org.xipki.codec.json.JsonMap;
import org.xipki.codec.util.Args;
import org.xipki.codec.util.ConfPairs;
import org.xipki.codec.util.StringUtil;

import java.math.BigInteger;
import java.time.Duration;
import java.util.List;

/**
 * Control of a Merkle Tree CA (draft-ietf-plants-merkle-tree-certs).
 * <p>
 * Example: {@code caid=32473.100,datasource=mtc,batch.interval=1s,max.cert.lifetime=7d,
 * landmark.interval=1h}.
 *
 * @author Lijun Liao (xipki)
 */
public class MtcControl implements JsonEncodable {

  /**
   * CA ID, the trust anchor ID in ASCII form, relative to 1.3.6.1.4.1, e.g. 32473.100.
   */
  public static final String KEY_CAID = "caid";

  /**
   * Name of the datasource of the MTC database, default {@value #DFLT_DATASOURCE}.
   */
  public static final String KEY_DATASOURCE = "datasource";

  /**
   * Interval between two batches (checkpoints), default 1s.
   */
  public static final String KEY_BATCH_INTERVAL = "batch.interval";

  /**
   * Maximal lifetime of the certificates, default 7d. The notAfter of a certificate is at most
   * min(notBefore, now) + max.cert.lifetime - 1s, i.e. a validity period (notBefore and notAfter
   * inclusive) of at most max.cert.lifetime.
   */
  public static final String KEY_MAX_CERT_LIFETIME = "max.cert.lifetime";

  /**
   * Interval between two landmarks, default 1h.
   */
  public static final String KEY_LANDMARK_INTERVAL = "landmark.interval";

  /**
   * Value of maxSerial in the MTCCertificationAuthority extension, default 2^64-1.
   */
  public static final String KEY_MAX_SERIAL = "max.serial";

  /**
   * File (JSON, relative to the base directory of the CA) of the external cosigners whose
   * subtree cosignatures are collected for the standalone certificates (C2SP tlog-witness
   * add-checkpoint and sign-subtree, for mirrors C2SP tlog-mirror add-entries). Optional,
   * without it only the CA cosigns.
   */
  public static final String KEY_COSIGNERS = "cosigners";

  /**
   * Minimal number of external cosignatures of a subtree, default all configured cosigners.
   * If fewer cosigners answer, the batch fails and is retried. Once the number is reached, the
   * other cosigners have one second to answer: their cosignatures may be missing.
   */
  public static final String KEY_COSIGNERS_MIN = "cosigners.min";

  /**
   * Minimal number of the external cosignatures of a subtree that come from mirrors (C2SP
   * tlog-mirror, type {@code mirror} in the cosigners file), default 0. They count also for
   * {@link #KEY_COSIGNERS_MIN}.
   */
  public static final String KEY_COSIGNERS_MIRRORS_MIN = "cosigners.mirrors.min";

  /**
   * CA prefix URLs, separated by spaces, under which the issuance logs are published as C2SP
   * tlog-tiles (profile mtc-tlog): the URL of a log is {@code <CA prefix URL>/<log number>}.
   * Optional. They are added to a new (X.509) CA certificate, and require an ML-DSA-44 key.
   */
  public static final String KEY_TLOG_PREFIX_URLS = "tlog.prefix.urls";

  public static final String DFLT_DATASOURCE = "mtc";

  public static final BigInteger MAX_SERIAL = BigInteger.ONE.shiftLeft(64)
      .subtract(BigInteger.ONE);

  private final ConfPairs confPairs;

  private final String caId;

  private final String datasource;

  private final Duration batchInterval;

  private final Duration maxCertLifetime;

  private final Duration landmarkInterval;

  private final BigInteger maxSerial;

  private final String cosigners;

  private final Integer cosignersMin;

  private final int cosignersMirrorsMin;

  private final List<String> tlogPrefixUrls;

  public MtcControl(String conf) throws InvalidConfException {
    this(new ConfPairs(Args.notNull(conf, "conf")));
  }

  public MtcControl(ConfPairs pairs) throws InvalidConfException {
    Args.notNull(pairs, "pairs");

    String str = pairs.value(KEY_CAID);
    if (StringUtil.isBlank(str)) {
      throw new InvalidConfException(KEY_CAID + " is not specified");
    }
    str = str.trim();

    // normalized form (dotted decimal without prefix and leading zeros), the CA ID is used as
    // key in the MTC database. Accepted: 32473.1 and trustAnchorId=32473.1.
    try {
      TrustAnchorId id = TrustAnchorId.ofText(str);
      id.arcs(); // the arcs of an own CA must fit in a long, see TrustAnchorIdPattern
      caId = id.text();
    } catch (IllegalArgumentException ex) {
      throw new InvalidConfException("invalid " + KEY_CAID + " " + str + ": " + ex.getMessage());
    }

    str = pairs.value(KEY_DATASOURCE);
    datasource = StringUtil.isBlank(str) ? DFLT_DATASOURCE : str.trim();

    batchInterval = getDuration(pairs, KEY_BATCH_INTERVAL, Duration.ofSeconds(1));
    maxCertLifetime = getDuration(pairs, KEY_MAX_CERT_LIFETIME, Duration.ofDays(7));
    landmarkInterval = getDuration(pairs, KEY_LANDMARK_INTERVAL, Duration.ofHours(1));

    if (batchInterval.isNegative()) {
      throw new InvalidConfException(KEY_BATCH_INTERVAL + " must not be negative");
    }

    if (maxCertLifetime.isZero() || maxCertLifetime.isNegative()
        || landmarkInterval.isZero() || landmarkInterval.isNegative()) {
      throw new InvalidConfException(KEY_MAX_CERT_LIFETIME + " and " + KEY_LANDMARK_INTERVAL
          + " must be positive");
    }

    str = pairs.value(KEY_MAX_SERIAL);
    if (StringUtil.isBlank(str)) {
      maxSerial = MAX_SERIAL;
    } else {
      try {
        maxSerial = StringUtil.toBigInt(str.trim());
      } catch (RuntimeException e) {
        throw new InvalidConfException("invalid " + KEY_MAX_SERIAL + " " + str);
      }

      if (maxSerial.compareTo(BigInteger.ONE.shiftLeft(48)) < 0
          || maxSerial.compareTo(MAX_SERIAL) > 0) {
        throw new InvalidConfException(KEY_MAX_SERIAL + " out of range [2^48, 2^64-1]");
      }
    }

    str = pairs.value(KEY_COSIGNERS);
    cosigners = StringUtil.isBlank(str) ? null : str.trim();

    cosignersMin = getCount(pairs, KEY_COSIGNERS_MIN, cosigners);
    Integer mirrorsMin = getCount(pairs, KEY_COSIGNERS_MIRRORS_MIN, cosigners);
    cosignersMirrorsMin = mirrorsMin == null ? 0 : mirrorsMin;
    if (cosignersMin != null && cosignersMirrorsMin > cosignersMin) {
      throw new InvalidConfException(KEY_COSIGNERS_MIRRORS_MIN + " " + cosignersMirrorsMin
          + " > " + KEY_COSIGNERS_MIN + " " + cosignersMin);
    }

    str = pairs.value(KEY_TLOG_PREFIX_URLS);
    tlogPrefixUrls = StringUtil.isBlank(str) ? List.of() : List.of(str.trim().split("\\s+"));
    for (String url : tlogPrefixUrls) {
      if (!url.matches("https?://[!-~]*[!-.0-~]")) {
        throw new InvalidConfException("invalid URL in " + KEY_TLOG_PREFIX_URLS + ": " + url
            + " (http or https, without trailing slash)");
      }
    }

    this.confPairs = pairs;
  }

  private static Integer getCount(ConfPairs pairs, String key, String cosigners)
      throws InvalidConfException {
    String str = pairs.value(key);
    if (StringUtil.isBlank(str)) {
      return null;
    }

    if (cosigners == null) {
      throw new InvalidConfException(key + " requires " + KEY_COSIGNERS);
    }

    int v;
    try {
      v = Integer.parseInt(str.trim());
    } catch (NumberFormatException e) {
      throw new InvalidConfException("invalid " + key + " " + str);
    }
    if (v < 0) {
      throw new InvalidConfException(key + " must not be negative");
    }
    return v;
  }

  private static Duration getDuration(ConfPairs pairs, String key, Duration dflt)
      throws InvalidConfException {
    String str = pairs.value(key);
    if (StringUtil.isBlank(str)) {
      return dflt;
    }

    try {
      return parseDuration(str.trim());
    } catch (RuntimeException e) {
      throw new InvalidConfException("invalid " + key + " '" + str + "'");
    }
  }

  /**
   * Parses durations like 500ms, 10s, 5m, 1h, 7d. Without unit: seconds.
   * @param str the text.
   * @return the duration.
   */
  public static Duration parseDuration(String str) {
    String s = str.toLowerCase();
    if (s.endsWith("ms")) {
      return Duration.ofMillis(Long.parseLong(s.substring(0, s.length() - 2)));
    }

    char unit = s.charAt(s.length() - 1);
    if (Character.isDigit(unit)) {
      return Duration.ofSeconds(Long.parseLong(s));
    }

    long v = Long.parseLong(s.substring(0, s.length() - 1));
    switch (unit) {
      case 's':
        return Duration.ofSeconds(v);
      case 'm':
        return Duration.ofMinutes(v);
      case 'h':
        return Duration.ofHours(v);
      case 'd':
        return Duration.ofDays(v);
      default:
        throw new IllegalArgumentException("invalid duration " + str);
    }
  }

  public String caId() {
    return caId;
  }

  public String datasource() {
    return datasource;
  }

  public Duration batchInterval() {
    return batchInterval;
  }

  public Duration maxCertLifetime() {
    return maxCertLifetime;
  }

  public Duration landmarkInterval() {
    return landmarkInterval;
  }

  public BigInteger maxSerial() {
    return maxSerial;
  }

  /**
   * Returns the file of the external cosigners.
   * @return the file, {@code null} if only the CA cosigns.
   */
  public String cosigners() {
    return cosigners;
  }

  /**
   * Returns the minimal number of external cosignatures.
   * @return the number, {@code null} for all configured cosigners.
   */
  public Integer cosignersMin() {
    return cosignersMin;
  }

  /**
   * Returns the minimal number of external cosignatures from mirrors.
   * @return the number, 0 if mirrors are not required.
   */
  public int cosignersMirrorsMin() {
    return cosignersMirrorsMin;
  }

  /**
   * Returns the CA prefix URLs of the published issuance logs.
   * @return the URLs, empty if not configured.
   */
  public List<String> tlogPrefixUrls() {
    return tlogPrefixUrls;
  }

  public String getConf() {
    return confPairs.getEncoded();
  }

  public ConfPairs confPairs() {
    return confPairs;
  }

  @Override
  public int hashCode() {
    return getConf().hashCode();
  }

  @Override
  public String toString() {
    return toString(false);
  }

  public String toString(boolean verbose) {
    String str = "  CA ID:             " + caId +
        "\n  datasource:        " + datasource +
        "\n  batch interval:    " + batchInterval +
        "\n  max cert lifetime: " + maxCertLifetime +
        "\n  landmark interval: " + landmarkInterval +
        "\n  max serial:        0x" + maxSerial.toString(16);
    if (cosigners != null) {
      str += "\n  cosigners:         " + cosigners + ", at least "
          + (cosignersMin == null ? "all" : cosignersMin) + ", at least "
          + cosignersMirrorsMin + " mirrors";
    }
    if (!tlogPrefixUrls.isEmpty()) {
      str += "\n  tlog prefix URLs:  " + String.join(" ", tlogPrefixUrls);
    }
    if (verbose) {
      str += "\n  Encoded:           " + getConf();
    }
    return str;
  }

  @Override
  public boolean equals(Object obj) {
    if (this == obj) {
      return true;
    } else if (!(obj instanceof MtcControl)) {
      return false;
    }

    return confPairs.equals(((MtcControl) obj).confPairs);
  }

  @Override
  public JsonMap toCodec() {
    return new JsonMap(confPairs.asMap());
  }

}
