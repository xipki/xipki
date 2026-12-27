// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.ca.api.mgmt;

import org.xipki.codec.json.JsonEncodable;
import org.xipki.codec.json.JsonMap;
import org.xipki.codec.util.Args;
import org.xipki.codec.util.ConfPairs;
import org.xipki.codec.util.StringUtil;
import org.xipki.pkix.cert.CrlReason;
import org.xipki.util.conf.Validity;
import org.xipki.util.conf.Validity.Unit;

/**
 * Revoke Suspended Control settings.
 *
 * <p>Example configuration
 *<pre>
 * enabled=&lt;true|false&gt;, \
 *   [targetReason=&lt;CRL reason&gt;,\
 *   unchangedSince=&lt;duration&gt;]
 *</pre>
 * where duration is of format &lt;n&gt;h, &lt;n&gt;d, &lt;n&gt;y.
 *
 * @author Lijun Liao (xipki)
 */
public class RevokeSuspendedControl implements JsonEncodable {

  public static final String KEY_ENABLED = "enabled";

  public static final String KEY_REVOCATION_REASON = "targetReason";

  public static final String KEY_UNCHANGED_SINCE = "unchangedSince";

  private final boolean enabled;

  private final CrlReason targetReason;

  private final Validity unchangedSince;

  public RevokeSuspendedControl(String conf) {
    this(new ConfPairs(conf));
  }

  public RevokeSuspendedControl(ConfPairs conf) {
    Args.notNull(conf, "conf");

    this.enabled = getBoolean(conf, KEY_ENABLED, false);
    String str = conf.value(KEY_REVOCATION_REASON);
    this.targetReason = (str == null) ? CrlReason.CESSATION_OF_OPERATION
        : CrlReason.forNameOrText(str);

    str = conf.value(KEY_UNCHANGED_SINCE);
    this.unchangedSince = (str == null)
        ? new Validity(15, Unit.DAY) : Validity.getInstance(str);
  } // constructor

  public RevokeSuspendedControl(boolean enabled) {
    this(enabled, null, null);
  } // constructor

  public RevokeSuspendedControl(boolean enabled, CrlReason targetReason,
                                Validity unchangedSince) {
    this.enabled = enabled;
    this.targetReason = targetReason == null ? CrlReason.CESSATION_OF_OPERATION : targetReason;
    this.unchangedSince = unchangedSince == null
        ? new Validity(15, Unit.DAY) : unchangedSince;

    switch (this.targetReason) {
      case AFFILIATION_CHANGED:
      case CESSATION_OF_OPERATION:
      case KEY_COMPROMISE:
      case PRIVILEGE_WITHDRAWN:
      case SUPERSEDED:
      case UNSPECIFIED:
        break;
      default:
        throw new IllegalArgumentException("invalid targetReason " + targetReason);
    }
  } // constructor

  public boolean isEnabled() {
    return enabled;
  }

  public CrlReason targetReason() {
    return targetReason;
  }

  public Validity unchangedSince() {
    return unchangedSince;
  }

  @Override
  public String toString() {
    return toString(false);
  }

  public String toString(boolean verbose) {
    String str = "  enabled:         " + enabled +
        "\n  target reason:   " + targetReason +
        "\n  unchanged since: " + unchangedSince;

    if (verbose) {
      str += "\n  Encoded:          " + getConf();
    }
    return str;
  }

  public String getConf() {
    return getConfPairs().getEncoded();
  }

  public ConfPairs getConfPairs() {
    return new ConfPairs()
        .putPair(KEY_ENABLED, Boolean.toString(enabled))
        .putPair(KEY_REVOCATION_REASON, targetReason.description())
        .putPair(KEY_UNCHANGED_SINCE, unchangedSince.toString());
  }

  @Override
  public int hashCode() {
    return toString().hashCode();
  }

  @Override
  public boolean equals(Object obj) {
    if (this == obj) {
      return true;
    } else if (!(obj instanceof RevokeSuspendedControl)) {
      return false;
    }

    RevokeSuspendedControl obj2 = (RevokeSuspendedControl) obj;
    return enabled == obj2.enabled
        && (targetReason == obj2.targetReason)
        && (unchangedSince != obj2.unchangedSince);
  } // method equals

  @Override
  public JsonMap toCodec() {
    return new JsonMap(getConfPairs().asMap());
  }

  private static boolean getBoolean(ConfPairs pairs, String key, boolean defaultValue) {
    String str = pairs.value(key);
    boolean ret;
    if (StringUtil.isBlank(str)) {
      ret = defaultValue;
    } else if ("true".equalsIgnoreCase(str.trim())) {
      ret = true;
    } else if ("false".equalsIgnoreCase(str.trim())) {
      ret = false;
    } else {
      throw new IllegalArgumentException(key + " does not have boolean value: " + str);
    }
    pairs.putPair(key, Boolean.toString(ret));
    return ret;
  }

}
