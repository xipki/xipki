// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.ca.api.mgmt;

import org.xipki.codec.exception.InvalidConfException;
import org.xipki.codec.json.JsonEncodable;
import org.xipki.codec.json.JsonMap;
import org.xipki.codec.util.Args;
import org.xipki.codec.util.ConfPairs;
import org.xipki.codec.util.StringUtil;

import java.util.Arrays;
import java.util.List;

/**
 * Ctlog Control settings.
 *
 * @author Lijun Liao (xipki)
 */

public class CtlogControl implements JsonEncodable {

  /**
   * Whether CTLog is enabled: true or false.
   */
  public static final String KEY_ENABLED = "enabled";

  /**
   * ';'-separated URL of the CT Log servers.
   */
  public static final String KEY_SERVERS = "servers";

  /**
   * The name of SSL context.
   */
  public static final String KEY_SSLCONTEXT_NAME = "sslcontext.name";

  private boolean enabled;

  private String sslContextName;

  private List<String> servers;

  private ConfPairs confPairs;

  public CtlogControl(String conf) throws InvalidConfException {
    this(new ConfPairs(Args.notNull(conf, "conf")));
  }

  public CtlogControl(ConfPairs pairs) throws InvalidConfException {
    Args.notNull(pairs, "pairs");

    enabled = getBoolean(pairs, KEY_ENABLED, false);
    // normalize the pairs
    pairs.putPair(KEY_ENABLED, Boolean.toString(enabled));

    sslContextName = pairs.value(KEY_SSLCONTEXT_NAME);

    String serverList = pairs.value(KEY_SERVERS);
    servers = serverList == null ? null : Arrays.asList(serverList.split(";"));
    if (servers == null || servers.isEmpty()) {
      throw new InvalidConfException(KEY_SERVERS + " is not specified");
    }

    this.confPairs = pairs;
  } // constructor

  public CtlogControl(Boolean enabled, List<String> servers, String sslContextName) {
    Args.notEmpty(servers, "servers");

    ConfPairs pairs = new ConfPairs();
    this.enabled = enabled != null && enabled;
    pairs.putPair(KEY_ENABLED, Boolean.toString(this.enabled))
        .putPair(KEY_SERVERS, StringUtil.collectionAsString(servers, ";"));

    this.servers = servers;

    this.sslContextName = sslContextName;
    if (sslContextName != null) {
      pairs.putPair(KEY_SSLCONTEXT_NAME, sslContextName);
    }

    this.confPairs = pairs;
  } // constructor

  public boolean isEnabled() {
    return enabled;
  }

  public String getConf() {
    return confPairs().getEncoded();
  }

  public ConfPairs confPairs() {
    return confPairs;
  }

  public String sslContextName() {
    return sslContextName;
  }

  public void setSslContextName(String sslContextName) {
    this.sslContextName = sslContextName;
  }

  public List<String> servers() {
    return servers;
  }

  public void setServers(List<String> servers) {
    this.servers = servers;
  }

  public void setEnabled(boolean enabled) {
    this.enabled = enabled;
  }

  public void setConf(ConfPairs confPairs) {
    this.confPairs = confPairs;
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
    String str = "  enabled:          " + enabled +
        "\n  SSL context name: " + sslContextName +
        "\n  Servers:          " + servers;
    if (verbose) {
      str += "\n  Encoded:          " + getConf();
    }
    return str;
  }

  @Override
  public boolean equals(Object obj) {
    if (this == obj) {
      return true;
    } else if (!(obj instanceof CtlogControl)) {
      return false;
    }

    return confPairs.equals(((CtlogControl) obj).confPairs);
  }

  @Override
  public JsonMap toCodec() {
    return new JsonMap(confPairs().asMap());
  }

  private static boolean getBoolean(ConfPairs pairs, String key, boolean defaultValue)
      throws InvalidConfException {
    String str = pairs.value(key);
    boolean ret;
    if (StringUtil.isBlank(str)) {
      ret = defaultValue;
    } else if ("true".equalsIgnoreCase(str.trim())) {
      ret = true;
    } else if ("false".equalsIgnoreCase(str.trim())) {
      ret = false;
    } else {
      throw new InvalidConfException(key + " does not have boolean value: " + str);
    }
    pairs.putPair(key, Boolean.toString(ret));
    return ret;
  } // method getBoolean

}
