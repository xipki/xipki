// Copyright (c) 2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.mgmt.web.ca;

import org.xipki.ca.mgmt.client.CaMgmtClient;
import org.xipki.util.http.SslContextConfWrapper;

import java.net.URI;
import java.nio.file.Path;
import java.util.Set;

/**
 * Creates the XiPKI-provided management client with PKI Admin transport security policy.
 *
 * @author palos.chen@trustasia.com
 */
public final class OfficialCaMgmtClientFactory {
  private static final int CONNECT_TIMEOUT_MS = 15_000;
  private static final int READ_TIMEOUT_MS = 60_000;

  /**
   * Creates and initializes the XiPKI CA management client, as the ca-mgmt-shell does, with the
   * dedicated management identity. The client does not follow redirects.
   */
  public static CaMgmtClient create(
      String address, Path keyStore, char[] password, Path trustAnchors) throws Exception {
    URI uri = URI.create(address);
    if (!"https".equalsIgnoreCase(uri.getScheme())
        || uri.getHost() == null
        || uri.getRawUserInfo() != null
        || uri.getRawQuery() != null
        || uri.getRawFragment() != null) {
      throw new IllegalArgumentException("Invalid HTTPS management URL");
    }
    if (password == null || password.length == 0) {
      throw new IllegalArgumentException("Management keystore password is required");
    }

    var ssl = new SslContextConfWrapper();
    ssl.setUseSslConf(true);
    ssl.setSslStoreType("PKCS12");
    ssl.setSslKeystore(keyStore.toString());
    ssl.setSslKeystorePassword(new String(password));
    ssl.setSslTrustanchors(Set.of(trustAnchors.toString()));
    ssl.setSslHostnameVerifier("default");

    var client = new CaMgmtClient();
    client.init(ssl, address);
    client.setTimeouts(CONNECT_TIMEOUT_MS, READ_TIMEOUT_MS);
    client.initIfNotDone();
    return client;
  }

  private OfficialCaMgmtClientFactory() {}
}
