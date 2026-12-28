// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.ca.gateway;

import org.xipki.ca.sdk.SdkClient;
import org.xipki.codec.exception.GenerationException;
import org.xipki.codec.exception.InvalidConfException;
import org.xipki.crypto.core.CertFormat;

import java.util.EnumMap;
import java.util.List;
import java.util.Map;

/**
 * The connections to the CA servers: at most one for X.509 and one for C509.
 *
 * @author Lijun Liao (xipki)
 */
public class CaServers {

  private final GatewayConf.CaServersConf conf;

  private final Map<CertFormat, SdkClient> sdkClients = new EnumMap<>(CertFormat.class);

  public CaServers(GatewayConf.CaServersConf conf, String basedir)
      throws GenerationException {
    this.conf = conf;
    for (GatewayConf.CaServerConf m : conf.servers()) {
      sdkClients.put(m.certFormat(), new SdkClient(m.sdkClient(), basedir));
    }
  }

  public void setLogReqResp(boolean logReqResp) {
    for (SdkClient m : sdkClients.values()) {
      m.setLogReqResp(logReqResp);
    }
  }

  /** The client of the CA server of the given format, or null if there is no such server. */
  public SdkClient sdkClient(CertFormat certFormat) {
    return sdkClients.get(certFormat);
  }

  /** The client of the X.509 CA server. */
  public SdkClient x509SdkClient() throws InvalidConfException {
    SdkClient client = sdkClients.get(CertFormat.X509);
    if (client == null) {
      throw new InvalidConfException("no X.509 CA server is configured");
    }
    return client;
  }

  /**
   * Returns the responder which passes the requests to the responder of the format of the CA.
   *
   * @param x509 the responder for X.509, null if there is no X.509 CA server.
   * @param c509 the responder for C509, null if there is no C509 CA server.
   * @param caProfiles the CA profiles (aliases) of the protocol.
   * @return the responder.
   * @throws InvalidConfException if the CA of an alias is unknown.
   */
  public GatewayResponder responder(
      GatewayResponder x509, GatewayResponder c509, List<GatewayConf.CaProfileConf> caProfiles)
      throws InvalidConfException {
    if (x509 == null || c509 == null) {
      return x509 == null ? c509 : x509;
    }

    conf.validate(caProfiles);
    return new CertFormatResponder(x509, c509, conf,
        new GatewayConf.CaProfilesControl(caProfiles));
  }

}
