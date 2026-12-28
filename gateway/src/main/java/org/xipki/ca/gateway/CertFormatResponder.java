// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.ca.gateway;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.xipki.ca.sdk.CaAuditConstants;
import org.xipki.codec.util.Args;
import org.xipki.codec.util.StringUtil;
import org.xipki.crypto.core.CertFormat;
import org.xipki.util.audit.AuditEvent;
import org.xipki.util.audit.AuditLevel;
import org.xipki.util.audit.AuditStatus;
import org.xipki.util.http.HttpResponse;
import org.xipki.util.http.HttpStatusCode;
import org.xipki.util.http.XiHttpRequest;

/**
 * Passes the EST request to the responder for X.509 or for C509. Only the URL decides: it
 * determines the CA, directly or via an alias, and the CA determines the format.
 *
 * @author Lijun Liao (xipki)
 */
class CertFormatResponder implements GatewayResponder {

  private static final Logger LOG = LoggerFactory.getLogger(CertFormatResponder.class);

  private final GatewayResponder x509;

  private final GatewayResponder c509;

  private final GatewayConf.CaServersConf caServers;

  private final GatewayConf.CaProfilesControl caProfiles;

  CertFormatResponder(
      GatewayResponder x509, GatewayResponder c509, GatewayConf.CaServersConf caServers,
      GatewayConf.CaProfilesControl caProfiles) {
    this.x509 = Args.notNull(x509, "x509");
    this.c509 = Args.notNull(c509, "c509");
    this.caServers = Args.notNull(caServers, "caServers");
    this.caProfiles = Args.notNull(caProfiles, "caProfiles");
  }

  @Override
  public HttpResponse service(
      String path, byte[] request, XiHttpRequest httpRequest, AuditEvent event) {
    String caName = caName(path);
    CertFormat format = (caName == null) ? null : caServers.certFormat(caName);
    if (format == null) {
      String message = "unknown CA or alias in the path " + path;
      LOG.warn(message);
      event.setStatus(AuditStatus.FAILED);
      event.setLevel(AuditLevel.INFO);
      event.addEventData(CaAuditConstants.NAME_message, message);
      return new HttpResponse(HttpStatusCode.SC_NOT_FOUND);
    }

    return (format == CertFormat.C509 ? c509 : x509).service(path, request, httpRequest, event);
  }

  /**
   * Returns the name of the CA of the path, resolved in the same way as by the responders:
   * {@code /<command>} (alias default), {@code /<alias>/<command>},
   * {@code /<ca>/<profile>/<command>}.
   */
  private String caName(String path) {
    // the first char is always '/'
    String[] tokens = StringUtil.splitAsArray(path.substring(1), "/");
    if (tokens == null || tokens.length == 0) {
      return null;
    }

    String name = tokens.length == 1 ? "default" : tokens[0].trim();
    if (tokens.length < 3) {
      GatewayConf.CaProfileConf caProfile = caProfiles.getCaProfile(name);
      if (caProfile != null) {
        return caProfile.ca();
      }
    }
    return tokens.length == 1 ? null : name;
  }

}
