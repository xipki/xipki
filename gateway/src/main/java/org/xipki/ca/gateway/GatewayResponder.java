// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.ca.gateway;

import org.xipki.util.audit.AuditEvent;
import org.xipki.util.http.HttpResponse;
import org.xipki.util.http.XiHttpRequest;

/**
 * Responder of EST and REST, either for X.509 or for C509.
 *
 * @author Lijun Liao (xipki)
 */
public interface GatewayResponder {

  /**
   * Processes a request.
   *
   * @param path the path without the one of the protocol, starts with '/'.
   * @param request the request body, null if it is not a POST request.
   * @param httpRequest the HTTP request.
   * @param event the audit event.
   * @return the response.
   */
  HttpResponse service(
      String path, byte[] request, XiHttpRequest httpRequest, AuditEvent event);

}
