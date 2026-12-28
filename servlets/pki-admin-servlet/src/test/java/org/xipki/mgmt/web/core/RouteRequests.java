// Copyright (c) 2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.mgmt.web.core;

import jakarta.servlet.http.HttpServletRequest;

import java.lang.reflect.Proxy;
import java.util.HashMap;
import java.util.Map;

/**
 * Route request fixture for testing query parameter binding.
 *
 * @author palos.chen@trustasia.com
 */
public final class RouteRequests {

  private RouteRequests() {}

  public static Routes.Request query(Map<String, String> parameters) {
    var attributes = new HashMap<String, Object>();
    var request = (HttpServletRequest) Proxy.newProxyInstance(
        RouteRequests.class.getClassLoader(), new Class<?>[] {HttpServletRequest.class},
        (proxy, method, args) -> {
          switch (method.getName()) {
            case "getParameter":
              return parameters.get(args[0]);
            case "getAttribute":
              return attributes.get(args[0]);
            case "setAttribute":
              return attributes.put((String) args[0], args[1]);
            default:
              throw new UnsupportedOperationException(method.getName());
          }
        });
    return new Routes.Request(request, null, Map.of(), null);
  }
}
