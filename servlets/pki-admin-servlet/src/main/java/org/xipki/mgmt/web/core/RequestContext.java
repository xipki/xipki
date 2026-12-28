// Copyright (c) 2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.mgmt.web.core;

import jakarta.servlet.http.HttpServletRequest;
import org.xipki.mgmt.web.security.WebPrincipal;

import java.util.Objects;

/**
 * Request identity is scoped to a single HTTP dispatch, never inherited by worker threads.
 *
 * @author palos.chen@trustasia.com
 */
public final class RequestContext {
  private static final class State implements Json.Data {
    private final HttpServletRequest request;
    private final WebPrincipal principal;

    private State(HttpServletRequest request, WebPrincipal principal) {
      this.request = request;
      this.principal = principal;
    }

    public HttpServletRequest request() {
      return request;
    }

    public WebPrincipal principal() {
      return principal;
    }

    @Override
    public boolean equals(Object obj) {
      if (this == obj) {
        return true;
      }
      if (!(obj instanceof State)) {
        return false;
      }
      State other = (State) obj;
      return Objects.equals(request, other.request) && Objects.equals(principal, other.principal);
    }

    @Override
    public int hashCode() {
      return Objects.hash(request, principal);
    }

    @Override
    public String toString() {
      return "State[request=" + request + ", principal=" + principal + "]";
    }
  }

  private static final ThreadLocal<State> CURRENT = new ThreadLocal<>();

  public static void bind(HttpServletRequest request, WebPrincipal principal) {
    CURRENT.set(new State(request, principal));
  }

  public static HttpServletRequest request() {
    State state = CURRENT.get();
    return state == null ? null : state.request();
  }

  public static String path(HttpServletRequest request) {
    return request.getRequestURI().substring(request.getContextPath().length());
  }

  public static WebPrincipal principal() {
    State state = CURRENT.get();
    return state == null ? null : state.principal();
  }

  public static void clear() {
    CURRENT.remove();
  }

  private RequestContext() {}
}
