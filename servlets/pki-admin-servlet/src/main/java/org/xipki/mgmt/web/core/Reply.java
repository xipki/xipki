// Copyright (c) 2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.mgmt.web.core;

import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;

/**
 * A controller result; HTTP writing is centralized in the servlet.
 *
 * @author palos.chen@trustasia.com
 */
public final class Reply<T> implements Json.Data {
  private final int status;
  private final Map<String, String> headers;
  private final T body;

  public Reply(int status, Map<String, String> headers, T body) {
    headers = Map.copyOf(headers);
    this.status = status;
    this.headers = headers;
    this.body = body;
  }

  public int status() {
    return status;
  }

  public Map<String, String> headers() {
    return headers;
  }

  public T body() {
    return body;
  }

  public static <T> Reply<T> ok(T body) {
    return new Reply<>(200, Map.of(), body);
  }

  public static Builder ok() {
    return status(200);
  }

  public static Builder status(int status) {
    return new Builder(status);
  }

  public static final class Builder {
    private final int status;
    private final Map<String, String> headers = new LinkedHashMap<>();

    private Builder(int status) {
      this.status = status;
    }

    public Builder header(String name, String value) {
      headers.put(name, value);
      return this;
    }

    public Builder contentType(String type) {
      return header("Content-Type", type);
    }

    public <T> Reply<T> body(T body) {
      return new Reply<>(status, headers, body);
    }

    public <T> Reply<T> build() {
      return body(null);
    }
  }

  @Override
  public boolean equals(Object obj) {
    if (this == obj) {
      return true;
    }
    if (!(obj instanceof Reply<?>)) {
      return false;
    }
    Reply<?> other = (Reply<?>) obj;
    return status == other.status
        && Objects.equals(headers, other.headers)
        && Objects.equals(body, other.body);
  }

  @Override
  public int hashCode() {
    return Objects.hash(status, headers, body);
  }

  @Override
  public String toString() {
    return "Reply[status=" + status + ", headers=" + headers + ", body=" + body + "]";
  }
}
