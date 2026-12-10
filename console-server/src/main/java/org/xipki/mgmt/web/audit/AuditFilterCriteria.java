// Copyright (c) 2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.mgmt.web.audit;

import org.xipki.mgmt.web.core.Routes;

import java.time.DateTimeException;
import java.time.Instant;

/**
 * Filters shared by the audit event list and CSV export.
 *
 * @author palos.chen@trustasia.com
 */
public final class AuditFilterCriteria {
  private final String actor;
  private final String action;
  private final String result;
  private final Instant from;
  private final Instant to;
  private final String resourceType;
  private final String resourceId;

  public AuditFilterCriteria(Routes.Request request) {
    // A bootstrap account can have significant whitespace in its stored username.
    actor = request.param("actor");
    action = request.strippedParam("action");
    result = request.strippedParam("result");
    from = instant(request.strippedParam("from"));
    to = instant(request.strippedParam("to"));
    resourceType = request.strippedParam("resourceType");
    resourceId = request.param("resourceId");
    if (from != null && to != null && from.isAfter(to)) {
      throw new IllegalArgumentException("Invalid time range");
    }
  }

  String actor() {
    return actor;
  }

  String action() {
    return action;
  }

  String result() {
    return result;
  }

  Instant from() {
    return from;
  }

  Instant to() {
    return to;
  }

  String resourceType() {
    return resourceType;
  }

  String resourceId() {
    return resourceId;
  }

  private static Instant instant(String value) {
    if (value == null) {
      return null;
    }
    try {
      return Instant.parse(value);
    } catch (DateTimeException ex) {
      throw new IllegalArgumentException("Invalid timestamp", ex);
    }
  }
}
