// Copyright (c) 2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.mgmt.web.audit;

import org.xipki.mgmt.web.core.Json;

import java.util.Objects;

/**
 * @author palos.chen@trustasia.com
 */
public final class AuditEvent implements Json.Data {
  private final String actorUsername;
  private final Long actorUserId;
  private final String sourceIp;
  private final String requestId;
  private final String httpMethod;
  private final String requestPath;
  private final String action;
  private final String result;
  private final String failureCategory;
  private final long durationMs;
  private final String resourceType;
  private final String resourceId;
  private final String permissionCodes;

  public AuditEvent(String actorUsername, Long actorUserId, String sourceIp, String requestId,
                    String httpMethod, String requestPath, String action, String result,
                    String failureCategory, long durationMs, String resourceType,
                    String resourceId, String permissionCodes) {
    this.actorUsername = actorUsername;
    this.actorUserId = actorUserId;
    this.sourceIp = sourceIp;
    this.requestId = requestId;
    this.httpMethod = httpMethod;
    this.requestPath = requestPath;
    this.action = action;
    this.result = result;
    this.failureCategory = failureCategory;
    this.durationMs = durationMs;
    this.resourceType = resourceType;
    this.resourceId = resourceId;
    this.permissionCodes = permissionCodes;
  }

  public String actorUsername() {
    return actorUsername;
  }

  public Long actorUserId() {
    return actorUserId;
  }

  public String sourceIp() {
    return sourceIp;
  }

  public String requestId() {
    return requestId;
  }

  public String httpMethod() {
    return httpMethod;
  }

  public String requestPath() {
    return requestPath;
  }

  public String action() {
    return action;
  }

  public String result() {
    return result;
  }

  public String failureCategory() {
    return failureCategory;
  }

  public long durationMs() {
    return durationMs;
  }

  public String resourceType() {
    return resourceType;
  }

  public String resourceId() {
    return resourceId;
  }

  public String permissionCodes() {
    return permissionCodes;
  }

  public AuditEvent(
      String actorUsername, Long actorUserId, String sourceIp, String requestId, String httpMethod,
      String requestPath, String action, String result, String failureCategory, long durationMs,
      String resourceType, String resourceId) {
    this(actorUsername, actorUserId, sourceIp, requestId, httpMethod, requestPath, action,
        result, failureCategory, durationMs, resourceType, resourceId, null);
  }

  public AuditEvent(
      String actorUsername, Long actorUserId, String sourceIp, String requestId, String httpMethod,
      String requestPath, String action, String result, String failureCategory, long durationMs) {
    this(actorUsername, actorUserId, sourceIp, requestId, httpMethod, requestPath, action,
        result, failureCategory, durationMs, null, null, null);
  }

  @Override
  public boolean equals(Object obj) {
    if (this == obj) {
      return true;
    }
    if (!(obj instanceof AuditEvent)) {
      return false;
    }
    AuditEvent other = (AuditEvent) obj;
    return Objects.equals(actorUsername, other.actorUsername)
        && Objects.equals(actorUserId, other.actorUserId)
        && Objects.equals(sourceIp, other.sourceIp)
        && Objects.equals(requestId, other.requestId)
        && Objects.equals(httpMethod, other.httpMethod)
        && Objects.equals(requestPath, other.requestPath)
        && Objects.equals(action, other.action)
        && Objects.equals(result, other.result)
        && Objects.equals(failureCategory, other.failureCategory)
        && durationMs == other.durationMs
        && Objects.equals(resourceType, other.resourceType)
        && Objects.equals(resourceId, other.resourceId)
        && Objects.equals(permissionCodes, other.permissionCodes);
  }

  @Override
  public int hashCode() {
    return Objects.hash(actorUsername, actorUserId, sourceIp, requestId, httpMethod, requestPath,
        action, result, failureCategory, durationMs, resourceType, resourceId, permissionCodes);
  }

  @Override
  public String toString() {
    return "AuditEvent[actorUsername=" + actorUsername
        + ", actorUserId=" + actorUserId
        + ", sourceIp=" + sourceIp
        + ", requestId=" + requestId
        + ", httpMethod=" + httpMethod
        + ", requestPath=" + requestPath
        + ", action=" + action
        + ", result=" + result
        + ", failureCategory=" + failureCategory
        + ", durationMs=" + durationMs
        + ", resourceType=" + resourceType
        + ", resourceId=" + resourceId
        + ", permissionCodes=" + permissionCodes + "]";
  }
}
