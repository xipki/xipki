// Copyright (c) 2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.mgmt.web.audit;

import jakarta.servlet.http.HttpServletRequest;
import org.xipki.mgmt.web.core.Jdbc;
import org.xipki.mgmt.web.core.Json;
import org.xipki.mgmt.web.core.RequestContext;
import org.xipki.mgmt.web.security.AccountService;
import org.xipki.mgmt.web.security.ManagementApiPolicy;

import java.sql.Timestamp;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * @author palos.chen@trustasia.com
 */
public class AuditService {

  private final Jdbc jdbcTemplate;

  public AuditService(Jdbc jdbcTemplate) {
    this.jdbcTemplate = jdbcTemplate;
  }

  public void record(AuditEvent event) {
    Long actorUserId = event.actorUserId();
    if (actorUserId == null && event.actorUsername() != null) {
      actorUserId = jdbcTemplate.queryForList("SELECT id FROM web_user WHERE username=?",
          Long.class, limit(event.actorUsername(), 128)).stream().findFirst().orElse(null);
    }
    jdbcTemplate.update(
        "INSERT INTO web_audit_event(actor_user_id, actor_username, source_ip, request_id,\n"
            + "  http_method, request_path, action, result, failure_category, duration_ms,\n"
            + "  resource_type,resource_id,permission_codes)\n"
            + "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?,?)\n",
        actorUserId, limit(event.actorUsername(), 128),
        limit(event.sourceIp(), 64), limit(event.requestId(), 128),
        limit(event.httpMethod(), 16), limit(event.requestPath(), 512),
        limit(event.action(), 128), limit(event.result(), 32), limit(event.failureCategory(), 128),
        event.durationMs(),
        limit(event.resourceType(), 128), limit(event.resourceId(), 255), event.permissionCodes());
  }

  /** Called inside the identity mutation's transaction; never receives passwords or hashes. */
  public void identityChange(String action, long targetId, Object before, Object after) {
    authorizationChange(action, "user", Long.toString(targetId), before, after);
  }

  public void authorizationChange(
      String action, String resourceType, String resourceId, Object before, Object after) {
    var actor = AccountService.principal();
    HttpServletRequest http = RequestContext.request();
    var details = new LinkedHashMap<String, Object>();
    details.put("before", before);
    details.put("after", after);
    String json = Json.write(details);
    String permissions = http == null ? "" : ManagementApiPolicy.permissionCodes(http);
    if (permissions.isEmpty()) {
      switch (action) {
        case "USER_CREATE":
        case "USER_UPDATE":
          permissions = action;
          break;
        case "USER_ENABLE":
        case "USER_DISABLE":
          permissions = "USER_STATUS_UPDATE";
          break;
        case "PASSWORD_RESET":
          permissions = "USER_PASSWORD_RESET";
          break;
        case "SESSIONS_REVOKE":
          permissions = "USER_SESSION_REVOKE";
          break;
        case "ROLE_BINDINGS_REPLACE":
          permissions = "USER_ROLE_ASSIGN";
          break;
        case "ROLE_CREATE":
        case "ROLE_UPDATE":
        case "ROLE_DELETE":
          permissions = "ROLE_MANAGE";
          break;
        default:
          permissions = "";
          break;
      }
    }
    jdbcTemplate.update(
        "INSERT INTO web_audit_event(actor_user_id,actor_username,source_ip,request_id,\n"
            + "  http_method,request_path,\n"
            + "  resource_type,resource_id,action,result,details_json,permission_codes)\n"
            + "VALUES (?,?,?,?,?,?,?,?,?,'SUCCESS',?,?)\n",
        actor.id(), actor.getUsername(),
        http == null ? null : http.getRemoteAddr(),
        http == null ? null : http.getAttribute(RequestIdFilter.ATTRIBUTE),
        http == null ? null : http.getMethod(), http == null ? null : http.getRequestURI(),
        resourceType, resourceId, action, json, permissions);
  }

  public List<Map<String, Object>> query(int page, int size, AuditFilterCriteria filters) {
    StringBuilder sql =
        new StringBuilder(
            "SELECT"
                + " id,event_time,actor_user_id,actor_username,source_ip,request_id,"
                + "http_method,request_path,resource_type,resource_id,action,result,"
                + "failure_category,duration_ms,details_json,permission_codes"
                + " FROM web_audit_event WHERE 1=1");
    List<Object> args = new ArrayList<>();
    if (filters.actor() != null && !filters.actor().isBlank()) {
      sql.append(" AND actor_username=?");
      args.add(filters.actor());
    }
    if (filters.action() != null && !filters.action().isBlank()) {
      sql.append(" AND action=?");
      args.add(filters.action());
    }
    if (filters.result() != null && !filters.result().isBlank()) {
      sql.append(" AND result=?");
      args.add(filters.result());
    }
    if (filters.from() != null) {
      sql.append(" AND event_time>=?");
      args.add(Timestamp.from(filters.from()));
    }
    if (filters.to() != null) {
      sql.append(" AND event_time<=?");
      args.add(Timestamp.from(filters.to()));
    }
    if (filters.resourceType() != null && !filters.resourceType().isBlank()) {
      sql.append(" AND resource_type=?");
      args.add(filters.resourceType());
    }
    if (filters.resourceId() != null && !filters.resourceId().isBlank()) {
      sql.append(" AND resource_id=?");
      args.add(filters.resourceId());
    }
    sql.append(" ORDER BY event_time DESC, id DESC");
    return jdbcTemplate.queryForList(
        jdbcTemplate.limit(sql.toString(), size + 1, (long) page * size), args.toArray());
  }

  private static String limit(String value, int length) {
    return value == null ? null : value.substring(0, Math.min(value.length(), length));
  }

  public Map<String, Object> authorizationContext(int page) {
    var rows =
        jdbcTemplate.queryForList(jdbcTemplate.limit(
            "SELECT u.id,u.username,u.display_name,u.enabled,b.role_name,b.scope_type,\n"
                + "       b.ca_name,b.ca_fingerprint,\n"
                + "       b.all_profiles,p.profile_name\n"
                + "FROM web_user u LEFT JOIN web_role_binding b ON b.user_id=u.id\n"
                + "LEFT JOIN web_binding_profile p ON p.binding_id=b.id\n"
                + "ORDER BY u.id,b.id,p.profile_name",
            201, (long) page * 200));
    return Map.of(
        "items", rows.subList(0, Math.min(200, rows.size())),
        "hasMore", rows.size() > 200,
        "page", page);
  }
}
