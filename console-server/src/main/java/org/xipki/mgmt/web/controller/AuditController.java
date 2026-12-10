// Copyright (c) 2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.mgmt.web.controller;

import org.xipki.mgmt.web.audit.AuditCsv;
import org.xipki.mgmt.web.audit.AuditFilterCriteria;
import org.xipki.mgmt.web.audit.AuditService;
import org.xipki.mgmt.web.core.Reply;
import org.xipki.mgmt.web.dto.ApiResponse;

import java.nio.charset.StandardCharsets;
import java.util.Map;

/**
 * @author palos.chen@trustasia.com
 */
public class AuditController {
  private final AuditService auditService;

  public AuditController(AuditService auditService) {
    this.auditService = auditService;
  }

  public ApiResponse<Map<String, Object>> list(int page, int size, AuditFilterCriteria filters) {
    int safePage = Math.max(0, page);
    int safeSize = Math.min(200, Math.max(1, size));
    var rows = auditService.query(safePage, safeSize, filters);
    return ApiResponse.ok(
        Map.of("items", rows.subList(0, Math.min(safeSize, rows.size())),
            "page", safePage,
            "size", safeSize,
            "hasMore", rows.size() > safeSize));
  }

  public Reply<byte[]> export(AuditFilterCriteria filters) {
    var rows = auditService.query(0, 5000, filters);
    byte[] data =
        AuditCsv.encode(rows.subList(0, Math.min(5000, rows.size())))
            .getBytes(StandardCharsets.UTF_8);
    return Reply.ok()
        .header("Cache-Control", "no-store")
        .header("Content-Disposition", "attachment; filename=\"xipki-audit.csv\"")
        .header("X-Export-Truncated", Boolean.toString(rows.size() > 5000))
        .contentType("text/csv;charset=UTF-8")
        .body(data);
  }

  public ApiResponse<Map<String, Object>> context(int page) {
    if (page < 0) {
      throw new IllegalArgumentException("Invalid page");
    }
    return ApiResponse.ok(auditService.authorizationContext(page));
  }
}
