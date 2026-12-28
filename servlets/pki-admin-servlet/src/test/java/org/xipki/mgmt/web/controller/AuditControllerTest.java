// Copyright (c) 2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.mgmt.web.controller;

import org.junit.jupiter.api.Test;
import org.xipki.mgmt.web.audit.AuditFilterCriteria;
import org.xipki.mgmt.web.audit.AuditService;
import org.xipki.mgmt.web.core.RouteRequests;

import java.nio.charset.StandardCharsets;
import java.util.Collections;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;

/**
 * @author palos.chen@trustasia.com
 */
class AuditControllerTest {

  @Test
  void exportMarksTruncationOnlyWhenAnExtraRowIsFound() {
    var filters = new AuditFilterCriteria(RouteRequests.query(Map.of()));
    for (int rowsFound : List.of(5000, 5001)) {
      var audit = new AuditService(null) {
        @Override
        public List<Map<String, Object>> query(int page, int size, AuditFilterCriteria filters) {
          assertEquals(0, page);
          assertEquals(5000, size);
          return Collections.nCopies(rowsFound, Map.of("id", 1));
        }
      };
      var csv = new AuditController(audit).export(filters);
      assertEquals(Boolean.toString(rowsFound > 5000), csv.headers().get("X-Export-Truncated"));
      assertEquals(5001, new String(csv.body(), StandardCharsets.UTF_8).lines().count());
    }
  }
}
