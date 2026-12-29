// Copyright (c) 2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.mgmt.web.controller;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.xipki.mgmt.web.core.AccessDeniedException;
import org.xipki.mgmt.web.core.RequestContext;
import org.xipki.mgmt.web.dto.QuickStartRequest;
import org.xipki.mgmt.web.dto.QuickStartStatus;
import org.xipki.mgmt.web.security.AccessControl;
import org.xipki.mgmt.web.security.RoleBinding;
import org.xipki.mgmt.web.security.RoleDefinition;
import org.xipki.mgmt.web.security.WebPrincipal;
import org.xipki.mgmt.web.service.CaConfigurationService;
import org.xipki.mgmt.web.service.CaManagementService;
import org.xipki.mgmt.web.service.QuickStartService;

import java.util.List;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;

/**
 * Verifies the additional deployment-owner boundary around Quick Start.
 *
 * @author palos.chen@trustasia.com
 */
class QuickStartControllerTest {

  /** Clears thread-local identity after each authorization test. */
  @AfterEach
  void clearIdentity() {
    RequestContext.clear();
  }

  /** A delegated platform role cannot claim initial deployment ownership. */
  @Test
  void delegatedRootCreatorCannotUseQuickStart() {
    RequestContext.bind(null, principal("CA_ADMIN"));
    var controller = new QuickStartController(null, null);

    AccessDeniedException error = assertThrows(AccessDeniedException.class, controller::status);

    assertEquals(403, error.status());
    assertEquals(403, assertThrows(AccessDeniedException.class,
        () -> controller.execute(new QuickStartRequest())).status());
  }

  /** Root-creation permission is sufficient for the super administrator's write check. */
  @Test
  void rootCreationPermissionDoesNotRequireASecondPasswordCheck() throws Exception {
    RequestContext.bind(null, principal("SUPER_ADMIN"));
    var request = new QuickStartRequest();
    request.setConfirmed(true);
    var completed = new QuickStartStatus(QuickStartStatus.State.COMPLETED, false,
        "example-ca", List.of(), null);
    var management = new CaManagementService(null);
    var service = new QuickStartService(management,
        new CaConfigurationService(management, null, null)) {
      @Override
      public QuickStartStatus execute(QuickStartRequest received) {
        assertSame(request, received);
        return completed;
      }
    };
    var controller = new QuickStartController(service, new AccessControl(null));

    assertSame(completed, controller.execute(request).getData());
  }

  /** Creates a platform principal with only the permission needed to reach the controller. */
  private WebPrincipal principal(String roleName) {
    var role =
        new RoleDefinition(
            roleName, roleName, "", "PLATFORM", roleName.equals("SUPER_ADMIN"),
            true, false, 1, Set.of("CA_CREATE_ROOT"));
    var binding =
        new RoleBinding(roleName, "PLATFORM", null, null, false, List.of(), role);
    return new WebPrincipal(1, "admin", "hash", true, null, 1, false, List.of(binding));
  }
}
