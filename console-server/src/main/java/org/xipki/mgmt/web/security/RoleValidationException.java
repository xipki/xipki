// Copyright (c) 2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.mgmt.web.security;

import org.xipki.mgmt.web.core.*;

/**
 * Safe catalog/role validation feedback; never contains credentials or submitted material.
 *
 * @author palos.chen@trustasia.com
 */
public class RoleValidationException extends IllegalArgumentException {
  public RoleValidationException(String message) {
    super(message);
  }
}
