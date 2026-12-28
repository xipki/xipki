// Copyright (c) 2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.mgmt.web.dto;

import org.xipki.mgmt.web.core.Json;

/**
 * Typed management requests reject misspelled or unsupported fields.
 *
 * @author palos.chen@trustasia.com
 */
public abstract class StrictRequest implements Json.FieldMapped {
  public void unknown(String name, Object value) {
    throw new IllegalArgumentException("Unsupported request field");
  }
}
