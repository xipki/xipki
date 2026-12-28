// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.ca.api.profile.ctrl;

import org.xipki.codec.util.Args;
import org.xipki.pkix.cert.id.ExtendedKeyUsageID;

/**
 * Ext Key Usage Control settings.
 *
 * @author Lijun Liao (xipki)
 */
public class ExtKeyUsageControl {

  private final ExtendedKeyUsageID extKeyUsage;

  private final boolean required;

  public ExtKeyUsageControl(ExtendedKeyUsageID extKeyUsage, boolean required) {
    this.extKeyUsage = Args.notNull(extKeyUsage, "extKeyUsage");
    this.required = required;
  }

  public ExtendedKeyUsageID extKeyUsage() {
    return extKeyUsage;
  }

  public boolean isRequired() {
    return required;
  }

}
