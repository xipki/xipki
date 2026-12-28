// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.ca.api.profile;

import org.xipki.codec.util.Args;
import org.xipki.pkix.cert.ExtensionValueVariant;

/**
 * Extension Value.
 *
 * @author Lijun Liao (xipki)
 */
public class ExtensionValueBundle {

  private final boolean critical;

  private final ExtensionValueVariant value;

  public ExtensionValueBundle(boolean critical, ExtensionValueVariant value) {
    this.critical = critical;
    this.value = Args.notNull(value, "value");
  }

  public static ExtensionValueBundle build(boolean critical, ExtensionValueVariant value) {
    return new ExtensionValueBundle(critical, Args.notNull(value, "value"));
  }

  public boolean isCritical() {
    return critical;
  }

  public ExtensionValueVariant value() {
    return value;
  }

}
