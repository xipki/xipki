// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.ca.api.profile;

import org.xipki.codec.util.Args;
import org.xipki.pkix.cert.NameVariant;

/**
 * Subject information.
 *
 * @author Lijun Liao (xipki)
 */
public class SubjectInfo {

  private final NameVariant grantedSubject;

  private final String warning;

  public SubjectInfo(NameVariant grantedSubject, String warning) {
    this.grantedSubject = Args.notNull(grantedSubject, "grantedSubject");
    this.warning = warning;
  }

  public NameVariant grantedSubject() {
    return grantedSubject;
  }

  public String warning() {
    return warning;
  }

}
