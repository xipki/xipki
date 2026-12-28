// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.qa.ocsp;

import org.xipki.codec.util.TripleState;
import org.xipki.qa.ValidationIssue;
import org.xipki.util.misc.DateUtil;

import java.time.Instant;

/**
 * Helpers of the OCSP QA which are common to X.509 and C509.
 *
 * @author Lijun Liao (xipki)
 */
class OcspQaUtil {

  static ValidationIssue checkOccurrence(
      String targetName, Object target, TripleState occurrence) {
    ValidationIssue issue = new ValidationIssue(targetName, targetName);
    if (occurrence == TripleState.forbidden) {
      if (target != null) {
        issue.setFailureMessage("is present, but none is expected");
      }
    } else if (occurrence == TripleState.required) {
      if (target == null) {
        issue.setFailureMessage("is absent, but it is expected");
      }
    }
    return issue;
  } // method checkOccurrence

  static String formatTime(Instant date) {
    return DateUtil.toUtcTimeyyyyMMddhhmmss(date);
  }

}
