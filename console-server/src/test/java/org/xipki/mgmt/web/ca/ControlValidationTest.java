// Copyright (c) 2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.mgmt.web.ca;

import org.junit.jupiter.api.Test;
import org.xipki.ca.api.mgmt.CrlControl;
import org.xipki.ca.api.mgmt.CtlogControl;
import org.xipki.ca.api.mgmt.RevokeSuspendedControl;
import org.xipki.codec.exception.InvalidConfException;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertThrows;

/**
 * @author palos.chen@trustasia.com
 */
class ControlValidationTest {
  @Test
  void preservesCrlSemanticValidation() {
    for (String c :
        new String[] {
          "interval.hours=5",
          "fullcrl.intervals=0",
          "deltacrl.intervals=-1",
          "fullcrl.intervals=7,deltacrl.intervals=7",
          "interval.time=25:00",
          "exclude.reason=yes",
          "invalidity.date=unrecognized"
        }) {
      assertThrows(InvalidConfException.class, () -> new CrlControl(c), c);
    }
    assertDoesNotThrow(
        () -> new CrlControl("interval.hours=6,fullcrl.intervals=4,deltacrl.intervals=1"));
  }

  @Test
  void preservesCtAndSuspensionValidation() {
    assertThrows(InvalidConfException.class, () -> new CtlogControl("enabled=true"));
    assertThrows(
        IllegalArgumentException.class,
        () -> new CtlogControl("enabled=yes,servers=https://ct.example"));
    assertThrows(IllegalArgumentException.class, () -> new RevokeSuspendedControl("enabled=yes"));
    assertThrows(
        IllegalArgumentException.class, () -> new RevokeSuspendedControl("targetReason=invalid"));
    assertThrows(
        IllegalArgumentException.class, () -> new RevokeSuspendedControl("unchangedSince=invalid"));
  }
}
