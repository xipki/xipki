// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.util.conf.test;

import org.junit.Assert;
import org.junit.Test;
import org.xipki.util.conf.Validity;
import org.xipki.util.conf.Validity.Unit;

import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;

/**
 * Tests {@link Validity}: parsing, the addition to a date (including 29 February), and the
 * comparison of validities with different units.
 *
 * @author Lijun Liao (xipki)
 */
public class ValidityTest {

  @Test
  public void parse() {
    assertParsed("1y", 1, Unit.YEAR);
    assertParsed("2W", 2, Unit.WEEK);
    assertParsed("3d", 3, Unit.DAY);
    assertParsed("4h", 4, Unit.HOUR);
    assertParsed("5m", 5, Unit.MINUTE);
    // without unit: days
    assertParsed("10", 10, Unit.DAY);

    for (String s : new String[]{"1y", "2w", "3d", "4h", "5m"}) {
      Assert.assertEquals(s, Validity.getInstance(s).toString());
    }
    Assert.assertEquals("10d", Validity.getInstance("10").toString());
  }

  @Test
  public void invalidTextRejected() {
    for (String s : new String[]{"y", "1x", "-1d", "0d", "1.5d", "d1", "1 d", "abc"}) {
      Assert.assertThrows(s, IllegalArgumentException.class, () -> Validity.getInstance(s));
    }
    Assert.assertThrows(IllegalArgumentException.class, () -> Validity.getInstance(""));
    Assert.assertThrows(IllegalArgumentException.class, () -> new Validity(0, Unit.DAY));
  }

  @Test
  public void add() {
    Instant t = Instant.parse("2023-03-01T12:34:56Z");
    Assert.assertEquals(Instant.parse("2024-03-01T12:34:56Z"), Validity.getInstance("1y").add(t));
    Assert.assertEquals(Instant.parse("2023-03-15T12:34:56Z"), Validity.getInstance("2w").add(t));
    Assert.assertEquals(Instant.parse("2023-03-04T12:34:56Z"), Validity.getInstance("3d").add(t));
    Assert.assertEquals(Instant.parse("2023-03-01T16:34:56Z"), Validity.getInstance("4h").add(t));
    Assert.assertEquals(Instant.parse("2023-03-01T12:39:56Z"), Validity.getInstance("5m").add(t));
  }

  @Test
  public void notAfterIncludesTheLastSecond() {
    Instant notBefore = Instant.parse("2026-12-20T19:28:11Z");
    Instant notAfter = Validity.getInstance("7d").notAfter(notBefore);
    Assert.assertEquals(Instant.parse("2026-12-27T19:28:10Z"), notAfter);
    // notBefore and notAfter inclusive: 604800 seconds, a CA/B short-lived certificate
    Assert.assertEquals(604800, notAfter.getEpochSecond() - notBefore.getEpochSecond() + 1);
    Assert.assertEquals(Instant.parse("2027-12-20T19:28:10Z"),
        Validity.getInstance("1y").notAfter(notBefore));
  }

  @Test
  public void addYearsTo29February() {
    Instant leap = Instant.parse("2024-02-29T10:00:00Z");
    // no 29 February in 2025: 28 February
    Assert.assertEquals(Instant.parse("2025-02-28T10:00:00Z"),
        Validity.getInstance("1y").add(leap));
    // 2028 is a leap year
    Assert.assertEquals(Instant.parse("2028-02-29T10:00:00Z"),
        Validity.getInstance("4y").add(leap));
    // 2100 is no leap year
    Assert.assertEquals(Instant.parse("2100-02-28T10:00:00Z"),
        Validity.getInstance("76y").add(leap));
  }

  @Test
  public void approxMinutes() {
    Assert.assertEquals(30, Validity.getInstance("30m").approxMinutes());
    Assert.assertEquals(2 * 60, Validity.getInstance("2h").approxMinutes());
    Assert.assertEquals(2 * 24 * 60, Validity.getInstance("2d").approxMinutes());
    Assert.assertEquals(3 * 7 * 24 * 60, Validity.getInstance("3w").approxMinutes());
  }

  @Test
  public void compareDifferentUnits() {
    // 400 days are more than 1 year
    Assert.assertTrue(Validity.getInstance("400d").compareTo(Validity.getInstance("1y")) > 0);
    // 800 days are more than 2 years
    Assert.assertTrue(Validity.getInstance("800d").compareTo(Validity.getInstance("2y")) > 0);
    // 23 hours are less than 1 day
    Assert.assertTrue(Validity.getInstance("23h").compareTo(Validity.getInstance("1d")) < 0);
    // 25 hours are more than 1 day
    Assert.assertTrue(Validity.getInstance("25h").compareTo(Validity.getInstance("1d")) > 0);
    // 90 minutes are more than 1 hour
    Assert.assertTrue(Validity.getInstance("90m").compareTo(Validity.getInstance("1h")) > 0);

    List<Validity> list = new ArrayList<>();
    for (String s : new String[]{"2y", "1w", "400d", "1y", "25h", "1d", "90m"}) {
      list.add(Validity.getInstance(s));
    }
    Collections.sort(list);
    Assert.assertEquals("[90m, 1d, 25h, 1w, 1y, 400d, 2y]", list.toString());
  }

  @Test
  public void compareSameUnit() {
    Assert.assertTrue(Validity.getInstance("1y").compareTo(Validity.getInstance("2y")) < 0);
    Assert.assertEquals(0, Validity.getInstance("3d").compareTo(Validity.getInstance("3")));
  }

  @Test
  public void equalsAndHashCode() {
    Assert.assertEquals(Validity.getInstance("3d"), Validity.getInstance("3"));
    Assert.assertEquals(Validity.getInstance("3d").hashCode(),
        Validity.getInstance("3").hashCode());
    // same duration, different unit: not equal
    Assert.assertNotEquals(Validity.getInstance("24h"), Validity.getInstance("1d"));
    Assert.assertEquals(Arrays.asList(Unit.values()).size(), 5);
  }

  private static void assertParsed(String text, int validity, Unit unit) {
    Validity v = Validity.getInstance(text);
    Assert.assertEquals(text, validity, v.validity());
    Assert.assertEquals(text, unit, v.unit());
  }

}
