// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.util.audit.test;

import org.junit.Assert;
import org.junit.Test;
import org.xipki.codec.exception.InvalidConfException;
import org.xipki.codec.util.ConfPairs;
import org.xipki.util.audit.AuditEvent;
import org.xipki.util.audit.AuditLevel;
import org.xipki.util.audit.AuditService;
import org.xipki.util.audit.AuditStatus;
import org.xipki.util.audit.Audits;
import org.xipki.util.audit.PciAuditEvent;
import org.xipki.util.audit.services.EmbedAuditService;
import org.xipki.util.audit.services.FileMacAuditService;
import org.xipki.util.audit.services.MacAuditService;
import org.xipki.util.audit.services.NoopAuditService;

import java.lang.reflect.Field;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.TreeSet;
import java.util.stream.Collectors;
import java.util.stream.Stream;

/**
 * Tests {@link AuditEvent}, {@link PciAuditEvent}, {@link EmbedAuditService} and
 * {@link Audits}: the text of the events, one line per event even if a value contains a line
 * break, and the rotation of the audit files.
 *
 * @author Lijun Liao (xipki)
 */
public class AuditServicesTest {

  // ---------------- events ----------------

  @Test
  public void pciEventText() {
    PciAuditEvent e = PciAuditEvent.newPciAuditEvent("alice smith", "login", "ca 1",
        AuditStatus.SUCCESSFUL, AuditLevel.WARN);
    e.setOrigination("10.0.0.1");
    Assert.assertEquals(AuditLevel.WARN, e.level());
    // the delimiter (space) in a value is replaced by '_'
    String[] fields = e.toTextMessage().split(" ");
    Assert.assertEquals(7, fields.length);
    Assert.assertEquals("alice_smith", fields[0]);
    Assert.assertEquals("login", fields[1]);
    Assert.assertEquals(e.date(), fields[2]);
    Assert.assertEquals(e.time(), fields[3]);
    Assert.assertEquals("SUCCESSFUL", fields[4]);
    Assert.assertEquals("10.0.0.1", fields[5]);
    Assert.assertEquals("ca_1", fields[6]);

    // date and time in UTC
    PciAuditEvent fixed = new PciAuditEvent(Instant.parse("2026-01-02T03:04:05Z"));
    Assert.assertEquals("2026/01/02", fixed.date());
    Assert.assertEquals("03:04:05", fixed.time());
    // undefined values
    Assert.assertEquals("undefined", fixed.userId());
    Assert.assertEquals("undefined", fixed.eventType());
    Assert.assertEquals("undefined", fixed.status());
    Assert.assertEquals("undefined", fixed.affectedResource());
    Assert.assertNotNull(fixed.origination());
  }

  @Test
  public void eventTextHasNoLineBreak() {
    // the values may come from requests: a line break would forge further audit entries
    PciAuditEvent pci = PciAuditEvent.newPciAuditEvent("alice\nbob INFO forged", "login",
        "res\r\nx", AuditStatus.FAILED, AuditLevel.INFO);
    String pciText = pci.toTextMessage();
    Assert.assertFalse(pciText, pciText.contains("\n") || pciText.contains("\r"));

    AuditEvent event = new AuditEvent("app");
    event.addEventData("user", "alice\n2026.01.01-00:00:00.000 | INFO | 1 | forged");
    String text = event.toTextMessage();
    Assert.assertFalse(text, text.contains("\n") || text.contains("\r"));
    Assert.assertTrue(text, text.contains("alice"));
  }

  @Test
  public void auditEventText() {
    AuditEvent event = new AuditEvent("app");
    event.setStatus(AuditStatus.SUCCESSFUL);
    event.setEventType("enroll");
    event.addEventData("ca", "ca1");
    event.addEventData("duration", 5);
    String text = event.toTextMessage();
    Assert.assertTrue(text, text.startsWith("app;\tstatus: SUCCESSFUL"));
    Assert.assertTrue(text, text.contains("\tca: ca1"));
    // the event data "duration" is not printed
    Assert.assertFalse(text, text.contains("duration"));
    Assert.assertTrue(event.removeEventData("ca"));
    Assert.assertFalse(event.removeEventData("ca"));
    Assert.assertEquals(AuditLevel.INFO, event.level());

    event.update(AuditLevel.ERROR, AuditStatus.FAILED);
    Assert.assertEquals(AuditLevel.ERROR, event.level());
    Assert.assertEquals(AuditStatus.FAILED, event.status());
    event.finish();
    Assert.assertNotNull(event.duration());
  }

  // ---------------- EmbedAuditService ----------------

  @Test
  public void embedServiceWritesOneLinePerEvent() throws Exception {
    Path dir = Files.createTempDirectory("xipki-embed-audit-");
    EmbedAuditService service = new EmbedAuditService();
    service.init(new ConfPairs(EmbedAuditService.KEY_FILE,
        dir.resolve("audit.log").toString()), null);
    service.logEvent(event("a"));
    service.logEvent(event("b\nforged"));
    service.logEvent(PciAuditEvent.newPciAuditEvent("u", "t", "r", AuditStatus.SUCCESSFUL,
        AuditLevel.ERROR));
    service.close();

    List<String> lines = allLines(dir);
    Assert.assertEquals(lines.toString(), 3, lines.size());
    // date | level | eventType | message
    Assert.assertTrue(lines.get(0), lines.get(0).contains(" | INFO | "
        + AuditService.AUDIT_EVENT + " | test"));
    Assert.assertTrue(lines.get(2), lines.get(2).contains(" | ERROR | "
        + AuditService.PCI_AUDIT_EVENT + " | u t "));
  }

  @Test
  public void embedServiceRotatesBySize() throws Exception {
    Path dir = Files.createTempDirectory("xipki-embed-audit-");
    EmbedAuditService service = new EmbedAuditService();
    service.init(new ConfPairs(EmbedAuditService.KEY_FILE, dir.resolve("audit.log").toString())
        .putPair(EmbedAuditService.KEY_SIZE, "1mb"), null);
    String big = "x".repeat(10_000);
    // about 3 MB
    for (int i = 0; i < 300; i++) {
      service.logEvent(event(big));
    }
    service.close();

    try (Stream<Path> files = Files.list(dir)) {
      List<Path> list = files.collect(Collectors.toList());
      Assert.assertTrue("rotated files: " + list, list.size() >= 3);
      for (Path p : list) {
        // a little more than 1 MB: the size is checked before each entry
        Assert.assertTrue(p + ": " + Files.size(p), Files.size(p) < 1024 * 1024 + 20_000);
      }
    }
    Assert.assertEquals(300, allLines(dir).size());
  }

  /** No entry is lost or damaged if several threads log while the log files are rotated. */
  @Test(timeout = 60000)
  public void embedServiceConcurrentEvents() throws Exception {
    Path dir = Files.createTempDirectory("xipki-embed-audit-");
    EmbedAuditService service = new EmbedAuditService();
    service.init(new ConfPairs(EmbedAuditService.KEY_FILE, dir.resolve("audit.log").toString())
        .putPair(EmbedAuditService.KEY_SIZE, "1mb"), null);

    int numThreads = 8;
    int numEvents = 250;
    String padding = "x".repeat(5000);
    Thread[] threads = new Thread[numThreads];
    Set<String> expected = new TreeSet<>();
    for (int i = 0; i < numThreads; i++) {
      String prefix = "<" + i + "-";
      for (int j = 0; j < numEvents; j++) {
        expected.add(prefix + j + ">" + padding + "<end>");
      }
      threads[i] = new Thread(() -> {
        for (int j = 0; j < numEvents; j++) {
          service.logEvent(event(prefix + j + ">" + padding + "<end>"));
        }
      });
    }
    for (Thread thread : threads) {
      thread.start();
    }
    for (Thread thread : threads) {
      thread.join();
    }
    service.close();

    try (Stream<Path> files = Files.list(dir)) {
      Assert.assertTrue("rotated files", files.count() > 5);
    }
    List<String> lines = allLines(dir);
    Assert.assertEquals(numThreads * numEvents, lines.size());
    Set<String> actual = lines.stream()
        .map(l -> l.substring(Math.max(0, l.indexOf('<')))).collect(Collectors.toSet());
    Assert.assertTrue("entries", expected.equals(actual));
  }

  @Test
  public void embedServiceSizes() throws Exception {
    Path dir = Files.createTempDirectory("xipki-embed-audit-");
    String[] valid = {"1mb", "2 MB", "1024kb", "1gb", "2gb", "1048576"};
    for (String size : valid) {
      EmbedAuditService service = new EmbedAuditService();
      service.init(new ConfPairs(EmbedAuditService.KEY_FILE, dir.resolve("a.log").toString())
          .putPair(EmbedAuditService.KEY_SIZE, size), null);
      service.close();
    }

    String[] invalid = {"1kb", "100", "5", "abc", "-1mb"};
    for (String size : invalid) {
      EmbedAuditService service = new EmbedAuditService();
      try {
        service.init(new ConfPairs(EmbedAuditService.KEY_FILE,
            dir.resolve("a.log").toString()).putPair(EmbedAuditService.KEY_SIZE, size), null);
        Assert.fail(size + ": accepted");
      } catch (InvalidConfException e) {
        // expected
      } catch (RuntimeException e) {
        throw new AssertionError(size + ": rejected with " + e
            + " instead of an InvalidConfException", e);
      }
    }
  }

  // ---------------- FileMacAuditService ----------------

  @Test
  public void macServiceRestartsAfterEventWithLineBreak() throws Exception {
    Path dir = Files.createTempDirectory("xipki-audit-");
    ConfPairs conf = new ConfPairs()
        .putPair(FileMacAuditService.KEY_FILE, dir.resolve("audit.log").toString())
        .putPair(MacAuditService.KEY_KEYID, "k1")
        .putPair(MacAuditService.KEY_PASSWORD, "secret");

    FileMacAuditService service = new FileMacAuditService();
    service.init(conf, null);
    service.logEvent(event("a"));
    service.logEvent(event("b\nc"));
    service.close();

    // the restart reads the last entry
    FileMacAuditService restarted = new FileMacAuditService();
    restarted.init(conf, null);
    restarted.logEvent(event("d"));
    restarted.close();
    Assert.assertEquals(3, allLines(dir).size());
  }

  // ---------------- Audits ----------------

  @Test
  public void auditsInit() throws Exception {
    resetAudits();
    Assert.assertThrows(IllegalStateException.class, Audits::getAuditService);

    Audits.init("noop", null, null);
    Assert.assertTrue(Audits.getAuditService() instanceof NoopAuditService);

    resetAudits();
    Audits.init("java:" + NoopAuditService.class.getName(), null, null);
    Assert.assertTrue(Audits.getAuditService() instanceof NoopAuditService);

    resetAudits();
    Audits.init("unknown", null, null);
    Assert.assertThrows(IllegalArgumentException.class, Audits::getAuditService);

    resetAudits();
    // the database audit needs the module datasource
    Audits.init("db-mac", null, null);
    Assert.assertThrows(IllegalStateException.class, Audits::getAuditService);

    resetAudits();
    Path dir = Files.createTempDirectory("xipki-audits-");
    Audits.init("embed", new ConfPairs(EmbedAuditService.KEY_FILE,
        dir.resolve("audit.log").toString()), null);
    Assert.assertTrue(Audits.getAuditService() instanceof EmbedAuditService);
    Audits.getAuditService().close();

    Assert.assertEquals("embed", Audits.AuditConf.DEFAULT.type());
    resetAudits();
  }

  // ---------------- helpers ----------------

  private static AuditEvent event(String msg) {
    AuditEvent event = new AuditEvent("test");
    event.setStatus(AuditStatus.SUCCESSFUL);
    event.addEventData("msg", msg);
    return event;
  }

  private static List<String> allLines(Path dir) throws Exception {
    List<String> lines = new ArrayList<>();
    try (Stream<Path> files = Files.list(dir)) {
      for (Path p : files.filter(p -> p.toString().endsWith(".log")).sorted()
          .collect(Collectors.toList())) {
        for (String line : Files.readAllLines(p)) {
          if (!line.isBlank()) {
            lines.add(line);
          }
        }
      }
    }
    return lines;
  }

  private static void resetAudits() throws Exception {
    for (String name : new String[]{"auditService", "initializationException"}) {
      Field f = Audits.class.getDeclaredField(name);
      f.setAccessible(true);
      f.set(null, null);
    }
  }

}
