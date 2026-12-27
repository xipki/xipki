// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.util.extra.audit.test;

import org.junit.Assert;
import org.junit.Test;
import org.xipki.util.conf.ConfPairs;
import org.xipki.util.extra.audit.AuditEvent;
import org.xipki.util.extra.audit.AuditLevel;
import org.xipki.util.extra.audit.AuditStatus;
import org.xipki.util.extra.audit.services.FileMacAuditService;
import org.xipki.util.extra.audit.services.MacAuditService;

import java.lang.reflect.Field;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.stream.Collectors;
import java.util.stream.Stream;

/**
 * Tests the restart of {@link FileMacAuditService}, also with empty log files.
 *
 * @author Lijun Liao (xipki)
 */
public class FileMacAuditServiceTest {

  /** The service creates the log file of the day at the start, also if nothing is logged. */
  @Test
  public void restartWithEmptyLogFile() throws Exception {
    Path dir = Files.createTempDirectory("xipki-audit-");
    log(dir);
    Path today = logFile(dir);
    Assert.assertEquals(0, Files.size(today));
    log(dir);
    log(dir, "a", "b");
    List<String> lines = new ArrayList<>(Files.readAllLines(today));

    // two days later: the entries are in an older file, the files after it are empty
    Files.move(today, dir.resolve("audit_2026.01.01.log"));
    Files.createFile(dir.resolve("audit_2026.01.02.log"));
    log(dir);
    Assert.assertEquals(0, Files.size(today));
    log(dir, "c");

    // the chain is continued
    lines.addAll(Files.readAllLines(today));
    Assert.assertEquals(3, lines.size());
    for (int i = 0; i < lines.size(); i++) {
      // date;level;eventType;shardId;thisId;previousId;thisTag;message
      String[] fields = lines.get(i).split(";", 8);
      Assert.assertEquals("id of entry " + i, Integer.toString(i + 1), fields[4]);
      Assert.assertEquals("previous id of entry " + i, Integer.toString(i), fields[5]);
    }
  }

  /** An emptied log file is not the same as a day without entries. */
  @Test
  public void emptiedLogFileDetected() throws Exception {
    Path dir = Files.createTempDirectory("xipki-audit-");
    log(dir, "a");
    Path today = logFile(dir);
    Files.write(today, new byte[0]);
    assertRestartFails("only log file emptied", dir);

    dir = Files.createTempDirectory("xipki-audit-");
    log(dir, "a");
    today = logFile(dir);
    Files.move(today, dir.resolve("audit_2026.01.01.log"));
    log(dir, "b");
    Files.write(today, new byte[0]);
    assertRestartFails("latest log file emptied", dir);
  }

  /** An entry is in the log file at once, e.g. if the process is killed. */
  @Test
  public void entryWrittenAtOnce() throws Exception {
    Path dir = Files.createTempDirectory("xipki-audit-");
    FileMacAuditService service = new FileMacAuditService();
    service.init(conf(dir).putPair(MacAuditService.KEY_ENC_INTERVAL, "100"));
    logEvent(service, "a");
    Assert.assertEquals(1, Files.readAllLines(logFile(dir)).size());

    // killed: not closed
    log(dir, "b");
    Assert.assertEquals(2, Files.readAllLines(logFile(dir)).size());
  }

  /** The log file of the new day cannot be opened at first. */
  @Test
  public void failedRolloverIsRepeated() throws Exception {
    Path dir = Files.createTempDirectory("xipki-audit-");
    FileMacAuditService service = new FileMacAuditService();
    service.init(conf(dir));
    logEvent(service, "a");

    // as if the service had been started on an earlier day
    Path today = logFile(dir);
    Files.move(today, dir.resolve("audit_2026.01.01.log"));
    Field field = FileMacAuditService.class.getDeclaredField("lastMsOfToday");
    field.setAccessible(true);
    field.set(service, Instant.now().minusSeconds(1));

    // a folder instead of the log file
    Files.createDirectory(today);
    logEvent(service, "b");
    Assert.assertFalse(service.healthy());

    Files.delete(today);
    Assert.assertTrue(service.healthy());
    logEvent(service, "c");
    service.close();
    Assert.assertEquals(1, Files.readAllLines(today).size());

    log(dir, "d");
    Assert.assertEquals(2, Files.readAllLines(today).size());
  }

  /** An interrupted thread must not close the log file: the later entries are stored. */
  @Test
  public void interruptedThread() throws Exception {
    Path dir = Files.createTempDirectory("xipki-audit-");
    FileMacAuditService service = new FileMacAuditService();
    service.init(conf(dir));
    logEvent(service, "a");
    Thread.currentThread().interrupt();
    try {
      logEvent(service, "b");
    } finally {
      // clears the flag
      Thread.interrupted();
    }
    logEvent(service, "c");
    Assert.assertTrue(service.healthy());
    service.close();
    Assert.assertEquals(3, Files.readAllLines(logFile(dir)).size());
    log(dir, "d");
  }

  // ---------------- helpers ----------------

  private static ConfPairs conf(Path dir) {
    return new ConfPairs()
        .putPair(FileMacAuditService.KEY_FILE, dir.resolve("audit.log").toString())
        .putPair(MacAuditService.KEY_KEYID, "k1")
        .putPair(MacAuditService.KEY_PASSWORD, "audit-secret");
  }

  /** Starts the service, logs an event for each message, and closes the service. */
  private static void log(Path dir, String... messages) throws Exception {
    FileMacAuditService service = new FileMacAuditService();
    service.init(conf(dir));
    for (String m : messages) {
      logEvent(service, m);
    }
    service.close();
  }

  private static void logEvent(FileMacAuditService service, String message) {
    AuditEvent event = new AuditEvent("test");
    event.setLevel(AuditLevel.INFO);
    event.setStatus(AuditStatus.SUCCESSFUL);
    event.addEventData("msg", message);
    service.logEvent(event);
  }

  private static void assertRestartFails(String name, Path dir) {
    Assert.assertThrows(name, IllegalStateException.class,
        () -> new FileMacAuditService().init(conf(dir)));
  }

  private static Path logFile(Path dir) throws Exception {
    try (Stream<Path> files = Files.list(dir)) {
      List<Path> logs = files.filter(p -> p.getFileName().toString().endsWith(".log"))
          .collect(Collectors.toList());
      Assert.assertEquals("number of log files", 1, logs.size());
      return logs.get(0);
    }
  }

}
