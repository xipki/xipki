// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.util.audit.test;

import org.junit.Assert;
import org.junit.Test;
import org.xipki.codec.util.ConfPairs;
import org.xipki.util.audit.AuditEvent;
import org.xipki.util.audit.AuditLevel;
import org.xipki.util.audit.AuditStatus;
import org.xipki.util.audit.services.FileMacAuditService;
import org.xipki.util.audit.services.MacAuditService;

import javax.crypto.Mac;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.stream.Collectors;
import java.util.stream.Stream;

/**
 * Tests {@link FileMacAuditService}: the MAC chain of the audit entries, the continuation after
 * a restart, the detection of deleted and modified entries and of a deleted integrity file, and
 * the rotation of the key.
 *
 * @author Lijun Liao (xipki)
 */
public class FileMacAuditServiceTest {

  private static final String KEY_ID = "k1";

  private static final String PASSWORD = "audit-secret";

  @Test
  public void macChainAndRestart() throws Exception {
    Path dir = Files.createTempDirectory("xipki-audit-");
    log(conf(dir), "a", "b", "c");

    List<String> lines = logLines(dir);
    Assert.assertEquals(3, lines.size());
    assertMacChain(lines, PASSWORD, KEY_ID);

    // restart: the chain is continued
    log(conf(dir), "d");
    lines = logLines(dir);
    Assert.assertEquals(4, lines.size());
    Assert.assertEquals("id of the 4th entry", "4", lines.get(3).split(";")[4]);
    assertMacChain(lines, PASSWORD, KEY_ID);

    Assert.assertTrue("integrity file", Files.exists(dir.resolve("audit.integrity")));
  }

  /** The service creates the log file of the day at the start, also if nothing is logged. */
  @Test
  public void restartWithEmptyLogFile() throws Exception {
    Path dir = Files.createTempDirectory("xipki-audit-");
    log(conf(dir));
    Assert.assertEquals(0, Files.size(logFile(dir)));
    log(conf(dir));
    log(conf(dir), "a", "b");
    assertMacChain(logLines(dir), PASSWORD, KEY_ID);

    // two days later: the entries are in an older file, the files after it are empty
    Path today = logFile(dir);
    List<String> lines = logLines(dir);
    Files.move(today, dir.resolve("audit_2026.01.01.log"));
    Files.createFile(dir.resolve("audit_2026.01.02.log"));
    log(conf(dir));
    Assert.assertEquals(0, Files.size(today));
    log(conf(dir), "c");

    // the chain is continued
    lines.addAll(Files.readAllLines(today));
    Assert.assertEquals(3, lines.size());
    assertMacChain(lines, PASSWORD, KEY_ID);
  }

  /** An emptied log file is not the same as a day without entries. */
  @Test
  public void emptiedLogFileDetected() throws Exception {
    Path dir = Files.createTempDirectory("xipki-audit-");
    log(conf(dir), "a");
    Path today = logFile(dir);
    Files.write(today, new byte[0]);
    assertRestartFails("only log file emptied", dir, conf(dir));

    dir = Files.createTempDirectory("xipki-audit-");
    log(conf(dir), "a");
    today = logFile(dir);
    Files.move(today, dir.resolve("audit_2026.01.01.log"));
    log(conf(dir), "b");
    Files.write(today, new byte[0]);
    assertRestartFails("latest log file emptied", dir, conf(dir));
  }

  @Test
  public void deletedLastEntryDetected() throws Exception {
    Path dir = Files.createTempDirectory("xipki-audit-");
    log(conf(dir), "a", "b", "c");

    Path logFile = logFile(dir);
    List<String> lines = Files.readAllLines(logFile);
    Files.write(logFile, lines.subList(0, 2));
    assertRestartFails("last entry deleted", dir, conf(dir));
  }

  @Test
  public void modifiedLastEntryDetected() throws Exception {
    Path dir = Files.createTempDirectory("xipki-audit-");
    log(conf(dir), "a", "b");

    Path logFile = logFile(dir);
    List<String> lines = Files.readAllLines(logFile);
    String last = lines.get(1);
    // replace the tag (the 7th field) with the tag of the first entry
    String[] fields = last.split(";", 8);
    fields[6] = lines.get(0).split(";", 8)[6];
    lines.set(1, String.join(";", fields));
    Files.write(logFile, lines);
    assertRestartFails("tag of the last entry modified", dir, conf(dir));
  }

  @Test
  public void deletedIntegrityFileDetected() throws Exception {
    Path dir = Files.createTempDirectory("xipki-audit-");
    log(conf(dir), "a");
    Files.delete(dir.resolve("audit.integrity"));
    assertRestartFails("integrity file deleted", dir, conf(dir));
  }

  @Test
  public void deletedLogFileDetected() throws Exception {
    Path dir = Files.createTempDirectory("xipki-audit-");
    log(conf(dir), "a");
    Files.delete(logFile(dir));
    assertRestartFails("log file deleted", dir, conf(dir));
  }

  @Test
  public void wrongPasswordDetected() throws Exception {
    Path dir = Files.createTempDirectory("xipki-audit-");
    log(conf(dir), "a");
    ConfPairs wrong = conf(dir).putPair(MacAuditService.KEY_PASSWORD, "wrong");
    assertRestartFails("wrong password", dir, wrong);
  }

  @Test
  public void keyRotation() throws Exception {
    Path dir = Files.createTempDirectory("xipki-audit-");
    log(conf(dir), "a");

    // new key k2, the integrity file is still encrypted with the old key k1
    ConfPairs rotated = conf(dir)
        .putPair(MacAuditService.KEY_KEYID, "k2")
        .putPair(MacAuditService.KEY_PASSWORD, "new-secret")
        .putPair(MacAuditService.KEY_OLD_KEYID, KEY_ID)
        .putPair(MacAuditService.KEY_OLD_PASSWORD, PASSWORD);
    log(rotated, "b");

    List<String> lines = logLines(dir);
    Assert.assertEquals(2, lines.size());
    Assert.assertTrue("the new entry uses the new key", lines.get(1).split(";")[6]
        .startsWith("v1:1:k2:"));

    // without the old key: the integrity file is now encrypted with the new key
    ConfPairs newOnly = conf(dir)
        .putPair(MacAuditService.KEY_KEYID, "k2")
        .putPair(MacAuditService.KEY_PASSWORD, "new-secret");
    log(newOnly, "c");
    Assert.assertEquals(3, logLines(dir).size());

    // the old key alone does not work any more
    assertRestartFails("old key only", dir, conf(dir));
  }

  @Test
  public void encryptionInterval() throws Exception {
    for (String interval : new String[]{"1", "2", "3", "0"}) {
      Path dir = Files.createTempDirectory("xipki-audit-");
      ConfPairs conf = conf(dir).putPair(MacAuditService.KEY_ENC_INTERVAL, interval);
      // 5 entries: the last ones are not (yet) in the integrity file before close()
      log(conf, "a", "b", "c", "d", "e");
      // close() has written the integrity text of the last entry: the restart succeeds
      log(conf, "f");
      Assert.assertEquals("enc-interval " + interval, 6, logLines(dir).size());
    }
  }

  @Test
  public void shardIdInFileName() throws Exception {
    Path dir = Files.createTempDirectory("xipki-audit-");
    log(conf(dir).putPair(MacAuditService.KEY_SHARD_ID, "7"), "a");
    Assert.assertTrue(Files.exists(dir.resolve("audit-7.integrity")));
    String line = logLines(dir).get(0);
    Assert.assertEquals("shard id in the entry", "7", line.split(";")[3]);
  }

  @Test
  public void missingConfigurationRejected() throws Exception {
    Path dir = Files.createTempDirectory("xipki-audit-");
    ConfPairs noKeyId = new ConfPairs()
        .putPair(FileMacAuditService.KEY_FILE, dir.resolve("audit.log").toString())
        .putPair(MacAuditService.KEY_PASSWORD, PASSWORD);
    ConfPairs noPassword = new ConfPairs()
        .putPair(FileMacAuditService.KEY_FILE, dir.resolve("audit.log").toString())
        .putPair(MacAuditService.KEY_KEYID, KEY_ID);
    ConfPairs noFile = new ConfPairs()
        .putPair(MacAuditService.KEY_KEYID, KEY_ID)
        .putPair(MacAuditService.KEY_PASSWORD, PASSWORD);
    ConfPairs badAlgo = conf(dir).putPair(MacAuditService.KEY_ALGO, "HmacMD5");
    for (ConfPairs c : new ConfPairs[]{noKeyId, noPassword, noFile, badAlgo}) {
      Assert.assertThrows(c.toString(), Exception.class,
          () -> new FileMacAuditService().init(c, null));
    }
  }

  // ---------------- helpers ----------------

  private static ConfPairs conf(Path dir) {
    return new ConfPairs()
        .putPair(FileMacAuditService.KEY_FILE, dir.resolve("audit.log").toString())
        .putPair(MacAuditService.KEY_KEYID, KEY_ID)
        .putPair(MacAuditService.KEY_PASSWORD, PASSWORD);
  }

  /** Starts the service, logs an event for each message, and closes the service. */
  private static void log(ConfPairs conf, String... messages) throws Exception {
    FileMacAuditService service = new FileMacAuditService();
    service.init(conf, null);
    for (String m : messages) {
      AuditEvent event = new AuditEvent("test");
      event.setLevel(AuditLevel.INFO);
      event.setStatus(AuditStatus.SUCCESSFUL);
      event.addEventData("msg", m);
      service.logEvent(event);
    }
    service.close();
  }

  private static void assertRestartFails(String name, Path dir, ConfPairs conf) {
    try {
      new FileMacAuditService().init(conf, null);
      Assert.fail(name + ": not detected");
    } catch (IllegalStateException e) {
      // expected
    } catch (Exception e) {
      throw new AssertionError(name + ": unexpected " + e, e);
    }
  }

  private static Path logFile(Path dir) throws Exception {
    try (Stream<Path> files = Files.list(dir)) {
      // audit_yyyy.MM.dd.log, or audit-<shard-id>_yyyy.MM.dd.log
      List<Path> logs = files.filter(p -> {
        String name = p.getFileName().toString();
        return name.startsWith("audit") && name.contains("_") && name.endsWith(".log");
      }).collect(Collectors.toList());
      Assert.assertEquals("number of log files", 1, logs.size());
      return logs.get(0);
    }
  }

  private static List<String> logLines(Path dir) throws Exception {
    List<String> lines = new ArrayList<>();
    for (String line : Files.readAllLines(logFile(dir))) {
      if (!line.isBlank()) {
        lines.add(line);
      }
    }
    return lines;
  }

  /**
   * Recomputes the MAC of each entry: the tag of an entry covers its fields and the tag of the
   * previous entry.
   */
  private static void assertMacChain(List<String> lines, String password, String keyId)
      throws Exception {
    SecretKeyFactory factory = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256");
    byte[] macKey = factory.generateSecret(new PBEKeySpec(password.toCharArray(),
        "MAC".getBytes(StandardCharsets.UTF_8), 10000, 256)).getEncoded();
    Mac mac = Mac.getInstance("HmacSHA256");
    mac.init(new SecretKeySpec(macKey, "HmacSHA256"));

    String tagPrefix = "v1:1:" + keyId + ":";
    String previousTag = "";
    long previousId = 0;
    for (int i = 0; i < lines.size(); i++) {
      // date;level;eventType;shardId;thisId;previousId;thisTag;message
      String[] f = lines.get(i).split(";", 8);
      long thisId = Long.parseLong(f[4]);
      Assert.assertEquals("id of entry " + i, previousId + 1, thisId);
      Assert.assertEquals("previous id of entry " + i, previousId, Long.parseLong(f[5]));

      String payload = f[0] + ";" + f[1] + ";" + f[2] + ";" + f[3] + ";" + f[4] + ";" + f[5]
          + ":" + previousTag + ";" + f[7];
      mac.reset();
      mac.update(tagPrefix.getBytes(StandardCharsets.UTF_8));
      byte[] expected = mac.doFinal(payload.getBytes(StandardCharsets.UTF_8));
      Assert.assertEquals("tag of entry " + i,
          tagPrefix + Base64.getEncoder().encodeToString(expected), f[6]);

      previousTag = f[6];
      previousId = thisId;
    }
  }

}
