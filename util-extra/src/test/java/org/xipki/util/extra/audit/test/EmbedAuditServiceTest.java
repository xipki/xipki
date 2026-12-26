// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.util.extra.audit.test;

import org.junit.Assert;
import org.junit.Test;
import org.xipki.util.conf.ConfPairs;
import org.xipki.util.extra.audit.AuditEvent;
import org.xipki.util.extra.audit.AuditStatus;
import org.xipki.util.extra.audit.services.EmbedAuditService;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Set;
import java.util.TreeSet;
import java.util.stream.Collectors;
import java.util.stream.Stream;

/**
 * Tests {@link EmbedAuditService}.
 *
 * @author Lijun Liao (xipki)
 */
public class EmbedAuditServiceTest {

  /** No entry is lost or damaged if several threads log while the log files are rotated. */
  @Test(timeout = 60000)
  public void concurrentEvents() throws Exception {
    Path dir = Files.createTempDirectory("xipki-embed-audit-");
    EmbedAuditService service = new EmbedAuditService();
    service.init(new ConfPairs(EmbedAuditService.KEY_FILE, dir.resolve("audit.log").toString())
        .putPair(EmbedAuditService.KEY_SIZE, "1mb"));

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
          AuditEvent event = new AuditEvent("test");
          event.setStatus(AuditStatus.SUCCESSFUL);
          event.addEventData("msg", prefix + j + ">" + padding + "<end>");
          service.logEvent(event);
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

    int numLines = 0;
    Set<String> actual = new TreeSet<>();
    try (Stream<Path> files = Files.list(dir)) {
      List<Path> list = files.collect(Collectors.toList());
      Assert.assertTrue("rotated files: " + list, list.size() > 5);
      for (Path file : list) {
        for (String line : Files.readAllLines(file)) {
          numLines++;
          actual.add(line.substring(Math.max(0, line.indexOf('<'))));
        }
      }
    }
    Assert.assertEquals(numThreads * numEvents, numLines);
    Assert.assertTrue("entries", expected.equals(actual));
  }

}
