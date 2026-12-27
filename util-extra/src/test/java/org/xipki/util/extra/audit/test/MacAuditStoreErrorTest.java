// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.util.extra.audit.test;

import org.junit.Assert;
import org.junit.Test;
import org.xipki.util.conf.ConfPairs;
import org.xipki.util.extra.audit.AuditEvent;
import org.xipki.util.extra.audit.AuditLevel;
import org.xipki.util.extra.audit.AuditStatus;
import org.xipki.util.extra.audit.services.MacAuditService;

import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CountDownLatch;

/**
 * Tests the handling of errors while storing an audit entry in {@link MacAuditService}.
 *
 * @author Lijun Liao (xipki)
 */
public class MacAuditStoreErrorTest {

  /** Keeps the entries in memory, the store fails while {@code fail} is set. */
  private static class TestMacAuditService extends MacAuditService {

    private final List<Long> ids = new ArrayList<>();

    private final List<Long> previousIds = new ArrayList<>();

    private final List<String> tags = new ArrayList<>();

    private volatile boolean fail;

    /** The entry is stored, but an error is reported. */
    private boolean failAfterStore;

    @Override
    protected void storeLog(Instant date, long thisId, int eventType, String levelText,
                            long previousId, String message, String thisTag) {
      if (fail) {
        throw new IllegalStateException("database not available");
      }
      if (ids.contains(thisId)) {
        throw new IllegalStateException("primary key violation");
      }
      ids.add(thisId);
      previousIds.add(previousId);
      tags.add(thisTag);
      if (failAfterStore) {
        throw new IllegalStateException("connection broken");
      }
    }

    /** The check of the store hangs until this is released. */
    private volatile CountDownLatch hanging;

    @Override
    protected boolean checkStore() {
      CountDownLatch latch = hanging;
      if (latch != null) {
        try {
          latch.await();
        } catch (InterruptedException ex) {
          throw new IllegalStateException(ex);
        }
      }
      return false;
    }

    @Override
    protected boolean isStored(long entryId, String tag) {
      if (fail) {
        throw new IllegalStateException("database not available");
      }
      int index = ids.indexOf(entryId);
      return index != -1 && tags.get(index).equals(tag);
    }

    @Override
    protected void storeIntegrity(String integrityText) {
      if (fail) {
        throw new IllegalStateException("database not available");
      }
    }

    @Override
    protected void doClose() {
    }

  }

  @Test
  public void storeErrorDoesNotFailTheOperation() throws Exception {
    TestMacAuditService service = new TestMacAuditService();
    service.init(conf(false));
    Assert.assertTrue(service.healthy());

    log(service, "a");
    service.fail = true;
    // no exception
    log(service, "b");
    Assert.assertFalse(service.healthy());
    Assert.assertEquals(1, service.storeErrors());

    service.fail = false;
    log(service, "c");
    Assert.assertTrue(service.healthy());
    Assert.assertEquals(1, service.storeErrors());

    // the chain continues after the last stored entry: no gap
    Assert.assertEquals(List.of(1L, 2L), service.ids);
    Assert.assertEquals(List.of(0L, 1L), service.previousIds);
  }

  /** The connection breaks after the commit: the id must not be used again. */
  @Test
  public void entryStoredDespiteError() throws Exception {
    TestMacAuditService service = new TestMacAuditService();
    service.init(conf(false));
    log(service, "a");
    service.failAfterStore = true;
    log(service, "b");
    service.failAfterStore = false;
    // still not available: b remains unconfirmed
    service.fail = true;
    log(service, "c");
    Assert.assertFalse(service.healthy());

    service.fail = false;
    log(service, "d");
    Assert.assertTrue(service.healthy());
    Assert.assertEquals(List.of(1L, 2L, 3L), service.ids);
    Assert.assertEquals(List.of(0L, 1L, 2L), service.previousIds);
  }

  /** Healthy again as soon as the store is available, without a further entry. */
  @Test
  public void healthyAgainWithoutEntry() throws Exception {
    TestMacAuditService service = new TestMacAuditService();
    service.init(conf(false));
    log(service, "a");
    service.fail = true;
    log(service, "b");
    Assert.assertFalse(service.healthy());
    service.fail = false;
    Assert.assertTrue(service.healthy());
    Assert.assertEquals(List.of(1L), service.ids);
  }

  /** Neither the health check nor the audited operations wait for a store that hangs. */
  @Test(timeout = 20000)
  public void healthCheckDoesNotHang() throws Exception {
    TestMacAuditService service = new TestMacAuditService();
    service.init(conf(false));
    log(service, "a");
    service.fail = true;
    log(service, "b");
    service.fail = false;

    service.hanging = new CountDownLatch(1);
    Assert.assertFalse(service.healthy());
    Assert.assertFalse(service.healthy());

    // the check still hangs, but an entry can be stored
    log(service, "c");
    Assert.assertTrue(service.healthy());
    Assert.assertEquals(List.of(1L, 2L), service.ids);

    // released: recovers without a further entry
    service.fail = true;
    log(service, "d");
    Assert.assertFalse(service.healthy());
    service.fail = false;
    service.hanging.countDown();
    while (!service.healthy()) {
      Thread.sleep(10);
    }
    Assert.assertEquals(List.of(1L, 2L), service.ids);
  }

  @Test
  public void failOnStoreError() throws Exception {
    TestMacAuditService service = new TestMacAuditService();
    service.init(conf(true));
    service.fail = true;
    Assert.assertThrows(IllegalStateException.class, () -> log(service, "a"));
    Assert.assertFalse(service.healthy());
  }

  private static ConfPairs conf(boolean failOnStoreError) {
    ConfPairs conf = new ConfPairs()
        .putPair(MacAuditService.KEY_KEYID, "k1")
        .putPair(MacAuditService.KEY_PASSWORD, "audit-secret");
    if (failOnStoreError) {
      conf.putPair(MacAuditService.KEY_FAIL_ON_STORE_ERROR, "true");
    }
    return conf;
  }

  private static void log(MacAuditService service, String msg) {
    AuditEvent event = new AuditEvent("test");
    event.setLevel(AuditLevel.INFO);
    event.setStatus(AuditStatus.SUCCESSFUL);
    event.addEventData("msg", msg);
    service.logEvent(event);
  }

}
