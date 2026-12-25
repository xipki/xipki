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

    private boolean fail;

    @Override
    protected void storeLog(Instant date, long thisId, int eventType, String levelText,
                            long previousId, String message, String thisTag) {
      if (fail) {
        throw new IllegalStateException("database not available");
      }
      ids.add(thisId);
      previousIds.add(previousId);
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
