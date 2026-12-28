// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.ca.gateway.test;

import org.junit.Assert;
import org.junit.Test;
import org.xipki.ca.gateway.KemChallengeStore;
import org.xipki.ca.gateway.test.c509.GatewayTestEnv.TestClock;

import java.time.Duration;
import java.util.Arrays;

/**
 * Tests of {@link KemChallengeStore}.
 *
 * @author Lijun Liao (xipki)
 */
public class KemChallengeStoreTest {

  private static final byte[] PK = {1, 2, 3};

  private static final byte[] ENC = {4, 5};

  private final TestClock clock = new TestClock();

  private final KemChallengeStore store = new KemChallengeStore(Duration.ofSeconds(300),
      Duration.ofSeconds(60), 2, clock, false);

  private static byte[] keyId(int i) {
    byte[] id = new byte[32];
    Arrays.fill(id, (byte) i);
    return id;
  }

  private void put(String requestor, int keyId, byte secret) throws Exception {
    store.put(requestor, keyId(keyId), PK, null, ENC, new byte[] {secret});
  }

  @Test
  public void singleUse() throws Exception {
    put("a", 1, (byte) 7);
    Assert.assertEquals(32, store.serverId().length);

    KemChallengeStore.State state = store.take("a", keyId(1));
    Assert.assertNotNull(state);
    Assert.assertArrayEquals(new byte[] {7}, state.secret());
    Assert.assertNull("second use", store.take("a", keyId(1)));
  }

  @Test
  public void otherRequestor() throws Exception {
    put("a", 1, (byte) 7);
    Assert.assertNull(store.take("b", keyId(1)));
    Assert.assertNotNull(store.take("a", keyId(1)));
  }

  @Test
  public void replaceSameKey() throws Exception {
    put("a", 1, (byte) 7);
    put("a", 1, (byte) 8);
    Assert.assertEquals(1, store.size());
    Assert.assertArrayEquals(new byte[] {8}, store.take("a", keyId(1)).secret());
  }

  @Test
  public void limitPerClient() throws Exception {
    put("a", 1, (byte) 1);
    put("a", 2, (byte) 2);
    // replacing an outstanding challenge is not limited
    put("a", 2, (byte) 3);
    try {
      put("a", 3, (byte) 4);
      Assert.fail("too many challenges accepted");
    } catch (KemChallengeStore.TooManyChallengesException ex) {
      // expected
    }
    // other clients are not affected
    put("b", 3, (byte) 5);

    // expired challenges do not count
    clock.advance(Duration.ofSeconds(301));
    put("a", 3, (byte) 6);
  }

  @Test
  public void expiryAndCleanup() throws Exception {
    put("a", 1, (byte) 1);
    put("a", 2, (byte) 2);

    clock.advance(Duration.ofSeconds(300));
    Assert.assertNull("expired", store.take("a", keyId(1)));
    Assert.assertEquals(1, store.size());

    // deleted only after expiry + buffer
    clock.advance(Duration.ofSeconds(59));
    store.removeExpired();
    Assert.assertEquals(1, store.size());
    clock.advance(Duration.ofSeconds(2));
    store.removeExpired();
    Assert.assertEquals(0, store.size());
  }

}
