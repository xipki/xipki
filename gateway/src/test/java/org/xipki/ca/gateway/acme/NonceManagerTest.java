// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.ca.gateway.acme;

import org.junit.Assert;
import org.junit.Test;

import java.lang.reflect.Field;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Base64;
import java.util.HashSet;
import java.util.Set;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Tests {@link NonceManager}: each nonce is accepted only once (replay protection), expired and
 * unknown nonces are rejected, and the unused nonces survive a restart.
 *
 * @author Lijun Liao (xipki)
 */
public class NonceManagerTest {

  @Test
  public void nonceIsAcceptedOnlyOnce() throws Exception {
    NonceManager nm = new NonceManager(16, tempDir());
    String nonce = nm.newNonce();
    Assert.assertTrue("first use", nm.removeNonce(nonce));
    Assert.assertFalse("replay", nm.removeNonce(nonce));
    Assert.assertFalse("unknown", nm.removeNonce("unknown-nonce"));
  }

  @Test
  public void noncesAreRandomAndBase64Url() throws Exception {
    NonceManager nm = new NonceManager(16, tempDir());
    Set<String> nonces = new HashSet<>();
    for (int i = 0; i < 1000; i++) {
      String nonce = nm.newNonce();
      Assert.assertTrue("unique", nonces.add(nonce));
      Assert.assertEquals(16, Base64.getUrlDecoder().decode(nonce).length);
      Assert.assertFalse(nonce, nonce.contains("=") || nonce.contains("+")
          || nonce.contains("/"));
    }
  }

  @Test
  public void expiredNonceIsRejected() throws Exception {
    NonceManager nm = new NonceManager(16, tempDir());
    nm.setValidityMs(-1000);
    Assert.assertEquals(-1000, nm.validityMs());
    String nonce = nm.newNonce();
    Assert.assertFalse("expired", nm.removeNonce(nonce));
    // and removed
    Assert.assertFalse(nm.removeNonce(nonce));
  }

  @Test
  public void unusedNoncesSurviveRestart() throws Exception {
    String dir = tempDir();
    NonceManager nm = new NonceManager(16, dir);
    String unused = nm.newNonce();
    String used = nm.newNonce();
    Assert.assertTrue(nm.removeNonce(used));
    nm.setValidityMs(-1000);
    String expired = nm.newNonce();
    nm.close();

    NonceManager restarted = new NonceManager(16, dir);
    Assert.assertTrue("unused nonce restored", restarted.removeNonce(unused));
    Assert.assertFalse("used nonce not restored", restarted.removeNonce(used));
    Assert.assertFalse("expired nonce not restored", restarted.removeNonce(expired));
  }

  @Test
  public void managersWithOwnFilesInTheSameDirectory() throws Exception {
    String dir = tempDir();
    NonceManager x509 = new NonceManager(16, dir);
    NonceManager c509 = new NonceManager(16, dir, ".nonces-c509");
    String x509Nonce = x509.newNonce();
    String c509Nonce = c509.newNonce();
    x509.close();
    c509.close();

    x509 = new NonceManager(16, dir);
    c509 = new NonceManager(16, dir, ".nonces-c509");
    Assert.assertFalse(x509.removeNonce(c509Nonce));
    Assert.assertFalse(c509.removeNonce(x509Nonce));
    Assert.assertTrue(x509.removeNonce(x509Nonce));
    Assert.assertTrue(c509.removeNonce(c509Nonce));
  }

  @Test
  public void invalidLinesInNonceFileAreIgnored() throws Exception {
    String dir = tempDir();
    long notAfter = System.currentTimeMillis() + 60_000;
    Files.writeString(Path.of(dir, ".nonces"),
        "valid:" + Long.toHexString(notAfter) + "\n"
        + "no-colon\n"
        + "bad-time:xyz\n"
        + "a:b:c\n"
        + "expired:" + Long.toHexString(System.currentTimeMillis() - 1000) + "\n");
    NonceManager nm = new NonceManager(16, dir);
    Assert.assertTrue(nm.removeNonce("valid"));
    Assert.assertFalse(nm.removeNonce("no-colon"));
    Assert.assertFalse(nm.removeNonce("bad-time"));
    Assert.assertFalse(nm.removeNonce("expired"));
  }

  @Test
  public void expiredNoncesAreCleanedUp() throws Exception {
    NonceManager nm = new NonceManager(8, tempDir());
    nm.setValidityMs(-1000);
    for (int i = 0; i < 10_000; i++) {
      nm.newNonce();
    }
    nm.setValidityMs(60_000);
    // the next nonce triggers the clean-up of the expired ones
    String nonce = nm.newNonce();
    Assert.assertTrue(nm.removeNonce(nonce));
  }

  @Test
  public void steadyTrafficDoesNotPostponeCleanUp() throws Exception {
    NonceManager nm = new NonceManager(8, tempDir());
    for (int i = 0; i < 10_000; i++) {
      nm.newNonce();
    }

    Field field = NonceManager.class.getDeclaredField("lastCleanUp");
    field.setAccessible(true);
    AtomicLong lastCleanUp = (AtomicLong) field.get(nm);
    long last = System.currentTimeMillis() - 5000;
    lastCleanUp.set(last);
    // within the interval of 10 seconds: no clean-up, and the time must not be moved forward
    nm.newNonce();
    Assert.assertEquals(last, lastCleanUp.get());

    lastCleanUp.set(last - 6000);
    nm.newNonce();
    Assert.assertTrue("clean-up after the interval", lastCleanUp.get() > last);
  }

  private static String tempDir() throws Exception {
    return Files.createTempDirectory("xipki-nonces-").toString();
  }

}
