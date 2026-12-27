// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.acme;

import org.junit.Assert;
import org.junit.Test;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Base64;
import java.util.HashSet;
import java.util.Set;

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

  private static String tempDir() throws Exception {
    return Files.createTempDirectory("xipki-nonces-").toString();
  }

}
