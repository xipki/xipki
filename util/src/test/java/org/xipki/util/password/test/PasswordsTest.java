// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.util.password.test;

import org.junit.After;
import org.junit.Assert;
import org.junit.Before;
import org.junit.Test;
import org.xipki.util.password.OBFPasswordService;
import org.xipki.util.password.PBEAlgo;
import org.xipki.util.password.PBEPasswordService;
import org.xipki.util.password.PasswordResolverException;
import org.xipki.util.password.Passwords;

import java.lang.reflect.Field;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Collection;

/**
 * Tests {@link Passwords}: plain, obfuscated (OBF) and PBE-encrypted passwords, the master
 * password callbacks FILE and OBF, the configuration file and its variables, and invalid
 * configurations.
 *
 * <p>{@link Passwords} is initialized only once per JVM: each test resets it.
 *
 * @author Lijun Liao (xipki)
 */
public class PasswordsTest {

  private static final String CFG_PROP = "XIPKI_PASSWORD_CFG";

  private static final String MASTER = "master-pw";

  private Path dir;

  @Before
  public void setUp() throws Exception {
    reset();
    dir = Files.createTempDirectory("xipki-passwords-");
  }

  @After
  public void tearDown() throws Exception {
    reset();
  }

  @Test
  public void plainPasswords() throws Exception {
    Assert.assertNull(Passwords.resolvePassword(null));
    Assert.assertEquals("abc", new String(Passwords.resolvePassword("abc")));
    Assert.assertEquals("", new String(Passwords.resolvePassword("")));
    // unknown protocol: the hint is the password itself
    Assert.assertEquals("foo:bar", new String(Passwords.resolvePassword("foo:bar")));
  }

  @Test
  public void obfuscatedPasswords() throws Exception {
    String obf = OBFPasswordService.obfuscate("pwd");
    Assert.assertTrue(obf, obf.startsWith("OBF:"));
    Assert.assertEquals("pwd", new String(Passwords.resolvePassword(obf)));

    String protectedPwd = Passwords.protectPassword("OBF", "secret".toCharArray());
    Assert.assertTrue(protectedPwd.startsWith("OBF:"));
    Assert.assertEquals("secret", new String(Passwords.resolvePassword(protectedPwd)));
    // the protocol is case-insensitive
    Assert.assertEquals("pwd", new String(Passwords.resolvePassword("obf:" + obf.substring(4))));
  }

  @Test
  public void pbeWithNonAsciiPasswords() throws Exception {
    // 1, 2, 3 and 4 bytes per character in UTF-8
    for (String password : new String[] {"secret", "p\u00e4ssw\u00f6rd", "\u5bc6\u7801\u20ac",
        "a\ud83d\udd11b"}) {
      String hint = PBEPasswordService.encryptPassword(PBEAlgo.PBEWithHmacSHA256AndAES_256, 1000,
          MASTER.toCharArray(), password.toCharArray());
      Assert.assertEquals(password,
          new String(PBEPasswordService.decryptPassword(MASTER.toCharArray(), hint)));
    }
  }

  @Test
  public void pbeWithFileCallback() throws Exception {
    // relative to the directory of the configuration file; comments and blank lines are skipped
    Files.writeString(dir.resolve("master.txt"), "# master password\n\n  " + MASTER + "  \n");
    useConfig("pbeCallback=FILE file=master.txt\npbeIterationCount=1000\n");

    String pbe = Passwords.protectPassword("PBE", "secret".toCharArray());
    Assert.assertTrue(pbe, pbe.startsWith("PBE:"));
    Assert.assertEquals("secret", new String(Passwords.resolvePassword(pbe)));

    // encrypted elsewhere with the same master password and another iteration count
    String other = PBEPasswordService.encryptPassword(PBEAlgo.PBEWithHmacSHA256AndAES_256,
        5000, MASTER.toCharArray(), "other".toCharArray());
    Assert.assertEquals("other", new String(Passwords.resolvePassword(other)));

    // encrypted with another master password
    String foreign = PBEPasswordService.encryptPassword(PBEAlgo.PBEWithHmacSHA256AndAES_256,
        1000, "another-master".toCharArray(), "x".toCharArray());
    Assert.assertThrows(PasswordResolverException.class,
        () -> Passwords.resolvePassword(foreign));
  }

  @Test
  public void pbeWithObfuscatedMasterPasswordInFile() throws Exception {
    Files.writeString(dir.resolve("master.txt"), OBFPasswordService.obfuscate(MASTER) + "\n");
    useConfig("pbeCallback=FILE file=" + dir.resolve("master.txt") + "\n");
    assertMasterPassword();
  }

  @Test
  public void pbeWithObfCallback() throws Exception {
    useConfig("pbeCallback=OBF " + OBFPasswordService.obfuscate(MASTER) + "\n");
    assertMasterPassword();
  }

  @Test
  public void variablesInConfiguration() throws Exception {
    Files.writeString(dir.resolve("master.txt"), MASTER + "\n");
    System.setProperty("xipki.test.dir", dir.toString());
    System.setProperty("xipki.test.a", "20");
    // one-character variable name: the last 4 characters of the line
    System.setProperty("b", "00");
    try {
      // two adjacent variables, the second one with a one-character name: ${a}${b} = 2000
      Files.writeString(dir.resolve("password.cfg"),
          "pbeCallback=FILE file=${sys:xipki.test.dir}/master.txt\n"
          + "pbeIterationCount=${sys:xipki.test.a}${b}\n");
      System.setProperty(CFG_PROP, "${sys:xipki.test.dir}/password.cfg");
      assertMasterPassword();
    } finally {
      System.clearProperty("xipki.test.dir");
      System.clearProperty("xipki.test.a");
      System.clearProperty("b");
    }
  }

  @Test
  public void configurationInBasedir() throws Exception {
    Files.createDirectories(dir.resolve("security"));
    Files.writeString(dir.resolve("security/master.txt"), MASTER + "\n");
    Files.writeString(dir.resolve("security/password.cfg"), "pbeCallback=FILE file=master.txt\n");
    Passwords.init(dir.toString());
    assertMasterPassword();
  }

  @Test
  public void invalidConfigurationsRejected() throws Exception {
    String pbe = PBEPasswordService.encryptPassword(PBEAlgo.PBEWithHmacSHA256AndAES_256,
        1000, MASTER.toCharArray(), "x".toCharArray());
    String[] invalid = {
        // iteration count below 1000
        "pbeCallback=OBF " + OBFPasswordService.obfuscate(MASTER) + "\npbeIterationCount=999\n",
        // unknown callback type
        "pbeCallback=UNKNOWN\n",
        // master password file does not exist
        "pbeCallback=FILE file=no-such-file.txt\n",
        // unknown resolver class
        "passwordResolver.x=org.example.NoSuchResolver\n",
    };

    for (String cfg : invalid) {
      reset();
      useConfig(cfg);
      Assert.assertThrows(cfg, PasswordResolverException.class,
          () -> Passwords.resolvePassword(pbe));
      // plain passwords are still resolved
      Assert.assertEquals(cfg, "plain", new String(Passwords.resolvePassword("plain")));
    }

    reset();
    Assert.assertThrows(PasswordResolverException.class,
        () -> Passwords.protectPassword("XYZ", "x".toCharArray()));
  }

  // ---------------- helpers ----------------

  /** The master password is used to encrypt and decrypt passwords. */
  private void assertMasterPassword() throws Exception {
    String pbe = PBEPasswordService.encryptPassword(PBEAlgo.PBEWithHmacSHA256AndAES_256,
        1000, MASTER.toCharArray(), "secret".toCharArray());
    Assert.assertEquals("secret", new String(Passwords.resolvePassword(pbe)));
    String protectedPwd = Passwords.protectPassword("PBE", "secret2".toCharArray());
    Assert.assertEquals("secret2", new String(PBEPasswordService.decryptPassword(
        MASTER.toCharArray(), protectedPwd)));
  }

  private void useConfig(String content) throws Exception {
    Path cfg = dir.resolve("password.cfg");
    Files.writeString(cfg, content);
    System.setProperty(CFG_PROP, cfg.toString());
  }

  /** Resets the static state of {@link Passwords}. */
  private static void reset() throws Exception {
    System.clearProperty(CFG_PROP);
    setStatic("initialized", false);
    setStatic("initError", null);
    Field f = Passwords.class.getDeclaredField("resolvers");
    f.setAccessible(true);
    ((Collection<?>) f.get(null)).clear();
  }

  private static void setStatic(String name, Object value) throws Exception {
    Field f = Passwords.class.getDeclaredField(name);
    f.setAccessible(true);
    f.set(null, value);
  }

}
