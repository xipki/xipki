// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.shell;

import org.junit.Assert;
import org.junit.Test;
import picocli.CommandLine.Command;
import picocli.CommandLine.Option;

import java.io.PrintWriter;
import java.io.StringWriter;
import java.nio.file.Files;
import java.nio.file.Path;

/**
 * Tests of the masking of the options annotated with {@link Sensitive}.
 *
 * @author Lijun Liao (xipki)
 */
public class SensitiveOptionMaskerTest {

  @Command(name = "root", subcommands = {SecretCommand.class, PlainCommand.class,
      GroupCommand.class})
  static class RootCommand extends ShellBaseCommand {

    @Override
    public void run() {
    }

  }

  @Command(name = "secret-cmd")
  static class SecretCommand extends ShellBaseCommand {

    @Option(names = "--password")
    @Sensitive
    private String password;

    @Option(names = {"--challenge-password", "-c"})
    @Sensitive
    private String challengePassword;

    @Option(names = "--password-file")
    private String passwordFile;

    @Option(names = "--out")
    private String out;

    @Override
    public void run() {
    }

  }

  /** Same option name as {@link SecretCommand}, but not annotated. */
  @Command(name = "plain-cmd")
  static class PlainCommand extends ShellBaseCommand {

    @Option(names = "--password")
    private String password;

    @Override
    public void run() {
    }

  }

  @Command(name = "group", subcommands = {InnerCommand.class})
  static class GroupCommand extends ShellBaseCommand {

    @Override
    public void run() {
    }

  }

  @Command(name = "inner")
  static class InnerCommand extends ShellBaseCommand {

    @Option(names = "--pin")
    @Sensitive
    private String pin;

    @Override
    public void run() {
    }

  }

  private static SensitiveOptionMasker masker() {
    return newShell(new StringWriter()).sensitiveMasker();
  }

  private static PicocliShell newShell(StringWriter sw) {
    return new PicocliShell("test> ", new RootCommand(), new PrintWriter(sw));
  }

  @Test
  public void testMaskForDisplay() {
    SensitiveOptionMasker masker = masker();
    Assert.assertEquals("secret-cmd --password **** --out a.csr",
        masker.maskForDisplay("secret-cmd --password CHANGEIT --out a.csr"));
    Assert.assertEquals("secret-cmd --password=**** --challenge-password ****",
        masker.maskForDisplay("secret-cmd --password=1234 --challenge-password \"a b\""));
    // all names of an option; variable references are masked too
    Assert.assertEquals("secret-cmd -c **** --password ****",
        masker.maskForDisplay("secret-cmd -c 'x y' --password ${PWD1}"));
    // not annotated
    Assert.assertEquals("secret-cmd --password-file pwd.txt --out x",
        masker.maskForDisplay("secret-cmd --password-file pwd.txt --out x"));
    Assert.assertEquals("plain-cmd --password abc",
        masker.maskForDisplay("plain-cmd --password abc"));
    // unknown command
    Assert.assertEquals("unknown --password abc",
        masker.maskForDisplay("unknown --password abc"));
    // nested command
    Assert.assertEquals("group inner --pin ****",
        masker.maskForDisplay("group inner --pin 1234"));
  }

  @Test
  public void testMaskForDisplayOfWords() {
    Assert.assertEquals("secret-cmd --password **** --out \"a b\"",
        masker().maskForDisplay(new String[]{"secret-cmd", "--password", "x y", "--out", "a b"}));
  }

  @Test
  public void testMaskForHistory() {
    SensitiveOptionMasker masker = masker();
    Assert.assertEquals("secret-cmd --password ******** --out output.p12",
        masker.maskForHistory("secret-cmd --password changeit --out output.p12"));
    Assert.assertEquals("group inner --pin=****",
        masker.maskForHistory("group inner --pin=1234"));
    // quotes are kept
    Assert.assertEquals("secret-cmd --password \"********\"",
        masker.maskForHistory("secret-cmd --password \"changeit\""));
    // variable references are kept
    String line = "secret-cmd --password ${env:PASSWORD} --out output.p12";
    Assert.assertEquals(line, masker.maskForHistory(line));
  }

  @Test
  public void testScriptTraceIsMasked() throws Exception {
    Path dir = Files.createTempDirectory("xipki-sensitive-");
    Path script = dir.resolve("sensitive.script");
    Files.writeString(script, "secret-cmd --password CHANGEIT --out a.csr"
        + System.lineSeparator());

    StringWriter sw = new StringWriter();
    PicocliShell shell = newShell(sw);
    Assert.assertEquals(0, shell.executeScript(script.toString()));
    String output = sw.toString();
    Assert.assertFalse(output, output.contains("CHANGEIT"));
    Assert.assertTrue(output, output.contains("****"));
  }

}
