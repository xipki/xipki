// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.shell.xi;

import org.junit.Assert;
import org.junit.Test;
import picocli.CommandLine;

import java.io.PrintWriter;
import java.io.StringWriter;

/**
 * Tests for the command cut.
 *
 * @author Lijun Liao (xipki)
 */
public class CutTest {

  @Test
  public void selectFields() {
    Assert.assertEquals("a", cut("-d", ":", "-f", "1", "a:b:c:d"));
    Assert.assertEquals("b:d", cut("-d", ":", "-f", "2,4", "a:b:c:d"));
    Assert.assertEquals("b:c", cut("-d", ":", "-f", "2-3", "a:b:c:d"));
    Assert.assertEquals("c:d", cut("-d", ":", "-f", "3-", "a:b:c:d"));
    Assert.assertEquals("a:b", cut("-d", ":", "-f", "-2", "a:b:c:d"));
    Assert.assertEquals("a:d", cut("-d", ":", "-f", "4,1", "a:b:c:d"));
    // fields beyond the last one are ignored
    Assert.assertEquals("", cut("-d", ":", "-f", "5", "a:b:c:d"));
    // empty fields
    Assert.assertEquals("", cut("-d", ":", "-f", "2", "a::c"));
  }

  @Test
  public void delimiters() {
    Assert.assertEquals("b", cut("-f", "2", "a\tb"));
    Assert.assertEquals("b", cut("-d", "\\t", "-f", "2", "a\tb"));
    Assert.assertEquals("MLKEM768-X25519",
        cut("--delimiter", ":", "--fields", "1", "MLKEM768-X25519:tls-compkem"));
    // as in cut: a text without the delimiter is printed unchanged
    Assert.assertEquals("abc", cut("-d", ":", "-f", "2", "abc"));
  }

  @Test
  public void invalidArguments() {
    Assert.assertNotEquals(0, execute("-d", "::", "-f", "1", "a:b"));
    Assert.assertNotEquals(0, execute("-d", ":", "-f", "0", "a:b"));
    Assert.assertNotEquals(0, execute("-d", ":", "-f", "3-2", "a:b"));
    Assert.assertNotEquals(0, execute("-d", ":", "-f", "x", "a:b"));
    Assert.assertNotEquals(0, execute("-d", ":", "a:b"));
  }

  private static String cut(String... args) {
    StringWriter sw = new StringWriter();
    CommandLine cl = new CommandLine(new XiCommands.Cut());
    cl.setOut(new PrintWriter(sw));
    Assert.assertEquals(0, cl.execute(args));
    return sw.toString().replace("\r", "").replaceAll("\n$", "");
  }

  private static int execute(String... args) {
    CommandLine cl = new CommandLine(new XiCommands.Cut());
    cl.setOut(new PrintWriter(new StringWriter()));
    cl.setErr(new PrintWriter(new StringWriter()));
    return cl.execute(args);
  }

}
