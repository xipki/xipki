// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.shell;

import org.junit.Assert;
import org.junit.Test;
import picocli.CommandLine;
import picocli.CommandLine.Command;

import java.io.ByteArrayInputStream;
import java.io.InputStream;
import java.io.PrintWriter;
import java.io.StringWriter;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.util.ArrayList;
import java.util.List;

/**
 * Tests that {@link ShellBaseCommand} reads consecutive lines of a piped standard input: a
 * reader per read would buffer the following lines and lose them.
 *
 * @author Lijun Liao (xipki)
 */
public class ShellBaseCommandStdinTest {

  @Command(name = "read")
  static class ReadCommand extends ShellBaseCommand {

    private final List<String> values = new ArrayList<>();

    @Override
    public void run() {
      try {
        values.add(new String(readSecret("first")));
        values.add(new String(readSecret("second")));
        values.add(readLine("third"));
        values.add(readPrompt("fourth"));
        values.add(String.valueOf(readLine("end")));
      } catch (Exception ex) {
        throw new IllegalStateException(ex);
      }
    }

  }

  @Command(name = "password")
  static class PasswordCommand extends ShellBaseCommand {

    private final boolean resolving;

    private final List<String> values = new ArrayList<>();

    PasswordCommand(boolean resolving) {
      this.resolving = resolving;
    }

    @Override
    protected char[] resolvePassword(String passwordHint) throws GeneralSecurityException {
      return resolving ? ("resolved-" + passwordHint).toCharArray()
          : super.resolvePassword(passwordHint);
    }

    @Override
    public void run() {
      try {
        values.add(new String(readPassword("first")));
        values.add(new String(readPassword("empty")));
        values.add(new String(readPasswordIfNotSet("ignored", "hint")));
        values.add(new String(readPasswordIfNotSet("second", null)));
      } catch (Exception ex) {
        throw new IllegalStateException(ex);
      }
    }

  }

  @Test
  public void passwordsWithDefaultResolver() {
    PasswordCommand command = new PasswordCommand(false);
    run(command, "p1\n\np2\n");
    Assert.assertEquals(List.of("p1", "", "hint", "p2"), command.values);
  }

  @Test
  public void passwordsWithOverriddenResolver() {
    PasswordCommand command = new PasswordCommand(true);
    run(command, "p1\n\np2\n");
    // an empty password is not resolved
    Assert.assertEquals(List.of("resolved-p1", "", "resolved-hint", "resolved-p2"),
        command.values);
  }

  @Test
  public void consecutiveReadsOfPipedInput() {
    Assert.assertEquals(List.of("s1", "s2", "line3", "line4", "null"),
        runWithStdin("s1\ns2\nline3\nline4\n"));
  }

  @Test
  public void replacedStdinIsRead() {
    Assert.assertEquals(List.of("a1", "a2", "a3", "a4", "null"),
        runWithStdin("a1\na2\na3\na4\n"));
    // a new System.in: the reader of the previous one must not be used any more
    Assert.assertEquals(List.of("b1", "b2", "b3", "b4", "null"),
        runWithStdin("b1\nb2\nb3\nb4\n"));
  }

  private static List<String> runWithStdin(String input) {
    ReadCommand command = new ReadCommand();
    run(command, input);
    return command.values;
  }

  private static void run(Object command, String input) {
    InputStream oldIn = System.in;
    try {
      System.setIn(new ByteArrayInputStream(input.getBytes(StandardCharsets.UTF_8)));
      CommandLine cl = new CommandLine(command);
      cl.setOut(new PrintWriter(new StringWriter(), true));
      Assert.assertEquals(0, cl.execute());
    } finally {
      System.setIn(oldIn);
    }
  }

}
