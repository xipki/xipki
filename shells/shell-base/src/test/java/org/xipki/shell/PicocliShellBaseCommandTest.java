// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.shell;

import org.junit.Assert;
import org.junit.Test;
import picocli.CommandLine;
import picocli.CommandLine.Command;

import java.io.IOException;
import java.io.PrintWriter;
import java.io.StringWriter;
import java.lang.reflect.Field;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.List;
import java.util.Queue;
import java.util.Set;
import java.util.stream.Collectors;
import java.util.stream.Stream;

/**
 * Tests for core shell command helpers.
 *
 * @author Lijun Liao (xipki)
 */
public class PicocliShellBaseCommandTest {

  @Test
  public void testSaveVerboseOverwriteYes() throws Exception {
    Path dir = Files.createTempDirectory("xipki-save-yes-");
    Path target = dir.resolve("a.txt");
    Files.write(target, "old".getBytes(StandardCharsets.UTF_8));

    TestSaveCommand cmd = new TestSaveCommand("yes");
    cmd.saveVerbose("saved to file", target, "new".getBytes(StandardCharsets.UTF_8));

    Assert.assertEquals("new", Files.readString(target));
    Assert.assertTrue(cmd.output().contains("saved to file " + target));
  }

  @Test
  public void testSaveVerboseNoThenNewPathAfterEmptyPrompts() throws Exception {
    Path dir = Files.createTempDirectory("xipki-save-no-");
    Path target = dir.resolve("a.txt");
    Path alt = dir.resolve("b.txt");
    Files.write(target, "old".getBytes(StandardCharsets.UTF_8));

    TestSaveCommand cmd = new TestSaveCommand("no", "", "", alt.toString());
    cmd.saveVerbose("saved to file", target, "new".getBytes(StandardCharsets.UTF_8));

    Assert.assertEquals("old", Files.readString(target));
    Assert.assertEquals("new", Files.readString(alt));
    Assert.assertTrue(cmd.output().contains("saved to file " + alt));
  }

  @Test
  public void testSaveVerboseInterruptedSavesNothing() throws Exception {
    Path dir = Files.createTempDirectory("xipki-save-interrupt-");
    Path target = dir.resolve("a.txt");
    Files.write(target, "old".getBytes(StandardCharsets.UTF_8));

    // Ctrl-C at the question "replace?"
    TestSaveCommand cmd = new TestSaveCommand();
    cmd.failAfterPrompts();
    Set<String> tmpFilesBefore = tmpFilesInWorkingDir();
    Assert.assertThrows(IOException.class, () -> cmd.saveVerbose("saved to file", target,
        "new".getBytes(StandardCharsets.UTF_8)));

    Assert.assertEquals("old", Files.readString(target));
    Assert.assertFalse(cmd.output().contains("saved to file"));
    Assert.assertEquals(tmpFilesBefore, tmpFilesInWorkingDir());
  }

  @Test
  public void testSaveVerboseNoAnswerSavesNothing() throws Exception {
    Path dir = Files.createTempDirectory("xipki-save-eof-");
    Path target = dir.resolve("a.txt");
    Files.write(target, "old".getBytes(StandardCharsets.UTF_8));

    // end of the input (e.g. a script): no answer to "replace?"
    TestSaveCommand cmd = new TestSaveCommand();
    cmd.endOfInputAfterPrompts();
    Set<String> tmpFilesBefore = tmpFilesInWorkingDir();
    IOException ex = Assert.assertThrows(IOException.class, () -> cmd.saveVerbose(
        "saved to file", target, "new".getBytes(StandardCharsets.UTF_8)));
    Assert.assertTrue(ex.getMessage(), ex.getMessage().contains("was not replaced"));

    Assert.assertEquals("old", Files.readString(target));
    Assert.assertEquals(tmpFilesBefore, tmpFilesInWorkingDir());
  }

  @Test
  public void testSaveVerboseNoThenNoPathSavesNothing() throws Exception {
    Path dir = Files.createTempDirectory("xipki-save-no-eof-");
    Path target = dir.resolve("a.txt");
    Files.write(target, "old".getBytes(StandardCharsets.UTF_8));

    // "no", then the end of the input instead of a new path: no endless loop
    TestSaveCommand cmd = new TestSaveCommand("no");
    cmd.endOfInputAfterPrompts();
    Assert.assertThrows(IOException.class, () -> cmd.saveVerbose("saved to file", target,
        "new".getBytes(StandardCharsets.UTF_8)));
    Assert.assertEquals("old", Files.readString(target));
  }

  @Test
  public void testSaveVerboseFailedSaveAsksForNewPath() throws Exception {
    Path dir = Files.createTempDirectory("xipki-save-fail-");
    Path notADir = dir.resolve("file");
    Files.write(notADir, "x".getBytes(StandardCharsets.UTF_8));
    // the parent is a file: saving fails
    Path target = notADir.resolve("a.txt");
    Path alt = dir.resolve("b.txt");

    TestSaveCommand cmd = new TestSaveCommand(alt.toString());
    cmd.saveVerbose("saved to file", target, "new".getBytes(StandardCharsets.UTF_8));
    Assert.assertEquals("new", Files.readString(alt));
    Assert.assertTrue(cmd.output().contains("saved to file " + alt));

    // no new path: fails, nothing saved elsewhere
    TestSaveCommand cmd2 = new TestSaveCommand();
    cmd2.endOfInputAfterPrompts();
    Set<String> tmpFilesBefore = tmpFilesInWorkingDir();
    Assert.assertThrows(IOException.class, () -> cmd2.saveVerbose("saved to file", target,
        "new".getBytes(StandardCharsets.UTF_8)));
    Assert.assertEquals(tmpFilesBefore, tmpFilesInWorkingDir());
  }

  @Test
  public void testSaveVerboseGivesUpAfterThreeFailedSaves() throws Exception {
    Path dir = Files.createTempDirectory("xipki-save-retries-");
    Path notADir = dir.resolve("file");
    Files.write(notADir, "x".getBytes(StandardCharsets.UTF_8));
    // the parent of all paths is a file: every save fails
    Path target = notADir.resolve("a.txt");
    Path alt1 = notADir.resolve("b.txt");
    Path alt2 = notADir.resolve("c.txt");
    Path alt3 = dir.resolve("d.txt");

    // the 4th path would work, but it is never asked for
    TestSaveCommand cmd = new TestSaveCommand(alt1.toString(), alt2.toString(), alt3.toString());
    IOException ex = Assert.assertThrows(IOException.class, () -> cmd.saveVerbose(
        "saved to file", target, "new".getBytes(StandardCharsets.UTF_8)));
    Assert.assertTrue(ex.getMessage(), ex.getMessage().contains(alt2.toString()));
    Assert.assertFalse(Files.exists(alt3));
    Assert.assertEquals(2, cmd.prompts().stream()
        .filter(p -> p.startsWith("Enter new path")).count());
  }

  @Test
  public void testSaveVerboseFailedSaveThenExistingPathAsksToReplace() throws Exception {
    Path dir = Files.createTempDirectory("xipki-save-fail-exists-");
    Path notADir = dir.resolve("file");
    Files.write(notADir, "x".getBytes(StandardCharsets.UTF_8));
    Path target = notADir.resolve("a.txt");
    Path existing = dir.resolve("b.txt");
    Files.write(existing, "old".getBytes(StandardCharsets.UTF_8));
    Path alt = dir.resolve("c.txt");

    // the new path exists: "no", then another path
    TestSaveCommand cmd = new TestSaveCommand(existing.toString(), "no", alt.toString());
    cmd.saveVerbose("saved to file", target, "new".getBytes(StandardCharsets.UTF_8));

    Assert.assertEquals("old", Files.readString(existing));
    Assert.assertEquals("new", Files.readString(alt));
    Assert.assertTrue(cmd.prompts().stream().anyMatch(
        p -> p.startsWith("A file named '" + existing + "' already exists")));
  }

  @Test
  public void testSaveVerboseInvalidAnswerAsksAgain() throws Exception {
    Path dir = Files.createTempDirectory("xipki-save-invalid-");
    Path target = dir.resolve("a.txt");
    Files.write(target, "old".getBytes(StandardCharsets.UTF_8));

    TestSaveCommand cmd = new TestSaveCommand("maybe", "y");
    cmd.saveVerbose("saved to file", target, "new".getBytes(StandardCharsets.UTF_8));

    Assert.assertEquals("new", Files.readString(target));
    Assert.assertEquals("Please answer with Yes or No: ", cmd.prompts().get(1));
    Assert.assertEquals(2, cmd.prompts().size());
  }

  /** The files tmp-* in the working directory (the former fallback of saveVerbose). */
  private static Set<String> tmpFilesInWorkingDir() throws IOException {
    try (Stream<Path> files = Files.list(Path.of(""))) {
      return files.map(p -> p.getFileName().toString()).filter(n -> n.startsWith("tmp-"))
          .collect(Collectors.toSet());
    }
  }

  @Test
  public void testSourceReturnResumesParentScript() throws Exception {
    Path dir = Files.createTempDirectory("xipki-source-return-parent-");
    Path child = dir.resolve("b.script");
    Files.writeString(child, String.join(System.lineSeparator(),
        "echo commands-b1",
        "return",
        "echo commands-b2") + System.lineSeparator());

    Path parent = dir.resolve("a.script");
    Files.writeString(parent, String.join(System.lineSeparator(),
        "echo commands-a1",
        "source " + child.getFileName(),
        "echo commands-a2") + System.lineSeparator());

    TestShell shell = new TestShell();
    Assert.assertEquals(0, shell.executeScript(parent.toString()));
    Assert.assertEquals(List.of("commands-a1", "commands-b1", "commands-a2"), shell.outputLines());
  }

  @Test
  public void testSourceCommandReturnDoesNotBreakFollowingCommands() throws Exception {
    Path dir = Files.createTempDirectory("xipki-source-command-return-");
    Path child = dir.resolve("b.script");
    Files.writeString(child, String.join(System.lineSeparator(),
        "echo commands-b1",
        "return",
        "echo commands-b2") + System.lineSeparator());

    Path parent = dir.resolve("a.script");
    Files.writeString(parent, String.join(System.lineSeparator(),
        "echo commands-a1",
        "source " + child.getFileName(),
        "echo commands-a2") + System.lineSeparator());

    TestShell shell = new TestShell();
    Assert.assertEquals(0, shell.executeLine("source " + parent));
    Assert.assertEquals("", shell.errorOutput());
    Assert.assertEquals(0, shell.executeLine("echo after-source"));
    Assert.assertEquals(List.of("commands-a1", "commands-b1", "commands-a2", "after-source"),
        shell.outputLines());
  }

  @Test
  public void testReturnEndsTopLevelScript() throws Exception {
    Path dir = Files.createTempDirectory("xipki-source-return-top-");
    Path script = dir.resolve("a.script");
    Files.writeString(script, String.join(System.lineSeparator(),
        "echo one",
        "return",
        "echo two") + System.lineSeparator());

    TestShell shell = new TestShell();
    Assert.assertEquals(0, shell.executeScript(script.toString()));
    Assert.assertEquals(List.of("one"), shell.outputLines());
  }

  @Test
  public void testReturnInsideIfEndsCurrentScript() throws Exception {
    Path dir = Files.createTempDirectory("xipki-source-return-if-");
    Path script = dir.resolve("if-return.script");
    Files.writeString(script, String.join(System.lineSeparator(),
        "if a eq a",
        "  echo before-return",
        "  return",
        "fi",
        "echo after-if") + System.lineSeparator());

    TestShell shell = new TestShell();
    Assert.assertEquals(0, shell.executeScript(script.toString()));
    Assert.assertEquals(List.of("before-return"), shell.outputLines());
  }

  @Test
  public void testNumericCompareConditions() throws Exception {
    Path dir = Files.createTempDirectory("xipki-source-compare-");
    Path script = dir.resolve("compare.script");
    Files.writeString(script, String.join(System.lineSeparator(),
        "if 10 gt 9",
        "  echo gt",
        "fi",
        "if 17 ge 17",
        "  echo ge",
        "fi",
        "if 9 lt 10",
        "  echo lt",
        "fi",
        "if 1.5 le 1.50",
        "  echo le",
        "fi",
        "if 9 gt 10 or 11 ge 25 or 3 lt 4",
        "  echo or",
        "fi",
        "if 25 lt 17",
        "  echo wrong",
        "fi") + System.lineSeparator());

    TestShell shell = new TestShell();
    Assert.assertEquals(0, shell.executeScript(script.toString()));
    Assert.assertEquals(List.of("gt", "ge", "lt", "le", "or"), shell.outputLines());
  }

  @Test
  public void testNumericCompareRequiresNumbers() throws Exception {
    Path dir = Files.createTempDirectory("xipki-source-compare-invalid-");
    Path script = dir.resolve("compare-invalid.script");
    Files.writeString(script, String.join(System.lineSeparator(),
        "if abc gt 1",
        "  echo wrong",
        "fi") + System.lineSeparator());

    TestShell shell = new TestShell();
    RuntimeException ex = Assert.assertThrows(RuntimeException.class,
        () -> shell.executeScript(script.toString()));
    Assert.assertTrue(ex.getCause().getMessage(), ex.getCause().getMessage().contains("numbers"));
    Assert.assertFalse(shell.outputLines().contains("wrong"));
  }

  @Test
  public void testReturnInsideForEndsCurrentScript() throws Exception {
    Path dir = Files.createTempDirectory("xipki-source-return-for-");
    Path script = dir.resolve("for-return.script");
    Files.writeString(script, String.join(System.lineSeparator(),
        "for i in a b",
        "  echo ${i}",
        "  return",
        "done",
        "echo after-for") + System.lineSeparator());

    TestShell shell = new TestShell();
    Assert.assertEquals(0, shell.executeScript(script.toString()));
    Assert.assertEquals(List.of("a"), shell.outputLines());
  }

  @Test
  public void testScriptTraceIsOnByDefault() throws Exception {
    Path dir = Files.createTempDirectory("xipki-source-trace-default-");
    Path script = dir.resolve("trace.script");
    Files.writeString(script, "echo hello" + System.lineSeparator());

    TestShell shell = new TestShell(true);
    Assert.assertEquals(0, shell.executeScript(script.toString()));
    List<String> lines = shell.outputLines();
    Assert.assertEquals(lines.toString(), 2, lines.size());
    Assert.assertTrue(lines.get(0), lines.get(0).contains("echo"));
    Assert.assertEquals("hello", lines.get(1));
  }

  @Test
  public void testScriptTraceCanBeTurnedOff() throws Exception {
    Path dir = Files.createTempDirectory("xipki-source-trace-off-");
    Path script = dir.resolve("trace-off.script");
    Files.writeString(script, String.join(System.lineSeparator(),
        "set SCRIPT_TRACE false",
        "echo hello") + System.lineSeparator());

    TestShell shell = new TestShell(true);
    Assert.assertEquals(0, shell.executeScript(script.toString()));
    // only the set statement itself is traced
    List<String> lines = shell.outputLines();
    Assert.assertEquals(lines.toString(), 2, lines.size());
    Assert.assertTrue(lines.get(0), lines.get(0).contains("SCRIPT_TRACE"));
    Assert.assertEquals("hello", lines.get(1));
  }

  @Test
  public void testMaskPasswordsInScriptTrace() {
    Assert.assertEquals(
        "csr-p12 --p12 a.p12 --password **** --subject \"C=DE,CN=x\" --out a.csr",
        SourceCommand.maskPasswords(
            "csr-p12 --p12 a.p12 --password CHANGEIT --subject \"C=DE,CN=x\" --out a.csr"));
    Assert.assertEquals("x --signer-password=**** --challenge-password ****",
        SourceCommand.maskPasswords("x --signer-password=1234 --challenge-password \"a b\""));
    Assert.assertEquals("x --inpwd **** --outpwd **** --KEY-PASSWORD ****",
        SourceCommand.maskPasswords("x --inpwd ${PWD1} --outpwd 'x y' --KEY-PASSWORD s"));
    // the value of --password-file is a path, not a password
    Assert.assertEquals("x --password-file pwd.txt --pwd ****",
        SourceCommand.maskPasswords("x --password-file pwd.txt --pwd s"));
  }

  @Test
  public void testScriptTraceMasksPasswords() throws Exception {
    Path dir = Files.createTempDirectory("xipki-source-trace-mask-");
    Path script = dir.resolve("trace-mask.script");
    Files.writeString(script, "echo --password CHANGEIT" + System.lineSeparator());

    TestShell shell = new TestShell(true);
    Assert.assertEquals(0, shell.executeScript(script.toString()));
    List<String> lines = shell.outputLines();
    Assert.assertEquals(lines.toString(), 2, lines.size());
    Assert.assertFalse(lines.get(0), lines.get(0).contains("CHANGEIT"));
    Assert.assertTrue(lines.get(0), lines.get(0).contains("****"));
    Assert.assertEquals("--password CHANGEIT", lines.get(1));
  }

  @Test
  public void testContinueSkipsRestOfIteration() throws Exception {
    Path dir = Files.createTempDirectory("xipki-source-continue-");
    Path script = dir.resolve("for-continue.script");
    Files.writeString(script, String.join(System.lineSeparator(),
        "for i in a b c",
        "  if ${i} eq b",
        "    continue",
        "  fi",
        "  echo ${i}",
        "done",
        "echo after-for") + System.lineSeparator());

    TestShell shell = new TestShell();
    Assert.assertEquals(0, shell.executeScript(script.toString()));
    Assert.assertEquals(List.of("a", "c", "after-for"), shell.outputLines());
  }

  @Test
  public void testContinueAffectsInnermostLoop() throws Exception {
    Path dir = Files.createTempDirectory("xipki-source-continue-nested-");
    Path script = dir.resolve("for-continue-nested.script");
    Files.writeString(script, String.join(System.lineSeparator(),
        "for i in a b",
        "  for j in 1 2",
        "    if ${j} eq 1",
        "      continue",
        "    fi",
        "    echo ${i}${j}",
        "  done",
        "  echo ${i}",
        "done") + System.lineSeparator());

    TestShell shell = new TestShell();
    Assert.assertEquals(0, shell.executeScript(script.toString()));
    Assert.assertEquals(List.of("a2", "a", "b2", "b"), shell.outputLines());
  }

  @Test
  public void testContinueOutsideLoopFails() throws Exception {
    Path dir = Files.createTempDirectory("xipki-source-continue-outside-");
    Path script = dir.resolve("continue-outside.script");
    Files.writeString(script, String.join(System.lineSeparator(),
        "echo before",
        "continue",
        "echo after") + System.lineSeparator());

    TestShell shell = new TestShell();
    RuntimeException ex = Assert.assertThrows(RuntimeException.class,
        () -> shell.executeScript(script.toString()));
    Assert.assertTrue(ex.getMessage(), ex.getMessage().contains("inside a for loop"));
    Assert.assertFalse(shell.outputLines().contains("after"));
  }

  @Test
  public void testContinueDoesNotReachLoopOfCallingScript() throws Exception {
    Path dir = Files.createTempDirectory("xipki-source-continue-sourced-");
    Path inner = dir.resolve("inner.script");
    Files.writeString(inner, "continue" + System.lineSeparator());
    Path outer = dir.resolve("outer.script");
    Files.writeString(outer, String.join(System.lineSeparator(),
        "for i in a b",
        "  source " + inner,
        "  echo ${i}",
        "done") + System.lineSeparator());

    TestShell shell = new TestShell();
    Assert.assertThrows(RuntimeException.class, () -> shell.executeScript(outer.toString()));
    Assert.assertFalse(shell.outputLines().contains("a"));
  }

  @Test
  public void testExitStillStopsShellAndReturnOutsideScriptFailsCleanly() throws Exception {
    TestShell shell = new TestShell();

    int returnCode = shell.commandLine().execute("return");
    Assert.assertNotEquals(0, returnCode);
    Assert.assertTrue(shell.errorOutput().contains(
        "return can only be used while executing a script"));
    Assert.assertTrue(isRunning(shell));

    int exitCode = shell.commandLine().execute("exit");
    Assert.assertEquals(0, exitCode);
    Assert.assertFalse(isRunning(shell));
  }

  @Test
  public void testExceptionCommandThrowsRequestedMessage() {
    TestShell shell = new TestShell();

    int rc = shell.executeLine("exception boom");

    Assert.assertEquals(1, rc);
    Assert.assertTrue(shell.errorOutput().contains("boom"));
  }

  @Test
  public void testSourceCommandFailureDoesNotPrintNestedStackTrace() throws Exception {
    Path dir = Files.createTempDirectory("xipki-source-command-failure-");
    Path script = dir.resolve("failure.script");
    Files.writeString(script, String.join(System.lineSeparator(),
        "echo before",
        "exception boom",
        "echo after") + System.lineSeparator());

    TestShell shell = new TestShell();
    Assert.assertEquals(1, shell.executeLine("source " + script));
    Assert.assertEquals(List.of("before"), shell.outputLines());
    Assert.assertTrue(shell.errorOutput().contains("boom"));
    Assert.assertFalse(shell.errorOutput().contains("ScriptCommandFailureException"));
    Assert.assertEquals(0, shell.executeLine("echo recovered"));
    Assert.assertEquals(List.of("before", "recovered"), shell.outputLines());
  }

  @Test
  public void testQuitStillStopsShellAfterSourceFailure() throws Exception {
    Path dir = Files.createTempDirectory("xipki-interactive-source-failure-");
    Path script = dir.resolve("failure.script");
    Files.writeString(script, String.join(System.lineSeparator(),
        "echo before",
        "exception boom",
        "echo after") + System.lineSeparator());

    TestShell shell = new TestShell();
    Assert.assertEquals(1, shell.executeLine("source " + script));
    Assert.assertEquals(0, shell.executeLine("quit"));

    Assert.assertFalse(isRunning(shell));
    Assert.assertEquals(List.of("before"), shell.outputLines());
    Assert.assertTrue(shell.errorOutput().contains("boom"));
  }

  @Test
  public void testSourceCommandReturnsNonZeroInsteadOfThrowing() throws Exception {
    Path dir = Files.createTempDirectory("xipki-source-command-rc-");
    Path script = dir.resolve("failure.script");
    Files.writeString(script, "exception boom" + System.lineSeparator());

    TestShell shell = new TestShell();

    Assert.assertEquals(1, shell.commandLine().execute("source", script.toString()));
    Assert.assertTrue(shell.errorOutput().contains("boom"));
  }

  private static boolean isRunning(PicocliShell shell) throws Exception {
    Field field = PicocliShell.class.getDeclaredField("running");
    field.setAccessible(true);
    return field.getBoolean(shell);
  }

  private static class TestSaveCommand extends ShellBaseCommand {

    private final Queue<String> answers = new ArrayDeque<>();

    private final StringWriter output = new StringWriter();

    private final List<String> prompts = new ArrayList<>();

    private boolean failAfterPrompts;

    private boolean endOfInputAfterPrompts;

    TestSaveCommand(String... prompts) {
      for (String prompt : prompts) {
        answers.add(prompt);
      }

      CommandLine commandLine = new CommandLine(new NoopCommand());
      commandLine.setOut(new PrintWriter(output, true));
      this.spec = commandLine.getCommandSpec();
    }

    void failAfterPrompts() {
      this.failAfterPrompts = true;
    }

    void endOfInputAfterPrompts() {
      this.endOfInputAfterPrompts = true;
    }

    String output() {
      return output.toString();
    }

    List<String> prompts() {
      return prompts;
    }

    @Override
    protected String readPrompt(String prompt) throws IOException {
      prompts.add(prompt);
      if (answers.isEmpty() && failAfterPrompts) {
        throw new IOException("interrupted");
      }
      if (answers.isEmpty() && endOfInputAfterPrompts) {
        return null;
      }

      return answers.isEmpty() ? "" : answers.remove();
    }

    @Override
    public void run() {
    }
  }

  @Command(name = "noop")
  private static class NoopCommand implements Runnable {

    @Override
    public void run() {
    }
  }

  @Command(name = "root")
  private static class EmptyRootCommand implements Runnable {

    @Override
    public void run() {
    }
  }

  private static class TestShell extends PicocliShell {

    private final StringWriter output;

    private final StringWriter error;

    /**
     * Creates a shell without script tracing, so that the output contains only what the
     * commands print.
     */
    TestShell() {
      this(false);
    }

    TestShell(boolean defaultTrace) {
      this(new StringWriter(), new StringWriter());
      if (!defaultTrace) {
        interactiveContext().set("SCRIPT_TRACE", "false");
      }
    }

    private TestShell(StringWriter output, StringWriter error) {
      super("test> ", new EmptyRootCommand(), new PrintWriter(output, true));
      this.output = output;
      this.error = error;
      commandLine().setErr(new PrintWriter(error, true));
    }

    List<String> outputLines() {
      return output.toString().lines().filter(line -> !line.isBlank()).collect(Collectors.toList());
    }

    String errorOutput() {
      return error.toString();
    }
  }

}
