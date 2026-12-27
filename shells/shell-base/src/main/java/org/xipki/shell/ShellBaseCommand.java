// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.shell;

import org.jline.reader.EndOfFileException;
import org.jline.reader.LineReader;
import org.jline.reader.UserInterruptException;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import picocli.CommandLine.Model.CommandSpec;
import picocli.CommandLine.Spec;

import java.io.BufferedReader;
import java.io.ByteArrayInputStream;
import java.io.Console;
import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.PrintWriter;
import java.math.BigInteger;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.nio.file.StandardCopyOption;
import java.security.GeneralSecurityException;

/**
 * Shared base for concrete commands.
 *
 * @author Lijun Liao (xipki)
 */
public abstract class ShellBaseCommand implements Runnable {

  private static final Logger LOG = LoggerFactory.getLogger(ShellBaseCommand.class);

  /** The reader of {@link #stdinSource}, shared by all reads of the standard input. */
  private static BufferedReader stdinReader;

  private static InputStream stdinSource;

  @Spec
  protected CommandSpec spec;

  protected PrintWriter out() {
    return spec.commandLine().getOut();
  }

  protected void println(String text) {
    out().println(text);
    out().flush();
  }

  /**
   * Returns the line reader of the interactive shell.
   *
   * @return the line reader, or {@code null} if the command does not run in the interactive
   *         shell.
   */
  protected LineReader lineReader() {
    return PicocliShell.activeLineReader();
  }

  /**
   * Reads a secret (e.g. a password) from the console without echo, or a line from the standard
   * input if no console is available. Several reads (e.g. the parts of a password) read
   * consecutive lines.
   *
   * @param prompt the prompt, null for "Password"
   * @return the entered characters, null at the end of input
   * @throws IOException if reading fails
   */
  protected char[] readSecret(String prompt) throws IOException {
    String effectivePrompt = prompt == null ? "Password" : prompt;
    Console console = System.console();
    if (console != null) {
      return console.readPassword("%s: ", effectivePrompt);
    }

    out().print(effectivePrompt + ": ");
    out().flush();
    String line = readStdinLine();
    return line == null ? null : line.toCharArray();
  }

  /**
   * Reads a password with {@link #readSecret(String)} and resolves it with
   * {@link #resolvePassword(String)}.
   *
   * @param prompt the prompt, null for "Password"
   * @return the resolved password, the entered value if empty, null at the end of input
   * @throws IOException if reading fails
   * @throws GeneralSecurityException if the password could not be resolved
   */
  protected char[] readPassword(String prompt) throws IOException, GeneralSecurityException {
    char[] password = readSecret(prompt);
    if (password == null || password.length == 0) {
      return password;
    }
    return resolvePassword(new String(password));
  }

  /**
   * Resolves the password hint if given, otherwise reads the password.
   *
   * @param prompt the prompt used if no password hint is given, null for "Password"
   * @param passwordHint the password hint, may be null
   * @return the resolved password
   * @throws IOException if reading fails
   * @throws GeneralSecurityException if the password could not be resolved
   */
  protected char[] readPasswordIfNotSet(String prompt, String passwordHint)
      throws IOException, GeneralSecurityException {
    return passwordHint != null ? resolvePassword(passwordHint) : readPassword(prompt);
  }

  /**
   * Resolves a password hint (e.g. an obfuscated or encrypted password) to the password.
   * This implementation returns the hint unchanged; subclasses override it to resolve hints.
   *
   * @param passwordHint the password hint, not null
   * @return the password
   * @throws GeneralSecurityException if the password could not be resolved
   */
  protected char[] resolvePassword(String passwordHint) throws GeneralSecurityException {
    return passwordHint.toCharArray();
  }

  /**
   * Prints the prompt and reads a line: with the line reader of the interactive shell if
   * active, otherwise from the standard input. Several reads read consecutive lines.
   *
   * @param prompt the prompt.
   * @return the line, {@code null} at the end of the input.
   * @throws IOException if reading fails.
   */
  protected String readLine(String prompt) throws IOException {
    if (lineReader() != null) {
      return readPrompt(prompt);
    }

    println(prompt);
    return readStdinLine();
  }

  /**
   * Reads a line from the standard input. One reader is shared by all reads: a reader per read
   * would buffer the following lines of a piped input and lose them. A new reader is created
   * if {@link System#in} has been replaced.
   *
   * @return the line, {@code null} at the end of the input.
   * @throws IOException if reading fails.
   */
  protected static String readStdinLine() throws IOException {
    synchronized (ShellBaseCommand.class) {
      if (stdinReader == null || stdinSource != System.in) {
        stdinSource = System.in;
        stdinReader = new BufferedReader(new InputStreamReader(stdinSource));
      }
      return stdinReader.readLine();
    }
  }

  protected boolean confirmAction(String prompt) throws IOException {
    String answer = readPrompt(prompt + " (yes/no): ");
    return ShellUtil.orEqualsIgnoreCase(answer, "yes", "y");
  }

  protected String readPrompt(String prompt) throws IOException {
    String tmpPrompt = prompt;
    if (ShellUtil.isNotBlank(prompt) && !prompt.endsWith(" ")) {
      tmpPrompt += " ";
    }

    LineReader reader = PicocliShell.activeLineReader();
    if (reader != null) {
      Object historyDisabledVar = reader.getVariable(LineReader.DISABLE_HISTORY);
      try {
        reader.setVariable(LineReader.DISABLE_HISTORY, Boolean.TRUE);
        return reader.readLine(tmpPrompt);
      } catch (UserInterruptException | EndOfFileException ex) {
        throw new IOException("interrupted", ex);
      } finally {
        if (historyDisabledVar != null) {
          reader.setVariable(LineReader.DISABLE_HISTORY, historyDisabledVar);
        } else {
          reader.getVariables().remove(LineReader.DISABLE_HISTORY);
        }
      }
    }

    out().print(tmpPrompt);
    out().flush();
    return readStdinLine();
  }

  protected void saveVerbose(String promptPrefix, String file, byte[] content)
      throws IOException {
    saveVerbose(promptPrefix, Paths.get(file), content);
  }

  /**
   * Saves the content to the file. If the file exists, the user is asked whether to replace it
   * or to give another path; if saving fails, the user is asked for another path (twice).
   *
   * @throws IOException if the content could not be saved, also if a question could not be
   *         answered (e.g. the end of the input in a script): nothing is saved then.
   */
  protected void saveVerbose(String promptPrefix, Path file, byte[] content) throws IOException {
    File saveTo = new File(ShellUtil.expandFilepath(file.toString()));
    saveTo = confirmTarget(saveTo);

    int retries = 2;
    while (true) {
      try {
        save(saveTo, content);
        break;
      } catch (IOException ex) {
        if (retries-- <= 0) {
          ShellUtil.logError(LOG, ex, "could not save to file");
          throw new IOException("could not save to file " + saveTo.getPath() + ": "
              + ex.getMessage(), ex);
        }
        println("ERROR: " + ex.getMessage());
        saveTo = confirmTarget(promptSaveTarget());
      }
    }

    String tmpPromptPrefix = ShellUtil.isBlank(promptPrefix) ? "saved to file" : promptPrefix;
    println(tmpPromptPrefix + " " + saveTo.getPath());
  }

  /**
   * Returns the file to save to: the given one if it does not exist or may be replaced,
   * otherwise another one entered by the user.
   */
  private File confirmTarget(File file) throws IOException {
    File saveTo = file;
    boolean firstQuestion = true;
    while (saveTo.exists()) {
      String answer = readPrompt(firstQuestion
          ? "A file named '" + saveTo.getPath() + "' already exists. Do you want to replace it "
              + "[Yes/No]? "
          : "Please answer with Yes or No: ");
      if (answer == null) {
        throw new IOException("file " + saveTo.getPath()
            + " exists and was not replaced (no answer)");
      }

      if (ShellUtil.orEqualsIgnoreCase(answer, "yes", "y")) {
        break;
      } else if (ShellUtil.orEqualsIgnoreCase(answer, "no", "n")) {
        firstQuestion = true;
        saveTo = promptSaveTarget();
      } else {
        firstQuestion = false;
      }
    }
    return saveTo;
  }

  private File promptSaveTarget() throws IOException {
    while (true) {
      String newFn = readPrompt("Enter new path to save to ... ");
      if (newFn == null) {
        throw new IOException("no path to save to was entered (no answer)");
      }
      if (ShellUtil.isNotBlank(newFn)) {
        return new File(newFn);
      }
    }
  }

  protected void save(File file, byte[] content) throws IOException {
    File tmpFile = new File(ShellUtil.expandFilepath(file.getPath()));
    File parent = tmpFile.getParentFile();
    if (parent != null) {
      ShellUtil.mkdirs(parent);
    }

    try (InputStream is = new ByteArrayInputStream(content)) {
      Files.copy(is, tmpFile.toPath(), StandardCopyOption.REPLACE_EXISTING);
    }
  }

  protected BigInteger toBigInt(String text) {
    return toBigInt(text, null);
  }

  protected BigInteger toBigInt(String text, Boolean hex) {
    String value = text.trim();
    if (ShellUtil.startsWithIgnoreCase(value, "0x")) {
      return new BigInteger(value.substring(2), 16);
    }
    return Boolean.TRUE.equals(hex) ? new BigInteger(value, 16) : new BigInteger(value);
  }

}
