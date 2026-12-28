// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.shell;

import picocli.CommandLine;
import picocli.CommandLine.Model.CommandSpec;
import picocli.CommandLine.Model.OptionSpec;

import java.lang.reflect.AnnotatedElement;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Masks the values of the options annotated with {@link Sensitive} in a command line, before
 * the line is printed, logged or stored in the history. The command is resolved from the leading
 * words of the line; lines of unknown commands are returned unchanged.
 *
 * @author Lijun Liao (xipki)
 */
final class SensitiveOptionMasker {

  private static final String DISPLAY_MASK = "****";

  private final CommandSpec rootSpec;

  private final Map<CommandSpec, Set<String>> sensitiveNames = new ConcurrentHashMap<>();

  SensitiveOptionMasker(CommandSpec rootSpec) {
    this.rootSpec = rootSpec;
  }

  /**
   * Masks the sensitive values for the script trace and the log: each value, including a quoted
   * value or a variable reference, is replaced by {@code ****}.
   *
   * @param line the command line
   * @return the masked command line
   */
  String maskForDisplay(String line) {
    return mask(line, false);
  }

  /**
   * Like {@link #maskForDisplay(String)}, for a command given as parsed words.
   *
   * @param words the words of the command
   * @return the masked command line
   */
  String maskForDisplay(String[] words) {
    StringBuilder sb = new StringBuilder();
    for (String word : words) {
      if (sb.length() > 0) {
        sb.append(' ');
      }
      boolean quote = word.isEmpty() || word.chars().anyMatch(Character::isWhitespace);
      sb.append(quote ? "\"" + word + "\"" : word);
    }
    return maskForDisplay(sb.toString());
  }

  /**
   * Masks the sensitive values for the history: each character of a value is replaced by
   * {@code *}, the quotes are kept. Variable references are kept, so that the line can be
   * executed again.
   *
   * @param line the command line
   * @return the masked command line
   */
  String maskForHistory(String line) {
    return mask(line, true);
  }

  private String mask(String line, boolean history) {
    if (ShellUtil.isBlank(line)) {
      return line;
    }

    char[] chars = line.toCharArray();
    List<int[]> tokens = tokenize(chars);

    // resolve the (sub)command from the leading words
    CommandSpec spec = rootSpec;
    int index = 0;
    for (; index < tokens.size(); index++) {
      String word = text(chars, tokens.get(index));
      if (word.startsWith("-")) {
        break;
      }
      CommandLine sub = spec.subcommands().get(word);
      if (sub == null) {
        break;
      }
      spec = sub.getCommandSpec();
    }

    if (spec == rootSpec) {
      return line;
    }

    Set<String> names = sensitiveNames.computeIfAbsent(spec,
        SensitiveOptionMasker::collectSensitiveNames);
    if (names.isEmpty()) {
      return line;
    }

    // the ranges [start, end) of the values to be masked
    List<int[]> values = new ArrayList<>();
    for (; index < tokens.size(); index++) {
      int[] token = tokens.get(index);
      String word = text(chars, token);
      if (!word.startsWith("-")) {
        continue;
      }

      int eqIndex = word.indexOf('=');
      if (eqIndex > 0) {
        if (names.contains(word.substring(0, eqIndex))) {
          values.add(new int[]{token[0] + eqIndex + 1, token[1]});
        }
      } else if (names.contains(word) && index + 1 < tokens.size()) {
        index++;
        values.add(tokens.get(index));
      }
    }

    if (values.isEmpty()) {
      return line;
    }

    StringBuilder sb = new StringBuilder(line.length());
    int last = 0;
    for (int[] range : values) {
      sb.append(chars, last, range[0] - last);
      String value = text(chars, range);
      if (history) {
        sb.append(isVariableReference(value) ? value : maskKeepLength(value));
      } else {
        sb.append(DISPLAY_MASK);
      }
      last = range[1];
    }
    sb.append(chars, last, chars.length - last);
    return sb.toString();
  }

  private static Set<String> collectSensitiveNames(CommandSpec spec) {
    Set<String> names = new HashSet<>();
    for (OptionSpec option : spec.options()) {
      AnnotatedElement element = ShellUtil.annotatedElement(option);
      if (element != null && element.isAnnotationPresent(Sensitive.class)) {
        names.addAll(Arrays.asList(option.names()));
      }
    }
    return names;
  }

  /**
   * Splits the line into words, separated by whitespace outside of quotes.
   *
   * @return the ranges [start, end) of the words
   */
  private static List<int[]> tokenize(char[] chars) {
    List<int[]> tokens = new ArrayList<>();
    int i = 0;
    while (i < chars.length) {
      while (i < chars.length && Character.isWhitespace(chars[i])) {
        i++;
      }
      if (i >= chars.length) {
        break;
      }

      int start = i;
      boolean inSingle = false;
      boolean inDouble = false;
      while (i < chars.length) {
        char ch = chars[i];
        if (ch == '\'' && !inDouble) {
          inSingle = !inSingle;
        } else if (ch == '"' && !inSingle) {
          inDouble = !inDouble;
        } else if (Character.isWhitespace(ch) && !inSingle && !inDouble) {
          break;
        }
        i++;
      }
      tokens.add(new int[]{start, i});
    }
    return tokens;
  }

  private static String text(char[] chars, int[] range) {
    return new String(chars, range[0], range[1] - range[0]);
  }

  private static boolean isVariableReference(String token) {
    String value = token.trim();
    if (ShellVariableSupport.isSimpleQuotedLiteral(value)) {
      value = value.substring(1, value.length() - 1);
    }
    return value.startsWith("$");
  }

  private static String maskKeepLength(String value) {
    int len = value.length();
    if (len >= 2) {
      char first = value.charAt(0);
      if ((first == '"' || first == '\'') && first == value.charAt(len - 1)) {
        return first + "*".repeat(len - 2) + first;
      }
    }
    return "*".repeat(len);
  }

}
