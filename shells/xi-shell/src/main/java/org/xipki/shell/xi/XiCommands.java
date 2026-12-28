// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.shell.xi;

import org.jline.reader.History;
import org.jline.reader.LineReader;
import org.xipki.codec.Base64;
import org.xipki.codec.util.Args;
import org.xipki.codec.util.IoUtil;
import org.xipki.codec.util.StringUtil;
import org.xipki.shell.Completion;
import org.xipki.shell.ShellBaseCommand;
import org.xipki.shell.ShellUtil;
import org.xipki.shell.completer.DirPathCompleter;
import org.xipki.shell.completer.FilePathCompleter;
import org.xipki.util.http.Curl;
import org.xipki.util.http.Curl.CurlResult;
import org.xipki.util.http.DefaultCurl;
import org.xipki.util.http.HttpStatusCode;
import picocli.CommandLine.Command;
import picocli.CommandLine.Option;
import picocli.CommandLine.Parameters;

import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.TrustManager;
import javax.net.ssl.X509TrustManager;
import java.io.BufferedReader;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.IOException;
import java.io.PrintWriter;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.security.GeneralSecurityException;
import java.security.cert.X509Certificate;
import java.text.SimpleDateFormat;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.ListIterator;
import java.util.Locale;
import java.util.Map;
import java.util.StringTokenizer;
import java.util.regex.Pattern;

/**
 * The utility shell.
 *
 * @author Lijun Liao (xipki)
 */
class XiCommands {
  abstract static class XiCommand extends ShellBaseCommand {

    protected String expand(String path) {
      return IoUtil.expandFilepath(path);
    }
  }

  @Command(name = "uppercase", description = "convert to uppercase string",
      mixinStandardHelpOptions = true)
  static class Uppercase extends ShellBaseCommand {

    @Parameters(index = "0", description = "text to be converted")
    private String text;

    @Override
    public void run() {
      println(text.toUpperCase(Locale.ROOT));
    }
  }

  @Command(name = "lowercase", description = "convert to lowercase string",
      mixinStandardHelpOptions = true)
  static class Lowercase extends ShellBaseCommand {

    @Parameters(index = "0", description = "text to be converted")
    private String text;

    @Override
    public void run() {
      println(text.toLowerCase(Locale.ROOT));
    }
  }

  /**
   * Selects fields of a text, like the Unix cut -d DELIM -f LIST. The shell has no pipes, so
   * the text is given as parameter: {@code cut -d : -f 1 a:b:c} prints {@code a}.
   */
  @Command(name = "cut", description = "print selected fields of a text",
      mixinStandardHelpOptions = true)
  static class Cut extends ShellBaseCommand {

    @Option(names = {"--delimiter", "-d"}, description = "field delimiter, default TAB")
    private String delimiter = "\t";

    @Option(names = {"--fields", "-f"}, required = true,
        description = "fields (counted from 1): N, N-M, N- or -M, separated by comma")
    private String fields;

    @Parameters(index = "0", description = "text")
    private String text;

    @Override
    public void run() {
      String delim = "\\t".equals(delimiter) ? "\t" : delimiter;
      if (delim.length() != 1) {
        throw new IllegalArgumentException("the delimiter must be a single character");
      }

      // as in cut: a text without the delimiter is printed unchanged
      if (text.indexOf(delim.charAt(0)) == -1) {
        println(text);
        return;
      }

      String[] parts = text.split(Pattern.quote(delim), -1);
      boolean[] selected = new boolean[parts.length];
      for (String range : fields.split(",")) {
        range = range.trim();
        int idx = range.indexOf('-');
        int from;
        int to;
        try {
          if (idx == -1) {
            from = to = Integer.parseInt(range);
          } else {
            from = idx == 0 ? 1 : Integer.parseInt(range.substring(0, idx));
            to = idx == range.length() - 1 ? parts.length
                : Integer.parseInt(range.substring(idx + 1));
          }
        } catch (NumberFormatException ex) {
          throw new IllegalArgumentException("invalid fields " + fields);
        }

        if (from < 1 || to < from) {
          throw new IllegalArgumentException("invalid fields " + fields);
        }

        for (int i = from; i <= Math.min(to, parts.length); i++) {
          selected[i - 1] = true;
        }
      }

      StringBuilder sb = new StringBuilder();
      for (int i = 0; i < parts.length; i++) {
        if (selected[i]) {
          if (sb.length() > 0) {
            sb.append(delim);
          }
          sb.append(parts[i]);
        }
      }
      println(sb.toString());
    }
  }

  @Command(name = "confirm", description = "confirm an action", mixinStandardHelpOptions = true)
  static class Confirm extends XiCommand {

    @Parameters(index = "0", description = "prompt message")
    private String prompt;

    @Override
    public void run() {
      try {
        if (!confirmAction(prompt + "\nDo you want to continue")) {
          throw new RuntimeException("User cancelled");
        }
      } catch (Exception ex) {
        throw new RuntimeException(ex.getMessage(), ex);
      }
    }
  }

  @Command(name = "copy-dir", description = "copy content of the directory to destination",
      mixinStandardHelpOptions = true)
  static class CopyDir extends XiCommand {

    @Parameters(index = "0", description = "content of this directory will be copied")
    @Completion(DirPathCompleter.class)
    private String source;

    @Parameters(index = "1", description = "destination directory")
    @Completion(DirPathCompleter.class)
    private String dest;

    @Override
    public void run() {
      try {
        File sourceDir = new File(expand(source));
        if (!sourceDir.exists()) {
          throw new IllegalArgumentException(source + " does not exist");
        }
        if (!sourceDir.isDirectory()) {
          throw new IllegalArgumentException(source + " is not a directory");
        }

        File destDir = new File(expand(dest));
        IoUtil.mkdirs(destDir);
        IoUtil.copyDirectory(sourceDir, destDir);
      } catch (Exception ex) {
        throw new RuntimeException(ex.getMessage(), ex);
      }
    }
  }

  @Command(name = "copy-file", description = "copy file", mixinStandardHelpOptions = true)
  static class CopyFile extends XiCommand {

    @Parameters(arity = "2..*", description = "sources followed by destination")
    @Completion(FilePathCompleter.class)
    private List<String> files;

    @Option(names = {"--force", "-f"}, description = "override existing file, never prompt")
    private boolean force;

    @Override
    public void run() {
      try {
        int n = files.size();
        String dest = expand(files.get(n - 1));
        File destObj = new File(dest);
        boolean destExists = destObj.exists();
        boolean isDestDir;
        if (destExists) {
          isDestDir = destObj.isDirectory();
        } else if (n > 2) {
          isDestDir = true;
        } else {
          char c = dest.charAt(dest.length() - 1);
          isDestDir = c == '\\' || c == '/';
        }

        if (n > 2 && !isDestDir) {
          throw new IllegalArgumentException(dest + " is not a folder");
        }

        List<File> sourceFiles = new ArrayList<>(n - 1);
        for (int i = 0; i < n - 1; i++) {
          File sourceFile = new File(expand(files.get(i)));
          if (!sourceFile.exists()) {
            throw new IllegalArgumentException(sourceFile + " does not exist");
          }
          if (!sourceFile.isFile()) {
            throw new IllegalArgumentException(sourceFile + " is not a file");
          }
          sourceFiles.add(sourceFile);
        }

        if (isDestDir) {
          for (File sourceFile : sourceFiles) {
            copyOne(sourceFile, new File(dest, sourceFile.getName()));
          }
        } else {
          copyOne(sourceFiles.get(0), new File(dest));
        }
      } catch (Exception ex) {
        throw new RuntimeException(ex.getMessage(), ex);
      }
    }

    private void copyOne(File sourceFile, File destFile) throws Exception {
      if (destFile.exists()) {
        if (!destFile.isFile()) {
          throw new IllegalArgumentException("cannot override an existing directory by a file");
        }
        if (!force && !confirmAction("Do you want to override the file " + destFile.getPath())) {
          return;
        }
      } else {
        IoUtil.mkdirsParent(destFile.toPath());
      }

      IoUtil.copyFile(sourceFile, destFile, true);
    }
  }

  @Command(name = "file-exists", description = "test whether file or folder exists",
      mixinStandardHelpOptions = true)
  static class FileExists extends XiCommand {

    @Parameters(index = "0", description = "file or dir to be checked")
    @Completion(FilePathCompleter.class)
    private String target;

    @Override
    public void run() {
      println(Boolean.toString(new File(expand(target)).exists()));
    }
  }

  @Command(name = "base64", description = "Base64 encode / decode", mixinStandardHelpOptions = true)
  static class Base64EnDecode extends XiCommand {

    @Option(names = {"--decode", "-d"}, description = "decode")
    private boolean decode;

    @Parameters(index = "0", description = "source file")
    @Completion(FilePathCompleter.class)
    private String source;

    @Parameters(index = "1", description = "destination file")
    @Completion(FilePathCompleter.class)
    private String dest;

    @Override
    public void run() {
      try {
        File sourceFile = new File(expand(source));
        if (!sourceFile.exists()) {
          throw new IllegalArgumentException(source + " does not exist");
        }
        if (!sourceFile.isFile()) {
          throw new IllegalArgumentException(source + " is not a file");
        }

        byte[] sourceBytes = IoUtil.read(sourceFile);
        byte[] targetBytes = decode ? Base64.decode(sourceBytes)
            : Base64.encodeToByte(sourceBytes, true);
        IoUtil.save(expand(dest), targetBytes);
      } catch (Exception ex) {
        throw new RuntimeException(ex.getMessage(), ex);
      }
    }
  }

  @Command(name = "curl", description = "transfer a URL", mixinStandardHelpOptions = true)
  static class CurlCommand extends XiCommand {

    @Parameters(index = "0", description = "URL")
    private String url;

    @Option(names = {"--verbose", "-v"}, description = "show request and response verbosely")
    private boolean verbose;

    @Option(names = {"--post", "-p"}, description = "send the request via HTTP POST")
    private boolean usePost;

    @Option(names = {"--data", "-d"}, description = "POST data")
    private String postData;

    @Option(names = {"--data-charset", "-c"}, description = "charset of data")
    private String postDataCharSet = "UTF-8";

    @Option(names = "--data-file", description = "file containing POST data")
    @Completion(FilePathCompleter.class)
    private String postDataFile;

    @Option(names = "--out", description = "where to save the response")
    @Completion(FilePathCompleter.class)
    private String outFile;

    @Option(names = {"--header", "-h"}, arity = "1", description = "header in request")
    private List<String> headers;

    @Option(names = {"--user", "-u"}, description = "user:password")
    private String userPassword;

    @Option(names = "--base64", description = "Base64-encode the content")
    private boolean base64;

    @Option(names = "--no-fail",
        description = "do not fail if the HTTP status code is not 2xx")
    private boolean noFail;

    @Override
    public void run() {
      try {
        byte[] content = null;
        if (postData != null) {
          content = postData.getBytes(postDataCharSet);
        } else if (postDataFile != null) {
          content = IoUtil.read(postDataFile);
        }

        if (content != null) {
          usePost = true;
        }

        Map<String, String> headerNameValues = base64 || headers != null ? new HashMap<>() : null;
        if (headers != null) {
          for (String header : headers) {
            int idx = header.indexOf(':');
            if (idx == -1 || idx == header.length() - 1) {
              throw new IllegalArgumentException("invalid HTTP header: '" + header + "'");
            }
            headerNameValues.put(header.substring(0, idx), header.substring(idx + 1).trim());
          }
        }

        if (base64) {
          headerNameValues.put("Content-Transfer-Encoding", "base64");
          if (content != null) {
            content = Base64.encodeToByte(content, true);
          }
        }

        Curl curl = CurlRuntime.get();
        CurlResult result = usePost
            ? curl.curlPost(url, verbose, headerNameValues, userPassword, content)
            : curl.curlGet(url, verbose, headerNameValues, userPassword);

        if (result.content() == null && result.errorContent() == null) {
          println("NO response content");
        } else if (outFile != null) {
          if (result.content() != null) {
            saveVerbose("saved response to file", outFile, result.content());
          } else {
            Path errorFile = Paths.get(outFile);
            Path errorFileName = errorFile.getFileName();
            errorFile = errorFile.resolveSibling("error-" + errorFileName);
            saveVerbose("saved (error) response to file", errorFile.toString(),
                result.errorContent());
          }
        } else {
          String charset = getCharset(result.contentType());
          charset = charset == null ? "UTF-8" : charset;
          if (result.content() != null) {
            println(new String(result.content(), charset));
          } else {
            println("ERROR:");
            println(new String(result.errorContent(), charset));
          }
        }

        int statusCode = result.statusCode();
        if (statusCode < HttpStatusCode.SC_OK || statusCode >= 300) {
          String msg = "received HTTP status code " + HttpStatusCode.describe(statusCode);
          if (noFail) {
            println("WARN: " + msg);
          } else {
            throw new RuntimeException(msg);
          }
        }
      } catch (Exception ex) {
        throw new RuntimeException(ex.getMessage(), ex);
      }
    }

    private static String getCharset(String contentType) {
      if (StringUtil.isBlank(contentType) || contentType.indexOf(';') == -1) {
        return null;
      }

      StringTokenizer st = new StringTokenizer(contentType, ";");
      st.nextToken();
      while (st.hasMoreTokens()) {
        String token = st.nextToken();
        int idx = token.indexOf('=');
        if (idx != -1 && "charset".equalsIgnoreCase(token.substring(0, idx).trim())) {
          return token.substring(idx + 1);
        }
      }
      return null;
    }
  }

  @Command(name = "mkdir", description = "make directories", mixinStandardHelpOptions = true)
  static class Mkdir extends XiCommand {

    @Parameters(index = "0", description = "directory to be created")
    @Completion(DirPathCompleter.class)
    private String dirName;

    @Override
    public void run() {
      try {
        IoUtil.mkdirs(new File(expand(dirName)));
      } catch (Exception ex) {
        throw new RuntimeException(ex.getMessage(), ex);
      }
    }
  }

  @Command(name = "move-dir", description = "move content of the directory to destination",
      mixinStandardHelpOptions = true)
  static class MoveDir extends XiCommand {

    @Parameters(index = "0", description = "content of this directory will be copied")
    @Completion(DirPathCompleter.class)
    private String source;

    @Parameters(index = "1", description = "destination directory")
    @Completion(DirPathCompleter.class)
    private String dest;

    @Override
    public void run() {
      try {
        File sourceDir = new File(expand(source));
        if (!sourceDir.exists()) {
          throw new IllegalArgumentException(source + " does not exist");
        }
        if (!sourceDir.isDirectory()) {
          throw new IllegalArgumentException(source + " is not a directory");
        }

        File destDir = new File(expand(dest));
        if (destDir.exists()) {
          if (!destDir.isDirectory()) {
            throw new IllegalArgumentException(dest + " is not a directory");
          }
        } else {
          IoUtil.mkdirs(destDir);
        }

        IoUtil.copyDirectory(sourceDir, destDir);
        IoUtil.deleteDirectory(sourceDir);
      } catch (Exception ex) {
        throw new RuntimeException(ex.getMessage(), ex);
      }
    }
  }

  @Command(name = "move-file", description = "move file", mixinStandardHelpOptions = true)
  static class MoveFile extends XiCommand {

    @Parameters(index = "0", description = "file to be moved")
    @Completion(FilePathCompleter.class)
    private String source;

    @Parameters(index = "1", description = "destination file")
    @Completion(FilePathCompleter.class)
    private String dest;

    @Option(names = {"--force", "-f"}, description = "override existing file, never prompt")
    private boolean force;

    @Override
    public void run() {
      try {
        File sourceFile = new File(expand(source));
        if (!sourceFile.exists()) {
          throw new IllegalArgumentException(source + " does not exist");
        }
        if (!sourceFile.isFile()) {
          throw new IllegalArgumentException(source + " is not a file");
        }

        File destFile = new File(expand(dest));
        if (destFile.exists()) {
          if (!destFile.isFile()) {
            throw new IllegalArgumentException("cannot override an existing directory by a file");
          }
          if (!force && !confirmAction("Do you want to override the file " + dest)) {
            return;
          }
        } else {
          IoUtil.mkdirsParent(destFile.toPath());
        }

        IoUtil.copyFile(sourceFile, destFile, true);
        IoUtil.deleteFile0(sourceFile);
      } catch (Exception ex) {
        throw new RuntimeException(ex.getMessage(), ex);
      }
    }
  }

  @Command(name = "replace", description = "replace text in file", mixinStandardHelpOptions = true)
  static class Replace extends XiCommand {

    @Parameters(arity = "1..*", description = "files to be replaced")
    @Completion(FilePathCompleter.class)
    private List<String> sources;

    @Option(names = "--old", required = true, description = "text to be replaced")
    private List<String> oldTexts;

    @Option(names = "--new", required = true, description = "new text")
    private List<String> newTexts;

    @Override
    public void run() {
      try {
        Args.notNull(oldTexts, "oldTexts");
        Args.notNull(newTexts, "newTexts");
        if (oldTexts.size() != newTexts.size()) {
          throw new IllegalArgumentException("old.size != new.size");
        }

        for (String source : sources) {
          File sourceFile = new File(expand(source));
          if (!sourceFile.exists() || !sourceFile.isFile()) {
            continue;
          }
          replaceFile(sourceFile, oldTexts, newTexts);
        }
      } catch (Exception ex) {
        throw new RuntimeException(ex.getMessage(), ex);
      }
    }

    private void replaceFile(File file, List<String> oldTexts, List<String> newTexts)
        throws Exception {
      boolean changed = false;
      byte[] newBytes = null;
      try (BufferedReader reader = Files.newBufferedReader(file.toPath());
           ByteArrayOutputStream writer = new ByteArrayOutputStream()) {
        String line;
        while ((line = reader.readLine()) != null) {
          String origLine = line;
          for (int i = 0; i < oldTexts.size(); i++) {
            String old = oldTexts.get(i);
            if (line.contains(old)) {
              line = line.replace(old, newTexts.get(i));
            }
          }
          writer.write(StringUtil.toUtf8Bytes(line));
          writer.write('\n');
          if (!line.equals(origLine)) {
            changed = true;
          }
        }
        if (changed) {
          newBytes = writer.toByteArray();
        }
      }

      if (changed) {
        IoUtil.save(file, newBytes);
      }
    }
  }

  @Command(name = "rm", description = "remove file or directory", mixinStandardHelpOptions = true)
  static class Rm extends XiCommand {

    @Parameters(arity = "1..*", description = "files and directories to be deleted")
    @Completion(FilePathCompleter.class)
    private List<String> targetPaths;

    @Option(names = {"--recursive", "-r"}, description = "remove directories recursively")
    private boolean recursive;

    @Option(names = {"--force", "-f"}, description = "remove without prompt")
    private boolean force;

    @Override
    public void run() {
      try {
        for (String targetPath : targetPaths) {
          File target = new File(expand(targetPath));
          if (!target.exists()) {
            continue;
          }
          if (target.isDirectory()) {
            if (!recursive) {
              println("Please use option --recursive to delete directory");
              return;
            }
            if (force || confirmAction("Do you want to remove directory " + targetPath)) {
              IoUtil.deleteDirectory(target);
              println("removed directory " + targetPath);
            }
          } else if (force || confirmAction("Do you want to remove file " + targetPath)) {
            IoUtil.deleteFile0(target);
            println("removed file " + targetPath);
          }
        }
      } catch (Exception ex) {
        throw new RuntimeException(ex.getMessage(), ex);
      }
    }
  }

  @Command(name = "datetime", description = "get current date-time",
      mixinStandardHelpOptions = true)
  static class DateTime extends ShellBaseCommand {

    @Parameters(index = "0", arity = "0..1", description = "format")
    private String format = "yyyyMMdd-HHmmss";

    @Override
    public void run() {
      println(new SimpleDateFormat(format).format(Instant.now().toEpochMilli()));
    }
  }

  @Command(name = "osinfo", description = "get info of operating system",
      mixinStandardHelpOptions = true)
  static class OsInfo extends ShellBaseCommand {

    @Option(names = {"--name", "-n"}, description = "output OS name")
    private Boolean printName;

    @Option(names = {"--arch", "-a"}, description = "output OS arch")
    private Boolean printArch;

    @Override
    public void run() {
      String name = System.getProperty("os.name").toLowerCase(Locale.ROOT);
      name = name.startsWith("windows") ? "windows"
          : name.startsWith("linux") ? "linux"
          : name.startsWith("mac os x") ? "macosx" : name;

      String arch = System.getProperty("os.arch").toLowerCase(Locale.ROOT);
      boolean bName = Boolean.TRUE.equals(printName);
      boolean bArch = Boolean.TRUE.equals(printArch);
      if (printName == null && printArch == null) {
        println(name + "/" + arch);
      } else if (bName && bArch) {
        println(name + "/" + arch);
      } else if (bName) {
        println(name);
      } else if (bArch) {
        println(arch);
      } else {
        println("");
      }
    }
  }

  @Command(name = "pwd", description = "print the current working directory",
      mixinStandardHelpOptions = true)
  static class Pwd extends ShellBaseCommand {

    @Override
    public void run() {
      println(Paths.get("").toAbsolutePath().normalize().toString());
    }
  }

  @Command(name = "history", description = "show or clear the command history",
      mixinStandardHelpOptions = true)
  static class HistoryCommand extends ShellBaseCommand {

    @Parameters(index = "0", arity = "0..1", description = "number of most recent entries to show")
    private Integer count;

    @Option(names = {"--clear", "-c"}, description = "clear the command history")
    private boolean clear;

    @Override
    public void run() {
      LineReader reader = lineReader();
      if (reader == null) {
        throw new IllegalStateException(
            "the command history is only available in the interactive shell");
      }

      History history = reader.getHistory();
      if (clear) {
        try {
          history.purge();
        } catch (IOException ex) {
          throw new RuntimeException("could not clear the command history: " + ex.getMessage(), ex);
        }
        return;
      }

      if (count != null && count < 0) {
        throw new IllegalArgumentException("count must not be negative: " + count);
      }

      // the numbers are those used by the event designator !n
      int start = (count == null) ? history.first() : Math.max(history.first(),
          history.last() - count + 1);
      PrintWriter out = out();
      ListIterator<History.Entry> it = history.iterator(start);
      while (it.hasNext()) {
        History.Entry entry = it.next();
        out.printf("%5d  %s%n", entry.index() + 1, entry.line());
      }
      out.flush();
    }
  }

  @Command(name = "wait-server", description = "wait until a server answers on a TCP port, "
      + "or with --stopped until the port is closed", mixinStandardHelpOptions = true)
  static class WaitServer extends ShellBaseCommand {

    private static final int PROBE_TIMEOUT_MS = 2000;

    private static final long RETRY_INTERVAL_MS = 250;

    @Parameters(index = "0", description = "TCP port")
    private int port;

    @Option(names = "--host", description = "host name or IP address")
    private String host = "localhost";

    @Option(names = "--tls", description = "probe with a TLS handshake instead of an HTTP request")
    private boolean tls;

    @Option(names = "--stopped", description = "wait until the port is closed")
    private boolean stopped;

    @Option(names = "--timeout", description = "maximal time to wait in seconds")
    private int timeout = 60;

    @Override
    public void run() {
      if (port < 1 || port > 65535) {
        throw new IllegalArgumentException("invalid port " + port);
      }

      long start = System.currentTimeMillis();
      long deadline = start + timeout * 1000L;
      String target = host + ":" + port;
      while (true) {
        boolean reached = stopped ? !isPortOpen() : isServerUp();
        if (reached) {
          println(String.format(Locale.ROOT, "server %s is %s after %.1f seconds", target,
              stopped ? "stopped" : "up", (System.currentTimeMillis() - start) / 1000.0));
          return;
        }

        if (System.currentTimeMillis() >= deadline) {
          throw new RuntimeException("server " + target + " is not "
              + (stopped ? "stopped" : "up") + " after " + timeout + " seconds");
        }

        try {
          Thread.sleep(RETRY_INTERVAL_MS);
        } catch (InterruptedException ex) {
          Thread.currentThread().interrupt();
          throw new RuntimeException("wait-server interrupted", ex);
        }
      }
    }

    private boolean isPortOpen() {
      try (Socket socket = new Socket()) {
        socket.connect(new InetSocketAddress(host, port), PROBE_TIMEOUT_MS);
        return true;
      } catch (IOException ex) {
        return false;
      }
    }

    /**
     * A server that has opened its port but not yet started to accept connections (e.g. Tomcat
     * while deploying the web applications) does not answer, so an open port is not enough.
     */
    private boolean isServerUp() {
      try (Socket socket = new Socket()) {
        socket.connect(new InetSocketAddress(host, port), PROBE_TIMEOUT_MS);
        socket.setSoTimeout(PROBE_TIMEOUT_MS);
        if (tls) {
          SSLSocket sslSocket = (SSLSocket) trustAllContext().getSocketFactory()
              .createSocket(socket, host, port, true);
          try (sslSocket) {
            sslSocket.startHandshake();
          } catch (SocketTimeoutException ex) {
            return false;
          } catch (IOException ex) {
            // the server answered, e.g. with an alert because no client certificate was sent
            return true;
          }
        } else {
          socket.getOutputStream().write(("HEAD / HTTP/1.0\r\nHost: " + host + "\r\n\r\n")
              .getBytes(StandardCharsets.US_ASCII));
          socket.getOutputStream().flush();
          // -1: the server closed the connection, so it is up, too.
          socket.getInputStream().read();
        }
        return true;
      } catch (IOException ex) {
        return false;
      }
    }

    private static SSLContext trustAllContext() throws IOException {
      // only used to detect whether the server answers, no data is exchanged.
      TrustManager trustAll = new X509TrustManager() {
        @Override
        public void checkClientTrusted(X509Certificate[] chain, String authType) {
        }

        @Override
        public void checkServerTrusted(X509Certificate[] chain, String authType) {
        }

        @Override
        public X509Certificate[] getAcceptedIssuers() {
          return new X509Certificate[0];
        }
      };

      try {
        SSLContext context = SSLContext.getInstance("TLS");
        context.init(null, new TrustManager[] {trustAll}, null);
        return context;
      } catch (GeneralSecurityException ex) {
        throw new IOException("could not initialize TLS: " + ex.getMessage(), ex);
      }
    }
  }

  @Command(name = "exec", description = "execute terminal command", mixinStandardHelpOptions = true)
  static class ExecTerminalCommand extends XiCommand {

    @Parameters(index = "0", description = "Terminal command")
    private String command;

    @Option(names = "--ignore-error", description = "ignore non-zero exit")
    private boolean ignoreError;

    @Option(names = "--env", description = "environment variables")
    private String[] envs;

    @Option(names = {"--working-dir", "-w"}, description = "working directory")
    @Completion(DirPathCompleter.class)
    private String workingDir;

    @Override
    public void run() {
      try {
        List<String> args = splitCommand(IoUtil.resolvePath(null, command));
        ProcessBuilder pb = new ProcessBuilder(args);
        if (envs != null) {
          for (String env : envs) {
            int idx = env.indexOf('=');
            if (idx > 0) {
              String value = env.substring(idx + 1);
              if (value.contains("~/")) {
                value = IoUtil.expandFilepath(value);
              }
              pb.environment().put(env.substring(0, idx), value);
            }
          }
        }
        if (workingDir != null) {
          pb.directory(new File(expand(workingDir)));
        }

        Process process = pb.start();
        int status = process.waitFor();
        System.out.write(IoUtil.readAllBytes(process.getInputStream()));
        if (status != 0) {
          System.err.write(IoUtil.readAllBytes(process.getErrorStream()));
          if (!ignoreError) {
            throw new RuntimeException("process exited with status " + status);
          }
        }
      } catch (Exception ex) {
        throw new RuntimeException(ex.getMessage(), ex);
      }
    }

    private static List<String> splitCommand(String command) {
      List<String> tokens = new ArrayList<>();
      StringBuilder current = new StringBuilder();
      boolean inSingle = false;
      boolean inDouble = false;
      for (int i = 0; i < command.length(); i++) {
        char ch = command.charAt(i);
        if (ch == '\'' && !inDouble) {
          inSingle = !inSingle;
        } else if (ch == '"' && !inSingle) {
          inDouble = !inDouble;
        } else if (Character.isWhitespace(ch) && !inSingle && !inDouble) {
          if (current.length() > 0) {
            tokens.add(current.toString());
            current.setLength(0);
          }
        } else {
          current.append(ch);
        }
      }
      if (current.length() > 0) {
        tokens.add(current.toString());
      }
      return tokens;
    }
  }

  /**
   * Curl Runtime.
   *
   * @author Lijun Liao (xipki)
   */
  private static class CurlRuntime {

    private static final String DEFAULT_CURL_CONF = "xipki/etc/curl.json";

    private static Curl cachedCurl;

    private CurlRuntime() {
    }

    /**
     * Returns the lazily initialized curl runtime configured from shell home.
     *
     * @return configured curl instance
     */
    public static synchronized Curl get() {
      if (cachedCurl != null) {
        return cachedCurl;
      }

      String expanded = ShellUtil.resolveRequired(DEFAULT_CURL_CONF);

      DefaultCurl curl = new DefaultCurl();
      if (Path.of(expanded).toFile().isFile()) {
        curl.setConfFile(expanded);
      } else {
        curl.setConfFile(null);
        curl.setUseSslConf(false);
      }

      cachedCurl = curl;
      return curl;
    }

  }

}
