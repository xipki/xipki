// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.util.extra.audit.services;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.xipki.util.conf.ConfPairs;
import org.xipki.util.conf.InvalidConfException;
import org.xipki.util.extra.misc.DateUtil;
import org.xipki.util.extra.misc.LogUtil;
import org.xipki.util.io.IoUtil;
import org.xipki.util.misc.StringUtil;

import java.io.File;
import java.io.IOException;
import java.io.RandomAccessFile;
import java.nio.charset.Charset;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZonedDateTime;
import java.util.StringTokenizer;
import java.util.TreeSet;

/**
 * File Mac Audit Service.
 *
 * @author Lijun Liao (xipki)
 */
public class FileMacAuditService extends MacAuditService {

  private static final Logger LOG = LoggerFactory.getLogger(FileMacAuditService.class);

  public static final String KEY_FILE = "file";

  private File logDir;

  private String logFileNamePrefix;

  private String logFileNameSuffix;

  private Instant lastMsOfToday;

  /**
   * Not a FileChannel (also not the one of a stream): it is closed if the thread is interrupted,
   * and no further entry could be stored.
   */
  private RandomAccessFile logFile;

  /**
   * Size of the log file before an entry that could not be written completely, otherwise -1.
   */
  private long validSize = -1;

  private Path integrityFilePath;

  public FileMacAuditService() {
  }

  /*
    If there is no previous log line, the previous id is 0, and previous tag
    is empty.
   */
  @Override
  protected void storeLog(
      Instant date, long thisId, int eventType, String levelText,
      long previousId, String message, String thisTag) {
    String logLine = formatDate(date) + DELIM + levelText + DELIM + eventType
        + DELIM + shardId + DELIM + thisId + DELIM + previousId
        + DELIM + thisTag + DELIM + message;

    try {
      prepareLogFile(date);

      long size = logFile.length();
      logFile.seek(size);
      // not buffered: an error is reported for this entry, not for a later one
      validSize = size;
      logFile.write((logLine + "\n").getBytes(Charset.defaultCharset()));
      validSize = -1;
    } catch (Exception ex) {
      LogUtil.error(LOG, ex, "could not store the audit entry " + thisId);
      throw new IllegalStateException("could not store the audit entry " + thisId, ex);
    }
  }

  /**
   * Removes the rest of an entry that could not be written completely, and changes to the log
   * file of the given date. If this fails, it is tried again with the next entry.
   */
  private void prepareLogFile(Instant date) throws IOException {
    removeIncompleteEntry();

    if (date.isAfter(lastMsOfToday)) {
      ZonedDateTime now = ZonedDateTime.ofInstant(date, ZoneId.systemDefault());
      // first open the new file: the old one stays open if this fails
      RandomAccessFile newFile = openLogFile(DateUtil.getYyyyMMdd(now));
      RandomAccessFile oldFile = logFile;
      logFile = newFile;
      lastMsOfToday = DateUtil.getLastMsOfDay(now);
      try {
        oldFile.close();
      } catch (IOException ex) {
        LogUtil.warn(LOG, ex, "could not close the old audit log file");
      }
    }
  }

  private void removeIncompleteEntry() throws IOException {
    if (validSize >= 0) {
      logFile.setLength(validSize);
      validSize = -1;
    }
  }

  // synchronized as logEvent(): changes the log file
  @Override
  protected synchronized boolean checkStore() {
    try {
      prepareLogFile(Instant.now());
      return true;
    } catch (IOException ex) {
      throw new IllegalStateException(ex);
    }
  }

  @Override
  protected void storeIntegrity(String integrityText) {
    if (integrityText != null) {
      // replaced as a whole: the old text is kept if the new one cannot be written, e.g. if the
      // disk is full
      Path tmpFile = integrityFilePath.resolveSibling(integrityFilePath.getFileName() + ".tmp");
      try {
        Files.write(tmpFile, integrityText.getBytes(StandardCharsets.UTF_8));
        Files.move(tmpFile, integrityFilePath, StandardCopyOption.REPLACE_EXISTING);
      } catch (IOException ex) {
        throw new IllegalStateException(ex);
      }
    }
  }

  @Override
  protected void doExtraInit(ConfPairs confPairs) throws InvalidConfException {
    String filePath = confPairs.value(KEY_FILE);
    if (StringUtil.isBlank(filePath)) {
      throw new IllegalArgumentException("property " + KEY_FILE + " not defined");
    }
    filePath = IoUtil.expandFilepath(StringUtil.resolveVariables(filePath), true);

    File confFile = new File(filePath).getAbsoluteFile();
    this.logDir = confFile.getParentFile();
    try {
      IoUtil.mkdirs(this.logDir);
    } catch (IOException e) {
      throw new InvalidConfException("error mkdirs for " + this.logDir.getPath());
    }

    String fileName = confFile.getName();
    int idx = fileName.lastIndexOf('.');
    logFileNameSuffix = idx == -1 ? "" : fileName.substring(idx);

    String prefix = idx == -1 ? fileName : fileName.substring(0, idx);

    if (shardId != 0) {
      prefix += "-" + shardId;
    }
    this.logFileNamePrefix = prefix + "_";

    // analyze the existing log files
    ZonedDateTime now = ZonedDateTime.now();

    int yyyyMMddNow = DateUtil.getYyyyMMdd(now);
    this.lastMsOfToday = DateUtil.getLastMsOfDay(now);

    File[] existingLogFiles = logDir.listFiles();
    TreeSet<Integer> logDays = new TreeSet<>();
    if (existingLogFiles != null) {
      for (File f : existingLogFiles) {
        String fName = f.getName();
        if (!(f.isFile() && fName.startsWith(logFileNamePrefix)
              && fName.endsWith(logFileNameSuffix)
              && fName.length() == logFileNamePrefix.length() + 10 + logFileNameSuffix.length())) {
          continue;
        }

        int startOffset = logFileNamePrefix.length();
        String ds = f.getName().substring(startOffset, startOffset + 10);
        int yyyyMMdd;
        try {
          yyyyMMdd = Integer.parseInt(
              ds.substring(0, 4) + ds.substring(5, 7) + ds.substring(8, 10));
        } catch (Exception ex) {
          LOG.warn("could not parse name of file {}, ignore it", f.getAbsolutePath());
          continue;
        }

        if (yyyyMMdd > yyyyMMddNow) {
          throw new IllegalStateException("audit file " + f.getAbsolutePath()
                  + " is generated after " + yyyyMMddNow + ", this is not allowed.");
        }
        logDays.add(yyyyMMdd);
      }
    }

    this.integrityFilePath = new File(logDir,
        this.logFileNamePrefix.substring(0, this.logFileNamePrefix.length() - 1) +
        ".integrity").toPath();

    File integrityFile = integrityFilePath.toFile();
    String integrityText;
    try {
      integrityText = integrityFile.exists()
          ? IoUtil.readLastNonBlankLine(integrityFile) : null;
    } catch (IOException ex) {
      throw new IllegalStateException("error reading " + integrityFile.getPath(), ex);
    }

    // The log file is created at the start of the service: it is empty if nothing has been
    // logged since then. The last entry is in the latest file which is not empty.
    String lastLine = "";
    for (Integer logDay : logDays.descendingSet()) {
      File file = new File(logDir, buildFilename(logDay));
      try {
        lastLine = IoUtil.readLastNonBlankLine(file);
      } catch (IOException e) {
        throw new IllegalStateException("error while reading " + file.getPath());
      }

      if (!lastLine.isEmpty()) {
        break;
      }
    }

    if (!lastLine.isEmpty()) {
      StringTokenizer tokenizer = new StringTokenizer(lastLine, DELIM);
      int count = tokenizer.countTokens();
      String[] tokens = new String[count];
      for (int i = 0; i < count; i++) {
        tokens[i] = tokenizer.nextToken();
      }

      int previousId = Integer.parseInt(tokens[4]);
      if (previousId < 1) {
        throw new IllegalStateException("invalid previous id " + tokens[5]);
      }

      id.set(previousId);
      previousTag = tokens[6];
    }

    verify(id.get(), previousTag, integrityText, confPairs);
    this.logFile = openLogFile(yyyyMMddNow);
  }

  private RandomAccessFile openLogFile(int yyyyMMdd) {
    File currentLogFile = new File(logDir, buildFilename(yyyyMMdd));
    try {
      return new RandomAccessFile(currentLogFile, "rw");
    } catch (IOException ex) {
      throw new IllegalStateException("error opening file " + currentLogFile.getPath(), ex);
    }
  }

  private String buildFilename(int yyyyMMdd) {
    int year = yyyyMMdd / 10000;
    int month = yyyyMMdd % 10000 / 100;
    int day = yyyyMMdd % 100;
    String dateStr = year + "." + (month < 10 ? "0" + month : month)
                      + "." + (day < 10 ? "0" + day : day);
    return logFileNamePrefix + dateStr + logFileNameSuffix;
  }

  @Override
  public void doClose() throws Exception {
    if (logFile != null) {
      try {
        // otherwise the next start would read it as the last entry
        removeIncompleteEntry();
      } finally {
        logFile.close();
      }
    }
  }

}
