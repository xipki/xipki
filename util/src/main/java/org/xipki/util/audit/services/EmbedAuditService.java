// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.util.audit.services;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.xipki.codec.exception.InvalidConfException;
import org.xipki.codec.util.ConfPairs;
import org.xipki.codec.util.IoUtil;
import org.xipki.codec.util.StringUtil;
import org.xipki.util.audit.AuditEvent;
import org.xipki.util.audit.AuditLevel;
import org.xipki.util.audit.AuditService;
import org.xipki.util.audit.Audits;
import org.xipki.util.audit.PciAuditEvent;
import org.xipki.util.misc.DateUtil;
import org.xipki.util.misc.LogUtil;

import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.io.OutputStreamWriter;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZonedDateTime;
import java.time.format.DateTimeFormatter;
import java.util.Locale;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Embed Audit Service.
 *
 * @author Lijun Liao (xipki)
 */
public class EmbedAuditService implements AuditService {

  public static final String KEY_FILE = "file";

  public static final String KEY_SIZE = "size";

  private static final String DELIM = " | ";

  private static final Logger LOG = LoggerFactory.getLogger(EmbedAuditService.class);

  private static final DateTimeFormatter DTF =
      DateTimeFormatter.ofPattern("yyyy.MM.dd-HH:mm:ss.SSS");

  private final ZoneId timeZone = ZoneId.systemDefault();

  private File logDir;

  private String logFileNamePrefix;

  private String logFileNameSuffix;

  private Instant lastMsOfToday;

  private long maxFileSize;

  private OutputStreamWriter writer;

  private Path writerPath;

  private String writerFileCoreName;

  private final AtomicLong lastFlushed = new AtomicLong();

  public EmbedAuditService() {
  }

  @Override
  public void init(ConfPairs conf, String basedir) throws InvalidConfException {
    if (conf == null) {
      conf = new ConfPairs();
    }
    String str = conf.value(KEY_SIZE);

    final int mb = 1024 * 1024;

    if (str == null) {
      this.maxFileSize = 10 * mb; // 10 MB
    } else {
      str = str.trim().toLowerCase(Locale.ROOT);
      long unit = 1;
      if (str.endsWith("gb")) {
        unit = 1024L * mb;
      } else if (str.endsWith("mb")) {
        unit = mb;
      } else if (str.endsWith("kb")) {
        unit = 1024;
      }
      String number = (unit == 1) ? str : str.substring(0, str.length() - 2).trim();
      try {
        this.maxFileSize = Math.multiplyExact(Long.parseLong(number), unit);
      } catch (NumberFormatException | ArithmeticException ex) {
        throw new InvalidConfException("invalid size " + str);
      }

      if (this.maxFileSize < mb) {
        throw new InvalidConfException("invalid size " + str + ", at least 1mb");
      }
    }

    String logFilePath = conf.value(KEY_FILE);

    logFilePath = StringUtil.isBlank(logFilePath)
        ? "logs/audit.log" : StringUtil.resolveVariables(logFilePath);
    logFilePath = IoUtil.resolvePath(basedir, logFilePath);

    File logFile = new File(logFilePath).getAbsoluteFile();
    this.logDir = logFile.getParentFile();
    try {
      IoUtil.mkdirs(this.logDir);
    } catch (IOException e) {
      throw new InvalidConfException("error mkdirs for " + this.logDir.getPath());
    }

    String fileName = logFile.getName();
    int idx = fileName.lastIndexOf('.');
    logFileNameSuffix = idx == -1 ? "" : fileName.substring(idx);

    String prefix = idx == -1 ? fileName : fileName.substring(0, idx);
    this.logFileNamePrefix = prefix + "_";

    // analyze the existing log files
    ZonedDateTime now = ZonedDateTime.now();
    int yyyyMMddNow = DateUtil.getYyyyMMdd(now);
    this.lastMsOfToday = DateUtil.getLastMsOfDay(now);

    this.writer = buildWriter(yyyyMMddNow);
  }

  @Override
  public void logEvent(AuditEvent event) {
    storeLog(AuditService.AUDIT_EVENT, event.level(), event.toTextMessage());
  }

  @Override
  public void logEvent(PciAuditEvent event) {
    storeLog(AuditService.PCI_AUDIT_EVENT, event.level(), event.toTextMessage());
  }

  // synchronized: called by several threads, and the log file may be replaced
  protected synchronized void storeLog(int eventType, AuditLevel level, String message) {
    Instant date = Instant.now();

    String payload = DTF.format(date.atZone(timeZone)) + DELIM
                      + level.text() + DELIM + eventType + DELIM
                      + Audits.escapeLineBreaks(message);

    try {
      long size = Files.size(writerPath);
      if (date.isAfter(lastMsOfToday) || size >= maxFileSize) {
        Instant oldLastOfToday = lastMsOfToday;

        ZonedDateTime now = ZonedDateTime.ofInstant(date, ZoneId.systemDefault());
        int yyyyMMddNow = DateUtil.getYyyyMMdd(now);
        lastMsOfToday = DateUtil.getLastMsOfDay(now);
        writer.flush();
        writer.close();

        if (oldLastOfToday.equals(lastMsOfToday)) {
          for (int i = 1; ;i++) {
            File renameTo = new File(logDir, writerFileCoreName + "-" + i + logFileNameSuffix);
            if (!renameTo.exists()) {
              IoUtil.renameTo(writerPath.toFile(), renameTo);
              break;
            }
          }
        }

        writer = buildWriter(yyyyMMddNow);
      }

      writer.write(payload);
      writer.write('\n');

      long now = Clock.systemUTC().millis();
      if (now > lastFlushed.get() + 10000) { // 10 seconds
        writer.flush();
        lastFlushed.set(now);
      }
    } catch (Exception ex) {
      LogUtil.error(LOG, ex);
    }
  }

  private OutputStreamWriter buildWriter(int yyyyMMdd) {
    this.writerFileCoreName = buildFileCoreName(yyyyMMdd);
    File currentLogFile = new File(logDir, writerFileCoreName + logFileNameSuffix);
    OutputStream fw;
    try {
      fw = new FileOutputStream(currentLogFile, true);
    } catch (IOException ex) {
      throw new IllegalStateException("error opening file " + currentLogFile.getPath());
    }

    this.writerPath = currentLogFile.toPath();
    return new OutputStreamWriter(fw);
  }

  private String buildFileCoreName(int yyyyMMdd) {
    int year = yyyyMMdd / 10000;
    int month = yyyyMMdd % 10000 / 100;
    int day = yyyyMMdd % 100;
    String dateStr = year + "." + (month < 10 ? "0" + month : month)
                      + "." + (day < 10 ? "0" + day : day);
    return logFileNamePrefix + dateStr;
  }

  @Override
  public synchronized void close() throws Exception {
    if (writer != null) {
      writer.flush();
      writer.close();
    }
  }

}
