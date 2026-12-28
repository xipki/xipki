// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.ca.mgmt.db.port;

import org.xipki.codec.json.JsonBuilder;
import org.xipki.codec.json.JsonMap;
import org.xipki.codec.util.Args;
import org.xipki.codec.util.IoUtil;
import org.xipki.codec.util.StringUtil;
import org.xipki.codec.util.speed.ProcessLog;
import org.xipki.crypto.core.HashAlgo;
import org.xipki.datasource.DataAccessException;
import org.xipki.datasource.DataSourceWrapper;

import java.io.File;
import java.nio.file.Files;
import java.nio.file.StandardCopyOption;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;

/**
 * Exports the tables of the MTC database or of an ACME database.
 *
 * @author Lijun Liao (xipki)
 */
class TablesDbExporter extends DbPorter {

  private final PortDb db;

  private final int numRowsInBundle;

  private final int numRowsPerSelect;

  private final boolean resume;

  private final File processFile;

  private PortDb.Progress progress;

  /** The IDs of the logs (MTC only). */
  private List<Long> logIds;

  TablesDbExporter(DataSourceWrapper datasource, PortDb db, String destDir, int numRowsInBundle,
                   int numRowsPerSelect, boolean resume, AtomicBoolean stopMe)
      throws DataAccessException {
    super(datasource, destDir, stopMe);
    this.db = db;
    this.numRowsInBundle = Args.positive(numRowsInBundle, "numRowsInBundle");
    this.numRowsPerSelect = Args.positive(numRowsPerSelect, "numRowsPerSelect");
    this.resume = resume;
    this.processFile = new File(baseDir, EXPORT_PROCESS_LOG_FILENAME);
  }

  void export() throws Exception {
    List<PortDb.Table> tables = db.tables();
    assertTablesExist(datasource, connection, db);

    String fingerprint = null;
    if (db == PortDb.MTC) {
      assertNoRunningCa(datasource, connection);
      fingerprint = readLogs();
    }

    if (resume) {
      progress = PortDb.Progress.load(processFile, tables.size());
      assertLogsNotChanged(fingerprint);
    } else {
      progress = new PortDb.Progress(tables.size());
      progress.extra = fingerprint;
      progress.save(processFile);
    }

    System.out.println("exporting " + db + " database");
    try {
      while (progress.table < tables.size()) {
        exportTable(tables.get(progress.table));
        progress.nextTable();
        progress.save(processFile);
      }

      // The tables are not read in one transaction: a running server would lead to an
      // inconsistent export, for MTC to one which must not be used by a CA.
      for (int i = 0; i < tables.size(); i++) {
        long count = count(tables.get(i).name());
        if (count != progress.rows[i]) {
          throw changed("table " + tables.get(i).name() + " has " + count + " rows, but "
              + progress.rows[i] + " have been exported");
        }
      }

      if (db == PortDb.MTC) {
        assertNoRunningCa(datasource, connection);
        assertLogsNotChanged(readLogs());
      }
    } catch (Exception ex) {
      System.err.println("\ncould not export " + db + " database");
      throw ex;
    }

    JsonMap counts = new JsonMap();
    JsonMap bundles = new JsonMap();
    for (int i = 0; i < tables.size(); i++) {
      counts.put(tables.get(i).name(), progress.rows[i]);
      bundles.put(tables.get(i).name(), progress.bundles[i]);
    }

    JsonMap json = new JsonMap().put("version", PortDb.EXPORT_VERSION)
        .put("database", db.name()).put("dbSchemaVersion", dbSchemaVersion);
    if (db.withCertFormat()) {
      json.put("certFormat", certFormat.getCertFormat().name());
    }
    json.put("rows", counts).put("bundles", bundles);
    Files.write(new File(baseDir, db.filename()).toPath(),
        StringUtil.toUtf8Bytes(JsonBuilder.toPrettyJson(json)));
    IoUtil.deleteFile0(processFile);
    System.out.println(" exported " + db + " database");
  } // method export

  private void exportTable(PortDb.Table table) throws Exception {
    final int t = progress.table;
    IoUtil.mkdirs(new File(baseDir, table.name().toLowerCase()));
    System.out.println("exporting table " + table.name());
    ProcessLog processLog = new ProcessLog(count(table.name()) - progress.rows[t]);
    processLog.printHeader();

    File tmpFile = new File(baseDir, "tmp-bundle.zip");
    long[] lastKey = progress.lastKey;
    int logIndex = 0;
    if (table.perLog() && lastKey != null) {
      logIndex = logIds.indexOf(lastKey[0]);
      if (logIndex == -1) {
        throw changed("log " + lastKey[0] + " does not exist any more");
      }
    }

    boolean finished = table.perLog() && logIds.isEmpty();
    while (!finished) {
      // one bundle
      int numRows = 0;
      try (ZipOutputStream zip = getZipOutputStream(tmpFile)) {
        zip.putNextEntry(new ZipEntry(PortDb.ROWS_ENTRY));
        while (numRows < numRowsInBundle) {
          if (stopMe.get()) {
            throw new InterruptedException("interrupted by the user");
          }

          Long logId = table.perLog() ? logIds.get(logIndex) : null;
          boolean sameLog = lastKey != null && (logId == null || logId == lastKey[0]);
          List<Object[]> rows = readPage(table, logId, sameLog ? lastKey : null);
          for (Object[] row : rows) {
            zip.write(StringUtil.toUtf8Bytes(PortDb.encodeRow(row)));
            zip.write('\n');
          }

          if (!rows.isEmpty()) {
            numRows += rows.size();
            lastKey = table.keyOf(rows.get(rows.size() - 1));
          }

          if (rows.size() < numRowsPerSelect) {
            // no more rows, or no more rows of this log
            if (logId == null || ++logIndex == logIds.size()) {
              finished = true;
              break;
            }
          }
        }
        zip.closeEntry();
      } catch (Exception ex) {
        IoUtil.deleteFile0(tmpFile);
        System.err.println("\nexporting table " + table.name()
            + " has been cancelled due to error,\nplease continue with the option '--resume'");
        throw ex;
      }

      if (numRows == 0) {
        IoUtil.deleteFile0(tmpFile);
        break;
      }

      Files.move(tmpFile.toPath(),
          new File(baseDir, table.bundleFile(progress.bundles[t])).toPath(),
          StandardCopyOption.REPLACE_EXISTING);
      progress.bundles[t]++;
      progress.rows[t] += numRows;
      progress.lastKey = lastKey;
      progress.save(processFile);
      processLog.addNumProcessed(numRows);
      processLog.printStatus();
    }

    processLog.printTrailer();
    System.out.println(" exported " + progress.rows[t] + " rows of table " + table.name());
  } // method exportTable

  /**
   * Reads the next rows, ordered by the primary key.
   *
   * @param logId the log ID, null if the table does not belong to a log.
   * @param lastKey the primary key of the last row, null to start with the first row.
   */
  private List<Object[]> readPage(PortDb.Table table, Long logId, long[] lastKey)
      throws DataAccessException {
    StringBuilder sql = new StringBuilder(table.columnList()).append(" FROM ")
        .append(table.name());
    List<Long> params = new ArrayList<>(4);
    List<String> conditions = new ArrayList<>(3);
    int offset = 0;
    if (logId != null) {
      conditions.add(table.keys().get(0) + "=?");
      params.add(logId);
      offset = 1;
    }

    if (lastKey != null) {
      String key1 = table.keys().get(offset);
      if (table.keys().size() == offset + 1) {
        conditions.add(key1 + ">?");
        params.add(lastKey[offset]);
      } else {
        // two columns, written such that the index is used
        conditions.add(key1 + ">=?");
        params.add(lastKey[offset]);
        conditions.add("(" + key1 + ">? OR " + table.keys().get(offset + 1) + ">?)");
        params.add(lastKey[offset]);
        params.add(lastKey[offset + 1]);
      }
    }

    if (!conditions.isEmpty()) {
      sql.append(" WHERE ").append(String.join(" AND ", conditions));
    }

    String select = datasource.buildSelectFirstSql(numRowsPerSelect,
        String.join(",", table.keys()), sql.toString());
    PreparedStatement ps = prepareStatement(select);
    ResultSet rs = null;
    try {
      for (int i = 0; i < params.size(); i++) {
        ps.setLong(i + 1, params.get(i));
      }

      rs = ps.executeQuery();
      List<Object[]> rows = new ArrayList<>(numRowsPerSelect);
      while (rs.next()) {
        Object[] row = new Object[table.numColumns()];
        for (int i = 0; i < row.length; i++) {
          if (table.type(i) == PortDb.Type.TEXT) {
            row[i] = rs.getString(i + 1);
          } else {
            long v = rs.getLong(i + 1);
            row[i] = rs.wasNull() ? null : v;
          }
        }
        rows.add(row);
      }
      return rows;
    } catch (SQLException ex) {
      throw translate(select, ex);
    } finally {
      releaseResources(ps, rs);
    }
  } // method readPage

  /**
   * Reads the IDs of the logs.
   * @return the fingerprint of the table MTC_LOG, it changes with each checkpoint.
   */
  private String readLogs() throws DataAccessException {
    final String sql = "SELECT ID,LOG_NO,ACTIVE,TREE_SIZE,CP_TIME,CP_HASH,CA_TAID "
        + "FROM MTC_LOG ORDER BY ID";
    PreparedStatement ps = prepareStatement(sql);
    ResultSet rs = null;
    List<Long> ids = new ArrayList<>();
    StringBuilder text = new StringBuilder();
    try {
      rs = ps.executeQuery();
      while (rs.next()) {
        ids.add(rs.getLong(1));
        for (int i = 1; i <= 7; i++) {
          text.append(rs.getString(i)).append('|');
        }
        text.append('\n');
      }
    } catch (SQLException ex) {
      throw translate(sql, ex);
    } finally {
      releaseResources(ps, rs);
    }

    this.logIds = ids;
    return HashAlgo.SHA256.base64Hash(StringUtil.toUtf8Bytes(text.toString()));
  }

  private void assertLogsNotChanged(String fingerprint) throws DataAccessException {
    if (db == PortDb.MTC && !fingerprint.equals(progress.extra)) {
      throw changed("a CA has written to the issuance logs");
    }
  }

  private DataAccessException changed(String detail) {
    return new DataAccessException("database " + datasource.name() + " has been changed during "
        + "the export: " + detail + ". Stop the "
        + (db == PortDb.MTC ? "CA" : "gateway") + " and export again to an empty folder");
  }

  // ---------------------------------------------------- shared with TablesDbImporter

  static void assertTablesExist(DataSourceWrapper datasource, java.sql.Connection connection,
                                PortDb db) throws DataAccessException {
    List<String> names = new ArrayList<>();
    db.tables().forEach(t -> names.add(t.name()));
    if (db == PortDb.MTC) {
      names.addAll(Arrays.asList("MTC_TILE", "MTC_LEASE"));
    }

    for (String name : names) {
      if (!datasource.tableExists(connection, name)) {
        throw new DataAccessException("database " + datasource.name() + " is not an initialized "
            + db + " database: it has no table " + name);
      }
    }
  }

  /**
   * Checks that no CA holds an unexpired lease of its issuance logs.
   */
  static void assertNoRunningCa(DataSourceWrapper datasource, java.sql.Connection connection)
      throws DataAccessException {
    final String sql = "SELECT CA_TAID,OWNER,EXPIRY FROM MTC_LEASE WHERE EXPIRY>=?";
    PreparedStatement ps = null;
    ResultSet rs = null;
    try {
      ps = connection.prepareStatement(sql);
      ps.setLong(1, Instant.now().toEpochMilli());
      rs = ps.executeQuery();
      if (rs.next()) {
        throw new DataAccessException("the Merkle Tree CA " + rs.getString(1) + " is running ("
            + rs.getString(2) + "), stop it first. A CA that has been terminated without "
            + "releasing its lease blocks until " + Instant.ofEpochMilli(rs.getLong(3)));
      }
    } catch (SQLException ex) {
      throw datasource.translate(sql, ex);
    } finally {
      datasource.releaseResources(ps, rs, false);
    }
  }

}
