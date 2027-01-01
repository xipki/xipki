// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.ca.mgmt.db.port;

import org.xipki.ca.mgmt.db.DbCertFormat;
import org.xipki.codec.Base64;
import org.xipki.codec.json.JsonMap;
import org.xipki.codec.json.JsonParser;
import org.xipki.codec.util.Args;
import org.xipki.codec.util.IoUtil;
import org.xipki.codec.util.speed.ProcessLog;
import org.xipki.datasource.DataAccessException;
import org.xipki.datasource.DataSourceWrapper;
import org.xipki.datasource.SqlUtil;
import org.xipki.pkix.mtc.MerkleLog;
import org.xipki.pkix.mtc.MerkleTree;

import java.io.BufferedReader;
import java.io.File;
import java.io.IOException;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Types;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;

/**
 * Imports the tables of the MTC database or of an ACME database into an empty database.
 * <p>
 * The issuance logs are verified after the import: the entries are complete, their leaf hashes
 * are correct, and they lead to the hash of the latest checkpoint. The table MTC_TILE is
 * computed in the same step. The signatures are not verified, see the command mtc-log-verify.
 *
 * @author Lijun Liao (xipki)
 */
class TablesDbImporter extends DbPorter {

  private static final int ENTRIES_PER_SELECT = 1000;

  private final PortDb db;

  private final int numRowsPerCommit;

  private final boolean resume;

  private final boolean newLog;

  private final File processFile;

  private PortDb.Progress progress;

  /**
   * @param newLog MTC only: whether each CA continues with a new, empty log.
   */
  TablesDbImporter(DataSourceWrapper datasource, PortDb db, String srcDir, int numRowsPerCommit,
                   boolean resume, boolean newLog, AtomicBoolean stopMe)
      throws DataAccessException {
    super(datasource, srcDir, stopMe);
    this.db = db;
    this.numRowsPerCommit = Args.positive(numRowsPerCommit, "numRowsPerCommit");
    this.resume = resume;
    this.newLog = newLog;
    this.processFile = new File(baseDir, IMPORT_PROCESS_LOG_FILENAME);
  }

  void importToDb() throws Exception {
    List<PortDb.Table> tables = db.tables();
    File file = new File(baseDir, db.filename());
    if (!file.exists()) {
      throw new IOException("the folder is not an export of the " + db + " database, or the "
          + "export has not been finished: found no file " + file.getPath());
    }

    JsonMap json = JsonParser.parseMap(file.toPath(), false);
    int version = json.getNnInt("version");
    if (version != PortDb.EXPORT_VERSION) {
      throw new IOException("unsupported version " + version + " of the export");
    }

    TablesDbExporter.assertTablesExist(datasource, connection, db);
    if (db == PortDb.ACME) {
      assertNotTooShort("ACCOUNT", "DATA");
      assertNotTooShort("ORDER2", "AUTHZS");
    }

    int schemaVersion = json.getNnInt("dbSchemaVersion");
    if (schemaVersion != dbSchemaVersion) {
      throw new DataAccessException("schema version mismatch: the export has " + schemaVersion
          + ", but database " + datasource.name() + " has " + dbSchemaVersion);
    }

    if (db.withCertFormat()) {
      assertCertFormat(DbCertFormat.parse(json.getString("certFormat"), file.getPath()),
          file.getPath());
    }

    if (db == PortDb.MTC) {
      TablesDbExporter.assertNoRunningCa(datasource, connection);
    }

    if (resume) {
      progress = PortDb.Progress.load(processFile, tables.size());
    } else {
      for (PortDb.Table table : tables) {
        assertEmpty(table.name());
      }
      if (db == PortDb.MTC) {
        assertEmpty("MTC_TILE");
      }
      progress = new PortDb.Progress(tables.size());
    }

    if (newLog) {
      // kept if the import is resumed without this option
      progress.extra = "true";
    }
    progress.save(processFile);

    System.out.println("importing " + db + " database");
    JsonMap rows = json.getNnMap("rows");
    JsonMap bundles = json.getNnMap("bundles");
    try {
      while (progress.table < tables.size()) {
        PortDb.Table table = tables.get(progress.table);
        importTable(table, rows.getNnLong(table.name()), bundles.getNnInt(table.name()));
        progress.nextTable();
        progress.save(processFile);
      }

      if (db == PortDb.MTC) {
        verifyLogs();
        if ("true".equals(progress.extra)) {
          createNewLogs();
        }
      }
    } catch (Exception ex) {
      System.err.println("\ncould not import " + db + " database");
      throw ex;
    }

    IoUtil.deleteFile0(processFile);
    System.out.println(" imported " + db + " database");
  } // method importToDb

  /**
   * The ACME databases created with an earlier build have VARCHAR(2000) in columns which may need
   * more; the schema version is the same.
   */
  private void assertNotTooShort(String table, String column) throws DataAccessException {
    int length = datasource.varcharLength(connection, table, column);
    if (length > 0 && length <= 2000) {
      throw new DataAccessException("the column " + table + "." + column + " of database "
          + datasource.name() + " is too short (" + length + " characters): create the database "
          + "with the current SQL script");
    }
  }

  private void assertEmpty(String table) throws DataAccessException {
    if (count(table) != 0) {
      throw new DataAccessException("table " + table + " of database " + datasource.name()
          + " is not empty, the import needs an empty database");
    }
  }

  private void importTable(PortDb.Table table, long numRows, int numBundles) throws Exception {
    final int t = progress.table;
    System.out.println("importing table " + table.name());
    // rows committed after the process file has been written
    deleteRowsAfter(table, progress.lastKey);

    ProcessLog processLog = new ProcessLog(numRows - progress.rows[t]);
    processLog.printHeader();

    String sql = SqlUtil.buildInsertSql(table.name(), table.columnList());
    PreparedStatement ps = prepareStatement(sql);
    disableAutoCommit();
    try {
      while (progress.bundles[t] < numBundles) {
        importBundle(table, ps, sql, processLog);
        progress.bundles[t]++;
        progress.rowsInBundle = 0;
        progress.save(processFile);
      }
    } catch (Exception ex) {
      rollback();
      System.err.println("\nimporting table " + table.name()
          + " has been cancelled due to error,\nplease continue with the option '--resume'");
      throw ex;
    } finally {
      recoverAutoCommit();
      releaseResources(ps, null);
    }

    if (progress.rows[t] != numRows || count(table.name()) != numRows) {
      throw new DataAccessException("table " + table.name() + ": the export has " + numRows
          + " rows, but " + progress.rows[t] + " have been imported");
    }

    processLog.printTrailer();
    System.out.println(" imported " + numRows + " rows to table " + table.name());
  } // method importTable

  private void importBundle(PortDb.Table table, PreparedStatement ps, String sql,
                            ProcessLog processLog) throws Exception {
    final int t = progress.table;
    File file = new File(baseDir, table.bundleFile(progress.bundles[t]));
    try (ZipFile zip = new ZipFile(file)) {
      ZipEntry entry = zip.getEntry(PortDb.ROWS_ENTRY);
      if (entry == null) {
        throw new IOException("invalid file " + file.getPath());
      }

      try (BufferedReader reader = new BufferedReader(
          new InputStreamReader(zip.getInputStream(entry), StandardCharsets.UTF_8))) {
        for (int i = 0; i < progress.rowsInBundle; i++) {
          reader.readLine();
        }

        int batch = 0;
        Object[] lastRow = null;
        String line = reader.readLine();
        while (line != null) {
          if (stopMe.get()) {
            throw new InterruptedException("interrupted by the user");
          }

          lastRow = PortDb.decodeRow(table, line);
          addBatch(table, ps, sql, lastRow);
          batch++;
          line = reader.readLine();

          if (batch == numRowsPerCommit || line == null) {
            try {
              ps.executeBatch();
            } catch (SQLException ex) {
              throw translate(sql, ex);
            }
            commit("(commit import to table " + table.name() + ")");

            progress.rows[t] += batch;
            progress.rowsInBundle += batch;
            progress.lastKey = table.keyOf(lastRow);
            progress.save(processFile);
            processLog.addNumProcessed(batch);
            processLog.printStatus();
            batch = 0;
          }
        }
      }
    }
  } // method importBundle

  private void addBatch(PortDb.Table table, PreparedStatement ps, String sql, Object[] row)
      throws DataAccessException {
    try {
      for (int i = 0; i < row.length; i++) {
        PortDb.Type type = table.type(i);
        if (type == PortDb.Type.TEXT) {
          ps.setString(i + 1, (String) row[i]);
        } else if (type == PortDb.Type.LONG) {
          setLong(ps, i + 1, (Long) row[i]);
        } else {
          setInt(ps, i + 1, row[i] == null ? null : Math.toIntExact((Long) row[i]));
        }
      }
      ps.addBatch();
    } catch (SQLException ex) {
      throw translate(sql, ex);
    }
  }

  /**
   * Deletes the rows whose primary key is greater than the given one, all rows if it is null.
   */
  private void deleteRowsAfter(PortDb.Table table, long[] key) throws DataAccessException {
    StringBuilder sql = new StringBuilder("DELETE FROM ").append(table.name());
    List<Long> params = new ArrayList<>();
    if (key != null) {
      // K1>? OR (K1=? AND K2>?) OR (K1=? AND K2=? AND K3>?)
      sql.append(" WHERE ");
      for (int i = 0; i < key.length; i++) {
        sql.append(i == 0 ? "(" : " OR (");
        for (int j = 0; j < i; j++) {
          sql.append(table.keys().get(j)).append("=? AND ");
          params.add(key[j]);
        }
        sql.append(table.keys().get(i)).append(">?)");
        params.add(key[i]);
      }
    }
    executeUpdate(sql.toString(), params);
  }

  private int executeUpdate(String sql, List<Long> params) throws DataAccessException {
    PreparedStatement ps = prepareStatement(sql);
    try {
      for (int i = 0; i < params.size(); i++) {
        ps.setLong(i + 1, params.get(i));
      }
      return ps.executeUpdate();
    } catch (SQLException ex) {
      throw translate(sql, ex);
    } finally {
      releaseResources(ps, null);
    }
  }

  // ------------------------------------------------------------------- MTC

  /** A row of MTC_LOG. */
  private static final class Log {

    private long id;

    private String caTaid;

    private int number;

    private boolean active;

    private long treeSize;

    private String hash;

    @Override
    public String toString() {
      return "MTC log " + number + " of CA " + caTaid;
    }

  }

  private List<Log> readLogs() throws DataAccessException {
    final String sql = "SELECT ID,CA_TAID,LOG_NO,ACTIVE,TREE_SIZE,CP_HASH FROM MTC_LOG ORDER BY ID";
    PreparedStatement ps = prepareStatement(sql);
    ResultSet rs = null;
    try {
      rs = ps.executeQuery();
      List<Log> logs = new ArrayList<>();
      while (rs.next()) {
        Log log = new Log();
        log.id = rs.getLong(1);
        log.caTaid = rs.getString(2);
        log.number = rs.getInt(3);
        log.active = rs.getInt(4) == 1;
        log.treeSize = rs.getLong(5);
        log.hash = rs.getString(6);
        logs.add(log);
      }
      return logs;
    } catch (SQLException ex) {
      throw translate(sql, ex);
    } finally {
      releaseResources(ps, rs);
    }
  }

  private void verifyLogs() throws Exception {
    System.out.println("verifying the issuance logs and computing table MTC_TILE");
    executeUpdate("DELETE FROM MTC_TILE", List.of());
    disableAutoCommit();
    try {
      for (Log log : readLogs()) {
        long size = verifyLog(log);
        commit("(commit import to table MTC_TILE)");
        System.out.println(" verified " + log + ": " + size + " entries, checkpoint size "
            + log.treeSize);
      }
    } catch (Exception ex) {
      rollback();
      throw ex;
    } finally {
      recoverAutoCommit();
    }
  }

  private long verifyLog(Log log) throws Exception {
    MerkleLog tree = new MerkleLog((start, end) -> {
      throw new IllegalStateException("the leaf hashes shall not be read again");
    });

    final String sql = datasource.buildSelectFirstSql(ENTRIES_PER_SELECT, "IDX",
        "IDX,LHASH,ENTRY FROM MTC_ENTRY WHERE LOG_ID=? AND IDX>=?");
    PreparedStatement ps = prepareStatement(sql);
    try {
      while (true) {
        if (stopMe.get()) {
          throw new InterruptedException("interrupted by the user");
        }

        List<byte[]> hashes = new ArrayList<>(ENTRIES_PER_SELECT);
        ps.setLong(1, log.id);
        ps.setLong(2, tree.size());
        try (ResultSet rs = ps.executeQuery()) {
          while (rs.next()) {
            long index = tree.size() + hashes.size();
            if (rs.getLong(1) != index) {
              throw new DataAccessException(log + ": entry " + index + " is missing");
            }

            byte[] hash = Base64.decode(rs.getString(2));
            if (!Arrays.equals(hash, MerkleTree.leafHash(Base64.decode(rs.getString(3))))) {
              throw new DataAccessException(log + ": wrong leaf hash of entry " + index);
            }
            hashes.add(hash);
          }
        }

        if (hashes.isEmpty()) {
          break;
        }

        // the checkpoint may be in the middle of the page
        long toCheckpoint = log.treeSize - tree.size();
        if (toCheckpoint > 0 && toCheckpoint <= hashes.size()) {
          append(log, tree, hashes.subList(0, (int) toCheckpoint));
          if (log.hash == null
              || !Arrays.equals(Base64.decode(log.hash), tree.rootHash())) {
            throw new DataAccessException(log + ": the entries are not consistent with the "
                + "checkpoint of size " + log.treeSize);
          }
          append(log, tree, hashes.subList((int) toCheckpoint, hashes.size()));
        } else {
          append(log, tree, hashes);
        }
        commit("(commit import to table MTC_TILE)");
      }
    } catch (SQLException ex) {
      throw translate(sql, ex);
    } finally {
      releaseResources(ps, null);
    }

    if (tree.size() < log.treeSize) {
      throw new DataAccessException(log + ": the checkpoint has the size " + log.treeSize
          + ", but the log has only " + tree.size() + " entries");
    }

    // the incomplete last tile of each level
    insertTiles(log, tree.edgeTiles());
    return tree.size();
  } // method verifyLog

  private void append(Log log, MerkleLog tree, List<byte[]> hashes) throws DataAccessException {
    List<MerkleLog.Tile> tiles = new ArrayList<>();
    for (MerkleLog.Tile tile : tree.tilesAfter(hashes)) {
      if (tile.isComplete()) {
        tiles.add(tile);
      }
    }
    insertTiles(log, tiles);
    hashes.forEach(tree::append);
  }

  private void insertTiles(Log log, List<MerkleLog.Tile> tiles) throws DataAccessException {
    if (tiles.isEmpty()) {
      return;
    }

    final String sql = SqlUtil.buildInsertSql("MTC_TILE", "LOG_ID,TLEVEL,TIDX,HASHES");
    PreparedStatement ps = prepareStatement(sql);
    try {
      for (MerkleLog.Tile tile : tiles) {
        ps.setLong(1, log.id);
        ps.setInt(2, tile.level());
        ps.setLong(3, tile.index());
        ps.setString(4, Base64.encodeToString(tile.encoded()));
        ps.addBatch();
      }
      ps.executeBatch();
    } catch (SQLException ex) {
      throw translate(sql, ex);
    } finally {
      releaseResources(ps, null);
    }
  }

  /**
   * Creates the next log of each CA as active log, in one transaction for all CAs.
   */
  private void createNewLogs() throws Exception {
    long id = max("MTC_LOG", "ID");
    final String sql = SqlUtil.buildInsertSql("MTC_LOG",
        "ID,CA_TAID,LOG_NO,ACTIVE,TREE_SIZE,CP_TIME");
    disableAutoCommit();
    PreparedStatement ps = prepareStatement(sql);
    try {
      for (Log log : readLogs()) {
        if (!log.active) {
          continue;
        }

        if (log.number >= 0xFFFF) {
          throw new DataAccessException(log + ": log number exceeds 65535");
        }

        executeUpdate("UPDATE MTC_LOG SET ACTIVE=0 WHERE ID=?", List.of(log.id));
        ps.setLong(1, ++id);
        ps.setString(2, log.caTaid);
        ps.setInt(3, log.number + 1);
        ps.setInt(4, 1);
        ps.setLong(5, 0);
        ps.setNull(6, Types.BIGINT);
        ps.executeUpdate();
        System.out.println(" CA " + log.caTaid + " continues with the new log "
            + (log.number + 1));
      }
      commit("(commit new logs)");
    } catch (SQLException ex) {
      rollback();
      throw translate(sql, ex);
    } catch (Exception ex) {
      rollback();
      throw ex;
    } finally {
      recoverAutoCommit();
      releaseResources(ps, null);
    }
  }

}
