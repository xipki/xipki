// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.mtclog;

import org.xipki.codec.Base64;
import org.xipki.datasource.DataAccessException;
import org.xipki.datasource.DataSourceWrapper;
import org.xipki.pkix.mtc.TlogTiles.Landmark;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.ArrayList;
import java.util.List;

/**
 * Read-only access to the MTC database of the CA. A database user with only SELECT rights
 * is sufficient.
 *
 * @author Lijun Liao (xipki)
 */
class LogStore implements AutoCloseable {

  /**
   * An issuance log with its latest checkpoint.
   */
  static final class LogRow {

    /** Database ID. */
    final int id;

    final long treeSize;

    /** Timestamp of the CA signature. */
    final long time;

    /** Root hash, {@code null} if the log has no checkpoint. */
    final byte[] root;

    /** Signature of the CA cosigner, {@code null} if the log has no checkpoint. */
    final byte[] signature;

    private LogRow(int id, long treeSize, long time, byte[] root, byte[] signature) {
      this.id = id;
      this.treeSize = treeSize;
      this.time = time;
      this.root = root;
      this.signature = signature;
    }

  }

  /**
   * The published landmarks in descending order, without the implicit landmark 0.
   */
  static final class LandmarkRows {

    /** Number of the latest landmark, 0 if there is none. */
    long latest;

    final List<Landmark> list = new ArrayList<>();

  }

  private interface RowReader {

    void read(ResultSet rs) throws SQLException;

  }

  private final DataSourceWrapper datasource;

  LogStore(DataSourceWrapper datasource) {
    this.datasource = datasource;
  }

  @Override
  public void close() {
    datasource.close();
  }

  private void query(String sql, RowReader reader, Object... params) throws DataAccessException {
    Connection conn = datasource.getConnection();
    try (PreparedStatement ps = conn.prepareStatement(sql)) {
      for (int i = 0; i < params.length; i++) {
        Object param = params[i];
        if (param instanceof Integer) {
          ps.setInt(i + 1, (Integer) param);
        } else if (param instanceof Long) {
          ps.setLong(i + 1, (Long) param);
        } else {
          ps.setString(i + 1, (String) param);
        }
      }

      try (ResultSet rs = ps.executeQuery()) {
        while (rs.next()) {
          reader.read(rs);
        }
      }
    } catch (SQLException ex) {
      throw datasource.translate(sql, ex);
    } finally {
      datasource.returnConnection(conn);
    }
  }

  /**
   * Returns the log, active or not.
   * @return the log, {@code null} if the CA has no such log.
   */
  LogRow getLog(String caId, int logNumber) throws DataAccessException {
    LogRow[] ret = new LogRow[1];
    query("SELECT ID,TREE_SIZE,CP_TIME,CP_HASH,CP_SIG FROM MTC_LOG WHERE CA_TAID=? AND LOG_NO=?",
        rs -> {
          String root = rs.getString("CP_HASH");
          String sig = rs.getString("CP_SIG");
          ret[0] = new LogRow(rs.getInt("ID"), rs.getLong("TREE_SIZE"), rs.getLong("CP_TIME"),
              root == null ? null : Base64.decode(root), sig == null ? null : Base64.decode(sig));
        }, caId, logNumber);
    return ret[0];
  }

  /**
   * Returns the leaf hashes [start, end).
   * @throws IllegalStateException if one is missing.
   */
  List<byte[]> readLeafHashes(int logId, long start, long end) throws DataAccessException {
    return readEntryColumn("LHASH", logId, start, end);
  }

  /**
   * Returns the encoded MTCLogEntry structures [start, end).
   * @throws IllegalStateException if one is missing.
   */
  List<byte[]> readEntries(int logId, long start, long end) throws DataAccessException {
    return readEntryColumn("ENTRY", logId, start, end);
  }

  private List<byte[]> readEntryColumn(String column, int logId, long start, long end)
      throws DataAccessException {
    List<byte[]> ret = new ArrayList<>((int) (end - start));
    query("SELECT IDX," + column
        + " FROM MTC_ENTRY WHERE LOG_ID=? AND IDX>=? AND IDX<? ORDER BY IDX", rs -> {
          long index = rs.getLong("IDX");
          if (index != start + ret.size()) {
            throw new IllegalStateException("entry " + (start + ret.size()) + " is missing");
          }
          ret.add(Base64.decode(rs.getString(column)));
        }, logId, start, end);

    if (ret.size() != end - start) {
      throw new IllegalStateException("entry " + (start + ret.size()) + " is missing");
    }
    return ret;
  }

  /**
   * Returns the stored hashes of a tile of the level 1 or above.
   * @return the concatenated hashes, {@code null} if the tile is not stored.
   */
  byte[] readTile(int logId, int level, long index) throws DataAccessException {
    byte[][] ret = new byte[1][];
    query("SELECT HASHES FROM MTC_TILE WHERE LOG_ID=? AND TLEVEL=? AND TIDX=?",
        rs -> ret[0] = Base64.decode(rs.getString("HASHES")), logId, level, index);
    return ret[0];
  }

  /**
   * Returns the landmarks from the latest one to the latest expired one.
   * @param now the current time in seconds since the epoch.
   */
  LandmarkRows readLandmarks(int logId, long now) throws DataAccessException {
    LandmarkRows ret = new LandmarkRows();
    query("SELECT LM_NO,TREE_SIZE,EXPIRY FROM MTC_LANDMARK WHERE LOG_ID=? AND LM_NO>="
        + "(SELECT COALESCE(MAX(LM_NO),0) FROM MTC_LANDMARK WHERE LOG_ID=? AND EXPIRY<?)"
        + " ORDER BY LM_NO DESC", rs -> {
          long number = rs.getLong("LM_NO");
          if (ret.list.isEmpty()) {
            ret.latest = number;
          } else if (number != ret.latest - ret.list.size()) {
            throw new IllegalStateException(
                "landmark " + (ret.latest - ret.list.size()) + " is missing");
          }
          ret.list.add(new Landmark(rs.getLong("TREE_SIZE"), rs.getLong("EXPIRY")));
        }, logId, logId, now);
    return ret;
  }

}
