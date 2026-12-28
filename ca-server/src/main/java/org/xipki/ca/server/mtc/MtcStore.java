// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.ca.server.mtc;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.xipki.codec.Base64;
import org.xipki.codec.util.Args;
import org.xipki.datasource.DataAccessException;
import org.xipki.datasource.DataSourceWrapper;
import org.xipki.pkix.mtc.MerkleLog;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Collections;
import java.util.List;
import java.util.function.BiConsumer;
import java.util.function.Consumer;

/**
 * Access to the MTC database (tables MTC_LOG, MTC_ENTRY, MTC_TILE, MTC_PENDING, MTC_SUBTREE,
 * MTC_LANDMARK and MTC_LEASE).
 *
 * @author Lijun Liao (xipki)
 */
public class MtcStore {

  /**
   * State of an issuance log.
   */
  public static final class LogInfo {

    final int id;

    final int logNumber;

    final long treeSize;

    final long checkpointTime;

    final byte[] checkpointHash;

    /**
     * Length of the checkpoint cosignature, 0 if there is no checkpoint.
     */
    final int signatureLength;

    LogInfo(int id, int logNumber, long treeSize, long checkpointTime, byte[] checkpointHash,
            int signatureLength) {
      this.id = id;
      this.logNumber = logNumber;
      this.treeSize = treeSize;
      this.checkpointTime = checkpointTime;
      this.checkpointHash = checkpointHash;
      this.signatureLength = signatureLength;
    }

    public int logNumber() {
      return logNumber;
    }

  }

  /**
   * A log entry.
   */
  public static final class EntryRow {

    final long index;

    final int type;

    final byte[] leafHash;

    final byte[] entry;

    final MtcLog.EntryMeta meta;

    public EntryRow(long index, int type, byte[] leafHash, byte[] entry, MtcLog.EntryMeta meta) {
      this.index = index;
      this.type = type;
      this.leafHash = leafHash;
      this.entry = entry;
      this.meta = meta;
    }

  }

  /**
   * A pending certificate entry (MTC_PENDING) with the data to rebuild its certificate.
   */
  public static final class PendingEntry {

    final long index;

    final byte[] entry;

    final MtcLog.EntryMeta meta;

    PendingEntry(long index, byte[] entry, MtcLog.EntryMeta meta) {
      this.index = index;
      this.entry = entry;
      this.meta = meta;
    }

  }

  /**
   * A signed subtree.
   */
  public static final class SubtreeRow {

    final long start;

    final long end;

    final byte[] hash;

    final byte[] signature;

    /**
     * External cosignatures, encoded as in MTCProof, or {@code null}.
     */
    final byte[] cosignatures;

    public SubtreeRow(long start, long end, byte[] hash, byte[] signature, byte[] cosignatures) {
      this.start = start;
      this.end = end;
      this.hash = hash;
      this.signature = signature;
      this.cosignatures = cosignatures;
    }

  }

  /**
   * A landmark.
   */
  public static final class Landmark {

    final long number;

    final long treeSize;

    final long expiry;

    public Landmark(long number, long treeSize, long expiry) {
      this.number = number;
      this.treeSize = treeSize;
      this.expiry = expiry;
    }

    public long number() {
      return number;
    }

    public long treeSize() {
      return treeSize;
    }

    public long expiry() {
      return expiry;
    }

  }

  private static final Logger LOG = LoggerFactory.getLogger(MtcStore.class);

  private static final int READ_CHUNK = 10000;

  private static final String SQL_RENEW_LEASE =
      "UPDATE MTC_LEASE SET EXPIRY=? WHERE CA_TAID=? AND OWNER=?";

  private final DataSourceWrapper datasource;

  public MtcStore(DataSourceWrapper datasource) {
    this.datasource = Args.notNull(datasource, "datasource");
  }

  private DataAccessException translate(String sql, SQLException ex) {
    return datasource.translate(sql, ex);
  }

  /**
   * Returns the active log of the CA, creates log number 1 if the CA has no log.
   * @param caTaid the CA ID.
   * @return the active log.
   * @throws DataAccessException if database error occurs.
   */
  public LogInfo getOrCreateActiveLog(String caTaid) throws DataAccessException {
    LogInfo info = getActiveLog(caTaid);
    if (info != null) {
      return info;
    }

    return createLog(caTaid, 1, null, 0);
  }

  public LogInfo getActiveLog(String caTaid) throws DataAccessException {
    String sql = "SELECT ID,LOG_NO,TREE_SIZE,CP_TIME,CP_HASH,CP_SIG FROM MTC_LOG "
        + "WHERE CA_TAID=? AND ACTIVE=1";
    Connection conn = datasource.getConnection();
    try (PreparedStatement ps = conn.prepareStatement(sql)) {
      ps.setString(1, caTaid);
      try (ResultSet rs = ps.executeQuery()) {
        if (!rs.next()) {
          return null;
        }

        String hash = rs.getString("CP_HASH");
        String sig = rs.getString("CP_SIG");
        return new LogInfo(rs.getInt("ID"), rs.getInt("LOG_NO"), rs.getLong("TREE_SIZE"),
            rs.getLong("CP_TIME"), hash == null ? null : Base64.decode(hash),
            sig == null ? 0 : Base64.decode(sig).length);
      }
    } catch (SQLException ex) {
      throw translate(sql, ex);
    } finally {
      datasource.returnConnection(conn);
    }
  }

  /**
   * Deactivates the current log and creates the next one, and renews the lease, in one
   * transaction. Nothing is changed if the lease is held by another CA instance.
   * @param caTaid the CA ID.
   * @param leaseOwner identifier of this CA instance.
   * @param leaseExpiry the new expiry of the lease, in milliseconds.
   * @return the new log, {@code null} if this instance does not hold the lease.
   * @throws DataAccessException if database error occurs.
   */
  public synchronized LogInfo createNextLog(String caTaid, String leaseOwner, long leaseExpiry)
      throws DataAccessException {
    Args.notNull(leaseOwner, "leaseOwner");
    LogInfo current = getActiveLog(caTaid);
    int nextLogNumber = current == null ? 1 : current.logNumber + 1;
    if (nextLogNumber > 0xFFFF) {
      throw new DataAccessException("log number exceeds 65535");
    }

    return createLog(caTaid, nextLogNumber, leaseOwner, leaseExpiry);
  }

  /** The lease is not checked if {@code leaseOwner} is {@code null}. */
  private synchronized LogInfo createLog(
      String caTaid, int logNumber, String leaseOwner, long leaseExpiry)
      throws DataAccessException {
    Connection conn = datasource.getConnection();
    String sql = null;
    try {
      boolean autoCommit = conn.getAutoCommit();
      conn.setAutoCommit(false);
      try {
        if (leaseOwner != null) {
          sql = SQL_RENEW_LEASE;
          try (PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setLong(1, leaseExpiry);
            ps.setString(2, caTaid);
            ps.setString(3, leaseOwner);
            if (ps.executeUpdate() != 1) {
              conn.rollback();
              return null;
            }
          }
        }

        sql = "UPDATE MTC_LOG SET ACTIVE=0 WHERE CA_TAID=?";
        try (PreparedStatement ps = conn.prepareStatement(sql)) {
          ps.setString(1, caTaid);
          ps.executeUpdate();
        }

        int id = (int) datasource.getMax(conn, "MTC_LOG", "ID") + 1;
        sql = "INSERT INTO MTC_LOG (ID,CA_TAID,LOG_NO,ACTIVE,TREE_SIZE) VALUES (?,?,?,1,0)";
        try (PreparedStatement ps = conn.prepareStatement(sql)) {
          ps.setInt(1, id);
          ps.setString(2, caTaid);
          ps.setInt(3, logNumber);
          ps.executeUpdate();
        }

        conn.commit();
        return new LogInfo(id, logNumber, 0, 0, null, 0);
      } catch (SQLException | DataAccessException ex) {
        conn.rollback();
        throw ex;
      } finally {
        conn.setAutoCommit(autoCommit);
      }
    } catch (SQLException ex) {
      throw translate(sql, ex);
    } finally {
      datasource.returnConnection(conn);
    }
  }

  /**
   * Returns the number of entries (max(IDX) + 1).
   * @param logId the log ID (database ID).
   * @return the number of entries.
   * @throws DataAccessException if database error occurs.
   */
  public long getEntryCount(int logId) throws DataAccessException {
    String sql = "SELECT MAX(IDX) FROM MTC_ENTRY WHERE LOG_ID=?";
    Connection conn = datasource.getConnection();
    try (PreparedStatement ps = conn.prepareStatement(sql)) {
      ps.setInt(1, logId);
      try (ResultSet rs = ps.executeQuery()) {
        if (!rs.next()) {
          return 0;
        }
        long max = rs.getLong(1);
        return rs.wasNull() ? 0 : max + 1;
      }
    } catch (SQLException ex) {
      throw translate(sql, ex);
    } finally {
      datasource.returnConnection(conn);
    }
  }

  /**
   * Reads the leaf hashes [start, end) in ascending order.
   * @param logId the log ID (database ID).
   * @param start start index.
   * @param end end index.
   * @param consumer consumer of the leaf hashes.
   * @throws DataAccessException if database error occurs, or if entries are missing.
   */
  public void readLeafHashes(int logId, long start, long end, Consumer<byte[]> consumer)
      throws DataAccessException {
    String sql = "SELECT IDX,LHASH FROM MTC_ENTRY WHERE LOG_ID=? AND IDX>=? AND IDX<? ORDER BY IDX";
    long expected = start;
    Connection conn = datasource.getConnection();
    try (PreparedStatement ps = conn.prepareStatement(sql)) {
      for (long chunkStart = start; chunkStart < end; chunkStart += READ_CHUNK) {
        long chunkEnd = Math.min(end, chunkStart + READ_CHUNK);
        ps.setInt(1, logId);
        ps.setLong(2, chunkStart);
        ps.setLong(3, chunkEnd);
        try (ResultSet rs = ps.executeQuery()) {
          while (rs.next()) {
            long idx = rs.getLong("IDX");
            if (idx != expected) {
              throw new DataAccessException("missing MTC entry " + expected + " in log " + logId);
            }
            consumer.accept(Base64.decode(rs.getString("LHASH")));
            expected++;
          }
        }
      }
    } catch (SQLException ex) {
      throw translate(sql, ex);
    } finally {
      datasource.returnConnection(conn);
    }

    if (expected != end) {
      throw new DataAccessException("missing MTC entry " + expected + " in log " + logId);
    }
  }

  /**
   * Reads the entries [start, end) in ascending order.
   * @param logId the log ID (database ID).
   * @param start start index.
   * @param end end index.
   * @param consumer consumer of the index and the encoded MTCLogEntry.
   * @throws DataAccessException if database error occurs.
   */
  public void readEntries(int logId, long start, long end, BiConsumer<Long, byte[]> consumer)
      throws DataAccessException {
    String sql = "SELECT IDX,ENTRY FROM MTC_ENTRY WHERE LOG_ID=? AND IDX>=? AND IDX<? ORDER BY IDX";
    Connection conn = datasource.getConnection();
    try (PreparedStatement ps = conn.prepareStatement(sql)) {
      for (long chunkStart = start; chunkStart < end; chunkStart += READ_CHUNK) {
        ps.setInt(1, logId);
        ps.setLong(2, chunkStart);
        ps.setLong(3, Math.min(end, chunkStart + READ_CHUNK));
        try (ResultSet rs = ps.executeQuery()) {
          while (rs.next()) {
            consumer.accept(rs.getLong("IDX"), Base64.decode(rs.getString("ENTRY")));
          }
        }
      }
    } catch (SQLException ex) {
      throw translate(sql, ex);
    } finally {
      datasource.returnConnection(conn);
    }
  }

  public List<byte[]> readLeafHashes(int logId, long start, long end)
      throws DataAccessException {
    List<byte[]> list = new ArrayList<>((int) (end - start));
    readLeafHashes(logId, start, end, list::add);
    return list;
  }

  /**
   * Reads an entry.
   * @param logId the log ID (database ID).
   * @param index index of the entry.
   * @return the encoded MTCLogEntry, or {@code null} if not present.
   * @throws DataAccessException if database error occurs.
   */
  public byte[] getEntry(int logId, long index) throws DataAccessException {
    String sql = "SELECT ENTRY FROM MTC_ENTRY WHERE LOG_ID=? AND IDX=?";
    Connection conn = datasource.getConnection();
    try (PreparedStatement ps = conn.prepareStatement(sql)) {
      ps.setInt(1, logId);
      ps.setLong(2, index);
      try (ResultSet rs = ps.executeQuery()) {
        return rs.next() ? Base64.decode(rs.getString(1)) : null;
      }
    } catch (SQLException ex) {
      throw translate(sql, ex);
    } finally {
      datasource.returnConnection(conn);
    }
  }

  /**
   * Reads the entries [start, end) with their stored leaf hashes in ascending order.
   * @param logId the log ID (database ID).
   * @param start start index.
   * @param end end index.
   * @param consumer consumer of the index, the stored leaf hash and the encoded MTCLogEntry.
   * @throws DataAccessException if database error occurs, or if entries are missing.
   */
  public void readEntriesWithLeafHashes(int logId, long start, long end,
                                        EntryConsumer consumer) throws DataAccessException {
    String sql = "SELECT IDX,LHASH,ENTRY FROM MTC_ENTRY WHERE LOG_ID=? AND IDX>=? AND IDX<? "
        + "ORDER BY IDX";
    long expected = start;
    Connection conn = datasource.getConnection();
    try (PreparedStatement ps = conn.prepareStatement(sql)) {
      for (long chunkStart = start; chunkStart < end; chunkStart += READ_CHUNK) {
        ps.setInt(1, logId);
        ps.setLong(2, chunkStart);
        ps.setLong(3, Math.min(end, chunkStart + READ_CHUNK));
        try (ResultSet rs = ps.executeQuery()) {
          while (rs.next()) {
            long idx = rs.getLong("IDX");
            if (idx != expected) {
              throw new DataAccessException("missing MTC entry " + expected + " in log " + logId);
            }
            consumer.accept(idx, Base64.decode(rs.getString("LHASH")),
                Base64.decode(rs.getString("ENTRY")));
            expected++;
          }
        }
      }
    } catch (SQLException ex) {
      throw translate(sql, ex);
    } finally {
      datasource.returnConnection(conn);
    }

    if (expected != end) {
      throw new DataAccessException("missing MTC entry " + expected + " in log " + logId);
    }
  }

  /**
   * Consumer of an entry with its stored leaf hash.
   */
  public interface EntryConsumer {

    void accept(long index, byte[] leafHash, byte[] entry);

  }

  /**
   * Reads a tile of the level 1 or above.
   * @param logId the log ID (database ID).
   * @param level level of the tile.
   * @param index index of the tile in its level.
   * @return the hashes of the tile, {@code null} if not stored or if the stored value cannot be
   *         decoded: the tile can be rebuilt from the leaf hashes.
   * @throws DataAccessException if database error occurs.
   */
  public List<byte[]> readTile(int logId, int level, long index) throws DataAccessException {
    String sql = "SELECT HASHES FROM MTC_TILE WHERE LOG_ID=? AND TLEVEL=? AND TIDX=?";
    Connection conn = datasource.getConnection();
    try (PreparedStatement ps = conn.prepareStatement(sql)) {
      ps.setInt(1, logId);
      ps.setInt(2, level);
      ps.setLong(3, index);
      try (ResultSet rs = ps.executeQuery()) {
        if (!rs.next()) {
          return null;
        }
        try {
          return MerkleLog.Tile.decodeHashes(Base64.decode(rs.getString(1)));
        } catch (RuntimeException e) {
          LOG.warn("ignore the invalid MTC tile {}/{} of the log with the database ID {}: {}",
              level, index, logId, e.getMessage());
          return null;
        }
      }
    } catch (SQLException ex) {
      throw translate(sql, ex);
    } finally {
      datasource.returnConnection(conn);
    }
  }

  /**
   * Returns whether the tile is stored, also if it cannot be decoded.
   * @param logId the log ID (database ID).
   * @param level level of the tile.
   * @param index index of the tile in its level.
   * @return whether the tile is stored.
   * @throws DataAccessException if database error occurs.
   */
  public boolean existsTile(int logId, int level, long index) throws DataAccessException {
    String sql = "SELECT TIDX FROM MTC_TILE WHERE LOG_ID=? AND TLEVEL=? AND TIDX=?";
    Connection conn = datasource.getConnection();
    try (PreparedStatement ps = conn.prepareStatement(sql)) {
      ps.setInt(1, logId);
      ps.setInt(2, level);
      ps.setLong(3, index);
      try (ResultSet rs = ps.executeQuery()) {
        return rs.next();
      }
    } catch (SQLException ex) {
      throw translate(sql, ex);
    } finally {
      datasource.returnConnection(conn);
    }
  }

  /**
   * Stores the tiles in one transaction, replacing the stored ones.
   * @param logId the log ID (database ID).
   * @param tiles the tiles.
   * @throws DataAccessException if database error occurs.
   */
  public void saveTiles(int logId, List<MerkleLog.Tile> tiles) throws DataAccessException {
    addEntries(null, null, 0, logId, Collections.emptyList(), tiles);
  }

  private static void saveTiles(Connection conn, int logId, List<MerkleLog.Tile> tiles)
      throws SQLException {
    String update = "UPDATE MTC_TILE SET HASHES=? WHERE LOG_ID=? AND TLEVEL=? AND TIDX=?";
    String insert = "INSERT INTO MTC_TILE (LOG_ID,TLEVEL,TIDX,HASHES) VALUES (?,?,?,?)";
    try (PreparedStatement psUpdate = conn.prepareStatement(update);
         PreparedStatement psInsert = conn.prepareStatement(insert)) {
      for (MerkleLog.Tile t : tiles) {
        String hashes = Base64.encodeToString(t.encoded());
        psUpdate.setString(1, hashes);
        psUpdate.setInt(2, logId);
        psUpdate.setInt(3, t.level());
        psUpdate.setLong(4, t.index());
        if (psUpdate.executeUpdate() == 0) {
          psInsert.setInt(1, logId);
          psInsert.setInt(2, t.level());
          psInsert.setLong(3, t.index());
          psInsert.setString(4, hashes);
          psInsert.executeUpdate();
        }
      }
    }
  }

  /**
   * Stores the entries, for each certificate entry with metadata a pending row, and the
   * changed tiles, and renews the lease, in one transaction. Nothing is stored if the lease is
   * held by another CA instance, see {@link #saveCheckpoint}.
   * @param caTaid the CA ID.
   * @param leaseOwner identifier of this CA instance, {@code null} to not check the lease.
   * @param leaseExpiry the new expiry of the lease, in milliseconds.
   * @param logId the log ID (database ID).
   * @param entries the entries.
   * @param tiles the tiles changed by the entries.
   * @return whether the entries are stored, {@code false} if this instance does not hold the
   *         lease any more.
   * @throws DataAccessException if database error occurs.
   */
  public boolean addEntries(
      String caTaid, String leaseOwner, long leaseExpiry, int logId, List<EntryRow> entries,
      List<MerkleLog.Tile> tiles) throws DataAccessException {
    if (entries.isEmpty() && tiles.isEmpty()) {
      return true;
    }

    String sql = null;
    Connection conn = datasource.getConnection();
    try {
      boolean autoCommit = conn.getAutoCommit();
      conn.setAutoCommit(false);
      try {
        if (leaseOwner != null) {
          sql = SQL_RENEW_LEASE;
          try (PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setLong(1, leaseExpiry);
            ps.setString(2, caTaid);
            ps.setString(3, leaseOwner);
            if (ps.executeUpdate() != 1) {
              conn.rollback();
              return false;
            }
          }
        }

        if (!tiles.isEmpty()) {
          sql = "UPDATE / INSERT INTO MTC_TILE";
          saveTiles(conn, logId, tiles);
        }

        if (entries.isEmpty()) {
          conn.commit();
          return true;
        }

        sql = "INSERT INTO MTC_ENTRY (LOG_ID,IDX,ETYPE,LHASH,ENTRY) VALUES (?,?,?,?,?)";
        try (PreparedStatement ps = conn.prepareStatement(sql)) {
          for (EntryRow e : entries) {
            ps.setInt(1, logId);
            ps.setLong(2, e.index);
            ps.setInt(3, e.type);
            ps.setString(4, Base64.encodeToString(e.leafHash));
            ps.setString(5, Base64.encodeToString(e.entry));
            ps.addBatch();
          }
          ps.executeBatch();
        }

        sql = "INSERT INTO MTC_PENDING (LOG_ID,IDX,SPKI,PID,RID,TID) VALUES (?,?,?,?,?,?)";
        try (PreparedStatement ps = conn.prepareStatement(sql)) {
          boolean any = false;
          for (EntryRow e : entries) {
            MtcLog.EntryMeta m = e.meta;
            if (m == null) {
              continue;
            }
            ps.setInt(1, logId);
            ps.setLong(2, e.index);
            ps.setString(3, Base64.encodeToString(m.spki()));
            setInt(ps, 4, m.profileId());
            setInt(ps, 5, m.requestorId());
            ps.setString(6, m.transactionId());
            ps.addBatch();
            any = true;
          }
          if (any) {
            ps.executeBatch();
          }
        }

        conn.commit();
        return true;
      } catch (SQLException ex) {
        conn.rollback();
        throw ex;
      } finally {
        conn.setAutoCommit(autoCommit);
      }
    } catch (SQLException ex) {
      throw translate(sql, ex);
    } finally {
      datasource.returnConnection(conn);
    }
  }

  /**
   * Saves the checkpoint and the signed subtrees, and renews the lease, in one transaction.
   * Nothing is saved if the lease is held by another CA instance. The update of the lease locks
   * its row, so that no other instance can take it over before the end of the transaction.
   * @param caTaid the CA ID.
   * @param leaseOwner identifier of this CA instance.
   * @param leaseExpiry the new expiry of the lease, in milliseconds.
   * @param logId the log ID (database ID).
   * @param treeSize tree size of the checkpoint.
   * @param time timestamp of the checkpoint, in seconds.
   * @param hash hash of the checkpoint.
   * @param signature cosignature of the checkpoint.
   * @param subtrees the signed subtrees.
   * @return whether the checkpoint is saved, {@code false} if this instance does not hold the
   *         lease any more.
   * @throws DataAccessException if database error occurs.
   */
  public boolean saveCheckpoint(
      String caTaid, String leaseOwner, long leaseExpiry, int logId, long treeSize, long time,
      byte[] hash, byte[] signature, List<SubtreeRow> subtrees) throws DataAccessException {
    Connection conn = datasource.getConnection();
    String sql = null;
    try {
      boolean autoCommit = conn.getAutoCommit();
      conn.setAutoCommit(false);
      try {
        sql = SQL_RENEW_LEASE;
        try (PreparedStatement ps = conn.prepareStatement(sql)) {
          ps.setLong(1, leaseExpiry);
          ps.setString(2, caTaid);
          ps.setString(3, leaseOwner);
          if (ps.executeUpdate() != 1) {
            conn.rollback();
            return false;
          }
        }

        sql = "UPDATE MTC_LOG SET TREE_SIZE=?,CP_TIME=?,CP_HASH=?,CP_SIG=? WHERE ID=?";
        try (PreparedStatement ps = conn.prepareStatement(sql)) {
          ps.setLong(1, treeSize);
          ps.setLong(2, time);
          ps.setString(3, Base64.encodeToString(hash));
          ps.setString(4, Base64.encodeToString(signature));
          ps.setInt(5, logId);
          ps.executeUpdate();
        }

        // a retried checkpoint may follow a commit whose result was not received.
        sql = "DELETE FROM MTC_SUBTREE WHERE LOG_ID=? AND START2=? AND END2=?";
        try (PreparedStatement ps = conn.prepareStatement(sql)) {
          for (SubtreeRow st : subtrees) {
            ps.setInt(1, logId);
            ps.setLong(2, st.start);
            ps.setLong(3, st.end);
            ps.addBatch();
          }
          ps.executeBatch();
        }

        sql = "INSERT INTO MTC_SUBTREE (LOG_ID,START2,END2,HASH,SIG,COSIGS) VALUES (?,?,?,?,?,?)";
        try (PreparedStatement ps = conn.prepareStatement(sql)) {
          for (SubtreeRow st : subtrees) {
            ps.setInt(1, logId);
            ps.setLong(2, st.start);
            ps.setLong(3, st.end);
            ps.setString(4, Base64.encodeToString(st.hash));
            ps.setString(5, Base64.encodeToString(st.signature));
            ps.setString(6, st.cosignatures == null ? null
                : Base64.encodeToString(st.cosignatures));
            ps.addBatch();
          }
          ps.executeBatch();
        }

        conn.commit();
        return true;
      } catch (SQLException ex) {
        conn.rollback();
        throw ex;
      } finally {
        conn.setAutoCommit(autoCommit);
      }
    } catch (SQLException ex) {
      throw translate(sql, ex);
    } finally {
      datasource.returnConnection(conn);
    }
  }

  /**
   * Acquires the lease of the issuance logs of a CA, or takes over the own or an expired lease.
   * @param caTaid the CA ID.
   * @param owner identifier of this CA instance.
   * @param now the current time, in milliseconds.
   * @param expiry the expiry of the lease, in milliseconds.
   * @return {@code null} if the lease has been acquired, otherwise a text describing the
   *         current holder of the lease.
   * @throws DataAccessException if database error occurs.
   */
  public String acquireLease(String caTaid, String owner, long now, long expiry)
      throws DataAccessException {
    DataAccessException insertError = null;
    for (int i = 0; i < 3; i++) {
      String sql = "SELECT OWNER,EXPIRY FROM MTC_LEASE WHERE CA_TAID=?";
      String curOwner = null;
      long curExpiry = 0;
      Connection conn = datasource.getConnection();
      try {
        try (PreparedStatement ps = conn.prepareStatement(sql)) {
          ps.setString(1, caTaid);
          try (ResultSet rs = ps.executeQuery()) {
            if (rs.next()) {
              curOwner = rs.getString(1);
              curExpiry = rs.getLong(2);
            }
          }
        }

        if (curOwner == null) {
          sql = "INSERT INTO MTC_LEASE (CA_TAID,OWNER,EXPIRY) VALUES (?,?,?)";
          try (PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setString(1, caTaid);
            ps.setString(2, owner);
            ps.setLong(3, expiry);
            ps.executeUpdate();
            return null;
          } catch (SQLException ex) {
            // probably inserted by another instance in the meantime: read again.
            insertError = translate(sql, ex);
            continue;
          }
        }

        if (!owner.equals(curOwner) && curExpiry >= now) {
          return curOwner + " until " + java.time.Instant.ofEpochMilli(curExpiry);
        }

        // compare and set: fails if another instance changed the lease in the meantime.
        sql = "UPDATE MTC_LEASE SET OWNER=?,EXPIRY=? WHERE CA_TAID=? AND OWNER=? AND EXPIRY=?";
        try (PreparedStatement ps = conn.prepareStatement(sql)) {
          ps.setString(1, owner);
          ps.setLong(2, expiry);
          ps.setString(3, caTaid);
          ps.setString(4, curOwner);
          ps.setLong(5, curExpiry);
          if (ps.executeUpdate() == 1) {
            return null;
          }
        }
      } catch (SQLException ex) {
        throw translate(sql, ex);
      } finally {
        datasource.returnConnection(conn);
      }
    }

    String msg = "could not acquire the MTC lease of CA " + caTaid;
    if (insertError != null) {
      throw new DataAccessException(msg + ": " + insertError.getMessage(), insertError);
    }
    throw new DataAccessException(msg + ", concurrent modifications");
  }

  /**
   * Renews the lease.
   * @param caTaid the CA ID.
   * @param owner identifier of this CA instance.
   * @param expiry the new expiry of the lease, in milliseconds.
   * @return whether this instance still holds the lease.
   * @throws DataAccessException if database error occurs.
   */
  public boolean renewLease(String caTaid, String owner, long expiry) throws DataAccessException {
    String sql = SQL_RENEW_LEASE;
    Connection conn = datasource.getConnection();
    try (PreparedStatement ps = conn.prepareStatement(sql)) {
      ps.setLong(1, expiry);
      ps.setString(2, caTaid);
      ps.setString(3, owner);
      return ps.executeUpdate() == 1;
    } catch (SQLException ex) {
      throw translate(sql, ex);
    } finally {
      datasource.returnConnection(conn);
    }
  }

  /**
   * Releases the lease if this instance holds it.
   * @param caTaid the CA ID.
   * @param owner identifier of this CA instance.
   * @throws DataAccessException if database error occurs.
   */
  public void releaseLease(String caTaid, String owner) throws DataAccessException {
    String sql = "DELETE FROM MTC_LEASE WHERE CA_TAID=? AND OWNER=?";
    Connection conn = datasource.getConnection();
    try (PreparedStatement ps = conn.prepareStatement(sql)) {
      ps.setString(1, caTaid);
      ps.setString(2, owner);
      ps.executeUpdate();
    } catch (SQLException ex) {
      throw translate(sql, ex);
    } finally {
      datasource.returnConnection(conn);
    }
  }

  /**
   * Returns the inactive logs of a CA which have pending entries.
   * @param caTaid the trust anchor ID of the CA.
   * @return the logs, without checkpoint hash and signature length.
   * @throws DataAccessException if database error occurs.
   */
  public List<LogInfo> getInactiveLogsWithPendingEntries(String caTaid)
      throws DataAccessException {
    String sql = "SELECT ID,LOG_NO,TREE_SIZE FROM MTC_LOG WHERE CA_TAID=? AND ACTIVE=0 "
        + "AND ID IN (SELECT LOG_ID FROM MTC_PENDING) ORDER BY LOG_NO";
    List<LogInfo> list = new ArrayList<>();
    Connection conn = datasource.getConnection();
    try (PreparedStatement ps = conn.prepareStatement(sql)) {
      ps.setString(1, caTaid);
      try (ResultSet rs = ps.executeQuery()) {
        while (rs.next()) {
          list.add(new LogInfo(rs.getInt("ID"), rs.getInt("LOG_NO"), rs.getLong("TREE_SIZE"),
              0, null, 0));
        }
      }
    } catch (SQLException ex) {
      throw translate(sql, ex);
    } finally {
      datasource.returnConnection(conn);
    }
    return list;
  }

  /**
   * Reads pending entries in ascending order of the index.
   * @param logId the log ID (database ID).
   * @param from the smallest index.
   * @param end the index above the largest one.
   * @param limit the maximal number of entries.
   * @return the entries, at most {@code limit} ones.
   * @throws DataAccessException if database error occurs.
   */
  public List<PendingEntry> getPendingEntries(int logId, long from, long end, int limit)
      throws DataAccessException {
    String sql = datasource.buildSelectFirstSql(limit, "P.IDX",
        "P.IDX,E.ENTRY,P.SPKI,P.PID,P.RID,P.TID FROM MTC_PENDING P "
        + "INNER JOIN MTC_ENTRY E ON E.LOG_ID=P.LOG_ID AND E.IDX=P.IDX "
        + "WHERE P.LOG_ID=? AND P.IDX>=? AND P.IDX<?");
    List<PendingEntry> list = new ArrayList<>();
    Connection conn = datasource.getConnection();
    try (PreparedStatement ps = conn.prepareStatement(sql)) {
      ps.setInt(1, logId);
      ps.setLong(2, from);
      ps.setLong(3, end);
      try (ResultSet rs = ps.executeQuery()) {
        while (rs.next()) {
          int pid = rs.getInt("PID");
          Integer profileId = rs.wasNull() ? null : pid;
          int rid = rs.getInt("RID");
          Integer requestorId = rs.wasNull() ? null : rid;
          MtcLog.EntryMeta meta = new MtcLog.EntryMeta(Base64.decode(rs.getString("SPKI")),
              profileId, requestorId, rs.getString("TID"));
          list.add(new PendingEntry(rs.getLong("IDX"), Base64.decode(rs.getString("ENTRY")),
              meta));
        }
      }
    } catch (SQLException ex) {
      throw translate(sql, ex);
    } finally {
      datasource.returnConnection(conn);
    }
    return list;
  }

  /**
   * Deletes the pending rows of entries whose certificates are recorded in the CA database.
   * @param logId the log ID (database ID).
   * @param indexes the indexes of the entries.
   * @throws DataAccessException if database error occurs.
   */
  public void deletePendingEntries(int logId, Collection<Long> indexes)
      throws DataAccessException {
    if (indexes.isEmpty()) {
      return;
    }

    String sql = "DELETE FROM MTC_PENDING WHERE LOG_ID=? AND IDX=?";
    Connection conn = datasource.getConnection();
    try {
      boolean autoCommit = conn.getAutoCommit();
      conn.setAutoCommit(false);
      try (PreparedStatement ps = conn.prepareStatement(sql)) {
        for (Long index : indexes) {
          ps.setInt(1, logId);
          ps.setLong(2, index);
          ps.addBatch();
        }
        ps.executeBatch();
        conn.commit();
      } catch (SQLException ex) {
        conn.rollback();
        throw ex;
      } finally {
        conn.setAutoCommit(autoCommit);
      }
    } catch (SQLException ex) {
      throw translate(sql, ex);
    } finally {
      datasource.returnConnection(conn);
    }
  }

  /**
   * Returns a signed subtree (timestamp 0) containing the entry.
   * @param logId the log ID (database ID).
   * @param index index of the entry.
   * @return the signed subtree, or {@code null} if no checkpoint covers the entry.
   * @throws DataAccessException if database error occurs.
   */
  public SubtreeRow getSignedSubtree(int logId, long index) throws DataAccessException {
    String sql = "SELECT START2,END2,HASH,SIG,COSIGS FROM MTC_SUBTREE "
        + "WHERE LOG_ID=? AND START2<=? AND END2>? ORDER BY START2 DESC";
    Connection conn = datasource.getConnection();
    try (PreparedStatement ps = conn.prepareStatement(sql)) {
      ps.setInt(1, logId);
      ps.setLong(2, index);
      ps.setLong(3, index);
      try (ResultSet rs = ps.executeQuery()) {
        if (!rs.next()) {
          return null;
        }
        String cosigs = rs.getString(5);
        return new SubtreeRow(rs.getLong(1), rs.getLong(2), Base64.decode(rs.getString(3)),
            Base64.decode(rs.getString(4)), cosigs == null ? null : Base64.decode(cosigs));
      }
    } catch (SQLException ex) {
      throw translate(sql, ex);
    } finally {
      datasource.returnConnection(conn);
    }
  }

  private static void setInt(PreparedStatement ps, int index, Integer value)
      throws SQLException {
    if (value == null) {
      ps.setNull(index, java.sql.Types.INTEGER);
    } else {
      ps.setInt(index, value);
    }
  }

  public List<Landmark> getLandmarks(int logId) throws DataAccessException {
    String sql = "SELECT LM_NO,TREE_SIZE,EXPIRY FROM MTC_LANDMARK WHERE LOG_ID=? ORDER BY LM_NO";
    List<Landmark> list = new ArrayList<>();
    Connection conn = datasource.getConnection();
    try (PreparedStatement ps = conn.prepareStatement(sql)) {
      ps.setInt(1, logId);
      try (ResultSet rs = ps.executeQuery()) {
        while (rs.next()) {
          list.add(new Landmark(rs.getLong(1), rs.getLong(2), rs.getLong(3)));
        }
      }
    } catch (SQLException ex) {
      throw translate(sql, ex);
    } finally {
      datasource.returnConnection(conn);
    }
    return list;
  }

  public void addLandmark(int logId, Landmark landmark) throws DataAccessException {
    String sql = "INSERT INTO MTC_LANDMARK (LOG_ID,LM_NO,TREE_SIZE,EXPIRY) VALUES (?,?,?,?)";
    Connection conn = datasource.getConnection();
    try (PreparedStatement ps = conn.prepareStatement(sql)) {
      ps.setInt(1, logId);
      ps.setLong(2, landmark.number);
      ps.setLong(3, landmark.treeSize);
      ps.setLong(4, landmark.expiry);
      ps.executeUpdate();
    } catch (SQLException ex) {
      throw translate(sql, ex);
    } finally {
      datasource.returnConnection(conn);
    }
  }

}
