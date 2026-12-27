// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.util.extra.audit.services;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.xipki.util.conf.ConfPairs;
import org.xipki.util.conf.InvalidConfException;
import org.xipki.util.datasource.DataAccessException;
import org.xipki.util.datasource.DataSourceFactory;
import org.xipki.util.datasource.DataSourceWrapper;
import org.xipki.util.extra.misc.LogUtil;
import org.xipki.util.extra.misc.SqlUtil;
import org.xipki.util.io.IoUtil;
import org.xipki.util.misc.StringUtil;

import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.time.Instant;

/**
 * Database Mac Audit Service.
 *
 * @author Lijun Liao (xipki)
 */
public class DatabaseMacAuditService extends MacAuditService {

  private static final Logger LOG = LoggerFactory.getLogger(DatabaseMacAuditService.class);

  public static final String KEY_DATASOURCE = "datasource";

  private static final String SQL_ADD_AUDIT = SqlUtil.buildInsertSql("AUDIT",
          "SHARD_ID,ID,TIME,LEVEL,EVENT_TYPE,PREVIOUS_ID,MESSAGE,TAG");

  // one row per shard, the column ID is the shard id. Inserted with the first integrity text
  // of the shard.
  private static final String SQL_UPDATE_INTEGRITY = "UPDATE INTEGRITY SET TEXT=? WHERE ID=?";

  private static final String SQL_ADD_INTEGRITY = SqlUtil.buildInsertSql("INTEGRITY", "ID,TEXT");

  /** Length of AUDIT.TIME, with the ending 'Z'. */
  private static final int TIME_LENGTH = 24;

  private int maxMessageLength = 1000;

  private DataSourceWrapper datasource;

  public DatabaseMacAuditService() {
  }

  @Override
  protected void storeIntegrity(String integrityText) {
    int updated = executeIntegritySql(false, integrityText);
    if (updated == 0) {
      // first integrity text of this shard
      executeIntegritySql(true, integrityText);
    }
  }

  private int executeIntegritySql(boolean insert, String integrityText) {
    String sql = insert ? SQL_ADD_INTEGRITY : SQL_UPDATE_INTEGRITY;
    PreparedStatement ps = null;
    try {
      ps = datasource.prepareStatement(sql);
      ps.setString(insert ? 2 : 1, integrityText);
      ps.setInt   (insert ? 1 : 2, shardId);
      return ps.executeUpdate();
    } catch (SQLException ex) {
      throw new IllegalStateException(datasource.translate(sql, ex));
    } catch (DataAccessException ex) {
      throw new IllegalStateException(ex);
    } finally {
      datasource.releaseResources(ps, null);
    }
  }

  @Override
  protected String prepareMessage(String message) {
    // shortened before the MAC is computed: the MAC covers the stored message
    return message.length() <= maxMessageLength
        ? message : message.substring(0, maxMessageLength - 4) + " ...";
  }

  @Override
  protected void doClose() {
    if (datasource != null) {
      datasource.close();
      datasource = null;
    }
  }

  @Override
  protected void storeLog(Instant date, long thisId, int eventType, String levelText,
                          long previousId, String message, String thisTag) {
    // the message has been shortened in prepareMessage(), before the MAC is computed
    try {
      PreparedStatement ps = datasource.prepareStatement(SQL_ADD_AUDIT);
      try {
        int idx = 1;
        ps.setInt   (idx++, shardId);
        ps.setLong  (idx++, thisId);
        ps.setString(idx++, formatDate(date));
        ps.setString(idx++, levelText);
        ps.setInt   (idx++, eventType);
        ps.setLong  (idx++, previousId);
        ps.setString(idx++, message);
        ps.setString(idx, thisTag);
        ps.executeUpdate();
      } catch (SQLException ex) {
        throw datasource.translate(SQL_ADD_AUDIT, ex);
      } finally {
        datasource.releaseResources(ps, null);
      }
    } catch (Exception ex) {
      LogUtil.error(LOG, ex, "could not store the audit entry " + thisId);
      throw new IllegalStateException("could not store the audit entry " + thisId, ex);
    }
  }

  @Override
  protected boolean isStored(long entryId, String tag) {
    try {
      return tag.equals(datasource.getFirstStringValue(null, "AUDIT", "TAG",
          "SHARD_ID=" + shardId + " AND ID=" + entryId));
    } catch (DataAccessException ex) {
      throw new IllegalStateException("could not read the audit entry " + entryId, ex);
    }
  }

  @Override
  protected boolean checkStore() {
    // throws an exception if the database is not available
    isStored(0, "");
    return true;
  }

  @Override
  protected void doExtraInit(ConfPairs confPairs) throws InvalidConfException {
    String dataSourceFile = confPairs.value(KEY_DATASOURCE);
    if (StringUtil.isBlank(dataSourceFile)) {
      throw new IllegalArgumentException("property " + KEY_DATASOURCE + " not defined");
    }

    Connection conn = null;
    try {
      try (InputStream is = Files.newInputStream(
          Paths.get(IoUtil.expandFilepath(dataSourceFile, true)))) {
        datasource = new DataSourceFactory().createDataSource("audit", is);
      }

      conn = datasource.getConnection();
      String str = datasource.getDbSchemaEntry(conn, "MAX_MESSAGE_LEN");
      this.maxMessageLength = str == null ? 1000: Integer.parseInt(str);

      checkTimeColumn(conn);

      long maxId = datasource.getMax(conn, "AUDIT", "ID", "SHARD_ID=" + shardId);
      if (maxId < 1) {
        id.set(0);
        previousTag = null;
      } else {
        String sql = datasource.buildSelectFirstSql(1,
            "TAG FROM AUDIT WHERE SHARD_ID=" + shardId + " AND ID=" + maxId);
        ResultSet rs = null;
        PreparedStatement stmt = null;

        try {
          stmt = datasource.prepareStatement(conn, sql);
          rs = stmt.executeQuery();
          rs.next();

          id.set(maxId);
          previousTag = rs.getString("TAG");
        } catch (SQLException ex) {
          throw datasource.translate(sql, ex);
        } finally {
          datasource.releaseResources(stmt, rs, false);
        }
      }

      // null if the shard has no integrity text yet: then it must not have audit entries
      String integrityText = datasource.getFirstStringValue(conn, "INTEGRITY", "TEXT",
          "ID=" + shardId);
      if (integrityText == null && shardId != 1) {
        integrityText = takeOverOldIntegrityRow(conn, confPairs);
      }

      verify(id.get(), previousTag, integrityText, confPairs);
    } catch (IOException | DataAccessException ex) {
      throw new IllegalStateException(ex);
    } finally {
      if (conn != null) {
        datasource.returnConnection(conn);
      }
    }
  }

  /**
   * AUDIT.TIME must have 24 characters, for the time with the ending 'Z'. The databases of
   * 6.7.1 or older have 23.
   */
  private void checkTimeColumn(Connection conn) throws DataAccessException {
    Statement stmt = datasource.createStatement(conn);
    ResultSet rs = null;
    String sql = "SELECT TIME FROM AUDIT WHERE 1=0";
    int timeLength;
    try {
      rs = stmt.executeQuery(sql);
      timeLength = rs.getMetaData().getPrecision(1);
    } catch (SQLException ex) {
      throw datasource.translate(sql, ex);
    } finally {
      datasource.releaseResources(stmt, rs, false);
    }

    if (timeLength > 0 && timeLength < TIME_LENGTH) {
      throw new IllegalStateException("the column AUDIT.TIME has " + timeLength
          + " characters, but " + TIME_LENGTH + " are required (database of 6.7.1 or older):"
          + " change it to CHAR(" + TIME_LENGTH + ")");
    }
  }

  /**
   * In the databases of 6.7.1 or older, the integrity text is in the row with ID=1 for all
   * shards. If it is the one of this shard, its ID is changed to the shard id.
   * @return the integrity text of this shard, or {@code null}.
   */
  private String takeOverOldIntegrityRow(Connection conn, ConfPairs confPairs)
      throws DataAccessException {
    String text = datasource.getFirstStringValue(conn, "INTEGRITY", "TEXT", "ID=1");
    if (StringUtil.isBlank(text)) {
      return null;
    }

    int textShardId;
    try {
      textShardId = shardIdOfIntegrityText(text, confPairs);
    } catch (RuntimeException ex) {
      // e.g. the current row of the shard 1, which uses another key. If it is the one of this
      // shard, its audit entries without integrity text are rejected in verify().
      LOG.warn("could not decrypt the integrity text with ID=1, assume that it does not belong "
          + "to the shard {}: {}", shardId, ex.getMessage());
      return null;
    }

    if (textShardId != shardId) {
      LOG.info("the integrity text with ID=1 belongs to the shard {}, not to {}",
          textShardId, shardId);
      return null;
    }

    String sql = "UPDATE INTEGRITY SET ID=" + shardId + " WHERE ID=1";
    Statement stmt = datasource.createStatement(conn);
    try {
      stmt.executeUpdate(sql);
    } catch (SQLException ex) {
      throw datasource.translate(sql, ex);
    } finally {
      datasource.releaseResources(stmt, null, false);
    }
    LOG.info("the integrity text with ID=1 (6.7.1 or older) is now the one of shard {}",
        shardId);
    return text;
  }

}
