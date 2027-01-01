// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.ca.gateway.acme;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.xipki.ca.gateway.acme.type.CertReqMeta;
import org.xipki.codec.Base64;
import org.xipki.codec.exception.CodecException;
import org.xipki.codec.json.JsonBuilder;
import org.xipki.codec.json.JsonEncodable;
import org.xipki.codec.json.JsonParser;
import org.xipki.codec.util.Args;
import org.xipki.datasource.DataAccessException;
import org.xipki.datasource.DataSourceWrapper;
import org.xipki.pkix.acme.AccountStatus;
import org.xipki.pkix.acme.AuthzStatus;
import org.xipki.pkix.acme.ChallengeStatus;
import org.xipki.pkix.acme.OrderStatus;
import org.xipki.util.misc.CompareUtil;
import org.xipki.util.misc.RandomUtil;

import java.security.SecureRandom;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.sql.Types;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedList;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * ACME Data Source.
 *
 * @author Lijun Liao (xipki)
 */
public class AcmeDataSource {

  /**
   * Id Checker interface.
   */
  public interface IdChecker {

    boolean accountIdExists(long id);

    boolean orderIdExists(long id);

  }

  private static final String SQL_ADD_ACCOUNT = "INSERT INTO ACCOUNT " +
      "(ID,LUPDATE,STATUS,JWK_SHA256,EAB_KID,DATA) VALUES (?,?,?,?,?,?)";

  private static final String SQL_ADD_ORDER =
      "INSERT INTO ORDER2 (ID,LUPDATE,ACCOUNT_ID,STATUS,EXPIRES," +
      "CERT_NAFTER,CERT_SHA256,CERTREQ_META,CSR,CERT,AUTHZS) " +
          "VALUES (?,?,?,?,?,?,?,?,?,?,?)";

  private static final String SQL_DELETE_ORDER_CERT_EXPIRED =
      "DELETE FROM ORDER2 WHERE CERT_NAFTER<?";

  private static final String SQL_DELETE_NOT_FINISHED_ORDER =
      "DELETE FROM ORDER2 WHERE " + "STATUS != " + OrderStatus.valid.code() + " AND EXPIRES<?";

  private static final String SQL_SELECT_ORDER_ID = "SELECT ID FROM ORDER2 WHERE ACCOUNT_ID=?";

  private static final Logger LOG = LoggerFactory.getLogger(AcmeDataSource.class);

  private final String sqlGetAccount;

  private final String sqlGetAccountFowJwkSha256;

  private final String sqlGetAccountIdForEabKid;

  private final String sqlGetOrderById;

  private final String sqlGetOrderByCertSha256;

  private final DataSourceWrapper dataSource;

  private static final int CHALL_PAGE_SIZE = 100;

  private final SecureRandom rnd = RandomUtil.random();

  private IdChecker idChecker;

  public AcmeDataSource(DataSourceWrapper dataSource) {
    this.dataSource = Args.notNull(dataSource, "dataSource");
    this.sqlGetAccount = dataSource.buildSelectFirstSql(1,
        "ID,STATUS,JWK_SHA256,DATA FROM ACCOUNT WHERE ID=?");
    this.sqlGetAccountFowJwkSha256 = dataSource.buildSelectFirstSql(1,
        "ID,STATUS,JWK_SHA256,DATA FROM ACCOUNT WHERE JWK_SHA256=?");
    this.sqlGetAccountIdForEabKid = dataSource.buildSelectFirstSql(1,
        "ID FROM ACCOUNT WHERE EAB_KID=?");
    this.sqlGetOrderById = dataSource.buildSelectFirstSql(1,
        "ACCOUNT_ID,STATUS,EXPIRES,CERTREQ_META,AUTHZS,CERT_SHA256 " +
            "FROM ORDER2 WHERE ID=?");
    this.sqlGetOrderByCertSha256 = dataSource.buildSelectFirstSql(1,
        "ID,ACCOUNT_ID,STATUS,EXPIRES,CERTREQ_META,AUTHZS " +
            "FROM ORDER2 WHERE CERT_SHA256=?");
  }

  public void setIdChecker(IdChecker idChecker) {
    this.idChecker = idChecker;
  }

  /** Closes the connections to the database. */
  public void close() {
    dataSource.close();
  }

  private PreparedStatement prepareStatement(String sql) throws AcmeSystemException {
    try {
      return dataSource.prepareStatement(sql);
    } catch (DataAccessException ex) {
      throw new AcmeSystemException(ex);
    }
  } // method prepareStatement

  public void addNewAccount(AcmeAccount account) throws AcmeSystemException {
    if (account.id() == 0) {
      throw new AcmeSystemException("account.id not set");
    }

    final String sql = SQL_ADD_ACCOUNT;

    PreparedStatement ps = prepareStatement(sql);
    // ID,STATUS,JWK_SHA256,DATA
    try {
      int index = 1;
      ps.setLong(index++, account.id());
      ps.setLong(index++, Instant.now().getEpochSecond());
      ps.setInt(index++, account.status().code());
      ps.setString(index++, account.getJwkSha256());
      if (account.eabKid() == null) {
        ps.setNull(index++, Types.VARCHAR);
      } else {
        ps.setString(index++, account.eabKid());
      }
      ps.setString(index, toJson(account.data()));
      ps.executeUpdate();
      LOG.info("Database: added account {}", account.id());
    } catch (SQLException ex) {
      throw new AcmeSystemException(dataSource.translate(sql, ex));
    } finally {
      dataSource.releaseResources(ps, null);
    }
  }

  public byte[] getCert(long orderId) throws AcmeSystemException {
    try {
      String str = dataSource.getFirstStringValue(null, "ORDER2", "CERT", "ID=" + orderId);
      return str == null ? null : Base64.decodeFast(str);
    } catch (DataAccessException e) {
      throw new AcmeSystemException(e);
    }
  }

  public byte[] getCsr(long orderId) throws AcmeSystemException {
    try {
      String str = dataSource.getFirstStringValue(null, "ORDER2", "CSR", "ID=" + orderId);
      return str == null ? null : Base64.decodeFast(str);
    } catch (DataAccessException e) {
      throw new AcmeSystemException(e);
    }
  }

  /**
   * Whether an account in the database is bound to the key identifier of an external account
   * binding.
   *
   * @param eabKid the key identifier.
   * @return whether such an account exists.
   * @throws AcmeSystemException if the database could not be read.
   */
  public boolean eabKidUsed(String eabKid) throws AcmeSystemException {
    PreparedStatement ps = prepareStatement(sqlGetAccountIdForEabKid);
    ResultSet rs = null;
    try {
      ps.setString(1, eabKid);
      rs = ps.executeQuery();
      return rs.next();
    } catch (SQLException ex) {
      throw new AcmeSystemException(dataSource.translate(sqlGetAccountIdForEabKid, ex));
    } finally {
      dataSource.releaseResources(ps, rs);
    }
  }

  public AcmeAccount getAccount(long accountId) throws AcmeSystemException {
    // STATUS,DATA FROM ACCOUNT
    PreparedStatement ps = prepareStatement(sqlGetAccount);
    try {
      ps.setLong(1, accountId);
      return getAccount(ps, sqlGetAccount);
    } catch (SQLException ex) {
      throw new AcmeSystemException(dataSource.translate(sqlGetAccount, ex));
    } finally {
      dataSource.releaseResources(ps, null);
    }
  }

  public void updateAccount(AcmeAccount oldAccount, AcmeAccount newAccount)
      throws AcmeSystemException {
    if (oldAccount.id() != newAccount.id()) {
      throw new IllegalArgumentException("oldAccount and newAccount does not have the same id");
    }

    boolean updateJwkFp = !oldAccount.getJwkSha256().equals(newAccount.getJwkSha256());
    boolean updateStatus = oldAccount.status() != newAccount.status();
    String oldData = toJson(oldAccount.data());
    String newData = toJson(newAccount.data());
    boolean updateData = !oldData.equals(newData);

    if (!(updateJwkFp || updateStatus || updateData)) {
      return;
    }

    StringBuilder sb = new StringBuilder();
    sb.append("UPDATE ACCOUNT SET LUPDATE=?,");
    if (updateStatus) {
      sb.append("STATUS=?,");
    }

    if (updateJwkFp) {
      sb.append("JWK_SHA256=?,");
    }

    if (updateData) {
      sb.append("DATA=?,");
    }

    sb.deleteCharAt(sb.length() - 1);
    sb.append(" WHERE ID=").append(oldAccount.id());

    String sql = sb.toString();
    PreparedStatement ps = prepareStatement(sql);
    try {
      int index = 1;
      ps.setLong(index++, Instant.now().getEpochSecond());

      if (updateStatus) {
        ps.setInt(index++, newAccount.status().code());
      }

      if (updateJwkFp) {
        ps.setString(index++, newAccount.getJwkSha256());
      }

      if (updateData) {
        ps.setString(index, newData);
      }

      ps.executeUpdate();
      LOG.info("Database: updated account {}", oldAccount.id());
    } catch (SQLException ex) {
      throw new AcmeSystemException(dataSource.translate(sql, ex));
    } finally {
      dataSource.releaseResources(ps, null);
    }
  }

  /**
   * Re-computes the column JWK_SHA256 of all accounts whose value differs from the
   * RFC 7638 JWK thumbprint. Previous versions computed it over all JWK members.
   */
  public void fixJwkSha256() {
    final String sql = "SELECT ID,JWK_SHA256,DATA FROM ACCOUNT";
    final String updateSql = "UPDATE ACCOUNT SET JWK_SHA256=? WHERE ID=?";

    Map<Long, String> toFix = new HashMap<>();
    Statement stmt = null;
    ResultSet rs = null;
    try {
      stmt = dataSource.createStatement();
      rs = stmt.executeQuery(sql);
      while (rs.next()) {
        long id = rs.getLong("ID");
        try {
          AcmeAccount.Data data = AcmeAccount.Data.parse(
              JsonParser.parseMap(rs.getString("DATA"), false));
          if (data.jwk() == null) {
            // CBOR ACME account with a COSE_Key, the thumbprint has always been RFC 9679.
            continue;
          }
          String sha256 = AcmeUtils.jwkSha256(data.jwk());
          if (!sha256.equals(rs.getString("JWK_SHA256"))) {
            toFix.put(id, sha256);
          }
        } catch (CodecException | RuntimeException ex) {
          LOG.warn("could not compute JWK_SHA256 of account {}: {}", id, ex.getMessage());
        }
      }
    } catch (DataAccessException ex) {
      LOG.error("could not fix JWK_SHA256", ex);
      return;
    } catch (SQLException ex) {
      LOG.error("could not fix JWK_SHA256", dataSource.translate(sql, ex));
      return;
    } finally {
      dataSource.releaseResources(stmt, rs);
    }

    if (toFix.isEmpty()) {
      return;
    }

    PreparedStatement ps = null;
    try {
      ps = dataSource.prepareStatement(updateSql);
      for (Map.Entry<Long, String> entry : toFix.entrySet()) {
        ps.setString(1, entry.getValue());
        ps.setLong(2, entry.getKey());
        ps.executeUpdate();
      }
      LOG.info("Database: fixed JWK_SHA256 of {} accounts", toFix.size());
    } catch (DataAccessException ex) {
      LOG.error("could not fix JWK_SHA256", ex);
    } catch (SQLException ex) {
      LOG.error("could not fix JWK_SHA256", dataSource.translate(updateSql, ex));
    } finally {
      dataSource.releaseResources(ps, null);
    }
  }

  public AcmeAccount getAccountForJwk(Map<String, String> jwk) throws AcmeSystemException {
    return getAccountForKeyThumbprint(AcmeUtils.jwkSha256(jwk));
  }

  /**
   * Returns the account with the given key thumbprint (column JWK_SHA256).
   *
   * @param sha256 the base64url-encoded thumbprint: RFC 7638 for JSON ACME accounts,
   *               RFC 9679 for CBOR ACME accounts.
   * @return the account, null if not found.
   * @throws AcmeSystemException if a database error occurred.
   */
  public AcmeAccount getAccountForKeyThumbprint(String sha256) throws AcmeSystemException {
    final String sql = sqlGetAccountFowJwkSha256;
    PreparedStatement ps = prepareStatement(sql);
    try {
      ps.setString(1, sha256);
      return getAccount(ps, sql);
    } catch (SQLException ex) {
      throw new AcmeSystemException(dataSource.translate(sql, ex));
    } finally {
      dataSource.releaseResources(ps, null);
    }
  }

  private AcmeAccount getAccount(PreparedStatement ps, String sql) throws AcmeSystemException {
    // ID,JWK_SHA256,STATUS,DATA FROM ACCOUNT
    ResultSet rs = null;
    try {
      rs = ps.executeQuery();
      if (!rs.next()) {
        return null;
      }

      AccountStatus status = AccountStatus.ofCode(rs.getInt("STATUS"));

      AcmeAccount.Data data = AcmeAccount.Data.parse(
          JsonParser.parseMap(rs.getString("DATA"), false));
      long id = rs.getLong("ID");
      AcmeAccount ret = new AcmeAccount(id, this);
      ret.setData(data);
      ret.setStatus(status);
      ret.setInDb(true);
      ret.mark();

      return ret;
    } catch (SQLException ex) {
      throw new AcmeSystemException(dataSource.translate(sql, ex));
    } catch (CodecException ex) {
      throw new AcmeSystemException(ex);
    } finally {
      dataSource.releaseResources(null, rs);
    }
  }

  public void addNewOrder(AcmeOrder order) throws AcmeSystemException {
    String sql = SQL_ADD_ORDER;

    PreparedStatement ps = prepareStatement(sql);
    // ID,LUPDATE,ACCOUNT,STATUS,EXPIRES,CERT_NAFTER,CERT_SHA256,
    // CERTREQ_META,CSR,CERT,AUTHZS
    try {
      order.updateStatus();

      int index = 1;
      ps.setLong(index++, order.id());
      ps.setLong(index++, Instant.now().getEpochSecond());
      ps.setLong(index++, order.accountId());
      ps.setInt(index++, order.status().code());
      ps.setLong(index++, order.expires().getEpochSecond());

      byte[] certBytes = order.cert();
      if (certBytes == null) {
        ps.setNull(index++, Types.BIGINT);
      } else {
        ps.setLong(index++, order.certNotAfter());
      }
      ps.setString(index++, order.getCertSha256());

      if (order.certReqMeta() == null) {
        ps.setNull(index, Types.VARCHAR);
      } else {
        ps.setString(index, toJson(order.certReqMeta()));
      }
      index++;

      Base64.Encoder encoder = Base64.getUrlNoPaddingEncoder();
      if (order.csr() == null) {
        ps.setNull(index, Types.VARCHAR);
      } else {
        ps.setString(index, encoder.encodeToString(order.csr()));
      }
      index++;

      if (certBytes == null) {
        ps.setNull(index, Types.VARCHAR);
      } else {
        ps.setString(index, encoder.encodeToString(certBytes));
      }
      index++;

      ps.setString(index, order.getEncodedAuthzs());

      ps.executeUpdate();
      LOG.info("Database: added order {}", order.id());
    } catch (SQLException ex) {
      throw new AcmeSystemException(dataSource.translate(sql, ex));
    } finally {
      dataSource.releaseResources(ps, null);
    }
  }

  public void updateOrder(AcmeOrder oldOrder, AcmeOrder newOrder) throws AcmeSystemException {
    if (oldOrder.id() != newOrder.id()) {
      throw new IllegalArgumentException("oldOrder and newOrder does not have the same id");
    }

    if (oldOrder.accountId() != newOrder.accountId()) {
      throw new IllegalArgumentException("oldOrder and newOrder does not have the same account");
    }

    newOrder.updateStatus();

    // ACCOUNT_ID,STATUS,EXPIRES,CSR,AUTHZS
    boolean updateStatus = oldOrder.status() != newOrder.status();
    boolean updateExpires = !CompareUtil.equals(oldOrder.expires(), newOrder.expires());
    boolean updateAuthzs  = !CompareUtil.equals(oldOrder.authzs(), newOrder.authzs());
    boolean updateCertReqMeta = !CompareUtil.equals(oldOrder.certReqMeta(), newOrder.certReqMeta());
    // we do not read cert from database to save the bandwidth
    boolean updateCsr = newOrder.csr() != null;
    // we do not read cert from database to save the bandwidth
    boolean updateCert = newOrder.cert() != null;

    if (!(updateStatus || updateExpires || updateAuthzs
          || updateCertReqMeta || updateCsr || updateCert)) {
      return;
    }

    StringBuilder sb = new StringBuilder();
    sb.append("UPDATE ORDER2 SET LUPDATE=?,");
    if (updateStatus) {
      sb.append("STATUS=?,");
    }

    if (updateExpires) {
      sb.append("EXPIRES=?,");
    }

    if (updateAuthzs) {
      sb.append("AUTHZS=?,");
    }

    if (updateCertReqMeta) {
      sb.append("CERTREQ_META=?,");
    }

    if (updateCsr) {
      sb.append("CSR=?,");
    }

    if (updateCert) {
      sb.append("CERT_NAFTER=?,CERT_SHA256=?,CERT=?,");
    }

    sb.deleteCharAt(sb.length() - 1);
    sb.append(" WHERE ID=").append(oldOrder.id());

    String sql = sb.toString();
    PreparedStatement ps = prepareStatement(sql);
    try {
      int index = 1;
      ps.setLong(index++, Instant.now().getEpochSecond());
      if (updateStatus) {
        ps.setInt(index++, newOrder.status().code());
      }

      if (updateExpires) {
        ps.setLong(index++, newOrder.expires().getEpochSecond());
      }

      if (updateAuthzs) {
        if (newOrder.authzs() == null) {
          ps.setNull(index, Types.VARCHAR);
        } else {
          ps.setString(index, newOrder.getEncodedAuthzs());
        }
        index++;
      }

      if (updateCertReqMeta) {
        if (newOrder.certReqMeta() == null) {
          ps.setNull(index, Types.VARCHAR);
        } else {
          ps.setString(index, toJson(newOrder.certReqMeta()));
        }
        index++;
      }

      if (updateCsr) {
        ps.setString(index++, Base64.getUrlNoPaddingEncoder().encodeToString(newOrder.csr()));
      }

      if (updateCert) {
        byte[] certBytes = newOrder.cert();

        ps.setLong(index++, newOrder.certNotAfter());
        ps.setString(index++, newOrder.getCertSha256());
        ps.setString(index, Base64.getUrlNoPaddingEncoder().encodeToString(certBytes));
      }

      ps.executeUpdate();
      LOG.info("Database: updated order {}", oldOrder.id());
    } catch (SQLException ex) {
      throw new AcmeSystemException(dataSource.translate(sql, ex));
    } finally {
      dataSource.releaseResources(ps, null);
    }
  }

  public AcmeOrder getOrder(long orderId) throws AcmeSystemException {
    // do not read CSR and CERT to save bandwidth.
    PreparedStatement ps = prepareStatement(sqlGetOrderById);
    ResultSet rs = null;
    try {
      ps.setLong(1, orderId);
      rs = ps.executeQuery();
      if (!rs.next()) {
        return null;
      }

      AcmeOrder order = buildOrder(rs, orderId);
      order.setCertSha256(rs.getString("CERT_SHA256"));
      order.mark();

      return order;
    } catch (SQLException ex) {
      throw new AcmeSystemException(dataSource.translate(sqlGetOrderById, ex));
    } finally {
      dataSource.releaseResources(ps, rs);
    }
  }

  public AcmeOrder getOrderForCertSha256(String certSha256) throws AcmeSystemException {
    PreparedStatement ps = prepareStatement(sqlGetOrderByCertSha256);
    ResultSet rs = null;
    try {
      ps.setString(1, certSha256);
      rs = ps.executeQuery();
      if (!rs.next()) {
        return null;
      }

      AcmeOrder order = buildOrder(rs, null);
      order.setCertSha256(certSha256);

      return order;
    } catch (SQLException ex) {
      throw new AcmeSystemException(dataSource.translate(sqlGetOrderByCertSha256, ex));
    } finally {
      dataSource.releaseResources(ps, rs);
    }
  }

  private AcmeOrder buildOrder(ResultSet rs, Long id) throws AcmeSystemException {
    // ACCOUNT_ID,STATUS,EXPIRES,CSR,CERT,AUTHZS
    try {
      long accountId = rs.getLong("ACCOUNT_ID");
      if (id == null) {
        id = rs.getLong("ID");
      }

      AcmeOrder order = new AcmeOrder(accountId, id, this);
      order.setInDb(true);
      order.setStatus(OrderStatus.ofCode(rs.getInt("STATUS")));
      order.setExpires(Instant.ofEpochSecond(rs.getLong("EXPIRES")));
      String str = rs.getString("CERTREQ_META");
      if (str != null) {
        order.setCertReqMeta(CertReqMeta.parse(JsonParser.parseMap(str, false)));
      }

      String authzsStr = rs.getString("AUTHZS");
      order.setAuthzs(AcmeAuthz.decodeAuthzs(authzsStr));

      return order;
    } catch (SQLException ex) {
      throw new AcmeSystemException(null, ex);
    } catch (CodecException ex) {
      throw new AcmeSystemException(ex);
    }
  }

  public AcmeAuthz getAuthz(byte[] authzId) throws AcmeSystemException {
    AuthzId id = new AuthzId(authzId);
    AcmeOrder order = getOrder(id.orderId());
    if (order == null) {
      return null;
    }

    return order.getAuthz(id.subId());
  }

  public List<Long> getOrderIds(long accountId) throws AcmeSystemException {
    List<Long> orderIds = new LinkedList<>();
    // from database
    final String sql = SQL_SELECT_ORDER_ID;
    PreparedStatement ps = prepareStatement(sql);
    ResultSet rs = null;
    try {
      ps.setLong(1, accountId);
      rs = ps.executeQuery();
      while (rs.next()) {
        long id = rs.getLong("ID");
        if (!orderIds.contains(id)) {
          orderIds.add(id);
        }
      }
    } catch (SQLException ex) {
      throw new AcmeSystemException(dataSource.translate(sql, ex));
    } finally {
      dataSource.releaseResources(ps, rs);
    }

    return orderIds;
  }

  /**
   * Returns the processing challenges of the pending orders, at most one for each authorization.
   * Those of expired orders are included, so that these orders are set to invalid. The number is
   * limited to about 1000; the others are returned once these have been validated.
   *
   * @return the challenges.
   * @throws AcmeSystemException if the database could not be read.
   */
  public List<ChallId> getChallengesToValidate() throws AcmeSystemException {
    return getProcessingChallenges(null, Set.of(), 1000);
  }

  /**
   * Counts the pending authorizations with a processing challenge in the pending and not expired
   * orders of the account.
   *
   * @param accountId the account.
   * @param excludedOrderIds the orders which are not counted.
   * @param max the number at which the counting is stopped.
   * @return the number, if less than {@code max}; otherwise a number not less than {@code max}.
   * @throws AcmeSystemException if the database could not be read.
   */
  public int countProcessingAuthzs(long accountId, Set<Long> excludedOrderIds, int max)
      throws AcmeSystemException {
    return getProcessingChallenges(accountId, excludedOrderIds, max).size();
  }

  /**
   * Reads the processing challenges. There may be many pending orders: only those with a
   * processing challenge are read, in small pages, and not more than needed to reach the maximal
   * number.
   *
   * @param accountId the account whose not expired orders are considered, or {@code null} for all
   *        orders of all accounts.
   */
  private List<ChallId> getProcessingChallenges(
      Long accountId, Set<Long> excludedOrderIds, int max) throws AcmeSystemException {
    // LIKE selects the candidates, the exact check is done with the decoded authorizations
    final String sql = dataSource.buildSelectFirstSql(CHALL_PAGE_SIZE, "ID",
        "ID,AUTHZS FROM ORDER2 WHERE STATUS=? AND ID>?"
        + (accountId == null ? "" : " AND ACCOUNT_ID=? AND EXPIRES>?")
        + " AND AUTHZS LIKE '%\"" + ChallengeStatus.processing.name() + "\"%'");
    final long now = Instant.now().getEpochSecond();

    List<ChallId> ids = new LinkedList<>();
    long lastId = Long.MIN_VALUE;
    while (true) {
      int numRows = 0;
      PreparedStatement ps = prepareStatement(sql);
      ResultSet rs = null;
      try {
        ps.setInt(1, OrderStatus.pending.code());
        ps.setLong(2, lastId);
        if (accountId != null) {
          ps.setLong(3, accountId);
          ps.setLong(4, now);
        }
        rs = ps.executeQuery();

        while (ids.size() < max && rs.next()) {
          numRows++;
          lastId = rs.getLong("ID");
          if (!excludedOrderIds.contains(lastId)) {
            addChallengesToValidate(ids, lastId, AcmeAuthz.decodeAuthzs(rs.getString("AUTHZS")));
          }
        }
      } catch (SQLException ex) {
        throw new AcmeSystemException(dataSource.translate(sql, ex));
      } catch (CodecException ex) {
        throw new AcmeSystemException(ex);
      } finally {
        dataSource.releaseResources(ps, rs);
      }

      if (ids.size() >= max || numRows < CHALL_PAGE_SIZE) {
        return ids;
      }
    }
  }

  /**
   * Returns the columns which are too short: the databases created with an earlier build have
   * VARCHAR(2000) for the data of the accounts and orders.
   *
   * @return the columns as table.column(length).
   * @throws AcmeSystemException if the database could not be read.
   */
  public List<String> tooShortColumns() throws AcmeSystemException {
    List<String> ret = new ArrayList<>(2);
    for (String[] column : new String[][] {{"ACCOUNT", "DATA"}, {"ORDER2", "AUTHZS"}}) {
      try {
        int length = dataSource.varcharLength(null, column[0], column[1]);
        if (length > 0 && length <= 2000) {
          ret.add(column[0] + "." + column[1] + "(" + length + ")");
        }
      } catch (DataAccessException ex) {
        throw new AcmeSystemException(ex);
      }
    }
    return ret;
  }

  /** Returns whether a connection to the database can be got. */
  public boolean isAvailable() {
    try {
      dataSource.returnConnection(dataSource.getConnection());
      return true;
    } catch (DataAccessException ex) {
      return false;
    }
  }

  public List<Long> getOrdersToEnroll() throws AcmeSystemException {
    // add those from database
    final String sql = dataSource.buildSelectFirstSql(1000, "ID FROM ORDER2 WHERE STATUS=?");
    PreparedStatement ps = prepareStatement(sql);
    ResultSet rs = null;
    try {
      ps.setInt(1, OrderStatus.processing.code());
      rs = ps.executeQuery();

      List<Long> ids =  new LinkedList<>();
      while (rs.next()) {
        ids.add(rs.getLong("ID"));
      }
      return ids;
    } catch (SQLException ex) {
      throw new AcmeSystemException(dataSource.translate(sql, ex));
    } finally {
      dataSource.releaseResources(ps, rs);
    }
  }

  public int cleanOrders(Instant certNotAfter, Instant notFinishedOrderExpires)
      throws AcmeSystemException {
    // delete order with expired certificates
    Instant dateLimit = Instant.now().minus(10, ChronoUnit.DAYS);
    if (certNotAfter.isAfter(dateLimit)) {
      throw new IllegalArgumentException("certNotAfter " + certNotAfter + " is not allowed");
    }

    if (notFinishedOrderExpires.isAfter(dateLimit)) {
      throw new IllegalArgumentException("notFinishedOrderExpires "
          + notFinishedOrderExpires + " is not allowed");
    }

    int sum = 0;
    String sql = SQL_DELETE_ORDER_CERT_EXPIRED;
    PreparedStatement ps = prepareStatement(sql);
    try {
      ps.setLong(1, certNotAfter.getEpochSecond());
      sum += ps.executeUpdate();

      LOG.info("Database: deleted orders with certificates expired before {}", certNotAfter);
    } catch (SQLException ex) {
      throw new AcmeSystemException(dataSource.translate(sql, ex));
    } finally {
      dataSource.releaseResources(ps, null);
    }

    sql = SQL_DELETE_NOT_FINISHED_ORDER;
    ps = prepareStatement(sql);
    try {
      ps.setLong(1, notFinishedOrderExpires.getEpochSecond());
      sum += ps.executeUpdate();
      LOG.info("Database: deleted orders expired before {}", certNotAfter);
    } catch (SQLException ex) {
      throw new AcmeSystemException(dataSource.translate(sql, ex));
    } finally {
      dataSource.releaseResources(ps, null);
    }
    return sum;
  }

  private static void addChallengesToValidate(
      List<ChallId> res, long orderId, List<AcmeAuthz> authzs) {
    for (AcmeAuthz authz : authzs) {
      if (authz.status() != AuthzStatus.pending) {
        continue;
      }

      for (AcmeChallenge challenge : authz.challenges()) {
        if (challenge.status() == ChallengeStatus.processing) {
          res.add(new ChallId(orderId, authz.subId(), challenge.subId()));
          break;
        }
      }
    }
  }

  private static String toJson(JsonEncodable encodable) {
    return JsonBuilder.toJson(encodable.toCodec());
  }

  public long nextAccountId() throws DataAccessException {
    while (true) {
      long id = rnd.nextLong();
      if (idChecker.accountIdExists(id)) {
        continue;
      }

      if (!dataSource.columnExists(null, "ACCOUNT", "ID", id)) {
        return id;
      }
    }
  }

  public long nextOrderId() throws DataAccessException {
    while (true) {
      long id = rnd.nextLong();
      if (idChecker.orderIdExists(id)) {
        continue;
      }

      if (!dataSource.columnExists(null, "ORDER2", "ID", id)) {
        return id;
      }
    }
  }

  public int[] nextAuthzIds(int numAuthzs) {
    return nextIntIds(numAuthzs);
  }

  public int[] nextChallIds(int numChalls) {
    return nextIntIds(numChalls);
  }

  private int[] nextIntIds(int num) {
    if (num == 1) {
      return new int[]{ rnd.nextInt() & 0xFFFF};
    }

    List<Integer> ids = new ArrayList<>(num);
    for (int i = 0; i < num; i++) {
      int id = rnd.nextInt() & 0xFFFF;
      while (ids.contains(id)) {
        id = rnd.nextInt() & 0xFFFF;
      }
      ids.add(id);
    }

    int[] ret = new int[num];
    for (int i = 0; i < num; i++) {
      ret[i] = ids.get(i);
    }
    return ret;
  }

}
