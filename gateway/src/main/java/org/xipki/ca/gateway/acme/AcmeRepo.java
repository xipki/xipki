// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.ca.gateway.acme;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.xipki.codec.util.Args;
import org.xipki.datasource.DataAccessException;
import org.xipki.pkix.acme.AuthzStatus;
import org.xipki.pkix.acme.ChallengeStatus;
import org.xipki.pkix.acme.OrderStatus;
import org.xipki.util.misc.LogUtil;
import org.xipki.util.misc.LruCache;

import java.time.Instant;
import java.util.ArrayList;
import java.util.Collection;
import java.util.HashSet;
import java.util.Iterator;
import java.util.LinkedHashSet;
import java.util.LinkedList;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.NoSuchElementException;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * ACME Repo.
 *
 * @author Lijun Liao (xipki)
 */
public class AcmeRepo implements AcmeDataSource.IdChecker {

  static class ListIterator <T> implements Iterator<T> {

    private final List<T> list;
    private final AtomicInteger index = new AtomicInteger(0);

    ListIterator(List<T> list) {
      this.list = list;
    }

    @Override
    public boolean hasNext() {
      return index.get() < list.size();
    }

    @Override
    public T next() {
      // claim the index atomically: hasNext() followed by getAndIncrement() is not atomic.
      int i = index.getAndIncrement();
      if (i >= list.size()) {
        throw new NoSuchElementException();
      }
      return list.get(i);
    }
  }

  private static class AccountLruCache extends LruCache<Long, AcmeAccount> {

    /**
     * Constructor with the maximal size.
     *
     * @param maxSize
     *        for caches that do not override {@link #sizeOf}, this is
     *        the maximum number of entries in the cache. For all other caches,
     *        this is the maximum sum of the sizes of the entries in this cache.
     */
    public AccountLruCache(int maxSize) {
      super(maxSize);
    }

    @Override
    protected void entryRemoved(
        boolean evicted, Long key, AcmeAccount oldValue, AcmeAccount newValue) {
      super.entryRemoved(evicted, key, oldValue, newValue);
      if (oldValue != null) {
        try {
          oldValue.flush();
        } catch (Throwable th) {
          LogUtil.error(LOG, th, "error flushing AcmeAccount " + oldValue.id());
        }
      }
    }

  }

  private static class OrderLruCache extends LruCache<Long, AcmeOrder> {

    /**
     * Constructor with the maximal size.
     *
     * @param maxSize
     *        for caches that do not override {@link #sizeOf}, this is
     *        the maximum number of entries in the cache. For all other caches,
     *        this is the maximum sum of the sizes of the entries in this cache.
     */
    public OrderLruCache(int maxSize) {
      super(maxSize);
    }

    @Override
    protected void entryRemoved(boolean evicted, Long key, AcmeOrder oldValue, AcmeOrder newValue) {
      super.entryRemoved(evicted, key, oldValue, newValue);
      if (oldValue != null) {
        try {
          oldValue.flush();
        } catch (Throwable th) {
          LogUtil.error(LOG, th, "error flushing AcmeOrder " + oldValue.id());
        }
      }
    }

  }

  private class DataToDbWriter implements Runnable {

    @Override
    public void run() {
      while (!stopMe) {
        try {
          try {
            Thread.sleep(syncDbSeconds * 1000L); // sleep for syncDbSeconds.
          } catch (InterruptedException e) {
          }

          if (stopMe) {
            // close() has written the data and closed the database
            break;
          }

          writeToDb();
        } catch (Throwable t) {
          LogUtil.error(LOG, t, "unexpected error");
        }
      }
    }

  }

  public static class IdsForOrder {

    private final long orderId;

    private final int[] authzSubIds;

    private final int[] challSubIds;

    public IdsForOrder(long orderId, int[] authzSubIds, int[] challSubIds) {
      this.orderId = orderId;
      this.authzSubIds = authzSubIds;
      this.challSubIds = challSubIds;
    }

    public long orderId() {
      return orderId;
    }

    public int[] authzSubIds() {
      return authzSubIds;
    }

    public int[] challSubIds() {
      return challSubIds;
    }
  }

  private static final Logger LOG = LoggerFactory.getLogger(AcmeRepo.class);

  private final AccountLruCache accountCache;

  private final OrderLruCache orderCache;

  private final AcmeDataSource dataSource;

  private final int syncDbSeconds;

  // Held while an order is put in the cache, including its read from the database and the write of
  // the evicted order to the database. Otherwise, an older copy of an order could be cached.
  private final Object orderLoadLock = new Object();

  // The lock of an account is selected by its ID, two accounts may share a lock.
  private final Object[] validationLocks = new Object[64];

  private volatile boolean stopMe;

  public AcmeRepo(AcmeDataSource dataSource, int cacheSize, int syncDbSeconds) {
    this.accountCache  = new AccountLruCache(Args.min(cacheSize, "cacheSize", 1));
    this.orderCache    = new OrderLruCache(Args.min(cacheSize, "cacheSize", 1));
    this.syncDbSeconds = Args.min(syncDbSeconds, "syncDbSeconds", 1);
    this.dataSource    = Args.notNull(dataSource, "dataSource");
    this.dataSource.setIdChecker(this);
    for (int i = 0; i < validationLocks.length; i++) {
      validationLocks[i] = new Object();
    }
  }

  @Override
  public boolean accountIdExists(long id) {
    return accountCache.containsKey(id);
  }

  @Override
  public boolean orderIdExists(long id) {
    return orderCache.containsKey(id);
  }

  public IdsForOrder newIdsForOrder(int numAuthzs, int numChalls) throws DataAccessException {
    return new IdsForOrder(dataSource.nextOrderId(),
        dataSource.nextAuthzIds(numAuthzs), dataSource.nextChallIds(numChalls));
  }

  public void start() {
    dataSource.fixJwkSha256();

    try {
      List<String> columns = dataSource.tooShortColumns();
      if (!columns.isEmpty()) {
        LOG.warn("The ACME database has too short columns: {}. Accounts and orders with more data"
            + " cannot be saved, please upgrade the database.", columns);
      }
    } catch (AcmeSystemException ex) {
      LogUtil.warn(LOG, ex, "could not check the columns of the ACME database");
    }

    Thread t = new Thread(new DataToDbWriter());
    t.setName("dataToDbWriter");
    t.setDaemon(true);
    t.start();
  }

  public void addAccount(AcmeAccount account) {
    accountCache.put(account.id(), account);
    LOG.info("added account {}", account.idText());
  }

  /**
   * Adds the account if no other account is bound to its key identifier of the external account
   * binding (one account per key identifier). The check and the addition are atomic within this
   * repository.
   *
   * @param account the new account with {@link AcmeAccount#eabKid()}.
   * @return false if the key identifier is already bound, the account is not added then.
   * @throws AcmeSystemException if the database could not be read.
   */
  public synchronized boolean addAccountWithEabKid(AcmeAccount account)
      throws AcmeSystemException {
    String kid = Args.notNull(account.eabKid(), "account.eabKid");
    for (AcmeAccount cached : accountCache.snapshot().values()) {
      if (kid.equals(cached.eabKid())) {
        return false;
      }
    }

    if (dataSource.eabKidUsed(kid)) {
      return false;
    }

    addAccount(account);
    return true;
  }

  public byte[] getCsr(long orderId) throws AcmeSystemException {
    AcmeOrder order = orderCache.get(orderId);
    if (order != null && order.csr() != null) {
      return order.csr();
    } else {
      return dataSource.getCsr(orderId);
    }
  }

  /**
   * Returns the certificate of the order. An order read from the database does not contain its
   * certificate, it is read here.
   *
   * @param order the order.
   * @return the certificate, or {@code null} if none has been issued.
   * @throws AcmeSystemException if the database could not be read.
   */
  public byte[] getCert(AcmeOrder order) throws AcmeSystemException {
    byte[] cert = order.cert();
    return cert != null || order.status() != OrderStatus.valid ? cert
        : dataSource.getCert(order.id());
  }

  public AcmeAccount getAccount(long accountId) throws AcmeSystemException {
    AcmeAccount account = accountCache.get(accountId);
    if (account == null) {
      account = dataSource.getAccount(accountId);
      if (account != null) {
        accountCache.put(account.id(), account);
      }
    }
    return account;
  }

  public AcmeAccount getAccountForJwk(Map<String, String> jwk) throws AcmeSystemException {
    // from cache
    for (Map.Entry<Long, AcmeAccount> entry
        : accountCache.snapshot().entrySet()) {
      if (entry.getValue().hasJwk(jwk)) {
        return entry.getValue();
      }
    }

    AcmeAccount account = dataSource.getAccountForJwk(jwk);
    if (account == null) {
      return null;
    }

    // The cached account is newer than the database, e.g. after a key change which has not
    // been written to the database yet: never replace it by the database copy.
    AcmeAccount cached = accountCache.get(account.id());
    if (cached != null) {
      return cached.hasJwk(jwk) ? cached : null;
    }

    accountCache.put(account.id(), account);
    return account;
  }

  /**
   * Returns the account with the given key thumbprint.
   *
   * @param sha256 the base64url-encoded key thumbprint, see {@link AcmeAccount#getJwkSha256()}.
   * @return the account, null if not found.
   * @throws AcmeSystemException if a database error occurred.
   */
  public AcmeAccount getAccountForKeyThumbprint(String sha256) throws AcmeSystemException {
    // from cache
    for (Map.Entry<Long, AcmeAccount> entry : accountCache.snapshot().entrySet()) {
      if (sha256.equals(entry.getValue().getJwkSha256())) {
        return entry.getValue();
      }
    }

    AcmeAccount account = dataSource.getAccountForKeyThumbprint(sha256);
    if (account == null) {
      return null;
    }

    // see getAccountForJwk
    AcmeAccount cached = accountCache.get(account.id());
    if (cached != null) {
      return sha256.equals(cached.getJwkSha256()) ? cached : null;
    }

    accountCache.put(account.id(), account);
    return account;
  }

  public void addOrder(AcmeOrder order) {
    // set IDs
    synchronized (orderLoadLock) {
      orderCache.put(order.id(), order);
    }
    LOG.info("added order {}", order.idText());
  }

  public AcmeOrder getOrder(long orderId) throws AcmeSystemException {
    AcmeOrder order = orderCache.get(orderId);
    if (order != null) {
      return order;
    }

    synchronized (orderLoadLock) {
      // read by another thread in the meantime?
      order = orderCache.get(orderId);
      if (order == null) {
        order = dataSource.getOrder(orderId);
        if (order != null) {
          orderCache.put(order.id(), order);
        }
      }
      return order;
    }
  }

  public AcmeOrder getOrderForCert(byte[] cert) throws AcmeSystemException {
    String sha256 = AcmeUtils.certSha256(cert);
    // do not read CSR and CERT to save bandwidth.
    for (Map.Entry<Long, AcmeOrder> entry : orderCache.snapshot().entrySet()) {
      if (sha256.equals(entry.getValue().getCertSha256())) {
        return entry.getValue();
      }
    }

    // This query may be slow, hence without lock. The order is then got by its ID, so that a
    // cached one is never replaced by this copy.
    AcmeOrder order = dataSource.getOrderForCertSha256(sha256);
    return order == null ? null : getOrder(order.id());
  }

  public AcmeChallenge2 getChallenge(ChallId challId) throws AcmeSystemException {
    AcmeOrder order = getOrder(challId.orderId());
    if (order == null) {
      return null;
    }

    AcmeAuthz authz = order.getAuthz(challId.authzId());
    if (authz == null) {
      return null;
    }

    for (AcmeChallenge chall : authz.challenges()) {
      if (chall.subId() == challId.subId()) {
        return new AcmeChallenge2(chall, authz.identifier());
      }
    }

    return null;
  }

  public AcmeAuthz getAuthz(AuthzId authzId) throws AcmeSystemException {
    AcmeOrder order = getOrder(authzId.orderId());
    if (order == null) {
      return null;
    }

    return order.getAuthz(authzId.subId());
  }

  public List<Long> getOrderIds(long accountId) throws AcmeSystemException {
    // an order may be in the cache and in the database
    Set<Long> orderIds = new LinkedHashSet<>();
    // from cache
    for (Map.Entry<Long, AcmeOrder> entry : orderCache.snapshot().entrySet()) {
      if (entry.getValue().accountId() == accountId) {
        orderIds.add(entry.getKey());
      }
    }

    // from database
    List<Long> dbOrderIds = dataSource.getOrderIds(accountId);
    orderIds.addAll(dbOrderIds);
    return new ArrayList<>(orderIds);
  }

  /**
   * RFC 8555, Section 7.6: whether the account holds valid and not expired authorizations for
   * all DNS names (a wildcard name is covered by the authorization of this wildcard name).
   *
   * @param accountId the account.
   * @param dnsNames the DNS names, e.g. of a certificate.
   * @return whether all names are authorized.
   * @throws AcmeSystemException if the orders could not be read.
   */
  public boolean holdsAuthorizations(long accountId, Collection<String> dnsNames)
      throws AcmeSystemException {
    if (dnsNames == null || dnsNames.isEmpty()) {
      return false;
    }

    Set<String> remaining = new HashSet<>();
    for (String name : dnsNames) {
      remaining.add(name.toLowerCase(Locale.ROOT));
    }

    Instant now = Instant.now();
    for (Long orderId : getOrderIds(accountId)) {
      AcmeOrder order = getOrder(orderId);
      if (order == null) {
        continue;
      }

      for (AcmeAuthz authz : order.authzs()) {
        if (authz.expires() != null && !authz.expires().isAfter(now)) {
          continue;
        }

        boolean valid = authz.status() == AuthzStatus.valid;
        if (!valid && authz.status() == AuthzStatus.pending) {
          // the order status may not have been updated yet.
          for (AcmeChallenge chall : authz.challenges()) {
            if (chall.status() == ChallengeStatus.valid) {
              valid = true;
              break;
            }
          }
        }

        if (valid) {
          remaining.remove(authz.identifier().value().toLowerCase(Locale.ROOT));
          if (remaining.isEmpty()) {
            return true;
          }
        }
      }
    }
    return false;
  }

  public Iterator<ChallId> getChallengesToValidate() throws AcmeSystemException {
    // from database. A challenge may be in the database and in the cache.
    Set<ChallId> ids = new LinkedHashSet<>(dataSource.getChallengesToValidate());

    // from cache
    for (Long id : orderCache.keySnapshot()) {
      AcmeOrder order = orderCache.get(id);
      if (order == null) {
        continue;
      }

      List<AcmeAuthz> authzs = order.authzs();
      if (authzs == null) {
        continue;
      }

      for (AcmeAuthz authz : authzs) {
        for (AcmeChallenge challenge : authz.challenges()) {
          ChallId challId = new ChallId(order.id(), authz.subId(), challenge.subId());
          boolean addMe = challenge.status() == ChallengeStatus.processing
              && authz.status() == AuthzStatus.pending && order.status() == OrderStatus.pending;

          if (addMe) {
            ids.add(challId);
            break;
          } else {
            ids.remove(challId);
          }
        } // end AcmeChallenge-for
      } // end AcmeAuthz-for
    }

    return new ListIterator<>(new ArrayList<>(ids));
  }

  /**
   * Sets the status of the pending challenge to processing, so that it will be validated, if the
   * account has less than the given number of authorizations with a processing challenge. The
   * limit does not apply if no other order of the account has a processing challenge, so that an
   * order with more authorizations can be validated. The check and the change are atomic within
   * this repository.
   *
   * @param order the order of the challenge.
   * @param chall the challenge.
   * @param maxPerAccount the maximal number for each account.
   * @return false if the account has reached the limit, the challenge is not changed then.
   * @throws AcmeSystemException if the database could not be read.
   */
  public boolean startValidation(AcmeOrder order, AcmeChallenge chall, int maxPerAccount)
      throws AcmeSystemException {
    // Not the monitor of the repository, which is held while writing all data to the database, and
    // not one lock for all accounts, since counting may be slow for an account with many orders.
    int lockIndex = Math.floorMod(Long.hashCode(order.accountId()), validationLocks.length);
    synchronized (validationLocks[lockIndex]) {
      if (chall.status() != ChallengeStatus.pending) {
        // started by another request in the meantime
        return true;
      }

      if (limitReached(order, maxPerAccount)) {
        return false;
      }

      chall.setStatus(ChallengeStatus.processing);
      return true;
    }
  }

  private boolean limitReached(AcmeOrder order, int maxPerAccount) throws AcmeSystemException {
    // The limit is reached if the other orders have at least this number of authorizations with a
    // processing challenge.
    int maxOthers = Math.max(1, maxPerAccount - numProcessingAuthzs(order));

    // from cache
    Map<Long, AcmeOrder> cachedOrders = orderCache.snapshot();
    int numOthers = 0;
    for (AcmeOrder cached : cachedOrders.values()) {
      if (cached.accountId() == order.accountId() && cached.id() != order.id()
          && cached.status() == OrderStatus.pending) {
        numOthers += numProcessingAuthzs(cached);
      }
    }

    if (numOthers >= maxOthers) {
      return true;
    }

    // from database, the cached orders are newer
    Set<Long> excludedIds = new HashSet<>(cachedOrders.keySet());
    excludedIds.add(order.id());
    int max = maxOthers - numOthers;
    return dataSource.countProcessingAuthzs(order.accountId(), excludedIds, max) >= max;
  }

  private static int numProcessingAuthzs(AcmeOrder order) {
    int num = 0;
    if (order.authzs() != null) {
      for (AcmeAuthz authz : order.authzs()) {
        if (authz.status() == AuthzStatus.pending && authz.challenges().stream()
            .anyMatch(c -> c.status() == ChallengeStatus.processing)) {
          num++;
        }
      }
    }
    return num;
  }

  public Iterator<Long> getOrdersToEnroll() throws AcmeSystemException {
    // add those from database
    List<Long> dbIds = dataSource.getOrdersToEnroll();
    List<Long> ids = new LinkedList<>(dbIds);

    // from cache
    for (Long id : orderCache.keySnapshot()) {
      AcmeOrder order = orderCache.get(id);
      if (order == null) {
        continue;
      }

      order.updateStatus();

      if (order.status() == OrderStatus.processing) {
        if (!ids.contains(id)) {
          ids.add(id);
        }
      } else {
        ids.remove(id);
      }
    }

    return new ListIterator<>(ids);
  }

  public int cleanOrders(Instant certNotAfter, Instant notFinishedOrderExpires)
      throws AcmeSystemException {
    return dataSource.cleanOrders(certNotAfter, notFinishedOrderExpires);
  }

  public AcmeOrder newAcmeOrder(long accountId, long orderId) {
    return new AcmeOrder(accountId, orderId, dataSource);
  }

  public AcmeAccount newAcmeAccount() throws DataAccessException {
    return new AcmeAccount(dataSource.nextAccountId(), dataSource);
  }

  public void close() {
    stopMe = true;
    try {
      writeToDb();
    } catch (Exception e) {
      LogUtil.error(LOG, e, "error closing AcmeRepo.");
    } finally {
      dataSource.close();
    }
  }

  private synchronized void writeToDb() throws AcmeSystemException {
    // save the accounts, the orders refer to them
    for (AcmeAccount account : accountCache.snapshot().values()) {
      try {
        account.flush();
      } catch (AcmeSystemException | RuntimeException ex) {
        handleWriteError(ex, "AcmeAccount " + account.idText());
      }
    }

    // save the orders
    for (AcmeOrder order : orderCache.snapshot().values()) {
      try {
        order.flush();
      } catch (AcmeSystemException | RuntimeException ex) {
        handleWriteError(ex, "AcmeOrder " + order.idText());
      }
    }
  }

  /**
   * An account or order which cannot be written must not prevent the others from being written; it
   * is tried again in the next run. But if the database is not available, the run is stopped,
   * since each attempt would wait for the timeout of the connection.
   */
  private void handleWriteError(Exception ex, String entry) throws AcmeSystemException {
    LogUtil.error(LOG, ex, "error writing " + entry + " to the database");
    if (!dataSource.isAvailable()) {
      throw new AcmeSystemException("database is not available", ex);
    }
  }

  public synchronized void flushOrderIfNotCached(AcmeOrder order) throws AcmeSystemException {
    AcmeOrder cachedOrder = orderCache.get(order.id());
    if (cachedOrder != order) {
      order.flush();
    }
  }

}
