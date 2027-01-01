// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.ca.gateway.test;

import org.junit.AfterClass;
import org.junit.Assert;
import org.junit.BeforeClass;
import org.junit.Test;
import org.xipki.ca.gateway.acme.AcmeAccount;
import org.xipki.ca.gateway.acme.AcmeAuthz;
import org.xipki.ca.gateway.acme.AcmeChallenge;
import org.xipki.ca.gateway.acme.AcmeConf;
import org.xipki.ca.gateway.acme.AcmeConstants;
import org.xipki.ca.gateway.acme.AcmeDataSource;
import org.xipki.ca.gateway.acme.AcmeIdentifier;
import org.xipki.ca.gateway.acme.AcmeOrder;
import org.xipki.ca.gateway.acme.AcmeRepo;
import org.xipki.ca.gateway.acme.AcmeSystemException;
import org.xipki.ca.gateway.acme.ChallId;
import org.xipki.ca.gateway.acme.ChallengeValidator;
import org.xipki.codec.json.JsonParser;
import org.xipki.datasource.DataSourceFactory;
import org.xipki.datasource.DataSourceWrapper;
import org.xipki.datasource.ScriptRunner;
import org.xipki.pkix.acme.AccountStatus;
import org.xipki.pkix.acme.AuthzStatus;
import org.xipki.pkix.acme.ChallengeStatus;
import org.xipki.pkix.acme.OrderStatus;
import org.xipki.pkix.cose.CoseKey;
import org.xipki.util.conf.ConfigurableProperties;

import java.io.StringReader;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.security.KeyPairGenerator;
import java.security.SecureRandom;
import java.security.spec.ECGenParameterSpec;
import java.sql.Connection;
import java.sql.Statement;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.Callable;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.BooleanSupplier;

/**
 * Tests of the account lookup by key of {@link AcmeRepo}: after a key change which is not yet
 * written to the database, the old key must not find the account (finding CACME-2). The writer
 * thread of the repository is not started, the database is written by {@code flush()} only.
 * Also tests the expiry of orders and the {@link ChallengeValidator}.
 *
 * @author Lijun Liao (xipki)
 */
public class AcmeRepoTest {

  private static final String SQL_SCRIPT =
      "../assemblies/xipki-setup/src/assembly/unfiltered/shared/" +
      "xipki-mgmt-cli/xipki/sql/h2/acme-init.h2.sql";

  private static DataSourceWrapper datasource;

  private static AcmeRepo repo;

  @BeforeClass
  public static void init() throws Exception {
    datasource = newDatabase();
    repo = new AcmeRepo(new AcmeDataSource(datasource), 100, 3600);
  }

  private static DataSourceWrapper newDatabase() throws Exception {
    Path workDir = Files.createTempDirectory("xipki-acme-repo-test");
    ConfigurableProperties props = new ConfigurableProperties();
    props.load(new StringReader("dataSourceClassName = org.h2.jdbcx.JdbcDataSource\n"
        + "dataSource.url = jdbc:h2:mem:acmerepo_" + UUID.randomUUID().toString().replace("-", "")
        + ";DB_CLOSE_DELAY=-1\n"
        + "dataSource.user = sa\n"
        + "dataSource.password = \n"
        + "autoCommit = true\n"
        + "maximumPoolSize = 2\n"
        + "minimumIdle = 1\n"));
    DataSourceWrapper db = new DataSourceFactory().createDataSource("acme-repo-test", props);
    ScriptRunner.runScript(db, Paths.get(SQL_SCRIPT).toString(),
        workDir.resolve("acme-init.log"), workDir.resolve("acme-init.error.log"));
    return db;
  }

  @AfterClass
  public static void shutdown() {
    if (datasource != null) {
      datasource.close();
    }
  }

  @Test
  public void oldJwkDoesNotFindAccountAfterKeyChange() throws Exception {
    Map<String, String> oldJwk = jwk();
    Map<String, String> newJwk = jwk();

    AcmeAccount account = repo.newAcmeAccount();
    account.setJwk(oldJwk);
    account.setStatus(AccountStatus.valid);
    repo.addAccount(account);
    account.flush();

    // key change, not yet in the database
    account.setJwk(newJwk);

    Assert.assertNull("old key", repo.getAccountForJwk(oldJwk));
    Assert.assertSame("new key", account, repo.getAccountForJwk(newJwk));
    // the cached account is not replaced by the database copy
    Assert.assertSame(account, repo.getAccount(account.id()));
    Assert.assertTrue(repo.getAccount(account.id()).hasJwk(newJwk));
  }

  @Test
  public void oldCoseKeyDoesNotFindAccountAfterKeyChange() throws Exception {
    CoseKey oldKey = coseKey();
    CoseKey newKey = coseKey();

    AcmeAccount account = repo.newAcmeAccount();
    account.setCoseKey(oldKey);
    account.setStatus(AccountStatus.valid);
    repo.addAccount(account);
    account.flush();

    // key change, not yet in the database
    account.setCoseKey(newKey);

    Assert.assertNull("old key", repo.getAccountForKeyThumbprint(thumbprint(oldKey)));
    Assert.assertSame("new key", account, repo.getAccountForKeyThumbprint(thumbprint(newKey)));
    Assert.assertSame(account, repo.getAccount(account.id()));
  }

  /** An order which is in the cache and in the database is listed only once. */
  @Test
  public void orderIdsWithoutDuplicates() throws Exception {
    AcmeOrder order = order(AcmeConstants.DNS_01, ChallengeStatus.valid, 3600);
    // only in the cache
    Assert.assertEquals(List.of(order.id()), repo.getOrderIds(order.accountId()));
    // in the cache and in the database
    order.flush();
    Assert.assertEquals(List.of(order.id()), repo.getOrderIds(order.accountId()));
  }

  /** RFC 8555, Section 7.1.6: an expired order which is ready must not be finalized. */
  @Test
  public void expiredReadyOrderBecomesInvalid() throws Exception {
    AcmeOrder order = order(AcmeConstants.DNS_01, ChallengeStatus.valid, 3600);
    order.flush();
    Assert.assertEquals(OrderStatus.ready, order.status());

    order.setExpires(Instant.now().minusSeconds(1));
    order.updateStatus();
    Assert.assertEquals(OrderStatus.invalid, order.status());

    // also written to the database
    order.flush();
    Assert.assertEquals(OrderStatus.invalid,
        new AcmeDataSource(datasource).getOrder(order.id()).status());
  }

  @Test
  public void expiredAuthzMakesReadyOrderInvalid() throws Exception {
    AcmeOrder order = order(AcmeConstants.DNS_01, ChallengeStatus.valid, 3600);
    order.updateStatus();
    order.authzs().get(0).setExpires(Instant.now().minusSeconds(1));
    order.updateStatus();
    Assert.assertEquals(OrderStatus.invalid, order.status());
  }

  /** An order which has been finalized in time is still processed. */
  @Test
  public void expiryDoesNotAffectProcessingOrder() throws Exception {
    AcmeOrder order = order(AcmeConstants.DNS_01, ChallengeStatus.valid, 3600);
    order.updateStatus();
    order.setStatus(OrderStatus.processing);
    order.setExpires(Instant.now().minusSeconds(1));
    order.updateStatus();
    Assert.assertEquals(OrderStatus.processing, order.status());
    order.setStatus(OrderStatus.invalid);
  }

  /**
   * An unexpected error fails only the affected challenge, and the challenges of an expired
   * order are not validated.
   */
  @Test
  public void unexpectedErrorDoesNotBlockChallenges() throws Exception {
    // the unknown type causes a RuntimeException in the validation
    AcmeOrder bad1 = order("unknown-01", ChallengeStatus.processing, 3600);
    AcmeOrder bad2 = order("unknown-01", ChallengeStatus.processing, 3600);
    AcmeOrder expired = order("unknown-01", ChallengeStatus.processing, -1);

    ChallengeValidator validator = new ChallengeValidator(repo, validatorConf(10), null);
    try {
      validator.singleRun();

      for (AcmeOrder order : new AcmeOrder[]{bad1, bad2}) {
        waitForStatus(ChallengeStatus.invalid, order);
        order.updateStatus();
        Assert.assertEquals(OrderStatus.invalid, order.status());
      }

      waitUntil("expired order", () -> expired.status() == OrderStatus.invalid);
      Assert.assertEquals("not validated", ChallengeStatus.processing, challenge(expired).status());
    } finally {
      validator.close();
    }
  }

  /** A challenge which is in the cache and in the database is validated only once. */
  @Test
  public void challengesToValidateWithoutDuplicates() throws Exception {
    AcmeOrder order = order(AcmeConstants.DNS_01, ChallengeStatus.processing, 3600);
    order.flush();
    try {
      int num = 0;
      for (Iterator<ChallId> it = repo.getChallengesToValidate(); it.hasNext();) {
        if (it.next().orderId() == order.id()) {
          num++;
        }
      }
      Assert.assertEquals(1, num);
    } finally {
      invalidate(order);
    }
  }

  @Test
  public void processingChallengesPerAccountAreLimited() throws Exception {
    long accountId = account();
    AcmeOrder[] orders = new AcmeOrder[3];
    for (int i = 0; i < orders.length; i++) {
      orders[i] = order(accountId, "limit.example.org", AcmeConstants.DNS_01,
          ChallengeStatus.pending, 3600);
      orders[i].flush();
    }
    AcmeOrder other = order(AcmeConstants.DNS_01, ChallengeStatus.pending, 3600);

    try {
      Assert.assertTrue(repo.startValidation(orders[0], challenge(orders[0]), 2));
      Assert.assertTrue(repo.startValidation(orders[1], challenge(orders[1]), 2));
      Assert.assertFalse(repo.startValidation(orders[2], challenge(orders[2]), 2));
      Assert.assertEquals(ChallengeStatus.pending, challenge(orders[2]).status());
      Assert.assertTrue("other account", repo.startValidation(other, challenge(other), 2));

      // a repository without cached orders: they are counted in the database
      orders[0].flush();
      orders[1].flush();
      AcmeRepo repo2 = new AcmeRepo(new AcmeDataSource(datasource), 100, 3600);
      AcmeOrder order2 = repo2.getOrder(orders[2].id());
      Assert.assertFalse(repo2.startValidation(order2, challenge(order2), 2));
      Assert.assertTrue(repo2.startValidation(order2, challenge(order2), 3));

      // the end of a validation makes room
      challenge(orders[0]).setStatus(ChallengeStatus.invalid);
      orders[0].updateStatus();
      Assert.assertTrue(repo.startValidation(orders[2], challenge(orders[2]), 2));
    } finally {
      invalidate(orders);
      invalidate(other);
    }
  }

  /** An order with more authorizations than the limit can be validated. */
  @Test
  public void limitDoesNotBlockSingleLargeOrder() throws Exception {
    long accountId = account();
    Instant expires = Instant.now().plusSeconds(3600);
    List<AcmeAuthz> authzs = new ArrayList<>();
    for (int i = 1; i <= 3; i++) {
      authzs.add(authz(i, "large" + i + ".example.org", AcmeConstants.DNS_01,
          ChallengeStatus.pending, expires));
    }
    AcmeOrder large = repo.newAcmeOrder(accountId, new SecureRandom().nextLong());
    large.setExpires(expires);
    large.setAuthzs(authzs);
    repo.addOrder(large);
    AcmeOrder small = order(accountId, "limit.example.org", AcmeConstants.DNS_01,
        ChallengeStatus.pending, 3600);

    try {
      for (AcmeAuthz authz : authzs) {
        Assert.assertTrue("authz " + authz.subId(),
            repo.startValidation(large, authz.challenges().get(0), 2));
      }
      Assert.assertFalse("other order", repo.startValidation(small, challenge(small), 2));
    } finally {
      invalidate(large, small);
    }
  }

  /** All orders of the account in the database are considered, not only the first 1000. */
  @Test
  public void limitConsidersAllOrdersInDatabase() throws Exception {
    AcmeDataSource ds = new AcmeDataSource(datasource);
    AcmeRepo repo2 = new AcmeRepo(ds, 100, 3600);
    long accountId = account();
    Instant expires = Instant.now().plusSeconds(3600);
    long firstId = new SecureRandom().nextInt(Integer.MAX_VALUE);

    // never in the cache, only the last one has a processing challenge
    AcmeOrder[] orders = new AcmeOrder[1002];
    for (int i = 0; i < orders.length; i++) {
      orders[i] = new AcmeOrder(accountId, firstId + i, ds);
      orders[i].setExpires(expires);
      orders[i].setAuthzs(List.of(authz(1, "many.example.org", AcmeConstants.DNS_01,
          i == orders.length - 1 ? ChallengeStatus.processing : ChallengeStatus.pending,
          expires)));
      orders[i].flush();
    }

    try {
      // also found by the validator
      Assert.assertTrue(ds.getChallengesToValidate().contains(
          new ChallId(firstId + orders.length - 1, 1, 1)));

      AcmeOrder order = repo2.getOrder(firstId);
      Assert.assertFalse(repo2.startValidation(order, challenge(order), 1));
      Assert.assertTrue(repo2.startValidation(order, challenge(order), 2));
    } finally {
      invalidate(orders);
    }
  }

  /** The counting covers several pages, skips expired orders, and stops at the maximal number. */
  @Test
  public void countProcessingAuthzsInDatabase() throws Exception {
    AcmeDataSource ds = new AcmeDataSource(datasource);
    long accountId = account();
    long firstId = new SecureRandom().nextInt(Integer.MAX_VALUE);
    Instant now = Instant.now();

    AcmeOrder[] orders = new AcmeOrder[250];
    for (int i = 0; i < orders.length; i++) {
      orders[i] = new AcmeOrder(accountId, firstId + i, ds);
      Instant expires = now.plusSeconds(3600);
      orders[i].setExpires(expires);
      orders[i].setAuthzs(List.of(authz(1, "count.example.org", AcmeConstants.DNS_01,
          ChallengeStatus.processing, expires)));
      orders[i].flush();
    }

    try {
      Assert.assertEquals(250, ds.countProcessingAuthzs(accountId, Set.of(), 1000));
      Assert.assertEquals("excluded", 248,
          ds.countProcessingAuthzs(accountId, Set.of(firstId, firstId + 120), 1000));
      Assert.assertEquals("maximal number", 5,
          ds.countProcessingAuthzs(accountId, Set.of(), 5));
      Assert.assertEquals("other account", 0,
          ds.countProcessingAuthzs(account(), Set.of(), 1000));

      // expired, but the status in the database is still pending
      try (Connection conn = datasource.getConnection();
           Statement stmt = conn.createStatement()) {
        stmt.executeUpdate("UPDATE ORDER2 SET EXPIRES=" + (now.getEpochSecond() - 1)
            + " WHERE ID=" + firstId);
      }
      Assert.assertEquals("expired", 249,
          ds.countProcessingAuthzs(accountId, Set.of(), 1000));
      // the validator sets the expired order to invalid
      Assert.assertTrue(ds.getChallengesToValidate().contains(new ChallId(firstId, 1, 1)));
    } finally {
      invalidate(orders);
    }
  }

  /** An order with many DNS names can be written to the database. */
  @Test
  public void largeOrderIsWrittenToDatabase() throws Exception {
    AcmeDataSource ds = new AcmeDataSource(datasource);
    Instant expires = Instant.now().plusSeconds(3600);
    List<AcmeAuthz> authzs = new ArrayList<>();
    for (int i = 1; i <= 200; i++) {
      authzs.add(authz(i, "name" + i + ".example.org", AcmeConstants.DNS_01,
          ChallengeStatus.pending, expires));
    }
    AcmeOrder order = new AcmeOrder(account(), new SecureRandom().nextLong(), ds);
    order.setExpires(expires);
    order.setAuthzs(authzs);
    order.flush();

    try {
      List<AcmeAuthz> read = ds.getOrder(order.id()).authzs();
      Assert.assertEquals(200, read.size());
      Assert.assertEquals("name200.example.org", read.get(199).identifier().value());
    } finally {
      invalidate(order);
    }
  }

  /** An account with more than 2000 characters of data can be written to the database. */
  @Test
  public void largeAccountIsWrittenToDatabase() throws Exception {
    AcmeAccount account = repo.newAcmeAccount();
    account.setJwk(jwk());
    account.setStatus(AccountStatus.valid);
    String contact = "mailto:" + "a".repeat(5000) + "@example.org";
    account.setContact(List.of(contact));
    account.flush();
    Assert.assertEquals(List.of(contact),
        new AcmeDataSource(datasource).getAccount(account.id()).contact());
  }

  /** The too short columns of a database created with an earlier build are found. */
  @Test
  public void tooShortColumnsAreFound() throws Exception {
    try (DataSourceWrapper db = newDatabase()) {
      AcmeDataSource ds = new AcmeDataSource(db);
      Assert.assertEquals(List.of(), ds.tooShortColumns());
      try (Connection conn = db.getConnection(); Statement stmt = conn.createStatement()) {
        stmt.execute("ALTER TABLE ACCOUNT ALTER COLUMN DATA VARCHAR(2000) NOT NULL");
        stmt.execute("ALTER TABLE ORDER2 ALTER COLUMN AUTHZS VARCHAR(2000) NOT NULL");
      }
      Assert.assertEquals(List.of("ACCOUNT.DATA(2000)", "ORDER2.AUTHZS(2000)"),
          ds.tooShortColumns());
    }
  }

  /** An order which cannot be written does not prevent the others from being written. */
  @Test
  public void writeErrorAffectsOnlyOneOrder() throws Exception {
    Assert.assertEquals(List.of(false, true, true), writeWithError(true));
  }

  /** If the database is not available, the writing stops at the first error. */
  @Test
  public void writingStopsIfDatabaseIsNotAvailable() throws Exception {
    Assert.assertEquals(List.of(false, false, false), writeWithError(false));
  }

  /** Writes three orders, the first one fails. Returns which ones are in the database. */
  private static List<Boolean> writeWithError(boolean available) throws Exception {
    long accountId = account();
    long badId = new SecureRandom().nextLong();
    AcmeDataSource ds = new AcmeDataSource(datasource) {
      @Override
      public void addNewOrder(AcmeOrder order) throws AcmeSystemException {
        if (order.id() == badId) {
          throw new AcmeSystemException("could not write the order");
        }
        super.addNewOrder(order);
      }

      @Override
      public boolean isAvailable() {
        return available && super.isAvailable();
      }

      @Override
      public void close() {
        // the database is used by the other tests
      }
    };

    AcmeRepo repo2 = new AcmeRepo(ds, 100, 3600);
    Instant expires = Instant.now().plusSeconds(3600);
    AcmeOrder[] orders = new AcmeOrder[3];
    for (int i = 0; i < orders.length; i++) {
      orders[i] = repo2.newAcmeOrder(accountId, i == 0 ? badId : new SecureRandom().nextLong());
      orders[i].setExpires(expires);
      orders[i].setAuthzs(List.of(authz(1, "write.example.org", AcmeConstants.DNS_01,
          ChallengeStatus.pending, expires)));
      repo2.addOrder(orders[i]);
    }

    // writes the cached orders, the oldest one first
    repo2.close();

    List<Boolean> written = new ArrayList<>();
    for (AcmeOrder order : orders) {
      boolean inDb = ds.getOrder(order.id()) != null;
      written.add(inDb);
      if (inDb) {
        invalidate(order);
      }
    }
    return written;
  }

  /** Counting the challenges of an account does not block the other accounts. */
  @Test
  public void countingDoesNotBlockOtherAccounts() throws Exception {
    AcmeOrder slow = order(AcmeConstants.DNS_01, ChallengeStatus.pending, 3600);
    // several ones, since two accounts may share a lock by chance
    AcmeOrder[] others = new AcmeOrder[4];
    for (int i = 0; i < others.length; i++) {
      others[i] = order(AcmeConstants.DNS_01, ChallengeStatus.pending, 3600);
    }

    CountDownLatch started = new CountDownLatch(1);
    CountDownLatch latch = new CountDownLatch(1);
    AcmeRepo repo2 = new AcmeRepo(new AcmeDataSource(datasource) {
      @Override
      public int countProcessingAuthzs(long accountId, Set<Long> excludedOrderIds, int max)
          throws AcmeSystemException {
        if (accountId == slow.accountId()) {
          started.countDown();
          await(latch, 20_000);
        }
        return super.countProcessingAuthzs(accountId, excludedOrderIds, max);
      }
    }, 100, 3600);

    ExecutorService executor = Executors.newCachedThreadPool();
    try {
      Future<Boolean> slowResult =
          executor.submit(() -> repo2.startValidation(slow, challenge(slow), 1));
      Assert.assertTrue("started", started.await(10, TimeUnit.SECONDS));

      List<Callable<Boolean>> tasks = new ArrayList<>();
      for (AcmeOrder other : others) {
        tasks.add(() -> repo2.startValidation(other, challenge(other), 1));
      }
      Assert.assertTrue(executor.invokeAny(tasks, 10, TimeUnit.SECONDS));
      Assert.assertFalse("still counting", slowResult.isDone());

      latch.countDown();
      Assert.assertTrue(slowResult.get(10, TimeUnit.SECONDS));
    } finally {
      latch.countDown();
      executor.shutdown();
      Assert.assertTrue(executor.awaitTermination(10, TimeUnit.SECONDS));
      invalidate(slow);
      invalidate(others);
    }
  }

  /** An order read by two threads at the same time is the same object for both. */
  @Test
  public void concurrentReadsReturnSameOrder() throws Exception {
    AcmeOrder order = order(AcmeConstants.DNS_01, ChallengeStatus.processing, 3600);
    order.flush();

    CountDownLatch firstRead = new CountDownLatch(1);
    CountDownLatch secondDone = new CountDownLatch(1);
    AtomicInteger numReads = new AtomicInteger();
    AcmeRepo repo2 = new AcmeRepo(new AcmeDataSource(datasource) {
      @Override
      public AcmeOrder getOrder(long orderId) throws AcmeSystemException {
        AcmeOrder ret = super.getOrder(orderId);
        if (numReads.incrementAndGet() == 1) {
          // give the second thread the chance to overtake
          firstRead.countDown();
          await(secondDone, 500);
        }
        return ret;
      }
    }, 100, 3600);

    ExecutorService executor = Executors.newSingleThreadExecutor();
    try {
      Future<AcmeOrder> first = executor.submit(() -> repo2.getOrder(order.id()));
      Assert.assertTrue("read", firstRead.await(10, TimeUnit.SECONDS));
      AcmeOrder second = repo2.getOrder(order.id());
      challenge(second).setStatus(ChallengeStatus.valid);
      secondDone.countDown();

      Assert.assertSame(second, first.get(10, TimeUnit.SECONDS));
      Assert.assertEquals(ChallengeStatus.valid,
          challenge(repo2.getOrder(order.id())).status());
    } finally {
      executor.shutdown();
      invalidate(order);
    }
  }

  /** An order is not read from the database before its eviction from the cache is completed. */
  @Test
  public void readDuringEvictionReturnsNewestOrder() throws Exception {
    AcmeOrder order = order(AcmeConstants.DNS_01, ChallengeStatus.pending, 3600);
    AcmeOrder next = order(AcmeConstants.DNS_01, ChallengeStatus.pending, 3600);
    order.flush();
    next.flush();

    CountDownLatch writing = new CountDownLatch(1);
    CountDownLatch readDone = new CountDownLatch(1);
    AcmeRepo repo2 = new AcmeRepo(new AcmeDataSource(datasource) {
      @Override
      public void updateOrder(AcmeOrder oldOrder, AcmeOrder newOrder) throws AcmeSystemException {
        if (newOrder.id() == order.id() && writing.getCount() > 0) {
          writing.countDown();
          await(readDone, 500);
        }
        super.updateOrder(oldOrder, newOrder);
      }
    }, 1, 3600);

    ExecutorService executor = Executors.newSingleThreadExecutor();
    try {
      challenge(repo2.getOrder(order.id())).setStatus(ChallengeStatus.processing);
      Future<AcmeOrder> evicting = executor.submit(() -> repo2.getOrder(next.id()));
      Assert.assertTrue("writing", writing.await(10, TimeUnit.SECONDS));
      AcmeOrder read = repo2.getOrder(order.id());
      readDone.countDown();
      Assert.assertEquals(ChallengeStatus.processing, challenge(read).status());
      evicting.get(10, TimeUnit.SECONDS);
    } finally {
      executor.shutdown();
      invalidate(order, next);
    }
  }

  private static void await(CountDownLatch latch, long millis) {
    try {
      latch.await(millis, TimeUnit.MILLISECONDS);
    } catch (InterruptedException ex) {
      Thread.currentThread().interrupt();
    }
  }

  /** Slow hosts of an account do not block the validation for the other accounts. */
  @Test
  public void slowAccountDoesNotBlockOthers() throws Exception {
    long slowAccount = account();
    AcmeOrder[] slowOrders = new AcmeOrder[6];
    for (int i = 0; i < slowOrders.length; i++) {
      slowOrders[i] = order(slowAccount, "slow.example.org", AcmeConstants.DNS_01,
          ChallengeStatus.processing, 3600);
    }
    AcmeOrder other = order(AcmeConstants.DNS_01, ChallengeStatus.processing, 3600);

    CountDownLatch latch = new CountDownLatch(1);
    ChallengeValidator validator = new SlowValidator(latch, new CountDownLatch(1));
    try {
      validator.singleRun();
      waitForStatus(ChallengeStatus.valid, other);
      waitForStatus(ChallengeStatus.processing, slowOrders);

      // the waiting ones are validated without a further run
      latch.countDown();
      waitForStatus(ChallengeStatus.valid, slowOrders);
    } finally {
      validator.close();
      invalidate(slowOrders);
      invalidate(other);
    }
  }

  /** The result of a validation which is running while the validator is closed is dropped. */
  @Test
  public void noResultAfterClose() throws Exception {
    AcmeOrder order = order(account(), "slow.example.org", AcmeConstants.DNS_01,
        ChallengeStatus.processing, 3600);
    CountDownLatch started = new CountDownLatch(1);
    ChallengeValidator validator = new SlowValidator(new CountDownLatch(1), started);
    try {
      validator.singleRun();
      Assert.assertTrue("started", started.await(10, TimeUnit.SECONDS));
      // ends the waiting of the thread
      validator.close();
      Thread.sleep(200);
      Assert.assertEquals(ChallengeStatus.processing, challenge(order).status());
    } finally {
      validator.close();
      invalidate(order);
    }
  }

  /** All challenges are valid. Those of slow.example.org wait for the latch. */
  private static final class SlowValidator extends ChallengeValidator {

    private final CountDownLatch latch;

    private final CountDownLatch started;

    SlowValidator(CountDownLatch latch, CountDownLatch started) throws Exception {
      super(repo, validatorConf(4), null);
      this.latch = latch;
      this.started = started;
    }

    @Override
    protected String receiveAuthorization(
        AcmeChallenge chall, ChallId challId, AcmeIdentifier identifier) {
      if (identifier.value().equals("slow.example.org")) {
        started.countDown();
        try {
          latch.await();
        } catch (InterruptedException ex) {
          // the validator has been closed
        }
      }
      return chall.expectedAuthorization();
    }

  }

  private static AcmeConf.Acme validatorConf(int numThreads) throws Exception {
    return AcmeConf.Acme.parse(JsonParser.parseMap(
        "{\"baseUrl\": \"https://acme.example.org/acme/\", \"dbConf\": \"unused\","
        + " \"challengeValidatorThreads\": " + numThreads + ","
        + " \"dnsResolvers\": [\"127.0.0.1\"], \"caProfiles\": []}", false));
  }

  private static AcmeChallenge challenge(AcmeOrder order) {
    return order.authzs().get(0).challenges().get(0);
  }

  private static void waitForStatus(ChallengeStatus status, AcmeOrder... orders)
      throws Exception {
    for (AcmeOrder order : orders) {
      waitUntil("challenge " + status, () -> challenge(order).status() == status);
    }
  }

  private static void waitUntil(String text, BooleanSupplier condition) throws Exception {
    long deadline = System.currentTimeMillis() + 10_000;
    while (!condition.getAsBoolean()) {
      Assert.assertTrue("timeout: " + text, System.currentTimeMillis() < deadline);
      Thread.sleep(10);
    }
  }

  /** The challenges of the orders are not found by the other tests. */
  private static void invalidate(AcmeOrder... orders) throws Exception {
    for (AcmeOrder order : orders) {
      order.setStatus(OrderStatus.invalid);
      order.flush();
    }
  }

  private static AcmeOrder order(String challType, ChallengeStatus status, long validitySeconds)
      throws Exception {
    return order(account(), "a.example.org", challType, status, validitySeconds);
  }

  private static AcmeOrder order(long accountId, String domain, String challType,
                                 ChallengeStatus status, long validitySeconds) throws Exception {
    Instant expires = Instant.now().plusSeconds(validitySeconds);
    AcmeOrder order = repo.newAcmeOrder(accountId, new SecureRandom().nextLong());
    order.setExpires(expires);
    order.setAuthzs(List.of(authz(1, domain, challType, status, expires)));
    repo.addOrder(order);
    return order;
  }

  private static AcmeAuthz authz(int subId, String domain, String challType,
                                 ChallengeStatus status, Instant expires) {
    AcmeAuthz authz = new AcmeAuthz(subId, new AcmeIdentifier("dns", domain));
    authz.setStatus(AuthzStatus.pending);
    authz.setExpires(expires);
    authz.setChallenges(List.of(
        new AcmeChallenge(challType, 1, "token", "authorization", status)));
    return authz;
  }

  /** Creates an account and returns its ID. */
  private static long account() throws Exception {
    AcmeAccount account = repo.newAcmeAccount();
    account.setJwk(jwk());
    account.setStatus(AccountStatus.valid);
    repo.addAccount(account);
    account.flush();
    return account.id();
  }

  private static String thumbprint(CoseKey key) {
    return Base64.getUrlEncoder().withoutPadding().encodeToString(key.thumbprint());
  }

  private static CoseKey coseKey() throws Exception {
    KeyPairGenerator kpGen = KeyPairGenerator.getInstance("EC");
    kpGen.initialize(new ECGenParameterSpec("secp256r1"));
    return CoseKey.ofPublicKey(kpGen.generateKeyPair().getPublic());
  }

  private static Map<String, String> jwk() throws Exception {
    KeyPairGenerator kpGen = KeyPairGenerator.getInstance("EC");
    kpGen.initialize(new ECGenParameterSpec("secp256r1"));
    java.security.interfaces.ECPublicKey pub =
        (java.security.interfaces.ECPublicKey) kpGen.generateKeyPair().getPublic();
    Map<String, String> jwk = new LinkedHashMap<>();
    jwk.put("crv", "P-256");
    jwk.put("kty", "EC");
    jwk.put("x", b64(unsigned32(pub.getW().getAffineX())));
    jwk.put("y", b64(unsigned32(pub.getW().getAffineY())));
    return jwk;
  }

  private static String b64(byte[] bytes) {
    return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
  }

  private static byte[] unsigned32(java.math.BigInteger value) {
    byte[] bytes = value.toByteArray();
    byte[] ret = new byte[32];
    int len = Math.min(bytes.length, 32);
    System.arraycopy(bytes, bytes.length - len, ret, 32 - len, len);
    return ret;
  }

}
