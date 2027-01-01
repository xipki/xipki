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
import java.time.Instant;
import java.util.Base64;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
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
    datasource = new DataSourceFactory().createDataSource("acme-repo-test", props);
    ScriptRunner.runScript(datasource, Paths.get(SQL_SCRIPT).toString(),
        workDir.resolve("acme-init.log"), workDir.resolve("acme-init.error.log"));
    repo = new AcmeRepo(new AcmeDataSource(datasource), 100, 3600);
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
    AcmeAuthz authz = new AcmeAuthz(1, new AcmeIdentifier("dns", domain));
    authz.setStatus(AuthzStatus.pending);
    authz.setExpires(expires);
    authz.setChallenges(List.of(
        new AcmeChallenge(challType, 1, "token", "authorization", status)));

    AcmeOrder order = repo.newAcmeOrder(accountId, new SecureRandom().nextLong());
    order.setExpires(expires);
    order.setAuthzs(List.of(authz));
    repo.addOrder(order);
    return order;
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
