// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.util.extra.audit.services;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.xipki.util.codec.Base64;
import org.xipki.util.conf.ConfPairs;
import org.xipki.util.conf.InvalidConfException;
import org.xipki.util.extra.audit.AuditEvent;
import org.xipki.util.extra.audit.AuditLevel;
import org.xipki.util.extra.audit.AuditService;
import org.xipki.util.extra.audit.Audits;
import org.xipki.util.extra.audit.PciAuditEvent;
import org.xipki.util.misc.StringUtil;

import javax.crypto.Cipher;
import javax.crypto.Mac;
import javax.crypto.SecretKey;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.PBEKeySpec;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.security.spec.InvalidKeySpecException;
import java.security.spec.KeySpec;
import java.time.Instant;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.StringTokenizer;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.FutureTask;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Mac Audit Service.
 *
 * @author Lijun Liao (xipki)
 */
public abstract class MacAuditService implements AuditService {

  public static final String KEY_SHARD_ID = "shard-id";

  public static final String KEY_ALGO = "algo";

  public static final String KEY_PASSWORD = "password";

  public static final String KEY_KEYID = "keyid";

  public static final String KEY_OLD_PASSWORD = "old-password";

  public static final String KEY_OLD_KEYID = "old-keyid";

  public static final String KEY_ENC_INTERVAL = "enc-interval";

  /**
   * Whether a failure to store an audit entry lets the audited operation fail, default false.
   */
  public static final String KEY_FAIL_ON_STORE_ERROR = "fail-on-store-error";

  private static final int ALGO_ID_HMAC_SHA256 = 1;

  /** Maximal time {@link #healthy()} waits for the check of the store. */
  private static final long MAX_HEALTH_CHECK_MS = 1000;

  private static final String VERSION_V1 = "v1";

  protected static final String DELIM = ";";

  private static final String INNER_DELIM = ":";

  private static final Logger LOG = LoggerFactory.getLogger(MacAuditService.class);

  private static final DateTimeFormatter DTF =
      DateTimeFormatter.ofPattern("yyyy.MM.dd-HH:mm:ss.SSS'Z'");

  protected int shardId;

  protected final AtomicLong id = new AtomicLong(0);

  protected String previousTag;

  private String tagPrefix;

  private byte[] tagPrefixBytes;

  private String keyId;

  private SecureRandom rnd;

  private SecretKey encKey;

  private Mac mac;

  private Cipher cipher;

  private int encInterval;

  private boolean failOnStoreError;

  private volatile boolean lastStoreFailed;

  private final AtomicLong storeErrors = new AtomicLong();

  /**
   * Tag of the entry with the id {@code id + 1}, if storing it failed: it may have been stored
   * nevertheless, e.g. if the connection broke after the commit. Otherwise {@code null}.
   */
  private String unconfirmedTag;

  private final Object recoveryLock = new Object();

  /** The last check whether the store is available again, guarded by recoveryLock. */
  private FutureTask<Boolean> recovery;

  public MacAuditService() {
  }

  protected String formatDate(Instant date) {
    return DTF.format(date.atZone(ZoneOffset.UTC));
  }

  private String buildMacPayload(
      Instant date, long thisId, int eventType, String levelText,
      long previousId, String previousTag, String message) {
    return formatDate(date) + DELIM + levelText + DELIM + eventType
        + DELIM + shardId + DELIM + thisId + DELIM + previousId + INNER_DELIM
        + (previousTag == null ? "" : previousTag) + DELIM + message;
  }

  /**
   * Stores the audit entry.
   * @throws IllegalStateException if the entry could not be stored.
   */
  protected abstract void storeLog(
      Instant date, long thisId, int eventType, String levelText,
      long previousId, String message, String thisTag);

  protected abstract void storeIntegrity(String integrityText);

  /**
   * Returns whether the entry has been stored, although {@link #storeLog} failed.
   * @param entryId the id of the entry.
   * @param tag the tag of the entry.
   * @return whether the entry has been stored.
   * @throws IllegalStateException if this cannot be determined, e.g. database not available.
   */
  protected boolean isStored(long entryId, String tag) {
    return false;
  }

  /**
   * Checks whether the store is available again after an error, without storing an entry. Called
   * in another thread and without lock, also while an entry is stored.
   * @return true if available, false if this service cannot check it.
   * @throws IllegalStateException if the store is not available.
   */
  protected boolean checkStore() {
    return false;
  }

  protected abstract void doClose() throws Exception;

  protected void doExtraInit(ConfPairs confPairs) throws InvalidConfException {
  }

  protected void verify(long id, String tag, String integrityText, ConfPairs confPairs) {
    if (id == 0) {
      // found no audit entry
      if (StringUtil.isBlank(integrityText)) {
        return;
      } else {
        throw new IllegalStateException("audit entry deleted unexpectedly");
      }
    } else if (StringUtil.isBlank(integrityText)) {
      throw new IllegalStateException("integrityText deleted unexpectedly");
    }

    StringTokenizer tokenizer = new StringTokenizer(
        decryptIntegrityText(integrityText, confPairs), DELIM);
    String version = tokenizer.nextToken();
    if (!VERSION_V1.equalsIgnoreCase(version)) {
      throw new IllegalStateException("unknown version " + version);
    }

    int integrityShardId = Integer.parseInt(tokenizer.nextToken());
    long integrityId = Long.parseLong(tokenizer.nextToken());
    String thisTag = tokenizer.nextToken();
    if (integrityShardId != this.shardId) {
      throw new IllegalStateException(String.format(
          "shardId in integrityText (%d) != configured shardId (%d)",
          integrityShardId, this.shardId));
    }

    if (integrityId == id) {
      if (!tag.equals(thisTag)) {
        throw new IllegalStateException("tag in integrityText does not match the audit entry.");
      }
    } else if (integrityId > id) {
      throw new IllegalStateException(String.format("audit entries deleted " +
          "unexpectedly, id in the latest entry is %d, but expected %d", id, integrityId));
    } else {
      LOG.warn("id in the last entry is{}, but in the integrityText is {}", id, integrityId);
    }
  }

  /**
   * Returns the shard id contained in the integrity text.
   * @param integrityText the integrity text, not blank.
   * @param confPairs the configuration, for the old key.
   * @return the shard id.
   * @throws IllegalStateException if the integrity text cannot be decrypted or parsed.
   */
  protected int shardIdOfIntegrityText(String integrityText, ConfPairs confPairs) {
    StringTokenizer tokenizer = new StringTokenizer(
        decryptIntegrityText(integrityText, confPairs), DELIM);
    String version = tokenizer.nextToken();
    if (!VERSION_V1.equalsIgnoreCase(version)) {
      throw new IllegalStateException("unknown version " + version);
    }
    return Integer.parseInt(tokenizer.nextToken());
  }

  private String decryptIntegrityText(String integrityText, ConfPairs confPairs) {
    StringTokenizer tokenizer = new StringTokenizer(integrityText, DELIM);
    String version = tokenizer.nextToken();
    if (!VERSION_V1.equalsIgnoreCase(version)) {
      throw new IllegalStateException("unknown version " + version);
    }

    String thisKeyId = tokenizer.nextToken();
    byte[] iv = Base64.decodeFast(tokenizer.nextToken());
    byte[] cipherText = Base64.decodeFast(tokenizer.nextToken());

    SecretKey decryptionKey;
    if (keyId.equals(thisKeyId)) {
      decryptionKey = encKey;
    } else {
      String oldKeyId = confPairs.value(KEY_OLD_KEYID);
      if (!thisKeyId.equals(oldKeyId)) {
        throw new IllegalStateException("found no key to decrypt the integrityText");
      }

      String password = confPairs.value(KEY_OLD_PASSWORD);
      try {
        SecretKeyFactory factory = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256");
        char[] passwordChars = password.toCharArray();
        KeySpec spec = new PBEKeySpec(passwordChars, "ENC".getBytes(StandardCharsets.UTF_8),
                            10000, 256);
        // as the current key: an AES key, not the PBKDF2 key
        decryptionKey = new SecretKeySpec(factory.generateSecret(spec).getEncoded(), "AES");
      } catch (NoSuchAlgorithmException | InvalidKeySpecException ex) {
        throw new IllegalStateException("error deriving key", ex);
      }
    }

    GCMParameterSpec spec = new GCMParameterSpec(128, iv);
    String plaintext;
    try {
      cipher.init(Cipher.DECRYPT_MODE, decryptionKey, spec);
      plaintext = new String(cipher.doFinal(cipherText));
    } catch (Exception ex) {
      throw new IllegalStateException("error while decrypting the integrityText");
    }
    return plaintext;
  }

  @Override
  public void init(ConfPairs conf) throws InvalidConfException {
    if (conf == null) {
      conf = new ConfPairs();
    }
    String str = conf.value(KEY_SHARD_ID);
    shardId = StringUtil.isBlank(str) ? 0 : Integer.parseInt(str);

    str = conf.value(KEY_ENC_INTERVAL);
    encInterval = (str == null) ? 1 : Integer.parseInt(str);

    failOnStoreError = Boolean.parseBoolean(conf.value(KEY_FAIL_ON_STORE_ERROR));

    String algo = conf.value(KEY_ALGO);
    int algoId;
    if (algo == null) {
      algo = "HmacSHA256";
      algoId = ALGO_ID_HMAC_SHA256;
    } else {
      if ("HmacSHA256".equalsIgnoreCase(algo.replace("-", ""))) {
        algo = "HmacSHA256";
        algoId = ALGO_ID_HMAC_SHA256;
      } else {
        throw new IllegalArgumentException("unsupported algorithm " + algo);
      }
    }

    keyId = conf.value(KEY_KEYID);
    if (StringUtil.isBlank(keyId)) {
      throw new IllegalArgumentException("property " + KEY_KEYID + " not defined");
    }

    this.tagPrefix = VERSION_V1 + INNER_DELIM + algoId + INNER_DELIM + keyId + INNER_DELIM;
    this.tagPrefixBytes = tagPrefix.getBytes(StandardCharsets.UTF_8);
    String password = conf.value(KEY_PASSWORD);
    if (StringUtil.isBlank(password)) {
      throw new IllegalArgumentException("property " + KEY_PASSWORD + " not defined");
    }

    try {
      SecretKeyFactory factory = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256");
      char[] passwordChars = password.toCharArray();
      KeySpec spec = new PBEKeySpec(passwordChars,
          "MAC".getBytes(StandardCharsets.UTF_8), 10000, 256);
      SecretKey macKey = factory.generateSecret(spec);

      spec = new PBEKeySpec(passwordChars, "ENC".getBytes(StandardCharsets.UTF_8), 10000, 256);
      encKey = new SecretKeySpec(factory.generateSecret(spec).getEncoded(), "AES");

      mac = Mac.getInstance(algo);
      mac.init(macKey);

      cipher = Cipher.getInstance("AES/GCM/NoPadding");
    } catch (Exception ex) {
      throw new IllegalStateException("could not initialize Mac or Cipher", ex);
    }

    this.rnd = new SecureRandom();
    doExtraInit(conf);
  }

  @Override
  public void logEvent(AuditEvent event) {
    log(AuditService.AUDIT_EVENT, event.level(), event.toTextMessage());
  }

  @Override
  public void logEvent(PciAuditEvent event) {
    log(AuditService.PCI_AUDIT_EVENT, event.level(), event.toTextMessage());
  }

  /**
   * Returns the message as it will be stored, e.g. shortened to the maximal length. The MAC
   * covers this message, so the stored entries can be verified.
   * @param message the message without line breaks.
   * @return the message to be stored.
   */
  protected String prepareMessage(String message) {
    return message;
  }

  private synchronized void log(int eventType, AuditLevel level, String message) {
    // one line per entry: also covered by the MAC
    message = prepareMessage(Audits.escapeLineBreaks(message));
    try {
      confirmLastEntry();
    } catch (RuntimeException ex) {
      onStoreError("could not store an audit entry (" + message + ")", ex);
      return;
    }

    Instant date = Instant.now();
    long previousId = id.get();
    long thisId = previousId + 1;
    String levelText = level.text();

    String payload = buildMacPayload(date, thisId, eventType, levelText,
                      previousId, previousTag, message);

    mac.reset();
    mac.update(tagPrefixBytes);
    mac.update(payload.getBytes(StandardCharsets.UTF_8));
    byte[] tag = mac.doFinal();
    String tagWithMeta = tagPrefix + Base64.getEncoder().encodeToString(tag);

    // the chain is only continued with stored entries, otherwise the next start would detect a
    // deleted entry. The audit entry is written after the operation, a failure does not let the
    // operation fail (unless fail-on-store-error=true): it is logged and makes the service
    // unhealthy until the store is available again.
    try {
      storeLog(date, thisId, eventType, levelText, previousId, message, tagWithMeta);
    } catch (RuntimeException ex) {
      unconfirmedTag = tagWithMeta;
      onStoreError("could not store the audit entry " + thisId + " (" + message + ")", ex);
      return;
    }
    id.set(thisId);
    this.previousTag = tagWithMeta;

    // also after the first entry: entries without integrity text are rejected at the next start,
    // e.g. if the process has been killed
    if (encInterval <= 1 || thisId == 1 || thisId % encInterval == 0) {
      try {
        storeIntegrity(buildIntegrityText());
      } catch (RuntimeException ex) {
        onStoreError("could not store the integrity text after the audit entry " + thisId, ex);
        return;
      }
    }
    lastStoreFailed = false;
  }

  /**
   * If storing the last entry failed: continues the chain after it if it has been stored
   * nevertheless. Otherwise its id would be used again and rejected by the store.
   */
  private void confirmLastEntry() {
    if (unconfirmedTag == null) {
      return;
    }

    long entryId = id.get() + 1;
    if (isStored(entryId, unconfirmedTag)) {
      LOG.warn("the audit entry {} has been stored despite the reported error", entryId);
      id.set(entryId);
      previousTag = unconfirmedTag;
    }
    unconfirmedTag = null;
  }

  private void onStoreError(String message, RuntimeException ex) {
    lastStoreFailed = true;
    long n = storeErrors.incrementAndGet();
    LOG.error(message + ", " + n + " store errors since the start", ex);
    if (failOnStoreError) {
      throw ex;
    }
  }

  /**
   * Returns false if the last audit entry or integrity text could not be stored, and the store
   * is still not available. The store is checked here, since there may be no further entry:
   * e.g. a load balancer does not send requests to an unhealthy CA.
   * @return whether the audit service is healthy.
   */
  @Override
  public boolean healthy() {
    if (!lastStoreFailed) {
      return true;
    }

    // in the background, at most one at the same time: the store may hang, e.g. until the
    // timeout of the database connection
    FutureTask<Boolean> task;
    synchronized (recoveryLock) {
      if (recovery == null || recovery.isDone()) {
        recovery = new FutureTask<>(this::recover);
        Thread t = new Thread(recovery, "auditStoreRecovery");
        t.setDaemon(true);
        t.start();
      }
      task = recovery;
    }

    try {
      return task.get(MAX_HEALTH_CHECK_MS, TimeUnit.MILLISECONDS);
    } catch (InterruptedException ex) {
      Thread.currentThread().interrupt();
      return false;
    } catch (TimeoutException | ExecutionException ex) {
      return false;
    }
  }

  private boolean recover() {
    try {
      // without lock: the audited operations do not wait for a store that hangs
      return recover(checkStore());
    } catch (RuntimeException ex) {
      LOG.warn("the audit store is still not available: {}", ex.getMessage());
      return false;
    }
  }

  private synchronized boolean recover(boolean available) {
    if (!lastStoreFailed) {
      return true;
    }

    try {
      confirmLastEntry();
      if (id.get() > 0) {
        // not without entries: an integrity text without entries is rejected at the next start
        storeIntegrity(buildIntegrityText());
        available = true;
      }

      if (available) {
        LOG.info("the audit store is available again");
        lastStoreFailed = false;
      }
      return available;
    } catch (RuntimeException ex) {
      LOG.warn("the audit store is still not available: {}", ex.getMessage());
      return false;
    }
  }

  /**
   * Returns the number of store errors since the start.
   * @return the number of store errors.
   */
  public long storeErrors() {
    return storeErrors.get();
  }

  private String buildIntegrityText() {
    byte[] plaintext = StringUtil.toUtf8Bytes(VERSION_V1
        + DELIM + shardId + DELIM + id.get() + DELIM + previousTag);

    byte[] iv = new byte[12];
    rnd.nextBytes(iv);
    GCMParameterSpec spec = new GCMParameterSpec(128, iv);
    byte[] cipherText;
    try {
      cipher.init(Cipher.ENCRYPT_MODE, encKey, spec);
      cipherText = cipher.doFinal(plaintext);
    } catch (Exception e) {
      throw new IllegalStateException("error encrypting thisId", e);
    }

    Base64.Encoder encoder = Base64.getEncoder();
    return VERSION_V1 + DELIM + keyId + DELIM + encoder.encodeToString(iv)
        + DELIM + encoder.encodeToString(cipherText);
  }

  @Override
  public final void close() throws Exception {
    if (!(encInterval <= 1 || id.get() % encInterval == 0)) {
      String integrityText = buildIntegrityText();
      storeIntegrity(integrityText);
    }

    doClose();
  }

}
