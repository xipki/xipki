// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.ca.gateway.acme;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.xipki.codec.Base64;
import org.xipki.codec.util.IoUtil;
import org.xipki.util.misc.LogUtil;
import org.xipki.util.misc.RandomUtil;

import java.io.BufferedReader;
import java.io.File;
import java.io.FileReader;
import java.io.IOException;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.nio.file.StandardOpenOption;
import java.security.SecureRandom;
import java.time.Clock;
import java.util.Map;
import java.util.StringTokenizer;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Nonce Manager.
 *
 * @author Lijun Liao (xipki)
 */
public class NonceManager {

  private static final Logger LOG = LoggerFactory.getLogger(NonceManager.class);

  private final AtomicLong lastCleanUp = new AtomicLong();

  private final ConcurrentHashMap<String, Long> noncePool = new ConcurrentHashMap<>();

  private final int nonceNumBytes;

  // default to 10 minutes
  private long validityMs = 10L * 60 * 1000;

  private final SecureRandom rnd = RandomUtil.random();

  private final String nonceFile;

  /**
   * Constructor.
   * @param nonceNumBytes number of bytes of a nonce.
   * @param basedir the base directory, in which the unused nonces are saved in the file
   *                {@code .nonces}. If {@code null}, the working directory is used.
   */
  public NonceManager(int nonceNumBytes, String basedir) {
    this(nonceNumBytes, basedir, ".nonces");
  }

  /**
   * Constructor.
   * @param nonceNumBytes number of bytes of a nonce.
   * @param basedir the base directory of the file. If {@code null}, the working directory is used.
   * @param fileName name of the file in which the unused nonces are saved. Two managers must not
   *                 use the same file: each one overwrites it.
   */
  public NonceManager(int nonceNumBytes, String basedir, String fileName) {
    this.nonceNumBytes = nonceNumBytes;
    this.nonceFile = IoUtil.resolvePath(basedir, fileName);
    // read saved nonces (which are still valid) from file.
    File nonceFile = new File(this.nonceFile);
    if (!nonceFile.exists()) {
      return;
    }

    long now = Clock.systemUTC().millis();
    long maxNotAfter = now + 10000; // + 10 seconds

    int sum = 0;
    try (BufferedReader reader = new BufferedReader(new FileReader(nonceFile))) {
      String line;
      while ((line = reader.readLine()) != null) {
        StringTokenizer tokenizer = new StringTokenizer(line, ":");
        if (tokenizer.countTokens() != 2) {
          LOG.warn("ignored invalid line in {}", fileName);
          continue;
        }

        String nonce = tokenizer.nextToken();
        long notAfter;
        try {
          notAfter = Math.min(maxNotAfter, Long.parseLong(tokenizer.nextToken(), 16));
        } catch (NumberFormatException ex) {
          LOG.warn("ignored invalid line in {}", fileName);
          continue;
        }

        if (notAfter > now) {
          sum++;
          noncePool.put(nonce, notAfter);
        }
      }
    } catch (IOException ex) {
      LogUtil.error(LOG, ex, "error reading nonces");
    }

    LOG.info("restored {} nonces", sum);
  }

  public long validityMs() {
    return validityMs;
  }

  public void setValidityMs(long validityMs) {
    this.validityMs = validityMs;
  }

  public String newNonce() {
    if (noncePool.size() > 9999) { // more than 9999 nonces in the memory.
      long now = Clock.systemUTC().millis();
      long last = lastCleanUp.get();
      // at most once per 10 seconds, and only by one thread
      if (now > last + 10000 && lastCleanUp.compareAndSet(last, now)) {
        for (Map.Entry<String, Long> entry : noncePool.entrySet()) {
          if (entry.getValue() < now) {
            noncePool.remove(entry.getKey());
          }
        }
      }
    }

    byte[] nonce = new byte[nonceNumBytes];
    rnd.nextBytes(nonce);
    String nonceText = Base64.getUrlNoPaddingEncoder().encodeToString(nonce);
    noncePool.put(nonceText, Clock.systemUTC().millis() + validityMs);
    return nonceText;
  }

  public boolean removeNonce(String nonce) {
    Long notAfter = noncePool.remove(nonce);
    if (notAfter == null) {
      return false;
    }

    return notAfter >= Clock.systemUTC().millis();
  }

  public void close() {
    if (noncePool.isEmpty()) {
      return;
    }

    long now = Clock.systemUTC().millis();

    // save the unused nonces
    int sum = 0;
    try (OutputStream os = Files.newOutputStream(Paths.get(nonceFile),
        StandardOpenOption.CREATE, StandardOpenOption.WRITE,
        StandardOpenOption.TRUNCATE_EXISTING)) {
      for (Map.Entry<String, Long> entry : noncePool.entrySet()) {
        if (entry.getValue() < now) {
          continue;
        }

        sum++;
        String line = entry.getKey() + ":" + Long.toString(entry.getValue(), 16) + "\n";
        os.write(line.getBytes(StandardCharsets.UTF_8));
      }
    } catch (IOException ex) {
      LogUtil.error(LOG, ex, "error saving nonces");
    }

    LOG.info("saved {} nonces", sum);
  }

}
