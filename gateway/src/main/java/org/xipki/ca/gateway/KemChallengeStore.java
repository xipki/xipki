// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.ca.gateway;

import org.xipki.codec.util.Args;
import org.xipki.crypto.api.CryptoApiFactory;
import org.xipki.crypto.core.SubjectPublicKeyInfoVariant;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Arrays;
import java.util.Iterator;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;

/**
 * The in-memory state of the outstanding KEM challenges of draft-liao-ace-est-c509 (C509) and
 * draft-ietf-ace-coap-est-oscore (X.509), shared by the EST responders of both formats. A
 * challenge is used at most once, and is deleted after its expiry plus a buffer.
 *
 * @author Lijun Liao (xipki)
 */
public class KemChallengeStore implements AutoCloseable {

  /** The state of one KEM challenge. */
  public static final class State {

    private final String requestor;

    private final byte[] keyId;

    private final byte[] kemPublicKey;

    private final SubjectPublicKeyInfoVariant publicKey;

    private final byte[] encapsulation;

    private final byte[] secret;

    private final Instant expiry;

    State(String requestor, byte[] keyId, byte[] kemPublicKey,
          SubjectPublicKeyInfoVariant publicKey,
          byte[] encapsulation, byte[] secret, Instant expiry) {
      this.requestor = requestor;
      this.keyId = keyId.clone();
      this.kemPublicKey = kemPublicKey.clone();
      this.publicKey = publicKey;
      this.encapsulation = encapsulation.clone();
      this.secret = secret.clone();
      this.expiry = expiry;
    }

    public String requestor() {
      return requestor;
    }

    public byte[] keyId() {
      return keyId.clone();
    }

    /** The KemPublicKey as received. */
    public byte[] kemPublicKey() {
      return kemPublicKey.clone();
    }

    public SubjectPublicKeyInfoVariant publicKey() {
      return publicKey;
    }

    /** The ciphertext c. */
    public byte[] encapsulation() {
      return encapsulation.clone();
    }

    /** The shared secret key K. */
    public byte[] secret() {
      return secret.clone();
    }

    public Instant expiry() {
      return expiry;
    }

    void destroy() {
      Arrays.fill(secret, (byte) 0);
    }

  }

  /** Thrown if a client has too many outstanding KEM challenges. */
  public static class TooManyChallengesException extends Exception {

    public TooManyChallengesException(String message) {
      super(message);
    }

  }

  public static final Duration DEFAULT_LIFETIME = Duration.ofMinutes(5);

  public static final Duration DEFAULT_BUFFER = Duration.ofMinutes(1);

  public static final int DEFAULT_MAX_PER_CLIENT = 10;

  private final Map<String, State> states = new ConcurrentHashMap<>();

  private final byte[] serverId = new byte[32];

  private final Duration lifetime;

  private final Duration buffer;

  private final int maxPerClient;

  private final Clock clock;

  private final ScheduledExecutorService cleaner;

  public KemChallengeStore() {
    this(DEFAULT_LIFETIME, DEFAULT_BUFFER, DEFAULT_MAX_PER_CLIENT, Clock.systemUTC(), true);
  }

  /**
   * @param lifetime the lifetime of a challenge.
   * @param buffer the time after the expiry, after which an expired challenge is deleted.
   * @param maxPerClient the maximal number of live challenges per client.
   * @param clock the clock.
   * @param scheduleCleanup whether to delete the expired challenges periodically in background.
   */
  public KemChallengeStore(Duration lifetime, Duration buffer, int maxPerClient, Clock clock,
                           boolean scheduleCleanup) {
    this.lifetime = Args.notNull(lifetime, "lifetime");
    this.buffer = Args.notNull(buffer, "buffer");
    this.maxPerClient = Args.positive(maxPerClient, "maxPerClient");
    this.clock = Args.notNull(clock, "clock");
    CryptoApiFactory.get().getSecureRandom().nextBytes(serverId);

    if (scheduleCleanup) {
      cleaner = Executors.newSingleThreadScheduledExecutor(r -> {
        Thread t = new Thread(r, "kem-challenge-cleaner");
        t.setDaemon(true);
        return t;
      });
      long period = Math.max(1, Math.min(60, buffer.getSeconds()));
      cleaner.scheduleAtFixedRate(this::removeExpired, period, period, TimeUnit.SECONDS);
    } else {
      cleaner = null;
    }
  }

  /** The 32-byte identifier of this EST server. */
  public byte[] serverId() {
    return serverId.clone();
  }

  public Duration lifetime() {
    return lifetime;
  }

  private static String key(String requestor, byte[] keyId) {
    // the requestor name cannot contain the separator: it precedes the fixed-length hex keyId
    StringBuilder sb = new StringBuilder(requestor.length() + 1 + 2 * keyId.length)
        .append(requestor).append('/');
    for (byte b : keyId) {
      sb.append(Character.forDigit((b >> 4) & 0xF, 16)).append(Character.forDigit(b & 0xF, 16));
    }
    return sb.toString();
  }

  /**
   * Stores a new challenge. It replaces an outstanding challenge for the same key and client.
   * @return the stored state.
   * @throws TooManyChallengesException if the client has already the maximal number of live
   *         challenges for other keys.
   */
  public synchronized State put(String requestor, byte[] keyId, byte[] kemPublicKey,
                                SubjectPublicKeyInfoVariant publicKey, byte[] encapsulation,
                                byte[] secret) throws TooManyChallengesException {
    Instant now = clock.instant();
    String key = key(requestor, keyId);

    int live = 0;
    for (Map.Entry<String, State> e : states.entrySet()) {
      State s = e.getValue();
      if (s.requestor.equals(requestor) && !e.getKey().equals(key) && s.expiry.isAfter(now)) {
        live++;
      }
    }
    if (live >= maxPerClient) {
      throw new TooManyChallengesException("too many outstanding KEM challenges (" + live + ")");
    }

    State state = new State(requestor, keyId, kemPublicKey, publicKey, encapsulation, secret,
        now.plus(lifetime));
    State old = states.put(key, state);
    if (old != null) {
      old.destroy();
    }
    return state;
  }

  /**
   * Removes the challenge: a challenge is used at most once.
   * @return the state, or null if there is no challenge or it has expired.
   */
  public State take(String requestor, byte[] keyId) {
    State state = states.remove(key(requestor, keyId));
    if (state == null) {
      return null;
    }

    if (!state.expiry.isAfter(clock.instant())) {
      state.destroy();
      return null;
    }
    return state;
  }

  /** Deletes the challenges whose expiry plus buffer has passed. */
  public void removeExpired() {
    Instant limit = clock.instant().minus(buffer);
    Iterator<State> it = states.values().iterator();
    while (it.hasNext()) {
      State s = it.next();
      if (s.expiry.isBefore(limit)) {
        it.remove();
        s.destroy();
      }
    }
  }

  /** Number of stored challenges, including the expired ones not yet deleted. */
  public int size() {
    return states.size();
  }

  @Override
  public void close() {
    if (cleaner != null) {
      cleaner.shutdownNow();
    }
    for (State s : states.values()) {
      s.destroy();
    }
    states.clear();
  }

}
