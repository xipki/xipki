// Copyright (c) 2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.mgmt.web.core;

import org.xipki.codec.Base64;
import org.xipki.codec.util.XiArrays;
import org.xipki.crypto.api.CryptoApiFactory;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.util.Arrays;

/**
 * Password hashes: PBKDF2 with HMAC-SHA256.
 *
 * @author palos.chen@trustasia.com
 */
public final class Password {
  private static final int ITERATIONS = 600_000;
  private static final String PREFIX = "$pbkdf2-sha256$";
  private final SecureRandom random = CryptoApiFactory.get().getSecureRandom();

  public String encode(CharSequence password) {
    validate(password);
    byte[] salt = new byte[16];
    random.nextBytes(salt);
    byte[] hash = derive(password, salt, ITERATIONS);
    try {
      return PREFIX
          + ITERATIONS
          + "$"
          + Base64.getNoPaddingEncoder().encodeToString(salt)
          + "$"
          + Base64.getNoPaddingEncoder().encodeToString(hash);
    } finally {
      Arrays.fill(hash, (byte) 0);
    }
  }

  public boolean matches(CharSequence password, String hash) {
    try {
      validate(password);
      if (hash == null || hash.length() > 200) {
        return false;
      }
      if (!hash.startsWith(PREFIX)) {
        return false;
      }
      String[] fields = hash.substring(PREFIX.length()).split("\\$", -1);
      if (fields.length != 3
          || !fields[0].matches("[0-9]{1,7}")
          || fields[1].length() != 22
          || fields[2].length() != 43) {
        return false;
      }
      int iterations = Integer.parseInt(fields[0]);
      if (iterations < ITERATIONS || iterations > 1_200_000) {
        return false;
      }
      byte[] salt = Base64.decode(fields[1], Base64.DecodeOption.BASE64_ONLY),
          expected = Base64.decode(fields[2], Base64.DecodeOption.BASE64_ONLY);
      if (salt.length != 16 || expected.length != 32) {
        return false;
      }
      byte[] actual = derive(password, salt, iterations);
      try {
        return XiArrays.constantTimeAreEqual(expected, actual);
      } finally {
        Arrays.fill(actual, (byte) 0);
      }
    } catch (IllegalArgumentException ex) {
      return false;
    }
  }

  private static byte[] derive(CharSequence value, byte[] salt, int iterations) {
    char[] chars = value.toString().toCharArray();
    try {
      // 32 bytes: the output length of HMAC-SHA256
      return CryptoApiFactory.get().pbkdf2("HmacSHA256", chars, salt, iterations, 32);
    } catch (GeneralSecurityException ex) {
      throw new IllegalStateException("PBKDF2 unavailable", ex);
    } finally {
      Arrays.fill(chars, '\0');
    }
  }

  private static void validate(CharSequence value) {
    if (value == null
        || value.toString().getBytes(StandardCharsets.UTF_8).length > 72
        || value.toString().indexOf('\0') >= 0) {
      throw new IllegalArgumentException("Invalid password length or character");
    }
  }
}
