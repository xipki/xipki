// Copyright (c) 2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.mgmt.web.core;

import org.junit.jupiter.api.Test;
import org.xipki.mgmt.web.security.AccountService;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * @author palos.chen@trustasia.com
 */
class PasswordTest {

  @Test
  void rejectsOtherOrMalformedHashes() {
    Password passwords = new Password();
    // BCrypt hashes are not accepted
    assertFalse(
        passwords.matches(
            "password", "$2a$10$......................7zqaLmaKtn.i7IjPfuPGY2Ah/mNM6Sy"));
    assertFalse(passwords.matches("anything", "broken-hash"));
    assertFalse(passwords.matches("password", "$pbkdf2-sha256$9999999999$a$b"));
  }

  @Test
  void generatesDistinctHashesAndEnforcesByteLimit() {
    Password passwords = new Password();
    String hash = passwords.encode("密碼-Example123!");
    assertTrue(hash.startsWith("$pbkdf2-sha256$"));
    assertTrue(passwords.matches("密碼-Example123!", hash));
    assertNotEquals(hash, passwords.encode("密碼-Example123!"));
    assertThrows(IllegalArgumentException.class, () -> passwords.encode("中".repeat(25)));
    assertFalse(passwords.matches("中".repeat(25), hash));
  }

  @Test
  void newPasswordsNeedFifteenCharactersOfAllFourClasses() {
    assertDoesNotThrow(() -> AccountService.validatePassword("Changed HTTP password 42!"));
    assertDoesNotThrow(() -> AccountService.validatePassword("Ab1!Ab1!Ab1!Ab1"));
    assertDoesNotThrow(() -> AccountService.validatePassword("Ab1!Ab1!Ab1!Ab1".replace('A', 'Ä')));
    for (String password : new String[] {
        "Ab1!Ab1!Ab1!Ab", // 14 characters
        "ab1!ab1!ab1!ab1!", // no uppercase
        "AB1!AB1!AB1!AB1!", // no lowercase
        "Abc!Abc!Abc!Abc!", // no digit
        "Ab12Ab12Ab12Ab12", // no special character
        "Ab12 Ab12 Ab12 Ab12", // a space is not a special character
        "Ab1!" + "x".repeat(69)}) { // 73 bytes
      assertThrows(IllegalArgumentException.class,
          () -> AccountService.validatePassword(password), password);
    }
  }
}
