// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.ca.server;

import org.junit.Assert;
import org.junit.Test;
import org.xipki.ca.api.profile.ctrl.KeySingleUsage;
import org.xipki.security.KeySpec;
import org.xipki.security.pkix.KeyUsage;
import org.xipki.util.extra.exception.CertprofileException;

import java.util.EnumSet;
import java.util.HashSet;
import java.util.Set;

/**
 * Test of {@link IdentifiedCertprofile#removeKeyUsagesNotPermitted(KeySpec, Set)}.
 * <ul>
 *   <li>ML-KEM (RFC 9935, section 5) and composite ML-KEM
 *       (draft-ietf-lamps-pq-composite-kem, section 5.2): keyEncipherment only.</li>
 *   <li>X25519 and X448 (RFC 8410, section 5): keyAgreement, and optionally encipherOnly
 *       or decipherOnly.</li>
 * </ul>
 *
 * @author Lijun Liao (xipki)
 */
public class KeyUsageByKeySpecTest {

  @Test
  public void testMlkem() throws Exception {
    for (KeySpec keySpec : new KeySpec[]{KeySpec.MLKEM512, KeySpec.MLKEM1024,
        KeySpec.MLKEM768_X25519, KeySpec.MLKEM1024_P384}) {
      assertPermitted(keySpec, EnumSet.of(KeyUsage.keyEncipherment));
    }
  }

  @Test
  public void testMontgomery() throws Exception {
    for (KeySpec keySpec : new KeySpec[]{KeySpec.X25519, KeySpec.X448}) {
      assertPermitted(keySpec, EnumSet.of(KeyUsage.keyAgreement,
          KeyUsage.encipherOnly, KeyUsage.decipherOnly));
    }
  }

  private static void assertPermitted(KeySpec keySpec, Set<KeyUsage> permitted)
      throws Exception {
    // optional usages: the not-permitted ones are removed.
    Set<KeySingleUsage> usages = new HashSet<>();
    for (KeyUsage usage : KeyUsage.values()) {
      usages.add(new KeySingleUsage(usage, false));
    }

    IdentifiedCertprofile.removeKeyUsagesNotPermitted(keySpec, usages);

    Set<KeyUsage> remaining = EnumSet.noneOf(KeyUsage.class);
    for (KeySingleUsage usage : usages) {
      remaining.add(usage.keyUsage());
    }
    Assert.assertEquals(keySpec.name(), permitted, remaining);

    // required usages: a not-permitted one is rejected.
    for (KeyUsage usage : KeyUsage.values()) {
      Set<KeySingleUsage> required = new HashSet<>();
      required.add(new KeySingleUsage(usage, true));
      try {
        IdentifiedCertprofile.removeKeyUsagesNotPermitted(keySpec, required);
        Assert.assertTrue(keySpec + ": required " + usage + " not rejected",
            permitted.contains(usage));
      } catch (CertprofileException ex) {
        Assert.assertFalse(keySpec + ": required " + usage + " rejected",
            permitted.contains(usage));
      }
    }
  }

}
