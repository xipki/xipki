// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.pkix.test;

import org.junit.Assert;
import org.junit.Test;
import org.xipki.codec.Hex;
import org.xipki.crypto.api.CryptoApi;
import org.xipki.crypto.api.CryptoApiFactory;
import org.xipki.crypto.api.SecretWithEncap;
import org.xipki.crypto.core.WeierstraussCurveEnum;
import org.xipki.crypto.core.XiSecurityException;
import org.xipki.pkix.kem.DhKem;

import java.math.BigInteger;

/**
 * Tests of {@link DhKem}: known answers of RFC 9180, Appendix A, and round trips.
 *
 * @author Lijun Liao (xipki)
 */
public class DhKemTest {

  /** RFC 9180, A.1.1: DHKEM(X25519, HKDF-SHA256). */
  @Test
  public void x25519KnownAnswer() throws Exception {
    assertDecap(DhKem.X25519,
        "4612c550263fc8ad58375df3f557aac531d26850903e55a9f23f21d8534e8ac8",
        "3948cfe0ad1ddb695d780e59077195da6c56506b027329794ab02bca80815c4d",
        "37fda3567bdbd628e88668c3c8d7e97d1d1253b6d4ea6d44c150f741f1bf4431",
        "fe0e18c9f024ce43799ae393c7e8fe8fce9d218875e8227b0187c04e7d2ea1fc");
  }

  /** RFC 9180, A.3.1: DHKEM(P-256, HKDF-SHA256). */
  @Test
  public void p256KnownAnswer() throws Exception {
    assertDecap(DhKem.P256,
        "f3ce7fdae57e1a310d87f1ebbde6f328be0a99cdbcadf4d6589cf29de4b8ffd2",
        "04fe8c19ce0905191ebc298a9245792531f26f0cece2460639e8bc39cb7f706a826a779b4cf969b8a0"
            + "e539c7f62fb3d30ad6aa8f80e30f1d128aafd68a2ce72ea0",
        "04a92719c6195d5085104f469a8b9814d5838ff72b60501e2c4466e5e67b325ac98536d7b61a1af4b78e"
            + "5b7f951c0900be863c403ce65c9bfcb9382657222d18c4",
        "c0d26aeab536609a572b07695d933b589dcf363ff9d93c93adea537aeabb8cb8");
  }

  /** RFC 9180, A.6.1: DHKEM(P-521, HKDF-SHA512). */
  @Test
  public void p521KnownAnswer() throws Exception {
    assertDecap(DhKem.P521,
        "01462680369ae375e4b3791070a7458ed527842f6a98a79ff5e0d4cbde83c27196a3916956655523a6a2"
            + "556a7af62c5cadabe2ef9da3760bb21e005202f7b2462847",
        "0401b45498c1714e2dce167d3caf162e45e0642afc7ed435df7902ccae0e84ba0f7d373f646b7738bbbd"
            + "ca11ed91bdeae3cdcba3301f2457be452f271fa6837580e661012af49583a62e48d44bed350c7118c0"
            + "d8dc861c238c72a2bda17f64704f464b57338e7f40b60959480c0e58e6559b190d81663ed816e523b6"
            + "b6a418f66d2451ec64",
        "040138b385ca16bb0d5fa0c0665fbbd7e69e3ee29f63991d3e9b5fa740aab8900aaeed46ed73a4905575"
            + "8425a0ce36507c54b29cc5b85a5cee6bae0cf1c21f2731ece2013dc3fb7c8d21654bb161b463962ca1"
            + "9e8c654ff24c94dd2898de12051f1ed0692237fb02b2f8d1dc1c73e9b366b529eb436e98a996ee522a"
            + "ef863dd5739d2f29b0",
        "776ab421302f6eff7d7cb5cb1adaea0cd50872c71c2d63c30c4f1d5e43653336fef33b103c67e7a98add"
            + "2d3b66e2fda95b5b2a667aa9dac7e59cc1d46d30e818");
  }

  /** Encap and Decap give the same secret of length Nsecret, for every DHKEM. */
  @Test
  public void roundTrips() throws Exception {
    CryptoApi crypto = CryptoApiFactory.get();
    for (DhKem kem : DhKem.values()) {
      byte[] sk;
      byte[] pk;
      if (kem == DhKem.X25519) {
        sk = crypto.generateX25519PrivateKey();
        pk = crypto.generateX25519PublicKey(sk);
      } else if (kem == DhKem.X448) {
        sk = crypto.generateX448PrivateKey();
        pk = crypto.generateX448PublicKey(sk);
      } else {
        WeierstraussCurveEnum curve = curveOf(kem);
        BigInteger s = curve.randomScalar(crypto.getSecureRandom());
        sk = s.toByteArray();
        pk = curve.multiplyBase(s).normalize().getEncoded(false);
      }

      SecretWithEncap encap = kem.encap(pk);
      Assert.assertEquals(kem.name(), kem.nSecret(), encap.secret().length);
      Assert.assertArrayEquals(kem.name(), encap.secret(), kem.decap(encap.encap(), sk, pk));
      Assert.assertSame(kem, DhKem.ofKeySpec(kem.keySpec()));
    }
  }

  /** The point at infinity and points not on the curve are rejected (RFC 9180, 7.1.4). */
  @Test
  public void invalidPointsAreRejected() throws Exception {
    byte[] notOnCurve = new byte[65];
    notOnCurve[0] = 4;
    notOnCurve[64] = 1;
    for (byte[] pk : new byte[][]{{0}, notOnCurve}) {
      try {
        DhKem.P256.encap(pk);
        Assert.fail("accepted " + Hex.encode(pk));
      } catch (XiSecurityException ex) {
        // expected
      }
    }
  }

  /** X25519 and X448 keys and encapsulations of a wrong length are rejected. */
  @Test
  public void xdhWrongLengthIsRejected() throws Exception {
    CryptoApi crypto = CryptoApiFactory.get();
    byte[] sk = crypto.generateX25519PrivateKey();
    byte[] pk = crypto.generateX25519PublicKey(sk);
    byte[] enc = DhKem.X25519.encap(pk).encap();
    byte[][][] cases = {
        {enc, sk, new byte[31]}, {new byte[33], sk, pk}, {enc, new byte[31], pk}};
    for (byte[][] c : cases) {
      try {
        DhKem.X25519.decap(c[0], c[1], c[2]);
        Assert.fail("wrong length accepted");
      } catch (XiSecurityException ex) {
        // expected
      }
    }
  }

  private static WeierstraussCurveEnum curveOf(DhKem kem) {
    switch (kem) {
      case P256:
        return WeierstraussCurveEnum.P256;
      case P384:
        return WeierstraussCurveEnum.P384;
      case P521:
        return WeierstraussCurveEnum.P521;
      case SM2:
        return WeierstraussCurveEnum.SM2;
      case BP256:
        return WeierstraussCurveEnum.BP256;
      case BP384:
        return WeierstraussCurveEnum.BP384;
      default:
        return WeierstraussCurveEnum.BP512;
    }
  }

  private static void assertDecap(DhKem kem, String skRm, String pkRm, String enc,
                                  String sharedSecret) throws Exception {
    Assert.assertEquals(sharedSecret,
        Hex.encode(kem.decap(Hex.decode(enc), Hex.decode(skRm), Hex.decode(pkRm))));
  }

}
