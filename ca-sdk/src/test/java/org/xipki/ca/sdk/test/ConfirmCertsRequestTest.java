// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.ca.sdk.test;

import org.junit.Assert;
import org.junit.Test;
import org.xipki.ca.sdk.ConfirmCertsRequest;

import java.math.BigInteger;

/**
 * Test of the encoding of {@link ConfirmCertsRequest}.
 *
 * @author Lijun Liao (xipki)
 */
public class ConfirmCertsRequestTest {

  @Test
  public void testEncodeDecode() throws Exception {
    byte[] certHash = new byte[] {1, 2, 3, 4};
    ConfirmCertsRequest.Entry[] entries = {
        // without hashAlgo: encoded as in the previous versions
        new ConfirmCertsRequest.Entry(true, BigInteger.ONE, certHash),
        // with hashAlgo (SHAKE256)
        new ConfirmCertsRequest.Entry(false, BigInteger.TWO, certHash,
            "2.16.840.1.101.3.4.2.12")};

    ConfirmCertsRequest req = new ConfirmCertsRequest("tid-1", entries);
    ConfirmCertsRequest decoded = ConfirmCertsRequest.decode(req.encode());

    Assert.assertEquals("tid-1", decoded.transactionId());
    Assert.assertEquals(2, decoded.entries().length);

    ConfirmCertsRequest.Entry e = decoded.entries()[0];
    Assert.assertTrue(e.isAccept());
    Assert.assertEquals(BigInteger.ONE, e.certReqId());
    Assert.assertArrayEquals(certHash, e.certhash());
    Assert.assertNull(e.hashAlgo());

    e = decoded.entries()[1];
    Assert.assertFalse(e.isAccept());
    Assert.assertEquals(BigInteger.TWO, e.certReqId());
    Assert.assertArrayEquals(certHash, e.certhash());
    Assert.assertEquals("2.16.840.1.101.3.4.2.12", e.hashAlgo());
  }

}
