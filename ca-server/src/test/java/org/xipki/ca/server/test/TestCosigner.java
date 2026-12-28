// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.ca.server.test;

import org.xipki.pkix.mtc.TrustAnchorId;
import org.xipki.pkix.mtc.TlogWitness.CosignerKey;

/**
 * External cosigner (witness or mirror) of the tests.
 *
 * @author Lijun Liao (xipki)
 */
interface TestCosigner extends AutoCloseable {

  TrustAnchorId id();

  CosignerKey key();

  /** The JSON entry in the cosigners file. */
  String json();

  /** Trusts the logs of the CA. */
  void trust(CosignerKey ca);

  @Override
  void close();

}
