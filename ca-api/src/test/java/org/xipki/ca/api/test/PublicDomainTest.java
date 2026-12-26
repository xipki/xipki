// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.ca.api.test;

import org.junit.Assert;
import org.junit.Test;
import org.xipki.ca.api.profile.ctrl.ExtensionSpec;

/**
 * The domains for special use are not public, but domains which only end with the same text are.
 *
 * @author Lijun Liao (xipki)
 */
public class PublicDomainTest {

  @Test
  public void publicDomains() {
    for (String domain : new String[] {"xipki.org", "www.xipki.org", "myexample.com",
        "www.myexample.com", "counterexample.org", "*.myexample.net"}) {
      Assert.assertTrue(domain, ExtensionSpec.isValidPublicDomain(domain));
    }
  }

  @Test
  public void domainsForSpecialUse() {
    for (String domain : new String[] {"example.com", "www.example.com", "WWW.Example.COM",
        "a.b.example.org", "*.example.net", "1.0.10.in-addr.arpa", "1.0.ip6.arpa",
        "router.home.arpa", "printer.local", "localhost", "abc.onion", "a.invalid"}) {
      Assert.assertFalse(domain, ExtensionSpec.isValidPublicDomain(domain));
    }
  }

}
