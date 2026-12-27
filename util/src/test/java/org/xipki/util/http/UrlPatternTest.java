// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.util.http;

import org.junit.Assert;
import org.junit.Test;

import java.lang.reflect.Constructor;
import java.lang.reflect.Method;
import java.net.URL;

/**
 * Tests the URL patterns of {@link DefaultCurl}, which select the TLS configuration (trust
 * anchors, client key, hostname verifier) of a request.
 *
 * @author Lijun Liao (xipki)
 */
public class UrlPatternTest {

  @Test
  public void hostPortAndPath() throws Exception {
    Object p = pattern("ca.example.com:8443/ca/");
    Assert.assertTrue(match(p, "https://ca.example.com:8443/ca/cmp"));
    Assert.assertFalse("other port", match(p, "https://ca.example.com/ca/cmp"));
    Assert.assertFalse("other path", match(p, "https://ca.example.com:8443/ra/cmp"));
    Assert.assertFalse("other host", match(p, "https://ocsp.example.com:8443/ca/cmp"));
    Assert.assertEquals("ca.example.com:8443/ca/", p.toString());
  }

  @Test
  public void defaultPortIs443() throws Exception {
    Object p = pattern("ca.example.com/*");
    Assert.assertTrue(match(p, "https://ca.example.com/x"));
    Assert.assertTrue(match(p, "https://ca.example.com:443/x"));
    Assert.assertFalse(match(p, "https://ca.example.com:8443/x"));
    Assert.assertEquals("ca.example.com:443/*", p.toString());
    // the scheme https:// is optional
    Assert.assertEquals(p.toString(), pattern("https://ca.example.com/*").toString());
  }

  @Test
  public void wildcards() throws Exception {
    Object any = pattern("*:*/*");
    Assert.assertTrue(match(any, "https://a.example.com/x"));
    Assert.assertTrue(match(any, "https://b.example.org:9443/"));

    Object anyPort = pattern("ca.example.com:*/*");
    Assert.assertTrue(match(anyPort, "https://ca.example.com:1234/x"));
    Assert.assertTrue(match(anyPort, "https://ca.example.com/x"));
  }

  @Test
  public void hostMustMatchExactly() throws Exception {
    // the TLS configuration of ca.example.com must not be used for other hosts
    Object p = pattern("ca.example.com:*/*");
    Assert.assertFalse(match(p, "https://ca.example.com.attacker.net/x"));
    Assert.assertFalse(match(p, "https://evil-ca.example.com/x"));
    Assert.assertFalse(match(p, "https://xca.example.com/x"));
    // host names are case-insensitive
    Assert.assertTrue(match(p, "https://CA.Example.COM/x"));
  }

  private static Object pattern(String pattern) throws Exception {
    Class<?> clazz = Class.forName(DefaultCurl.class.getName() + "$UrlPattern");
    Constructor<?> c = clazz.getDeclaredConstructor(String.class);
    c.setAccessible(true);
    return c.newInstance(pattern);
  }

  private static boolean match(Object pattern, String url) throws Exception {
    Method m = pattern.getClass().getDeclaredMethod("match", URL.class);
    m.setAccessible(true);
    return (Boolean) m.invoke(pattern, new URL(url));
  }

}
