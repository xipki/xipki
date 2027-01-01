// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.ca.server.servlet;

import org.junit.Assert;
import org.junit.Test;
import org.xipki.ca.api.mgmt.CaManager;
import org.xipki.util.http.XiHttpRequest;
import org.xipki.util.http.XiHttpResponse;

import java.lang.reflect.Proxy;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/**
 * The error message of {@link CaHttpMgmtServlet} in the HTTP header, and the HTTP methods.
 *
 * @author Lijun Liao (xipki)
 */
public class CaHttpMgmtServletTest {

  @Test
  public void controlCharactersAreReplaced() {
    Assert.assertEquals("violation; SQL statement:  DELETE FROM CA WHERE NAME=? ",
        CaHttpMgmtServlet.headerValue(
            "violation; SQL statement:\r\nDELETE FROM CA WHERE NAME=?\n"));
    Assert.assertEquals("a b c", CaHttpMgmtServlet.headerValue("a\tb\u007Fc"));
    Assert.assertEquals("unchanged: äöü", CaHttpMgmtServlet.headerValue("unchanged: äöü"));
    Assert.assertNull(CaHttpMgmtServlet.headerValue(null));
  }

  @Test
  public void lengthIsLimited() {
    Assert.assertEquals(1000, CaHttpMgmtServlet.headerValue("x".repeat(5000)).length());
  }

  /** A request which is not POST is rejected, and not processed any further. */
  @Test
  public void onlyPostIsProcessed() throws Exception {
    List<String> calls = new ArrayList<>();
    CaHttpMgmtServlet servlet = new CaHttpMgmtServlet(recorder(CaManager.class, calls), "NO",
        Collections.singletonList(null), false);
    servlet.service(recorder(XiHttpRequest.class, calls), recorder(XiHttpResponse.class, calls));
    Assert.assertEquals(List.of("getMethod[]", "setStatus[405]"), calls);
  }

  /** Records the calls. The method of the request is GET, all other results are null. */
  private static <T> T recorder(Class<T> clazz, List<String> calls) {
    return clazz.cast(Proxy.newProxyInstance(clazz.getClassLoader(), new Class<?>[]{clazz},
        (proxy, method, args) -> {
          calls.add(method.getName() + (args == null ? "[]" : List.of(args).toString()));
          return "getMethod".equals(method.getName()) ? "GET" : null;
        }));
  }

}
