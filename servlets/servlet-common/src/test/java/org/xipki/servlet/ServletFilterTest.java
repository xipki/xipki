// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.servlet;

import jakarta.servlet.FilterConfig;
import jakarta.servlet.ServletContext;
import jakarta.servlet.ServletException;
import jakarta.servlet.ServletRequest;
import jakarta.servlet.ServletResponse;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.junit.Assert;
import org.junit.Test;
import org.xipki.util.http.XiHttpFilter;
import org.xipki.util.http.XiHttpRequest;
import org.xipki.util.http.XiHttpResponse;

import java.io.IOException;
import java.lang.reflect.Proxy;
import java.nio.file.Files;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicReference;

/**
 * Tests {@link ServletFilter}: the initialization, the delegation of requests and responses to
 * the {@link XiHttpFilter}, and the mapping of exceptions.
 *
 * @author Lijun Liao (xipki)
 */
public class ServletFilterTest {

  /** The filter under test: delegates to the XiHttpFilter set in the test. */
  private static class TestFilter extends ServletFilter {

    private final XiHttpFilter delegate;

    private String basedir;

    TestFilter(XiHttpFilter delegate) {
      this.delegate = delegate;
    }

    @Override
    protected XiHttpFilter initFilter(FilterConfig filterConfig, String basedir) {
      this.basedir = basedir;
      return delegate;
    }
  }

  @Test
  public void requestsAreDelegated() throws Exception {
    AtomicReference<XiHttpRequest> seenRequest = new AtomicReference<>();
    List<String> calls = new ArrayList<>();
    XiHttpFilter delegate = new XiHttpFilter() {
      @Override
      public void destroy() {
        calls.add("destroy");
      }

      @Override
      public void doFilter(XiHttpRequest request, XiHttpResponse response) throws Exception {
        seenRequest.set(request);
        response.setStatus(201);
        response.setContentType("text/plain");
        response.addHeader("X-A", "1");
        response.setHeader("X-B", "2");
        response.setContentLength(5);
        request.setAttribute("attr", "value");
      }
    };

    TestFilter filter = new TestFilter(delegate);
    String basedir = Files.createTempDirectory("xipki-servlet-").toFile().getCanonicalPath();
    filter.init(filterConfig(basedir));
    Assert.assertEquals(basedir, filter.basedir);

    X509Certificate[] chain = new X509Certificate[0];
    Map<String, Object> requestValues = new HashMap<>();
    requestValues.put("getHeader:Accept", "*/*");
    requestValues.put("getParameter:p", "v");
    requestValues.put("getMethod", "POST");
    requestValues.put("getServletPath", "/ca");
    requestValues.put("getContentType", "application/pkixcmp");
    requestValues.put("getContextPath", "/gw");
    requestValues.put("getRequestURI", "/gw/ca/cmp");
    requestValues.put("getAttribute:jakarta.servlet.request.X509Certificate", chain);
    Map<String, Object> setValues = new HashMap<>();
    HttpServletRequest req = proxy(HttpServletRequest.class, requestValues, setValues);
    HttpServletResponse resp = proxy(HttpServletResponse.class, new HashMap<>(), setValues);

    filter.doFilter(req, resp, (r, s) -> Assert.fail("the chain is not called"));

    XiHttpRequest xreq = seenRequest.get();
    Assert.assertEquals("*/*", xreq.getHeader("Accept"));
    Assert.assertEquals("v", xreq.getParameter("p"));
    Assert.assertEquals("POST", xreq.getMethod());
    Assert.assertEquals("/ca", xreq.getServletPath());
    Assert.assertEquals("application/pkixcmp", xreq.getContentType());
    Assert.assertEquals("/gw", xreq.getContextPath());
    Assert.assertEquals("/gw/ca/cmp", xreq.getRequestURI());
    Assert.assertSame(chain, xreq.getCertificateChain());

    Assert.assertEquals(201, setValues.get("setStatus"));
    Assert.assertEquals("text/plain", setValues.get("setContentType"));
    Assert.assertEquals("1", setValues.get("addHeader:X-A"));
    Assert.assertEquals("2", setValues.get("setHeader:X-B"));
    Assert.assertEquals(5, setValues.get("setContentLength"));
    Assert.assertEquals("value", setValues.get("setAttribute:attr"));

    filter.destroy();
    Assert.assertEquals(List.of("destroy"), calls);
    // not initialized any more
    Assert.assertThrows(ServletException.class, () -> filter.doFilter(req, resp, null));
  }

  @Test
  public void exceptionsAreMapped() throws Exception {
    String basedir = Files.createTempDirectory("xipki-servlet-").toString();
    HttpServletRequest req = proxy(HttpServletRequest.class, new HashMap<>(), new HashMap<>());
    HttpServletResponse resp = proxy(HttpServletResponse.class, new HashMap<>(), new HashMap<>());

    // IOException is passed through
    TestFilter io = new TestFilter(filter(new IOException("io")));
    io.init(filterConfig(basedir));
    Assert.assertEquals("io", Assert.assertThrows(IOException.class,
        () -> io.doFilter(req, resp, null)).getMessage());

    // other exceptions as ServletException
    TestFilter other = new TestFilter(filter(new IllegalStateException("state")));
    other.init(filterConfig(basedir));
    ServletException ex = Assert.assertThrows(ServletException.class,
        () -> other.doFilter(req, resp, null));
    Assert.assertTrue(ex.getCause() instanceof IllegalStateException);
  }

  @Test
  public void invalidUseRejected() throws Exception {
    TestFilter filter = new TestFilter(filter(null));
    HttpServletRequest req = proxy(HttpServletRequest.class, new HashMap<>(), new HashMap<>());
    HttpServletResponse resp = proxy(HttpServletResponse.class, new HashMap<>(), new HashMap<>());

    // not initialized
    Assert.assertThrows(ServletException.class, () -> filter.doFilter(req, resp, null));

    filter.init(filterConfig(Files.createTempDirectory("xipki-servlet-").toString()));
    // no HTTP request
    ServletRequest plainReq = proxy(ServletRequest.class, new HashMap<>(), new HashMap<>());
    ServletResponse plainResp = proxy(ServletResponse.class, new HashMap<>(), new HashMap<>());
    Assert.assertThrows(ServletException.class, () -> filter.doFilter(plainReq, plainResp, null));

    // basedir not set
    Assert.assertThrows(ServletException.class, () -> new TestFilter(filter(null))
        .init(filterConfig(null)));
  }

  // ---------------- helpers ----------------

  private static XiHttpFilter filter(Exception toThrow) {
    return new XiHttpFilter() {
      @Override
      public void destroy() {
      }

      @Override
      public void doFilter(XiHttpRequest request, XiHttpResponse response) throws Exception {
        if (toThrow != null) {
          throw toThrow;
        }
      }
    };
  }

  private static FilterConfig filterConfig(String basedir) {
    Map<String, Object> contextValues = new HashMap<>();
    contextValues.put("getInitParameter:" + ServletFilter.PARAM_BASEDIR, basedir);
    ServletContext context = proxy(ServletContext.class, contextValues, new HashMap<>());
    Map<String, Object> configValues = new HashMap<>();
    configValues.put("getServletContext", context);
    return proxy(FilterConfig.class, configValues, new HashMap<>());
  }

  /**
   * A proxy whose getters return the given values (key: method name, or method name ':' first
   * argument), and whose setters record the value in {@code setValues}.
   */
  @SuppressWarnings("unchecked")
  private static <T> T proxy(Class<T> type, Map<String, Object> values,
                             Map<String, Object> setValues) {
    return (T) Proxy.newProxyInstance(type.getClassLoader(), new Class<?>[]{type},
        (p, method, args) -> {
          String name = method.getName();
          if (name.startsWith("set") || name.startsWith("add")) {
            if (args.length == 1) {
              setValues.put(name, args[0]);
            } else {
              setValues.put(name + ":" + args[0], args[1]);
            }
            return null;
          }
          String key = (args == null || args.length == 0) ? name : name + ":" + args[0];
          Object v = values.get(key);
          if (v == null && method.getReturnType() == boolean.class) {
            return false;
          } else if (v == null && method.getReturnType() == int.class) {
            return 0;
          }
          return v;
        });
  }

}
