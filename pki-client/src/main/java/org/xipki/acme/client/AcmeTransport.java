// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.acme.client;

import org.xipki.util.http.Curl;

import javax.net.ssl.HostnameVerifier;
import javax.net.ssl.HttpsURLConnection;
import javax.net.ssl.SSLSocketFactory;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * Sends the HTTP requests of an ACME client.
 *
 * @author Lijun Liao (xipki)
 */
public interface AcmeTransport {

  /**
   * Sends a request.
   *
   * @param method the HTTP method: GET, HEAD or POST.
   * @param url the URL.
   * @param contentType the content type of the body, null if there is no body.
   * @param accept the value of the header Accept, may be null.
   * @param body the body, may be null.
   * @return the response.
   * @throws IOException if the request could not be sent.
   */
  Response send(String method, String url, String contentType, String accept, byte[] body)
      throws IOException;

  /**
   * HTTP response.
   */
  final class Response {

    private final int status;

    private final String contentType;

    private final Map<String, String> headers;

    private final byte[] body;

    /**
     * Constructor.
     *
     * @param status the HTTP status code.
     * @param contentType the content type, may be null.
     * @param headers the headers, names in any case.
     * @param body the body, may be null.
     */
    public Response(int status, String contentType, Map<String, String> headers, byte[] body) {
      this.status = status;
      this.contentType = contentType;
      this.headers = new HashMap<>();
      if (headers != null) {
        for (Map.Entry<String, String> e : headers.entrySet()) {
          if (e.getKey() != null) {
            this.headers.put(e.getKey().toLowerCase(Locale.ROOT), e.getValue());
          }
        }
      }
      this.body = body;
    }

    public int status() {
      return status;
    }

    public String contentType() {
      return contentType;
    }

    public String header(String name) {
      return headers.get(name.toLowerCase(Locale.ROOT));
    }

    public byte[] body() {
      return body;
    }

  }

  /**
   * Transport through {@link HttpURLConnection}.
   */
  class HttpTransport implements AcmeTransport {

    private final SSLSocketFactory sslSocketFactory;

    private final HostnameVerifier hostnameVerifier;

    private final int connectTimeoutMs;

    private final int readTimeoutMs;

    public HttpTransport() {
      this(null, null);
    }

    /**
     * Constructor.
     *
     * @param sslSocketFactory the SSL socket factory for HTTPS, null to use the default one.
     * @param hostnameVerifier the hostname verifier for HTTPS, null to use the default one.
     */
    public HttpTransport(SSLSocketFactory sslSocketFactory, HostnameVerifier hostnameVerifier) {
      this(sslSocketFactory, hostnameVerifier, Curl.DEFAULT_CONNECT_TIMEOUT_MS,
          Curl.DEFAULT_READ_TIMEOUT_MS);
    }

    /**
     * Constructor.
     *
     * @param sslSocketFactory the SSL socket factory for HTTPS, null to use the default one.
     * @param hostnameVerifier the hostname verifier for HTTPS, null to use the default one.
     * @param connectTimeoutMs timeout in milliseconds to connect to the server, 0 for no timeout.
     * @param readTimeoutMs timeout in milliseconds to wait for the response, 0 for no timeout.
     */
    public HttpTransport(SSLSocketFactory sslSocketFactory, HostnameVerifier hostnameVerifier,
                         int connectTimeoutMs, int readTimeoutMs) {
      this.sslSocketFactory = sslSocketFactory;
      this.hostnameVerifier = hostnameVerifier;
      this.connectTimeoutMs = connectTimeoutMs;
      this.readTimeoutMs = readTimeoutMs;
    }

    @Override
    public Response send(String method, String url, String contentType, String accept,
                         byte[] body) throws IOException {
      HttpURLConnection conn = (HttpURLConnection) new URL(url).openConnection();
      if (conn instanceof HttpsURLConnection) {
        if (sslSocketFactory != null) {
          ((HttpsURLConnection) conn).setSSLSocketFactory(sslSocketFactory);
        }
        if (hostnameVerifier != null) {
          ((HttpsURLConnection) conn).setHostnameVerifier(hostnameVerifier);
        }
      }

      conn.setConnectTimeout(connectTimeoutMs);
      conn.setReadTimeout(readTimeoutMs);
      conn.setRequestMethod(method);
      conn.setUseCaches(false);
      conn.setInstanceFollowRedirects(false);
      if (accept != null) {
        conn.setRequestProperty("Accept", accept);
      }

      if (body != null) {
        conn.setDoOutput(true);
        conn.setRequestProperty("Content-Type", contentType);
        // no streaming mode: with it, HttpURLConnection treats a 401 response as an
        // authentication challenge that cannot be retried, and the problem document is lost.
        try (OutputStream os = conn.getOutputStream()) {
          os.write(body);
        }
      }

      int status = conn.getResponseCode();
      Map<String, String> headers = new HashMap<>();
      for (Map.Entry<String, List<String>> e : conn.getHeaderFields().entrySet()) {
        if (e.getKey() != null && e.getValue() != null && !e.getValue().isEmpty()) {
          // RFC 9110, Section 5.3: repeated fields (e.g. Link) are combined with ", "
          headers.put(e.getKey(), String.join(", ", e.getValue()));
        }
      }

      byte[] respBody = null;
      if (!"HEAD".equals(method)) {
        InputStream is = (status >= 400) ? conn.getErrorStream() : conn.getInputStream();
        if (is != null) {
          try (InputStream in = is) {
            ByteArrayOutputStream bout = new ByteArrayOutputStream();
            byte[] buffer = new byte[4096];
            int n;
            while ((n = in.read(buffer)) != -1) {
              bout.write(buffer, 0, n);
            }
            respBody = bout.toByteArray();
          }
        }
      }

      return new Response(status, conn.getContentType(), headers, respBody);
    }

  }

}
