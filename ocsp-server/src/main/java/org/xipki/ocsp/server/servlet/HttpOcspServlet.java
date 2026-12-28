// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.ocsp.server.servlet;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.xipki.codec.Base64;
import org.xipki.codec.util.Args;
import org.xipki.codec.util.IoUtil;
import org.xipki.codec.util.StringUtil;
import org.xipki.crypto.core.HashAlgo;
import org.xipki.ocsp.server.OcspRespWithCacheInfo;
import org.xipki.ocsp.server.OcspServer;
import org.xipki.ocsp.server.OcspType;
import org.xipki.ocsp.server.Responder;
import org.xipki.ocsp.server.ResponderAndPath;
import org.xipki.util.http.HttpConstants;
import org.xipki.util.http.HttpResponse;
import org.xipki.util.http.HttpStatusCode;
import org.xipki.util.http.XiHttpRequest;
import org.xipki.util.http.XiHttpResponse;
import org.xipki.util.misc.LogUtil;

import java.io.EOFException;
import java.io.IOException;
import java.time.Instant;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.HashMap;
import java.util.Locale;
import java.util.Map;

/**
 * HTTP servlet of the OCSP responder.
 *
 * @author Lijun Liao (xipki)
 */
class HttpOcspServlet {

  private static final Logger LOG = LoggerFactory.getLogger(HttpOcspServlet.class);

  private static final long DFLT_CACHE_MAX_AGE = 60; // 1 minute

  // IMF-fixdate as specified in RFC 9110, e.g. Sun, 06 Nov 1994 08:49:37 GMT
  private static final DateTimeFormatter HTTP_DATE_FORMATTER =
      DateTimeFormatter.ofPattern("EEE, dd MMM yyyy HH:mm:ss 'GMT'", Locale.US)
          .withZone(ZoneOffset.UTC);

  private final boolean logReqResp;

  private final OcspServer server;

  public HttpOcspServlet(boolean logReqResp, OcspServer server) {
    this.logReqResp = logReqResp;
    this.server = Args.notNull(server, "server");
  }

  public void service(XiHttpRequest req, XiHttpResponse resp) throws IOException {
    String method = req.getMethod();
    if ("GET".equalsIgnoreCase(method)) {
      doGet(req).fillResponse(resp);
    } else if ("POST".equalsIgnoreCase(method)) {
      doPost(req).fillResponse(resp);
    } else {
      resp.setStatus(HttpStatusCode.SC_METHOD_NOT_ALLOWED);
    }
  }

  /**
   * The reqStream is closed after this method returns.
   * @param req the request wrapper.
   * @return response
   */
  private HttpResponse doPost(XiHttpRequest req) {
    try {
      String path = (String) req.getAttribute(HttpConstants.ATTR_XIPKI_PATH);
      ResponderAndPath responderAndPath = server.getResponderForPath(path);
      if (responderAndPath == null) {
        return new HttpResponse(HttpStatusCode.SC_NOT_FOUND);
      }

      // The content type specifies the type of the OCSP request. If it is not present, the type
      // is determined by the request itself.
      String reqContentType = req.getHeader("Content-Type");
      OcspType type = null;
      if (reqContentType != null && !reqContentType.trim().isEmpty()) {
        type = OcspType.ofRequestContentType(reqContentType);
        if (type == null) {
          return new HttpResponse(HttpStatusCode.SC_UNSUPPORTED_MEDIA_TYPE);
        }
      }

      Responder responder = responderAndPath.responder();
      byte[] reqContent = IoUtil.readAllBytes(req.getInputStream());
      // request too long
      if (reqContent.length > responder.maxRequestSize()) {
        return new HttpResponse(HttpStatusCode.SC_REQUEST_ENTITY_TOO_LARGE);
      }

      if (type == null) {
        if (reqContent.length == 0) {
          return new HttpResponse(HttpStatusCode.SC_BAD_REQUEST);
        }
        type = OcspType.ofRequest(reqContent);
      }

      OcspRespWithCacheInfo ocspRespWithCacheInfo =
          server.answer(type, responder, reqContent, false);
      if (ocspRespWithCacheInfo == null || ocspRespWithCacheInfo.response() == null) {
        LOG.error("processRequest returned null, this should not happen");
        return new HttpResponse(HttpStatusCode.SC_INTERNAL_SERVER_ERROR);
      }

      byte[] encodedOcspResp = ocspRespWithCacheInfo.response();
      if (logReqResp && LOG.isDebugEnabled()) {
        LOG.debug("HTTP POST OCSP path: {}\nRequest:\n{}\nResponse:\n{}", req.getRequestURI(),
            LogUtil.base64Encode(reqContent), LogUtil.base64Encode(encodedOcspResp));
      }

      return new HttpResponse(HttpStatusCode.SC_OK, type.responseContentType(), null,
          encodedOcspResp);
    } catch (Throwable th) {
      if (th instanceof EOFException) {
        LogUtil.warn(LOG, th, "Connection reset by peer");
      } else {
        LOG.error("Throwable thrown, this should not happen!", th);
      }

      return new HttpResponse(HttpStatusCode.SC_INTERNAL_SERVER_ERROR);
    }
  } // method doPosts

  private HttpResponse doGet(XiHttpRequest req) {
    String path = (String) req.getAttribute(HttpConstants.ATTR_XIPKI_PATH);
    ResponderAndPath responderAndPath = server.getResponderForPath(path);
    if (responderAndPath == null) {
      return new HttpResponse(HttpStatusCode.SC_NOT_FOUND);
    }

    String servletPath = responderAndPath.servletPath();
    Responder responder = responderAndPath.responder();

    if (!responder.supportsHttpGet()) {
      return new HttpResponse(HttpStatusCode.SC_METHOD_NOT_ALLOWED);
    }

    String b64OcspReq;

    int offset = servletPath.length();
    // GET URI contains the request and must be much longer than 10.
    if (path.length() - offset > 10) {
      if (path.charAt(offset) == '/') {
        offset++;
      }
      b64OcspReq = path.substring(offset);
    } else {
      return new HttpResponse(HttpStatusCode.SC_BAD_REQUEST);
    }

    try {
      // 1. RFC 2560/6960 A.1.1 specifies that request longer than 255 bytes
      //    SHOULD be sent by POST, we support GET for longer requests anyway.
      // 2. If OCSP request is sent via HTTP GET, it should be Base64-then-URL
      //    encoded, we relax this limitation by accepting also OCSP requests:
      //      - Which are Base64Url encoded, and/or
      //      - Which do not containing the Base64 padding char '='.
      if (b64OcspReq.length() > responder.maxRequestSize()) {
        return new HttpResponse(HttpStatusCode.SC_REQUEST_URI_TOO_LONG);
      }

      byte[] ocsReqBytes = base64Decode(StringUtil.toUtf8Bytes(b64OcspReq));
      if (ocsReqBytes == null || ocsReqBytes.length == 0) {
        return new HttpResponse(HttpStatusCode.SC_BAD_REQUEST);
      }

      // a GET request has no content, hence no content type
      OcspType type = OcspType.ofRequest(ocsReqBytes);
      OcspRespWithCacheInfo ocspRespWithCacheInfo =
          server.answer(type, responder, ocsReqBytes, true);
      if (ocspRespWithCacheInfo == null || ocspRespWithCacheInfo.response() == null) {
        LOG.error("processRequest returned null, this should not happen");
        return new HttpResponse(HttpStatusCode.SC_INTERNAL_SERVER_ERROR);
      }

      byte[] encodedOcspResp = ocspRespWithCacheInfo.response();
      if (logReqResp && LOG.isDebugEnabled()) {
        LOG.debug("HTTP GET OCSP path: {}\nResponse:\n{}", req.getRequestURI(),
            LogUtil.base64Encode(encodedOcspResp));
      }

      OcspRespWithCacheInfo.ResponseCacheInfo cacheInfo = ocspRespWithCacheInfo.cacheInfo();
      Map<String, String> headers = new HashMap<>();
      if (cacheInfo != null) {
        encodedOcspResp = ocspRespWithCacheInfo.response();
        // generatedAt and nextUpdate are in seconds since epoch
        long now = Instant.now().getEpochSecond();

        // RFC 5019 6.2: Date: The date and time at which the OCSP server
        // generated he HTTP response.
        headers.put("Date", toHttpDate(now));
        // RFC 5019 6.2: Last-Modified: date and time at which the OCSP
        // responder last modified the response.
        headers.put("Last-Modified", toHttpDate(cacheInfo.generatedAt()));
        // RFC 5019 6.2: Expires: This date and time will be the same as the
        // nextUpdate time-stamp in the OCSP response itself.
        // This is overridden by max-age on HTTP/1.1 compatible components

        Long nextUpdate = cacheInfo.nextUpdate();

        if (nextUpdate != null) {
          headers.put("Expires", toHttpDate(nextUpdate));
        }
        // RFC 5019 6.2: This profile RECOMMENDS that the ETag value be the
        // ASCII HEX representation of the SHA1 hash of the OCSPResponse
        // structure.
        headers.put("ETag", StringUtil.concat("\"",
            HashAlgo.SHA1.hexHash(encodedOcspResp), "\""));

        // Max age must be in seconds in the cache-control header
        long maxAge = (responder.cacheMaxAge() != null)
            ? responder.cacheMaxAge() : DFLT_CACHE_MAX_AGE;

        if (nextUpdate != null) {
          maxAge = Math.max(0, Math.min(maxAge, nextUpdate - now));
        }

        headers.put("Cache-Control", StringUtil.concat("max-age=",
            Long.toString(maxAge), ",public,no-transform,must-revalidate"));
      } // end if (ocspRespWithCacheInfo)

      return new HttpResponse(HttpStatusCode.SC_OK, type.responseContentType(), headers,
          encodedOcspResp);
    } catch (Throwable th) {
      LOG.error("Throwable thrown, this should not happen!", th);
      return new HttpResponse(HttpStatusCode.SC_INTERNAL_SERVER_ERROR);
    }
  } // method doGet

  static String toHttpDate(long epochSecond) {
    return HTTP_DATE_FORMATTER.format(Instant.ofEpochSecond(epochSecond));
  }

  private static byte[] base64Decode(byte[] b64OcspReqBytes) {
    if (Base64.containsOnlyValidChars(b64OcspReqBytes)) {
      // Base64 encoded, no URL decoding is required
      return Base64.decodeFast(b64OcspReqBytes);
    } else {
      // Base64-then-URL encoded, URL decode required
      // count the number of encoded chars
      final int len = b64OcspReqBytes.length;

      int cnt = 0;
      for (int i = 0; i < len - 2; i++) {
        if (b64OcspReqBytes[i] == '%') {
          cnt++;
          i += 2;
        }
      }

      if (cnt == 0) {
        return null;
      }

      byte[] realB64Bytes = new byte[len - cnt * 2];
      for (int i = 0, j = 0; j < realB64Bytes.length; i++, j++) {
        if (b64OcspReqBytes[i] == '%') {
          // an invalid or truncated escape is a bad request
          if (i + 2 >= len) {
            return null;
          }
          int hi = Character.digit(b64OcspReqBytes[i + 1], 16);
          int lo = Character.digit(b64OcspReqBytes[i + 2], 16);
          if (hi < 0 || lo < 0) {
            return null;
          }
          realB64Bytes[j] = (byte) ((hi << 4) | lo);
          i += 2;
        } else {
          realB64Bytes[j] = b64OcspReqBytes[i];
        }
      }

      if (Base64.containsOnlyValidChars(realB64Bytes)) {
        // Base64 encoded
        return Base64.decodeFast(realB64Bytes);
      } else {
        return null;
      }
    }

  } // method base64Decode

}
