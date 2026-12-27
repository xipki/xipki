// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.ca.gateway.acme;

import org.bouncycastle.asn1.ASN1Integer;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.ASN1Sequence;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;
import org.bouncycastle.util.Pack;
import org.xipki.ca.gateway.acme.type.AcmeError;
import org.xipki.security.HashAlgo;
import org.xipki.security.OIDs;
import org.xipki.security.util.Asn1Util;
import org.xipki.security.util.EcCurveEnum;
import org.xipki.security.util.KeyUtil;
import org.xipki.util.codec.Base64;
import org.xipki.util.extra.http.HttpStatusCode;
import org.xipki.util.extra.misc.DateUtil;

import java.math.BigInteger;
import java.net.IDN;
import java.nio.charset.StandardCharsets;
import java.security.PublicKey;
import java.security.spec.InvalidKeySpecException;
import java.security.spec.RSAPublicKeySpec;
import java.time.Instant;
import java.time.format.DateTimeParseException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.Locale;
import java.util.Map;

import static org.xipki.util.codec.Base64.decodeFast;

/**
 * ACME Utility class
 *
 * @author Lijun Liao (xipki)
 */
final class AcmeUtils {

  private AcmeUtils() {
    // Utility class without constructor
  }

  public static Instant parseTimestamp(String timestamp) throws AcmeProtocolException {
    try {
      return DateUtil.parseRFC3339Timestamp(timestamp);
    } catch (DateTimeParseException ex) {
      throw new AcmeProtocolException(HttpStatusCode.SC_BAD_REQUEST,
        AcmeError.malformed, "invalid timestamp " + timestamp);
    }
  }

  public static PublicKey jwkPublicKey(Map<String, String> jwk) throws InvalidKeySpecException {
    String kty = jwk.get("kty");
    if ("RSA".equalsIgnoreCase(kty)) {
      return KeyUtil.getRSAPublicKey(new RSAPublicKeySpec(
        new BigInteger(1, decodeFast(jwk.get("n"))), new BigInteger(1, decodeFast(jwk.get("e")))));
    } else if ("EC".equalsIgnoreCase(kty)) {
      String curveName = jwk.get("crv");
      EcCurveEnum curve = EcCurveEnum.ofAlias(curveName);
      if (curve != null) {
        byte[] encodedPoint = buildECPublicKeyData(curve,
          decodeFast(jwk.get("x")), decodeFast(jwk.get("y")));
        return KeyUtil.createECPublicKey(curve, encodedPoint);
      }
    }

    throw new InvalidKeySpecException("unsupported kty " + kty);
  }

  public static boolean matchKey(Map<String, String> jwk, SubjectPublicKeyInfo pkInfo)
    throws InvalidKeySpecException {
    AlgorithmIdentifier pkInfoAlgo = pkInfo.getAlgorithm();
    ASN1ObjectIdentifier pkKeyAlgo = pkInfoAlgo.getAlgorithm();

    String kty = jwk.get("kty");
    if ("RSA".equalsIgnoreCase(kty)) {
      if (!( pkKeyAlgo.equals(OIDs.Algo.id_rsaEncryption)
        || pkKeyAlgo.equals(OIDs.Algo.id_RSASSA_PSS)
        || pkKeyAlgo.equals(OIDs.Algo.sha1WithRSAEncryption)
        || pkKeyAlgo.equals(OIDs.Algo.sha224WithRSAEncryption)
        || pkKeyAlgo.equals(OIDs.Algo.sha256WithRSAEncryption)
        || pkKeyAlgo.equals(OIDs.Algo.sha384WithRSAEncryption)
        || pkKeyAlgo.equals(OIDs.Algo.sha512WithRSAEncryption))) {
        return false;
      }

      BigInteger n = new BigInteger(1, decodeFast(jwk.get("n")));
      BigInteger e = new BigInteger(1, decodeFast(jwk.get("e")));

      ASN1Sequence seq = ASN1Sequence.getInstance(Asn1Util.getPublicKeyData(pkInfo));
      BigInteger n2 = ASN1Integer.getInstance(seq.getObjectAt(0)).getPositiveValue();
      BigInteger e2 = ASN1Integer.getInstance(seq.getObjectAt(1)).getPositiveValue();
      return n.equals(n2) && e.equals(e2);
    } else if ("EC".equalsIgnoreCase(kty)) {
      if (!OIDs.Algo.id_ecPublicKey.equals(pkKeyAlgo)) {
        return false;
      }

      // only named curves: no, NULL or explicit parameters do not match
      if (!(pkInfoAlgo.getParameters() instanceof ASN1ObjectIdentifier)) {
        return false;
      }
      ASN1ObjectIdentifier curveOid2 = (ASN1ObjectIdentifier) pkInfoAlgo.getParameters();

      String curveName = jwk.get("crv");
      EcCurveEnum curve = EcCurveEnum.ofAlias(curveName);
      if (curve == null || !curveOid2.equals(curve.oid())) {
        return false;
      }

      byte[] encodedPoint = buildECPublicKeyData(curve,
        decodeFast(jwk.get("x")), decodeFast(jwk.get("y")));
      return Arrays.equals(Asn1Util.getPublicKeyData(pkInfo), encodedPoint);
    } else {
      throw new InvalidKeySpecException("unsupported kty " + kty);
    }
  }

  private static byte[] buildECPublicKeyData(EcCurveEnum curve, byte[] x, byte[] y)
    throws InvalidKeySpecException {
    int fieldSize = curve.fieldByteSize();
    byte[] res = new byte[1 + 2 * fieldSize];
    res[0] = 0x04;
    // x
    int off = 1;
    if (x.length > fieldSize) {
      for (int i = 0; i < x.length - fieldSize; i++) {
        if (x[i] != 0) {
          throw new InvalidKeySpecException("x too large");
        }
      }
      System.arraycopy(x, x.length - fieldSize, res, off, fieldSize);
    } else {
      System.arraycopy(x, 0, res, off + fieldSize - x.length, x.length);
    }

    // y
    off = 1 + fieldSize;
    if (y.length > fieldSize) {
      for (int i = 0; i < y.length - fieldSize; i++) {
        if (y[i] != 0) {
          throw new InvalidKeySpecException("y too large");
        }
      }
      System.arraycopy(y, y.length - fieldSize, res, off, fieldSize);
    } else {
      System.arraycopy(y, 0, res, off + fieldSize - y.length, y.length);
    }

    return res;
  }

  public static String toBase64(long label) {
    return Base64.getUrlNoPaddingEncoder().encodeToString(Pack.longToLittleEndian(label));
  }

  /**
   * Computes the JWK thumbprint as specified in RFC 7638: only the required members
   * of the key type are used, in lexicographic order.
   */
  public static String jwkSha256(Map<String, String> jwk) {
    String kty = jwk.get("kty");
    List<String> jwkNames;
    if ("RSA".equals(kty)) {
      jwkNames = Arrays.asList("e", "kty", "n");
    } else if ("EC".equals(kty)) {
      jwkNames = Arrays.asList("crv", "kty", "x", "y");
    } else if ("OKP".equals(kty)) {
      jwkNames = Arrays.asList("crv", "kty", "x");
    } else {
      return oldJwkSha256(jwk);
    }
    return jwkSha256(jwk, jwkNames);
  }

  /**
   * Computes the hash value of the JWK as in 6.7.2 or older: over all members, also over the
   * optional ones, e.g. alg and kid. Only to find the accounts stored by these versions.
   */
  static String oldJwkSha256(Map<String, String> jwk) {
    List<String> jwkNames = new ArrayList<>(jwk.keySet());
    Collections.sort(jwkNames);
    return jwkSha256(jwk, jwkNames);
  }

  private static String jwkSha256(Map<String, String> jwk, List<String> jwkNames) {
    StringBuilder canonJwk = new StringBuilder();
    canonJwk.append("{");
    for (String jwkName : jwkNames) {
      canonJwk.append("\"").append(jwkName).append("\":\"").append(jwk.get(jwkName)).append("\",");
    }
    // remove the last ","
    canonJwk.deleteCharAt(canonJwk.length() - 1);
    canonJwk.append("}");

    return Base64.getUrlNoPaddingEncoder().encodeToString(
        HashAlgo.SHA256.hash(canonJwk.toString().getBytes(StandardCharsets.UTF_8)));
  }

  public static String normalizeAndValidateDnsIdentifier(String value)
      throws AcmeProtocolException {
    if (value == null) {
      throw new AcmeProtocolException(HttpStatusCode.SC_BAD_REQUEST,
          AcmeError.unsupportedIdentifier, "identifier must not be null");
    }

    String text = value.trim();
    boolean wildcard = text.startsWith("*.");
    String host = wildcard ? text.substring(2) : text;
    // independent of the default locale, e.g. 'I' is lower-cased to the dotless 'ı' in Turkish
    host = host.toLowerCase(Locale.ROOT);


    if (host.isEmpty()) {
      throw new AcmeProtocolException(HttpStatusCode.SC_BAD_REQUEST,
          AcmeError.unsupportedIdentifier, "identifier host is empty");
    }

    if (host.endsWith(".")) {
      throw new AcmeProtocolException(HttpStatusCode.SC_BAD_REQUEST,
          AcmeError.unsupportedIdentifier, "identifier must not end with '.'");
    }

    if ("localhost".equals(host) || host.endsWith(".localhost")) {
      throw new AcmeProtocolException(HttpStatusCode.SC_BAD_REQUEST,
          AcmeError.unsupportedIdentifier, "localhost identifiers are not permitted");
    }

    if (isIpLiteral(host)) {
      throw new AcmeProtocolException(HttpStatusCode.SC_BAD_REQUEST,
          AcmeError.unsupportedIdentifier, "IP literal identifiers are not permitted");
    }

    String asciiHost;
    try {
      asciiHost = IDN.toASCII(host, IDN.USE_STD3_ASCII_RULES);
    } catch (IllegalArgumentException ex) {
      throw new AcmeProtocolException(HttpStatusCode.SC_BAD_REQUEST,
          AcmeError.unsupportedIdentifier, "invalid identifier '" + value + "'");
    }

    if (asciiHost.length() > 253) {
      throw new AcmeProtocolException(HttpStatusCode.SC_BAD_REQUEST,
          AcmeError.unsupportedIdentifier, "identifier is too long");
    }

    String[] labels = asciiHost.split("\\.");
    if (labels.length < 2) {
      throw new AcmeProtocolException(HttpStatusCode.SC_BAD_REQUEST,
          AcmeError.unsupportedIdentifier, "identifier must be a fully qualified domain name");
    }

    for (String label : labels) {
      int n = label.length();
      if (n < 1 || n > 63) {
        throw new AcmeProtocolException(HttpStatusCode.SC_BAD_REQUEST,
            AcmeError.unsupportedIdentifier, "invalid identifier label length");
      }

      if (label.charAt(0) == '-' || label.charAt(n - 1) == '-') {
        throw new AcmeProtocolException(HttpStatusCode.SC_BAD_REQUEST,
            AcmeError.unsupportedIdentifier, "identifier label must not start or end with '-'");
      }

      for (int i = 0; i < n; i++) {
        char ch = label.charAt(i);
        boolean ok = (ch >= 'a' && ch <= 'z')
            || (ch >= '0' && ch <= '9')
            || ch == '-';
        if (!ok) {
          throw new AcmeProtocolException(HttpStatusCode.SC_BAD_REQUEST,
              AcmeError.unsupportedIdentifier, "identifier contains invalid character");
        }
      }
    }

    return wildcard ? "*." + asciiHost : asciiHost;
  }

  private static boolean isIpLiteral(String host) {
    if (host.startsWith("[") || host.endsWith("]") || host.indexOf(':') != -1) {
      return true;
    }

    String[] blocks = host.split("\\.");
    if (blocks.length != 4) {
      return false;
    }

    for (String block : blocks) {
      if (block.isEmpty() || block.length() > 3) {
        return false;
      }

      int v = 0;
      for (int i = 0; i < block.length(); i++) {
        char ch = block.charAt(i);
        if (ch < '0' || ch > '9') {
          return false;
        }
        v = v * 10 + (ch - '0');
      }

      if (v > 255) {
        return false;
      }
    }

    return true;
  }

}
