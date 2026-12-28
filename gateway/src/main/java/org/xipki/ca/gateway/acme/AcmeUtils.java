// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.ca.gateway.acme;

import org.xipki.pkix.mtc.MtcProof;
import org.xipki.asn1.x509.X509Certificate;
import org.xipki.c509.cert.C509Certificate;
import org.xipki.ca.gateway.acme.type.AcmeError;
import org.xipki.codec.Base64;
import org.xipki.codec.asn1.Asn1Oid;
import org.xipki.codec.cbor.ByteArrayCborDecoder;
import org.xipki.codec.exception.CodecException;
import org.xipki.codec.util.Pack;
import org.xipki.codec.x509.AlgorithmIdentifier;
import org.xipki.codec.x509.DssSigValue;
import org.xipki.codec.x509.RSAPublicKey;
import org.xipki.codec.x509.SubjectPublicKeyInfo;
import org.xipki.asn1.x509.id.AlgorithmOIDs;
import org.xipki.crypto.api.CryptoApiFactory;
import org.xipki.crypto.core.EcCurveEnum;
import org.xipki.crypto.core.HashAlgo;
import org.xipki.crypto.core.KeyInfoUtil;
import org.xipki.pkix.mtc.MtcVerifier;
import org.xipki.util.http.HttpStatusCode;
import org.xipki.util.misc.DateUtil;

import java.math.BigInteger;
import java.net.IDN;
import java.nio.charset.StandardCharsets;
import java.security.NoSuchAlgorithmException;
import java.security.NoSuchProviderException;
import java.security.PublicKey;
import java.security.spec.InvalidKeySpecException;
import java.security.spec.RSAPublicKeySpec;
import java.time.Instant;
import java.time.format.DateTimeParseException;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * ACME Utility class
 *
 * @author Lijun Liao (xipki)
 */
public final class AcmeUtils {

  private AcmeUtils() {
    // Utility class without constructor
  }

  /**
   * Returns the hash which identifies the certificate of an order: the SHA-256 value of the
   * certificate. For a Merkle Tree Certificate it is the value of the TBSCertificate (X.509) or
   * of the certificate without {@code issuerSignatureValue} (C509): the standalone and the
   * landmark-relative certificate differ only in the signature value, and both identify the
   * order. As it covers all other fields, the certificate matches the log entry with its serial
   * number; the extensions of the log entry, which are in the MTCProof, are always empty.
   *
   * @param cert the encoded certificate.
   * @return the base64url encoded hash.
   */
  static String certSha256(byte[] cert) {
    byte[] data = null;
    try {
      data = mtcDataWithoutSignature(cert);
    } catch (CodecException | RuntimeException ex) {
      // not an MTC: hash of the complete certificate
    }
    return Base64.getUrlNoPaddingEncoder().encodeToString(
        HashAlgo.SHA256.hash(data == null ? cert : data));
  }

  /** Returns {@code null} if the certificate is not a Merkle Tree Certificate. */
  private static byte[] mtcDataWithoutSignature(byte[] cert) throws CodecException {
    if (cert.length == 0) {
      return null;
    }

    if (cert[0] == 0x30) {
      X509Certificate x509 = X509Certificate.fromEncoded(cert);
      return MtcVerifier.isMtcCertificate(x509) && hasNoExtensions(x509.getSignature().getOctets())
          ? x509.getTBSCertificate().getEncoded() : null;
    }

    // C509Certificate: array with 11 elements
    if (cert[0] == (byte) 0x8B) {
      C509Certificate c509 = C509Certificate.parse(cert);
      if (MtcVerifier.isMtcCertificate(c509) && hasNoExtensions(MtcVerifier.proofBytes(c509))) {
        ByteArrayCborDecoder decoder = new ByteArrayCborDecoder(cert);
        decoder.readArrayLength(11);
        for (int i = 0; i < 10; i++) {
          decoder.readEncodedItem();
        }
        return Arrays.copyOf(cert, decoder.streamOffset());
      }
    }

    return null;
  }

  private static boolean hasNoExtensions(byte[] mtcProof) throws CodecException {
    return MtcProof.decode(mtcProof).extensions().isEmpty();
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
    // RFC 7517, Section 4.1: kty is case-sensitive.
    String kty = jwk.get("kty");
    if ("RSA".equals(kty)) {
      RSAPublicKeySpec keySpec = new RSAPublicKeySpec(
          new BigInteger(1, decodeJwkMember(jwk, "n")),
          new BigInteger(1, decodeJwkMember(jwk, "e")));
      try {
        return CryptoApiFactory.get().newKeyFactory("RSA").generatePublic(keySpec);
      } catch (NoSuchAlgorithmException | NoSuchProviderException ex) {
        throw new InvalidKeySpecException("could not find KeyFactory for RSA: " + ex.getMessage());
      }
    } else if ("EC".equals(kty)) {
      String curveName = jwk.get("crv");
      EcCurveEnum curve = EcCurveEnum.ofAlias(curveName);
      if (curve != null) {
        byte[] encodedPoint = buildECPublicKeyData(curve,
          decodeJwkMember(jwk, "x"), decodeJwkMember(jwk, "y"));
        return KeyInfoUtil.getPublicKey(new SubjectPublicKeyInfo(curve.algId(), encodedPoint));
      }
    }

    throw new InvalidKeySpecException("unsupported kty " + kty);
  }

  public static boolean matchKey(Map<String, String> jwk, SubjectPublicKeyInfo pkInfo)
    throws InvalidKeySpecException {
    AlgorithmIdentifier pkInfoAlgo = pkInfo.getAlgorithm();
    Asn1Oid pkKeyAlgo = pkInfoAlgo.getAlgorithm();

    String kty = jwk.get("kty");
    if ("RSA".equalsIgnoreCase(kty)) {
      if (!( pkKeyAlgo.equals(AlgorithmOIDs.id_rsaEncryption)
        || pkKeyAlgo.equals(AlgorithmOIDs.id_RSASSA_PSS)
        || pkKeyAlgo.equals(AlgorithmOIDs.sha1WithRSAEncryption)
        || pkKeyAlgo.equals(AlgorithmOIDs.sha224WithRSAEncryption)
        || pkKeyAlgo.equals(AlgorithmOIDs.sha256WithRSAEncryption)
        || pkKeyAlgo.equals(AlgorithmOIDs.sha384WithRSAEncryption)
        || pkKeyAlgo.equals(AlgorithmOIDs.sha512WithRSAEncryption))) {
        return false;
      }

      BigInteger n = new BigInteger(1, Base64.decodeFast(jwk.get("n")));
      BigInteger e = new BigInteger(1, Base64.decodeFast(jwk.get("e")));

      RSAPublicKey rsaPublicKey;
      try {
        rsaPublicKey = RSAPublicKey.fromEncoded(pkInfo.subjectPublicKey());
      } catch (CodecException ex) {
        throw new InvalidKeySpecException(ex);
      }

      return n.equals(rsaPublicKey.modulus()) && e.equals(rsaPublicKey.publicExponent());
    } else if ("EC".equalsIgnoreCase(kty)) {
      if (!AlgorithmOIDs.id_ecPublicKey.equals(pkKeyAlgo)) {
        return false;
      }

      // only named curves: no, NULL or explicit parameters do not match
      if (!(pkInfoAlgo.getParameters() instanceof Asn1Oid)) {
        return false;
      }
      Asn1Oid curveOid2 = (Asn1Oid) pkInfoAlgo.getParameters();

      String curveName = jwk.get("crv");
      EcCurveEnum curve = EcCurveEnum.ofAlias(curveName);
      if (curve == null || !curveOid2.equals(curve.oid())) {
        return false;
      }

      byte[] encodedPoint = buildECPublicKeyData(curve,
        Base64.decodeFast(jwk.get("x")), Base64.decodeFast(jwk.get("y")));
      return Arrays.equals(pkInfo.subjectPublicKey(), encodedPoint);
    } else {
      throw new InvalidKeySpecException("unsupported kty " + kty);
    }
  }

  private static byte[] decodeJwkMember(Map<String, String> jwk, String name)
      throws InvalidKeySpecException {
    String value = jwk.get(name);
    if (value == null) {
      throw new InvalidKeySpecException("JWK member " + name + " is not present");
    }

    try {
      return decodeStrictBase64Url(value);
    } catch (IllegalArgumentException ex) {
      throw new InvalidKeySpecException("JWK member " + name + " is not base64url-encoded");
    }
  }

  /**
   * Decodes the base64url-encoded text.
   * @param text the base64url-encoded text.
   * @param name name of the text, used in the error message.
   * @return the decoded bytes.
   * @throws AcmeProtocolException if text is absent or not base64url-encoded.
   */
  public static byte[] decodeBase64Url(String text, String name) throws AcmeProtocolException {
    if (text == null) {
      throw new AcmeProtocolException(HttpStatusCode.SC_BAD_REQUEST, AcmeError.malformed,
          name + " is not present");
    }

    try {
      return decodeStrictBase64Url(text);
    } catch (IllegalArgumentException ex) {
      throw new AcmeProtocolException(HttpStatusCode.SC_BAD_REQUEST, AcmeError.malformed,
          name + " is not base64url-encoded");
    }
  }

  /**
   * Decodes base64url (RFC 4648, section 5) as required by RFC 7515: only the alphabet of
   * base64url, no whitespaces. The padding '=' is accepted but not required.
   * @throws IllegalArgumentException if the text is not base64url-encoded.
   */
  private static byte[] decodeStrictBase64Url(String text) {
    for (int i = 0; i < text.length(); i++) {
      char c = text.charAt(i);
      if (c == ' ' || c == '\t' || c == '\r' || c == '\n') {
        throw new IllegalArgumentException("whitespace at index " + i);
      }
    }
    return Base64.decodeFast(text, Base64.DecodeOption.BASE64URL_ONLY);
  }

  /**
   * Decodes the base64url-encoded text.
   * @param text the base64url-encoded text.
   * @return the decoded bytes, or {@code null} if text is not base64url-encoded.
   */
  public static byte[] decodeBase64UrlOrNull(String text) {
    try {
      return decodeStrictBase64Url(text);
    } catch (IllegalArgumentException ex) {
      return null;
    }
  }

  /**
   * Converts the JWS ECDSA signature (R || S, RFC 7518 Section 3.4) to the DER-encoded one.
   * @param sig the JWS ECDSA signature.
   * @param fieldByteSize byte size of R and S.
   * @return the DER-encoded signature.
   * @throws AcmeProtocolException if the signature has an invalid length.
   */
  public static byte[] ecdsaJwsSigToDer(byte[] sig, int fieldByteSize)
      throws AcmeProtocolException {
    if (sig.length != 2 * fieldByteSize) {
      throw new AcmeProtocolException(HttpStatusCode.SC_BAD_REQUEST, AcmeError.malformed,
          "signature is not valid");
    }

    BigInteger r = new BigInteger(1, Arrays.copyOfRange(sig, 0, fieldByteSize));
    BigInteger s = new BigInteger(1, Arrays.copyOfRange(sig, fieldByteSize, sig.length));
    return new DssSigValue(r, s).getEncoded();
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
   * Computes the JWK SHA-256 thumbprint as specified in RFC 7638.
   * @param jwk the JWK.
   * @return the base64url-encoded thumbprint.
   * @throws IllegalArgumentException if a required member is absent.
   */
  public static String jwkSha256(Map<String, String> jwk) {
    String kty = jwk.get("kty");
    // RFC 7638, Section 3.2: only the required members, in lexicographic order.
    List<String> jwkNames;
    if ("EC".equals(kty)) {
      jwkNames = Arrays.asList("crv", "kty", "x", "y");
    } else if ("RSA".equals(kty)) {
      jwkNames = Arrays.asList("e", "kty", "n");
    } else if ("OKP".equals(kty)) {
      jwkNames = Arrays.asList("crv", "kty", "x");
    } else if ("oct".equals(kty)) {
      jwkNames = Arrays.asList("k", "kty");
    } else {
      throw new IllegalArgumentException("unsupported kty " + kty);
    }

    StringBuilder canonJwk = new StringBuilder();
    canonJwk.append("{");
    for (String jwkName : jwkNames) {
      String value = jwk.get(jwkName);
      if (value == null) {
        throw new IllegalArgumentException("JWK member " + jwkName + " is not present");
      }

      // the value is written without escaping, it must contain only Base64 / Base64Url chars.
      if (!Base64.containsOnlyValidChars(value.getBytes(StandardCharsets.UTF_8))) {
        throw new IllegalArgumentException("JWK member " + jwkName
            + " is not Base64 or Base64Url encoded");
      }
      canonJwk.append("\"").append(jwkName).append("\":\"").append(value).append("\",");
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
