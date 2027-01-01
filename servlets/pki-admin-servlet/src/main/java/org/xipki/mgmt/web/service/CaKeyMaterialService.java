// Copyright (c) 2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.mgmt.web.service;

import org.xipki.codec.Base64;
import org.xipki.codec.util.ConfPairs;
import org.xipki.mgmt.web.core.ApiException;
import org.xipki.mgmt.web.core.Json;
import org.xipki.mgmt.web.dto.CaKeyRequest;
import org.xipki.pkix.cert.CertVariant;
import org.xipki.pkix.cert.KeyUsage;
import org.xipki.pkix.pkcs12.Pkcs12KeyStore;
import org.xipki.pkix.util.KeyUtil;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Objects;
import java.util.Set;

import static org.xipki.mgmt.web.core.Routes.Request.strip;

/**
 * Creates canonical, in-memory signer configuration; never resolves client file references.
 *
 * @author palos.chen@trustasia.com
 */
public class CaKeyMaterialService {
  public static final int MATERIAL_LIMIT = 2 * 1024 * 1024;

  public static final class Material implements Json.Data {
    private final String type;
    private final String conf;

    public Material(String type, String conf) {
      this.type = type;
      this.conf = conf;
    }

    public String type() {
      return type;
    }

    public String conf() {
      return conf;
    }

    @Override
    public String toString() {
      return "CA signer material [redacted]";
    }

    @Override
    public boolean equals(Object obj) {
      if (this == obj) {
        return true;
      }
      if (!(obj instanceof Material)) {
        return false;
      }
      Material other = (Material) obj;
      return Objects.equals(type, other.type) && Objects.equals(conf, other.conf);
    }

    @Override
    public int hashCode() {
      return Objects.hash(type, conf);
    }
  }

  public CaKeyMaterialService() {}

  /**
   * Builds the signer configuration from the given key material, as ca-mgmt-shell does. A
   * PKCS#12 keystore is opened with its password to check both, then forwarded unchanged with
   * the password; the CA loads the key. The PKI Admin generates no keys.
   */
  public Material prepare(CaKeyRequest request) {
    if (request == null || request.getMode() == null) {
      throw new IllegalArgumentException("Signer material required");
    }
    String mode = request.getMode().strip();
    if ("pkcs11".equals(mode)) {
      return pkcs11(request);
    } else if (!"pkcs12".equals(mode)) {
      throw new IllegalArgumentException("Unsupported signer mode");
    }

    byte[] keystore = decode(request.getPkcs12());
    String password = request.getPassword();
    if (password == null || password.isBlank()) {
      throw new ApiException(400, "PKCS#12 password required");
    }
    String alias = strip(request.getKeyAlias());
    verifyPkcs12(keystore, password, alias);
    var pairs = new ConfPairs()
        .putPair("password", password)
        .putPair("keystore", "base64:" + Base64.encodeToString(keystore));
    if (alias != null) {
      pairs.putPair("key-label", alias);
    }
    String algorithm = strip(request.getSignatureAlgorithm());
    if (algorithm != null) {
      pairs.putPair("algo", algorithm);
    }
    return new Material("PKCS12", pairs.getEncoded());
  }

  /**
   * Opens the PKCS#12 keystore with the given password, so that a wrong password or file is
   * reported to the user before anything is sent to the CA. The keystore must contain a private
   * key, under the given alias if one is given.
   */
  private static void verifyPkcs12(byte[] keystore, String password, String alias) {
    char[] chars = password.toCharArray();
    Pkcs12KeyStore store;
    try {
      store = KeyUtil.loadPKCS12KeyStore(keystore, chars);
    } catch (Exception ex) {
      throw new ApiException(400, "Could not open the PKCS#12 file: wrong password or not a"
          + " PKCS#12 file");
    } finally {
      Arrays.fill(chars, '\0');
    }

    if (alias != null) {
      if (!store.isKeyEntry(alias)) {
        throw new ApiException(400, "The PKCS#12 file has no private key with the alias " + alias);
      }
    } else if (store.aliases().stream().noneMatch(store::isKeyEntry)) {
      throw new ApiException(400, "The PKCS#12 file contains no private key");
    }
  }

  private static Material pkcs11(CaKeyRequest r) {
    // Module names refer exclusively to the CA's preinstalled module registry; no paths/PIN
    // loading.
    String module = strip(r.getModule());
    if (module == null
        || !module.matches("[a-zA-Z0-9_.-]{1,64}")
        || r.getSlotIndex() == null
        || r.getSlotIndex() < 0) {
      throw new IllegalArgumentException("Invalid module/slot");
    }
    if ((r.getKeyId() == null) == (r.getKeyLabel() == null)) {
      throw new IllegalArgumentException("Select key ID or label");
    }
    var pairs = new ConfPairs().putPair("module", module)
        .putPair("slot", r.getSlotIndex().toString());
    String algorithm =
        Objects.requireNonNullElse(strip(r.getSignatureAlgorithm()), "SHA256withRSA");
    if (!Set.of(
            "SHA256withRSA", "SHA384withRSA", "SHA512withRSA", "SHA256withECDSA", "SHA384withECDSA")
        .contains(algorithm)) {
      throw new IllegalArgumentException("Unsupported signature algorithm");
    }
    pairs.putPair("algo", algorithm);
    if (r.getKeyId() != null) {
      String keyId = r.getKeyId().strip();
      if (!keyId.matches("[0-9a-fA-F]+") || keyId.length() % 2 != 0) {
        throw new IllegalArgumentException("Invalid key ID");
      }
      pairs.putPair("key-id", keyId);
    } else {
      if (r.getKeyLabel().isBlank() || r.getKeyLabel().length() > 256) {
        throw new IllegalArgumentException("Invalid key label");
      }
      pairs.putPair("key-label", r.getKeyLabel());
    }
    return new Material("PKCS11", pairs.getEncoded());
  }

  public static byte[] decode(String value) {
    if (value == null || value.isBlank()) {
      throw new IllegalArgumentException("Material required");
    }
    if (value.length() > (MATERIAL_LIMIT * 4L / 3 + 8)) {
      throw new ApiException(413, "Payload too large");
    }
    byte[] bytes =
        value.stripLeading().startsWith("-----BEGIN")
            ? value.strip().getBytes(StandardCharsets.US_ASCII)
            : Base64.decode(value, Base64.DecodeOption.BASE64_ONLY);
    if (bytes.length > MATERIAL_LIMIT) {
      throw new ApiException(413, "Payload too large");
    }
    return bytes;
  }

  public static CertVariant certificate(String value) {
    try {
      return CertificateMaterial.parseCertificate(decode(value));
    } catch (ApiException | IllegalArgumentException ex) {
      throw ex;
    } catch (Exception ex) {
      throw new IllegalArgumentException("Invalid certificate", ex);
    }
  }

  /**
   * An X.509 or C509 certificate, given as PEM or as Base64 (possibly over several lines) of its
   * binary encoding, as Base64 of the binary encoding.
   *
   * @throws IllegalArgumentException if it is not a certificate.
   */
  public static String base64Certificate(String value) {
    String text = value.strip();
    if (text.startsWith("-----BEGIN")) {
      String label = text.startsWith("-----BEGIN C509 ") ? "C509 CERTIFICATE" : "CERTIFICATE";
      String end = "-----END " + label + "-----";
      if (!text.startsWith("-----BEGIN " + label + "-----") || !text.endsWith(end)
          || text.indexOf(end) != text.length() - end.length()) {
        throw new IllegalArgumentException("Expected a single certificate");
      }
    } else {
      text = text.replaceAll("\\s+", "");
    }
    return Base64.encodeToString(certificate(text).getEncoded());
  }

  public static List<CertVariant> certificates(List<String> values) {
    if (values == null) {
      return null;
    }
    var result = new ArrayList<CertVariant>();
    for (String value : values) {
      byte[] bytes = decode(value);
      try {
        if (new String(bytes, StandardCharsets.US_ASCII).stripLeading().startsWith("-----BEGIN")) {
          var bundle = CertificateMaterial.parseCertificates(bytes);
          if (bundle.isEmpty()) {
            throw new IllegalArgumentException("Certificate chain is empty");
          }
          result.addAll(bundle);
        } else {
          result.add(CertificateMaterial.parseCertificate(bytes));
        }
      } catch (Exception ex) {
        throw new IllegalArgumentException("Invalid certificate chain", ex);
      }
    }
    return result;
  }

  public static void requireCa(CertVariant cert) {
    if (!cert.isCA() || !cert.hasKeyusage(KeyUsage.keyCertSign)) {
      throw new IllegalArgumentException("CA certificate with keyCertSign required");
    }
  }

}
