// Copyright (c) 2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.mgmt.web.service;

import org.xipki.codec.util.ConfPairs;
import org.xipki.mgmt.web.core.ApiException;
import org.xipki.mgmt.web.dto.CaKeyRequest;
import org.xipki.pkix.cert.CertVariant;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.KeyStoreException;
import java.security.PrivateKey;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.cert.Certificate;
import java.security.spec.ECGenParameterSpec;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.Collections;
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

  public record Material(String type, String conf) {
    @Override
    public String toString() {
      return "CA signer material [redacted]";
    }
  }

  public CaKeyMaterialService() {}

  public Material prepare(CaKeyRequest request, CertVariant expected, boolean allowGenerate) {
    if (request == null || request.getMode() == null) {
      throw new IllegalArgumentException("Signer material required");
    }
    String mode = request.getMode().strip();
    try {
      if ("pkcs11".equals(mode)) {
        return pkcs11(request);
      }
      KeyStore store;
      char[] inputPassword;
      if ("generate".equals(mode) && allowGenerate) {
        String algorithm = Objects.requireNonNullElse(strip(request.getAlgorithm()), "RSA3072");
        KeyPairGenerator generator;
        if (Set.of("RSA2048", "RSA3072", "RSA4096").contains(algorithm)) {
          generator = KeyPairGenerator.getInstance("RSA");
          generator.initialize(Integer.parseInt(algorithm.substring(3)));
        } else if (Set.of("EC_P256", "EC_P384").contains(algorithm)) {
          generator = KeyPairGenerator.getInstance("EC");
          generator.initialize(
              new ECGenParameterSpec(algorithm.equals("EC_P256") ? "secp256r1" : "secp384r1"));
        } else {
          throw new IllegalArgumentException("Unsupported key algorithm");
        }
        var pair = generator.generateKeyPair();
        inputPassword = randomPassword().toCharArray();
        store = KeyStore.getInstance("PKCS12");
        store.load(null, inputPassword);
        store.setKeyEntry(
            "main", pair.getPrivate(), inputPassword,
            new Certificate[] {CertificateMaterial.toJceCert(EnrollmentKeys.placeholder(pair))});
      } else if ("pkcs12".equals(mode)) {
        inputPassword = Objects.requireNonNullElse(request.getPassword(), "").toCharArray();
        store = KeyStore.getInstance("PKCS12");
        store.load(new ByteArrayInputStream(decode(request.getPkcs12())), inputPassword);
      } else {
        throw new IllegalArgumentException("Unsupported signer mode");
      }

      try {
        List<String> aliases =
            Collections.list(store.aliases()).stream()
                .filter(
                    alias -> {
                      try {
                        return store.isKeyEntry(alias);
                      } catch (KeyStoreException ex) {
                        return false;
                      }
                    })
                .toList();
        String alias = request.getKeyAlias();
        if (alias == null || alias.isBlank()) {
          if (aliases.size() != 1) {
            throw new IllegalArgumentException("Select a key alias");
          }
          alias = aliases.get(0);
        }
        if (!aliases.contains(alias)) {
          throw new IllegalArgumentException("Invalid key alias");
        }
        var key = store.getKey(alias, inputPassword);
        if (!(key instanceof PrivateKey privateKey)) {
          throw new IllegalArgumentException("Private key required");
        }
        var certificate = store.getCertificate(alias);
        if (certificate == null) {
          throw new IllegalArgumentException("Key certificate required");
        }
        String algorithm =
            signatureAlgorithm(privateKey.getAlgorithm(), request.getSignatureAlgorithm());
        Signature signature = Signature.getInstance(algorithm);
        byte[] challenge = new byte[32];
        new SecureRandom().nextBytes(challenge);
        signature.initSign(privateKey);
        signature.update(challenge);
        byte[] proof = signature.sign();
        signature.initVerify(
            expected == null ? certificate.getPublicKey()
                : CertificateMaterial.toJceCert(expected).getPublicKey());
        signature.update(challenge);
        if (!signature.verify(proof)) {
          throw new IllegalArgumentException("CA key does not match certificate");
        }

        // Repackage only the selected key; don't transmit unrelated keys or the supplied password.
        String password = randomPassword();
        KeyStore selected = KeyStore.getInstance("PKCS12");
        selected.load(null, password.toCharArray());
        selected.setKeyEntry(
            "main", privateKey, password.toCharArray(), store.getCertificateChain(alias));
        var output = new ByteArrayOutputStream();
        selected.store(output, password.toCharArray());
        var pairs =
            new ConfPairs()
                .putPair("algo", algorithm)
                .putPair("password", password)
                .putPair("key-label", "main")
                .putPair(
                    "keystore",
                    "base64:" + Base64.getEncoder().encodeToString(output.toByteArray()));
        return new Material("PKCS12", pairs.getEncoded());
      } finally {
        Arrays.fill(inputPassword, '\0');
      }
    } catch (ApiException | IllegalArgumentException ex) {
      throw ex;
    } catch (Exception ex) {
      throw new IllegalArgumentException("Invalid CA signer material", ex);
    }
  }

  private static String signatureAlgorithm(String keyAlgorithm, String requested) {
    String defaultAlgorithm =
        "RSA".equalsIgnoreCase(keyAlgorithm) ? "SHA256withRSA" : "SHA256withECDSA";
    String algorithm = requested == null ? defaultAlgorithm : requested.strip();
    Set<String> permitted =
        "RSA".equalsIgnoreCase(keyAlgorithm)
            ? Set.of("SHA256withRSA", "SHA384withRSA", "SHA512withRSA")
            : Set.of("SHA256withECDSA", "SHA384withECDSA", "SHA512withECDSA");
    if (!permitted.contains(algorithm)) {
      throw new IllegalArgumentException("Unsupported signature algorithm");
    }
    return algorithm;
  }

  public Material complete(
      String canonicalConf, CertVariant certificate, List<CertVariant> issuers) {
    try {
      var pairs = new ConfPairs(canonicalConf);
      var input = new CaKeyRequest();
      input.setMode("pkcs12");
      input.setPkcs12(pairs.value("keystore").substring(7));
      input.setPassword(pairs.value("password"));
      input.setKeyAlias("main");
      input.setSignatureAlgorithm(pairs.value("algo"));
      var verified = new ConfPairs(prepare(input, certificate, false).conf());
      char[] password = verified.value("password").toCharArray();
      try {
        var selected = KeyStore.getInstance("PKCS12");
        selected.load(
            new ByteArrayInputStream(
                Base64.getDecoder().decode(verified.value("keystore").substring(7))),
            password);
        var chain = new ArrayList<Certificate>();
        chain.add(CertificateMaterial.toJceCert(certificate));
        if (issuers != null) {
          for (var issuer : issuers) {
            chain.add(CertificateMaterial.toJceCert(issuer));
          }
        }
        selected.setKeyEntry(
            "main", selected.getKey("main", password), password, chain.toArray(Certificate[]::new));
        var output = new ByteArrayOutputStream();
        selected.store(output, password);
        verified.putPair(
            "keystore", "base64:" + Base64.getEncoder().encodeToString(output.toByteArray()));
        return new Material("PKCS12", verified.getEncoded());
      } finally {
        Arrays.fill(password, '\0');
      }
    } catch (Exception ex) {
      throw new IllegalArgumentException("Cannot complete CA signer material", ex);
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
            : Base64.getDecoder().decode(value);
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

  public static void requireCa(CertVariant certificate) {
    try {
      var cert = CertificateMaterial.toJceCert(certificate);
      boolean[] usage = cert.getKeyUsage();
      if (cert.getBasicConstraints() < 0 || usage == null || usage.length <= 5 || !usage[5]) {
        throw new IllegalArgumentException("CA certificate with keyCertSign required");
      }
    } catch (IllegalArgumentException ex) {
      throw ex;
    } catch (Exception ex) {
      throw new IllegalArgumentException("Invalid CA certificate", ex);
    }
  }

  private static String randomPassword() {
    byte[] bytes = new byte[32];
    new SecureRandom().nextBytes(bytes);
    return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
  }
}
