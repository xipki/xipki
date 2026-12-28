// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.pkix.auth;

import org.xipki.codec.exception.CodecException;
import org.xipki.codec.json.JsonList;
import org.xipki.codec.json.JsonMap;
import org.xipki.codec.json.JsonParser;
import org.xipki.codec.util.Args;
import org.xipki.codec.util.IoUtil;
import org.xipki.codec.util.StringUtil;
import org.xipki.crypto.core.XiSecurityException;
import org.xipki.pkix.cert.C509Cert;
import org.xipki.pkix.cert.X509Cert;
import org.xipki.pkix.util.CertUtil;
import org.xipki.util.conf.FileOrBinary;
import org.xipki.util.misc.CollectionUtil;
import org.xipki.util.password.PasswordResolverException;
import org.xipki.util.password.Passwords;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.util.Arrays;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;

/**
 * Simple Requestor Authenticator.
 * <pre>
 * {
 *   // optional
 *   "passwords": [
 *     {
 *       // required
 *       "user": "",
 *       // required, may be in clear text, obfuscated, or PBE-encrypted.
 *       "password": "",
 *       // required, valid values: ALL, CMP, EST, REST, SCEP
 *       "protocols":[],
 *       // required: valid values: ALL, ENROLL_CERT, REENROLL_CERT, GEN_KEYPAIR,
 *       //                         ENROLL_CROSS, UNSUSPEND_CERT, REVOKE_CERT
 *       "permissions":[],
 *       // required
 *       "caProfiles": [
 *         {
 *           // CA name or ALL for all CAs.
 *           "ca":"",
 *           // Certificate profile name or ALL for all profiles.
 *           "profiles":[]
 *         }
 *       ],
 *       // optional, CA names or ALL (case-insensitive): the CAs whose certificates the
 *       // requestor may revoke and unsuspend (permissions REVOKE_CERT and UNSUSPEND_CERT).
 *       // An empty list means no CA. Default: the CAs of caProfiles.
 *       "revokeCas": []
 *     }
 *   ],
 *   // optional
 *   "certs": [
 *     {
 *       // required, either X509 or C509 certificate
 *       "cert": {
 *         // file or binary
 *         "file": "path to certificate file"
 *         // "binary": "base64-encoded certificate binary"
 *       },
 *       // required, valid values: ALL, CMP, EST, REST, SCEP
 *       "protocols":[],
 *       // required: valid values: ALL, ENROLL_CERT, REENROLL_CERT, GEN_KEYPAIR,
 *       //                         ENROLL_CROSS, UNSUSPEND_CERT, REVOKE_CERT
 *       "permissions":[],
 *       // required
 *       "caProfiles": [
 *         {
 *           // CA name or ALL for all CAs.
 *           "ca":"",
 *           // Certificate profile name or ALL for all profiles.
 *           "profiles":[]
 *         }
 *       ],
 *       // optional, CA names or ALL (case-insensitive): the CAs whose certificates the
 *       // requestor may revoke and unsuspend (permissions REVOKE_CERT and UNSUSPEND_CERT).
 *       // An empty list means no CA. Default: the CAs of caProfiles.
 *       "revokeCas": []
 *     }
 *   ]
 * }
 * </pre>
 *
 * @author Lijun Liao (xipki)
 */
public class SimpleRequestorAuthenticator implements RequestorAuthenticator {

  private static class CaProfiles {

    private final boolean allowAllCa;
    private final boolean allowAllProfiles;

    private final String ca;

    private final Set<String> profiles;

    public CaProfiles(String ca, Set<String> profiles) {
      this.ca = Args.notNull(ca, "ca").toUpperCase(Locale.ROOT);
      Args.notEmpty(profiles, "profiles");
      this.profiles = new HashSet<>(profiles.size());
      for (String m : profiles) {
        this.profiles.add(m.toUpperCase(Locale.ROOT));
      }

      this.allowAllCa = "ALL".equals(this.ca);
      this.allowAllProfiles = this.profiles.contains("ALL");
    }

    boolean isAllowed(String caName, String profile) {
      if (allowAllCa || ca.equals(caName.toUpperCase(Locale.ROOT))) {
        return allowAllProfiles || profiles.contains(profile.toUpperCase(Locale.ROOT));
      }

      return false;
    }

  }

  private static class AuthInfo {

    private final Set<Requestor.Permission> permissions;
    private final Set<CaProfiles> caProfilesSet;

    /** Upper-case CA names for revocation and unsuspension, {@code null} for all CAs. */
    private final Set<String> revokeCas;

    /**
     * Constructor.
     * @param permissions the permissions.
     * @param caProfilesSet the CAs and profiles for enrollment.
     * @param revokeCas the CA names for revocation and unsuspension, ALL for all CAs. If
     *        {@code null}, the CAs of {@code caProfilesSet}.
     */
    public AuthInfo(Set<Requestor.Permission> permissions, Set<CaProfiles> caProfilesSet,
                    Set<String> revokeCas) {
      this.permissions = Args.notEmpty(permissions, "permissions");
      this.caProfilesSet = Args.notEmpty(caProfilesSet, "caProfilesSet");

      Set<String> cas = new HashSet<>();
      boolean all = false;
      if (revokeCas == null) {
        for (CaProfiles m : caProfilesSet) {
          all |= m.allowAllCa;
          cas.add(m.ca);
        }
      } else {
        for (String m : revokeCas) {
          String ca = Args.notBlank(m, "revokeCas element").trim().toUpperCase(Locale.ROOT);
          all |= "ALL".equals(ca);
          cas.add(ca);
        }
      }
      this.revokeCas = all ? null : cas;
    }

    public boolean isRevokeCaPermitted(String caName) {
      return revokeCas == null
          || (caName != null && revokeCas.contains(caName.toUpperCase(Locale.ROOT)));
    }

    public boolean isCertprofilePermitted(String caName, String certprofile) {
      for (CaProfiles m : caProfilesSet) {
        if (m.isAllowed(caName, certprofile)) {
          return true;
        }
      }
      return false;
    }

    public boolean isPermitted(Requestor.Permission permission) {
      return permissions.contains(permission);
    }

  }

  private static class Password {

    private final Set<Requestor.Protocol> protocols;
    private final AuthInfo authInfo;

    private final String name;
    private final String user;
    private final byte[] keyId;
    private final char[] password;
    private final byte[] bytePassword;

    public Password(Set<Requestor.Protocol> protocols, AuthInfo authInfo,
                    String user, char[] password) {
      this.protocols = protocols;
      this.authInfo = Args.notNull(authInfo, "authInfo");
      this.user = Args.notBlank(user, "user");
      this.keyId = user.getBytes(StandardCharsets.UTF_8);
      this.password = Args.notNull(password, "password");
      this.bytePassword = new String(password).getBytes(StandardCharsets.UTF_8);
      this.name = "user-" + user;
    }

    boolean applyTo(Requestor.Protocol protocol, String user) {
      if (protocols != null && !protocols.contains(protocol)) {
        return false;
      }

      return this.user != null && this.user.equals(user);
    }

    boolean applyTo(Requestor.Protocol protocol, byte[] keyId) {
      if (protocols != null && !protocols.contains(protocol)) {
        return false;
      }

      return this.keyId != null && Arrays.equals(this.keyId, keyId);
    }

    public boolean isCertprofilePermitted(String caName, String certprofile) {
      return authInfo.isCertprofilePermitted(caName, certprofile);
    }

    public boolean isPermitted(Requestor.Permission permission) {
      return authInfo.isPermitted(permission);
    }

    public boolean isRevokeCaPermitted(String caName) {
      return authInfo.isRevokeCaPermitted(caName);
    }

  }

  private static class X509CertEntry {

    private final Set<Requestor.Protocol> protocols;
    private final AuthInfo authInfo;

    private final X509Cert cert;

    public X509CertEntry(Set<Requestor.Protocol> protocols, AuthInfo authInfo, X509Cert cert) {
      this.protocols = protocols;
      this.authInfo = Args.notNull(authInfo, "authInfo");
      this.cert = Args.notNull(cert, "cert");
    }

    boolean applyTo(Requestor.Protocol protocol, X509Cert cert) {
      if (protocols != null && !protocols.contains(protocol)) {
        return false;
      }

      return this.cert.equals(cert);
    }

    public boolean isCertprofilePermitted(String caName, String certprofile) {
      return authInfo.isCertprofilePermitted(caName, certprofile);
    }

    public boolean isPermitted(Requestor.Permission permission) {
      return authInfo.isPermitted(permission);
    }

    public boolean isRevokeCaPermitted(String caName) {
      return authInfo.isRevokeCaPermitted(caName);
    }

  }

  private static class C509CertEntry {

    private final Set<Requestor.Protocol> protocols;
    private final AuthInfo authInfo;

    private final C509Cert cert;

    public C509CertEntry(Set<Requestor.Protocol> protocols, AuthInfo authInfo, C509Cert cert) {
      this.protocols = protocols;
      this.authInfo = Args.notNull(authInfo, "authInfo");
      this.cert = Args.notNull(cert, "cert");
    }

    boolean applyTo(Requestor.Protocol protocol, C509Cert cert) {
      if (protocols != null && !protocols.contains(protocol)) {
        return false;
      }

      return this.cert.equals(cert);
    }

    public boolean isCertprofilePermitted(String caName, String certprofile) {
      return authInfo.isCertprofilePermitted(caName, certprofile);
    }

    public boolean isPermitted(Requestor.Permission permission) {
      return authInfo.isPermitted(permission);
    }

    public boolean isRevokeCaPermitted(String caName) {
      return authInfo.isRevokeCaPermitted(caName);
    }

  }

  private static class MyPasswordRequestor implements
      Requestor.PasswordRequestor, Requestor.SimplePasswordRequestor {

    private final Password password;

    public MyPasswordRequestor(Password password) {
      this.password = Args.notNull(password, "password");
    }

    @Override
    public String name() {
      return password.name;
    }

    @Override
    public boolean isCertprofilePermitted(String caName, String certprofile) {
      return password.isCertprofilePermitted(caName, certprofile);
    }

    @Override
    public boolean isPermitted(Permission permission) {
      return password.isPermitted(permission);
    }

    @Override
    public boolean isRevokeCaPermitted(String caName) {
      return password.isRevokeCaPermitted(caName);
    }

    @Override
    public boolean authenticate(char[] password) {
      if (password == null) {
        return false;
      }

      // constant-time comparison
      char[] expected = this.password.password;
      int diff = expected.length ^ password.length;
      for (int i = 0; i < expected.length; i++) {
        diff |= expected[i] ^ (i < password.length ? password[i] : 0);
      }
      return diff == 0;
    }

    @Override
    public boolean authenticate(byte[] password) {
      return password != null && MessageDigest.isEqual(this.password.bytePassword, password);
    }

    boolean applyTo(Requestor.Protocol protocol, String user) {
      return password.applyTo(protocol, user);
    }

    boolean applyTo(Requestor.Protocol protocol, byte[] keyId) {
      return password.applyTo(protocol, keyId);
    }

    @Override
    public byte[] keyId() {
      return password.keyId;
    }

    @Override
    public char[] password() {
      return password.password;
    }
  }

  private static class MyX509CertRequestor implements Requestor.X509CertRequestor {

    private final String name;
    private final X509CertEntry cert;

    public MyX509CertRequestor(X509CertEntry cert) {
      this.cert = Args.notNull(cert, "cert");
      this.name = "cert-" + cert.cert.commonName();
    }

    @Override
    public String name() {
      return name;
    }

    @Override
    public boolean isCertprofilePermitted(String caName, String certprofile) {
      return cert.isCertprofilePermitted(caName, certprofile);
    }

    @Override
    public boolean isPermitted(Permission permission) {
      return cert.isPermitted(permission);
    }

    @Override
    public boolean isRevokeCaPermitted(String caName) {
      return cert.isRevokeCaPermitted(caName);
    }

    @Override
    public byte[] keyId() {
      return cert.cert.subjectKeyId();
    }

    @Override
    public X509Cert cert() {
      return cert.cert;
    }

  }

  private static class MyC509CertRequestor implements Requestor.C509CertRequestor {

    private final String name;
    private final C509CertEntry cert;

    public MyC509CertRequestor(C509CertEntry cert) {
      this.cert = Args.notNull(cert, "cert");
      this.name = "cert-" + cert.cert.commonName();
    }

    @Override
    public String name() {
      return name;
    }

    @Override
    public boolean isCertprofilePermitted(String caName, String certprofile) {
      return cert.isCertprofilePermitted(caName, certprofile);
    }

    @Override
    public boolean isPermitted(Permission permission) {
      return cert.isPermitted(permission);
    }

    @Override
    public boolean isRevokeCaPermitted(String caName) {
      return cert.isRevokeCaPermitted(caName);
    }

    @Override
    public byte[] keyId() {
      return cert.cert.subjectKeyId();
    }

    @Override
    public C509Cert cert() {
      return cert.cert;
    }

  }

  private Set<MyPasswordRequestor> passwordRequestors;

  private Set<MyX509CertRequestor> x509CertRequestors;

  private Set<MyC509CertRequestor> c509CertRequestors;

  public SimpleRequestorAuthenticator() {
  }

  @Override
  public void init(String conf, String basedir) throws XiSecurityException {
    String confFile = StringUtil.isBlank(conf) ? "etc/simple-requestors.json" : conf;
    try {
      JsonMap root = JsonParser.parseMap(
          Path.of(IoUtil.resolvePath(basedir, confFile)), true);

      Set<MyPasswordRequestor> passwordRequestors0 = null;
      JsonList list = root.getList("passwords");
      if (list != null) {
        List<JsonMap> jPasswords =  list.toMapList();
        passwordRequestors0 = new HashSet<>(jPasswords.size());

        for (JsonMap m : jPasswords) {
          String passwordHint = m.getNnString("password");
          char[] password = Passwords.resolvePassword(passwordHint);
          String user = m.getString("user");
          Password pwd = new Password(parseProtocols(m), parseAuthInfo(m), user, password);
          passwordRequestors0.add(new MyPasswordRequestor(pwd));
        }
      }

      Set<MyX509CertRequestor> x509CertRequestors0 = null;
      Set<MyC509CertRequestor> c509CertRequestors0 = null;

      list = root.getList("certs");
      if (list != null) {
        List<JsonMap> jCerts =  list.toMapList();
        x509CertRequestors0 = new HashSet<>(jCerts.size());
        c509CertRequestors0 = new HashSet<>(jCerts.size());

        for (JsonMap m : jCerts) {
          FileOrBinary jCert = FileOrBinary.parse(m.getNnMap("cert"));
          byte[] certBytes;
          if (jCert.file() == null) {
            certBytes = jCert.binary();
          } else {
            certBytes = IoUtil.read(basedir, jCert.file());
          }

          certBytes = CertUtil.toRawEncoded(certBytes);
          if (certBytes[0] == 0x30) {
            X509Cert cert = new X509Cert(null, certBytes);
            X509CertEntry crt = new X509CertEntry(parseProtocols(m), parseAuthInfo(m), cert);
            x509CertRequestors0.add(new MyX509CertRequestor(crt));
          } else {
            C509Cert cert = new C509Cert(null, certBytes);
            C509CertEntry crt = new C509CertEntry(parseProtocols(m), parseAuthInfo(m), cert);
            c509CertRequestors0.add(new MyC509CertRequestor(crt));
          }
        }
      }

      this.passwordRequestors = passwordRequestors0;
      this.x509CertRequestors = CollectionUtil.isEmpty(x509CertRequestors0)
          ? null : x509CertRequestors0;
      this.c509CertRequestors = CollectionUtil.isEmpty(c509CertRequestors0)
          ? null : c509CertRequestors0;
    } catch (CodecException | PasswordResolverException | IOException | RuntimeException e) {
      // RuntimeException: e.g. unknown protocol, empty permissions, or missing user
      throw new XiSecurityException("invalid configuration: " + e.getMessage(), e);
    }
  }

  private static AuthInfo parseAuthInfo(JsonMap map) throws CodecException {
    List<String> strs = map.getNnStringList("permissions");
    Set<Requestor.Permission> permissions = new HashSet<>(strs.size());
    if (containsAll(strs)) {
      permissions.addAll(Arrays.asList(Requestor.Permission.values()));
    } else {
      for (String m : strs) {
        try {
          permissions.add(Requestor.Permission.of(m));
        } catch (IllegalArgumentException ex) {
          throw new CodecException("unknown permission " + m);
        }
      }
    }

    JsonList list = map.getNnList("caProfiles");
    Set<CaProfiles> caProfilesList = new HashSet<>(list.size());
    for (JsonMap m : list.toMapList()) {
      String ca = m.getNnString("ca");
      Set<String> profiles = m.getNnStringSet("profiles");
      caProfilesList.add(new CaProfiles(ca, profiles));
    }

    // optional, default: the CAs of caProfiles
    Set<String> revokeCas = null;
    if (map.getList("revokeCas") != null) {
      revokeCas = map.getNnStringSet("revokeCas");
    }

    return new AuthInfo(permissions, caProfilesList, revokeCas);
  }

  /**
   * Returns whether the list contains ALL, case-insensitive.
   */
  private static boolean containsAll(Iterable<String> values) {
    for (String m : values) {
      if (m != null && "ALL".equalsIgnoreCase(m.trim())) {
        return true;
      }
    }
    return false;
  }

  private static Set<Requestor.Protocol> parseProtocols(JsonMap map) throws CodecException {
    List<String> protocols = map.getNnStringList("protocols");
    Set<Requestor.Protocol> ret = new HashSet<>(protocols.size());
    if (containsAll(protocols)) {
      ret.addAll(Arrays.asList(Requestor.Protocol.values()));
    } else {
      for (String m : protocols) {
        ret.add(Requestor.Protocol.of(m));
      }
    }
    return ret;
  }

  @Override
  public Requestor.SimplePasswordRequestor getSimplePasswordRequestorByKeyId(
      Requestor.Protocol protocol, byte[] keyId) {
    if (passwordRequestors != null) {
      for (MyPasswordRequestor m : passwordRequestors) {
        if (m.applyTo(protocol, keyId)) {
          return m;
        }
      }
    }
    return null;
  }

  @Override
  public Requestor.PasswordRequestor getPasswordRequestorByUser(
      Requestor.Protocol protocol, String user) {
    if (passwordRequestors != null) {
      for (MyPasswordRequestor m : passwordRequestors) {
        if (m.applyTo(protocol, user)) {
          return m;
        }
      }
    }
    return null;
  }

  @Override
  public Requestor.X509CertRequestor getCertRequestor(Requestor.Protocol protocol, X509Cert cert) {
    if (x509CertRequestors != null) {
      for (MyX509CertRequestor m : x509CertRequestors) {
        if (m.cert.applyTo(protocol, cert)) {
          return m;
        }
      }
    }

    return null;
  }

  @Override
  public Requestor.C509CertRequestor getCertRequestor(Requestor.Protocol protocol, C509Cert cert) {
    if (c509CertRequestors != null) {
      for (MyC509CertRequestor m : c509CertRequestors) {
        if (m.cert.applyTo(protocol, cert)) {
          return m;
        }
      }
    }

    return null;
  }

}
