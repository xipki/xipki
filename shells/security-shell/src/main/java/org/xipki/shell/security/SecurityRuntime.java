// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.shell.security;

import org.xipki.codec.exception.CodecException;
import org.xipki.codec.exception.InvalidConfException;
import org.xipki.codec.json.JsonMap;
import org.xipki.codec.json.JsonParser;
import org.xipki.codec.util.IoUtil;
import org.xipki.pkix.Securities;
import org.xipki.shell.ShellUtil;
import org.xipki.util.password.Passwords;

import java.io.File;
import java.nio.file.Path;

/**
 * Security Runtime.
 *
 * @author Lijun Liao (xipki)
 */
public class SecurityRuntime {

  private static final String DEFAULT_SECURITY_CONF = "xipki/etc/security.json";

  private static volatile Securities securities;

  /**
   * Returns the lazily initialized security runtime.
   *
   * @return initialized {@link Securities} instance
   * @throws InvalidConfException if the bundled configuration is invalid
   * @throws CodecException if the bundled configuration cannot be parsed
   */
  public static Securities get() throws InvalidConfException, CodecException {
    String expanded = IoUtil.expandFilepath(defaultSecurityConf());
    if (securities != null) {
      return securities;
    }

    synchronized (SecurityRuntime.class) {
      JsonMap confJson = JsonParser.parseMap(Path.of(expanded), true);
      JsonMap securityJson = confJson.getMap("security");
      if (securityJson == null) {
        securityJson = confJson;
      }

      Securities.SecurityConf securityConf = Securities.SecurityConf.parse(securityJson);
      Securities newSecurities = new Securities();
      newSecurities.init(securityConf);
      securities = newSecurities;
      return newSecurities;
    }
  }

  private SecurityRuntime() {
  }

  /**
   * Initializes the password resolvers (OBF, PBE with the master password) with the
   * configuration {@code xipki/security/password.cfg} of the shell home
   * ({@code org.xipki.shell.home}), as the servers with {@code security/password.cfg}. The
   * system property {@code XIPKI_PASSWORD_CFG} takes precedence. To be called once at the start
   * of the shell, before a password is resolved.
   */
  public static void initPasswords() {
    Passwords.init(ShellUtil.shellHome().resolve("xipki").toString());
  }

  private static String defaultSecurityConf() {
    String path = ShellUtil.resolveRequired(DEFAULT_SECURITY_CONF);
    return new File(path).isFile() ? path : null;
  }

}
