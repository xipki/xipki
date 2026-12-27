// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.util.audit;

import org.xipki.codec.exception.CodecException;
import org.xipki.codec.json.JsonMap;
import org.xipki.codec.util.ConfPairs;
import org.xipki.codec.util.ReflectiveUtil;
import org.xipki.util.audit.services.EmbedAuditService;
import org.xipki.util.audit.services.FileMacAuditService;
import org.xipki.util.audit.services.NoopAuditService;

/**
 * Audits.
 *
 * @author Lijun Liao (xipki)
 */
public class Audits {

  /**
   * Audit configuration.
   */
  public static class AuditConf {

    /**
     * valid values are:
     *   embed: use the embedded slf4j logging
     *   java:&lt;name of class that implements org.xipki.util.audit.AuditService&gt;
     */
    private final String type;

    private final ConfPairs conf;

    public static final AuditConf DEFAULT = new AuditConf(null, null);

    public AuditConf(String type, ConfPairs conf) {
      this.type = type;
      this.conf = conf;
    }

    public String type() {
      return type == null || type.isEmpty() ? "embed" : type;
    }

    public ConfPairs conf() {
      return conf;
    }

    public static AuditConf parse(JsonMap json) throws CodecException {
      return new AuditConf(json.getString("type"), ConfPairs.parse(json.getMap("conf")));
    }

  }

  private static AuditService auditService;

  private static RuntimeException initializationException;

  private Audits() {
  }

  /**
   * Replaces the line breaks CR and LF by the text \\r and \\n, so that a (user-controlled)
   * value cannot start a new, forged audit entry.
   * @param text the text, may be {@code null}.
   * @return the text without line breaks.
   */
  public static String escapeLineBreaks(String text) {
    if (text == null || (text.indexOf('\n') == -1 && text.indexOf('\r') == -1)) {
      return text;
    }
    return text.replace("\r", "\\r").replace("\n", "\\n");
  }

  public static AuditService getAuditService() {
    if (auditService != null) {
      return auditService;
    }

    if (initializationException != null) {
      throw initializationException;
    } else {
      throw new IllegalStateException("Please call Audits.init() first.");
    }
  } // method getAuditService

  /**
   * Initializes the audit service.
   * @param auditType the audit type.
   * @param auditConf the configuration.
   * @param basedir the base directory, against which relative paths are resolved. May be
   *                {@code null}.
   */
  public static void init(String auditType, ConfPairs auditConf, String basedir) {
    try {
      AuditService service;
      if ("embed".equalsIgnoreCase(auditType)) {
        service = new EmbedAuditService();
      } else if ("noop".equalsIgnoreCase(auditType)) {
        service = new NoopAuditService();
      } else if ("file-mac".equalsIgnoreCase(auditType)) {
        service = new FileMacAuditService();
      } else if (  "db-mac".equalsIgnoreCase(auditType)
          || "database-mac".equalsIgnoreCase(auditType)) {
        service = newDatabaseAuditService();
      } else {
        String className = getClassName(auditType);
        service = ReflectiveUtil.newInstance(className);
      }

      service.init(auditConf, basedir);
      auditService = service;
    } catch (RuntimeException ex) {
      initializationException = ex;
    } catch (Exception ex) {
      initializationException = new IllegalStateException(ex.getMessage(), ex);
    }
  } // method init

  private static AuditService newDatabaseAuditService() throws Exception {
    // in the module datasource, on which this module must not depend
    final String className = "org.xipki.datasource.DatabaseMacAuditService";
    try {
      Class.forName(className);
    } catch (ClassNotFoundException ex) {
      throw new IllegalStateException(
          "the database audit requires the module org.xipki.common:datasource", ex);
    }
    return ReflectiveUtil.newInstance(className);
  }

  private static String getClassName(String auditType) {
    if (auditType.startsWith("java:")) {
      return auditType.substring("java:".length());
    } else {
      throw new IllegalArgumentException("invalid Audit.Type '"
          + auditType + "'. Valid values are 'embed' or "
          + "java:<name of class that implements "
          + AuditService.class.getName() + ">");
    }
  }

}
