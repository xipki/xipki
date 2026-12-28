// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.ca.mgmt.db.port;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.xipki.ca.mgmt.db.DbCertFormat;
import org.xipki.ca.mgmt.db.DbToolBase;
import org.xipki.codec.Base64;
import org.xipki.codec.util.Args;
import org.xipki.codec.util.IoUtil;
import org.xipki.codec.util.StringUtil;
import org.xipki.crypto.core.CertFormat;
import org.xipki.datasource.DataAccessException;
import org.xipki.datasource.DataSourceWrapper;
import org.xipki.util.conf.FileOrBinary;
import org.xipki.util.conf.FileOrValue;
import org.xipki.util.misc.LogUtil;

import java.io.BufferedReader;
import java.io.Closeable;
import java.io.File;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.Iterator;
import java.util.Map;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * DB Porter.
 *
 * @author Lijun Liao (xipki)
 */
public class DbPorter extends DbToolBase {

  /**
   * OCSP DB Entry Type enumeration.
   */
  public enum OcspDbEntryType {
    CERT("certs", "CERT", 1);

    private final String dirName;

    private final String tableName;

    private final float sqlBatchFactor;

    OcspDbEntryType(String dirName, String tableName, float sqlBatchFactor) {
      this.dirName = dirName;
      this.tableName = tableName;
      this.sqlBatchFactor = sqlBatchFactor;
    }

    public String dirName() {
      return dirName;
    }

    public String tableName() {
      return tableName;
    }

    public float sqlBatchFactor() {
      return sqlBatchFactor;
    }

  } // class OcspDbEntryType

  /**
   * CA DB Entry Type enumeration.
   */
  public enum CaDbEntryType {
    CERT("certs", "CERT", 1),
    CRL("crls", "CRL", 0.1f);

    private final String dirName;

    private final String tableName;

    private final float sqlBatchFactor;

    CaDbEntryType(String dirName, String tableName, float sqlBatchFactor) {
      this.dirName = dirName;
      this.tableName = tableName;
      this.sqlBatchFactor = sqlBatchFactor;
    }

    public String dirName() {
      return dirName;
    }

    public String tableName() {
      return tableName;
    }

    public float sqlBatchFactor() {
      return sqlBatchFactor;
    }

  } // class CaDbEntryType

  /**
   * DB Port File Name iterator.
   */
  public static class DbPortFileNameIterator implements Iterator<String>, Closeable {

    private static final Logger LOG = LoggerFactory.getLogger(DbPortFileNameIterator.class);

    private final BufferedReader reader;

    private String nextFilename;

    public DbPortFileNameIterator(String filename) throws IOException {
      Args.notNull(filename, "filename");
      this.reader = Files.newBufferedReader(Paths.get(filename));
      this.nextFilename = readNextFilenameLine();
    }

    @Override
    public boolean hasNext() {
      return nextFilename != null;
    }

    @Override
    public String next() {
      String str = nextFilename;
      nextFilename = null;
      try {
        nextFilename = readNextFilenameLine();
      } catch (IOException ex) {
        throw new IllegalStateException("could not read next file name");
      }
      return str;
    }

    @Override
    public void remove() {
      throw new UnsupportedOperationException("remove is not supported");
    }

    @Override
    public void close() {
      try {
        reader.close();
      } catch (Throwable th) {
        LogUtil.error(LOG, th,"could not close reader");
      }
    }

    private String readNextFilenameLine() throws IOException {
      String line;
      while ((line = reader.readLine()) != null) {
        line = line.trim();
        if (StringUtil.isBlank(line) || line.startsWith("#") || !line.endsWith(".zip")) {
          continue;
        }
        return line;
      }

      return null;
    }

  } // class DbPortFileNameIterator

  public static final String FILENAME_CA_CONFIGURATION = "ca-configuration.json";

  public static final String FILENAME_CA_CERTSTORE = "ca-certstore.json";

  public static final String FILENAME_OCSP_CERTSTORE = "ocsp-certstore.json";

  public static final String EXPORT_PROCESS_LOG_FILENAME = "export.process";

  public static final String IMPORT_PROCESS_LOG_FILENAME = "import.process";

  public static final String IMPORT_TO_OCSP_PROCESS_LOG_FILENAME = "import-to-ocsp.process";

  /**
   * For XiPKI since Version 5.4.x
   */
  public static final int VERSION_V2 = 2;

  protected final int dbSchemaVersion;

  protected final int maxNameLen;

  protected final Map<String, String> dbSchemaInfo;

  /**
   * The certificate format of the database, given by the DBSCHEMA entry CERTFORMAT.
   */
  protected final DbCertFormat certFormat;

  public DbPorter(DataSourceWrapper datasource, String baseDir, AtomicBoolean stopMe)
      throws DataAccessException {
    super(datasource, baseDir, stopMe);

    this.dbSchemaInfo = datasource.getDbSchema(connection);
    this.dbSchemaVersion = Integer.parseInt(dbSchemaInfo.get("VERSION"));
    this.certFormat = new DbCertFormat(
        DbCertFormat.detect(dbSchemaInfo, "database " + datasource.name()));
    String str = dbSchemaInfo.get(certFormat.nameMaxLenKey());
    this.maxNameLen = str == null ? 350 : Integer.parseInt(str);
  }

  /**
   * Checks the schema version of the CA configuration database or the CA database: versions
   * before 7 are not supported.
   *
   * @throws DataAccessException if the version is less than 7.
   */
  protected void assertCaDbSchemaVersion() throws DataAccessException {
    if (dbSchemaVersion < 7) {
      throw new DataAccessException("database " + datasource.name()
          + ": schema version < 7 is not supported: " + dbSchemaVersion);
    }
  }

  /**
   * Checks that the certificate format of an export file is that of the database.
   *
   * @param exportFormat the certificate format of the export file.
   * @param exportSource description of the export file.
   * @throws IllegalArgumentException if the formats differ.
   */
  protected void assertCertFormat(CertFormat exportFormat, String exportSource) {
    DbCertFormat.assertSameFormat(exportFormat, exportSource,
        certFormat.getCertFormat(), "database " + datasource.name());
  }

  protected FileOrValue buildFileOrValue(String content, String fileName) throws IOException {
    if (content == null) {
      return null;
    }

    Args.notNull(fileName, "fileName");

    if (content.length() < 256) {
      return FileOrValue.ofValue(content);
    }

    File file = new File(baseDir, fileName);
    IoUtil.mkdirsParent(file.toPath());
    IoUtil.save(file, StringUtil.toUtf8Bytes(content));

    return FileOrValue.ofFile(fileName);
  } // method buildFileOrValue

  protected FileOrBinary buildFileOrBase64Binary(String base64Content, String fileName)
      throws IOException {
    return (base64Content == null) ? null
        : buildFileOrBinary(Base64.decode(base64Content), fileName);
  } // method buildFileOrBase64Binary

  protected FileOrBinary buildFileOrBinary(byte[] content, String fileName) throws IOException {
    if (content == null) {
      return null;
    }

    Args.notNull(fileName, "fileName");

    if (content.length < 256) {
      return FileOrBinary.ofBinary(content);
    }

    File file = new File(baseDir, fileName);
    IoUtil.mkdirsParent(file.toPath());
    IoUtil.save(file, content);

    return FileOrBinary.ofFile(fileName);
  } // method buildFileOrBinary

  protected byte[] readContent(FileOrBinary fileOrBinary) throws IOException {
    if (fileOrBinary == null) {
      return null;
    }

    if (fileOrBinary.binary() != null) {
      return fileOrBinary.binary();
    }

    return IoUtil.read(new File(baseDir, fileOrBinary.file()));
  } // method readContent

  protected String readContent(FileOrValue fileOrValue) throws IOException {
    if (fileOrValue == null) {
      return null;
    }

    if (fileOrValue.value() != null) {
      return fileOrValue.value();
    }

    return StringUtil.toUtf8String(IoUtil.read(new File(baseDir, fileOrValue.file())));
  } // method readContent

  public static void echoToFile(String content, File file) throws IOException {
    Files.write(Args.notNull(file, "file").toPath(),
        StringUtil.toUtf8Bytes(Args.notNull(content, "content")));
  }

  /**
   * Returns the greatest ID in the ZIP file &lt;fromId&gt;-&lt;toId&gt;.zip. Only the name of
   * the file is considered, the folders may contain any character.
   *
   * @return the ID, or {@link Long#MAX_VALUE} if the file name is invalid: the file must be read.
   */
  static long maxIdInFile(String path) {
    String name = new File(path).getName();
    int fromIdx = name.lastIndexOf('-');
    int toIdx = name.lastIndexOf(".zip");
    if (fromIdx != -1 && fromIdx < toIdx) {
      try {
        return Long.parseLong(name.substring(fromIdx + 1, toIdx));
      } catch (NumberFormatException ex) {
        // the same as for other invalid names
      }
    }
    LoggerFactory.getLogger(DbPorter.class).warn(
        "invalid file name '{}', but will still be processed", path);
    return Long.MAX_VALUE;
  }

}
