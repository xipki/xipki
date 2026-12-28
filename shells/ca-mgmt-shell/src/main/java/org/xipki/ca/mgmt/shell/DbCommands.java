// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.ca.mgmt.shell;

import org.xipki.ca.mgmt.db.DbCertFormat;
import org.xipki.ca.mgmt.db.DbWorker;
import org.xipki.ca.mgmt.db.diffdb.DigestDiffWorker;
import org.xipki.ca.mgmt.db.port.DbPortWorker;
import org.xipki.codec.util.IoUtil;
import org.xipki.crypto.core.CertFormat;
import org.xipki.datasource.DataSourceFactory;
import org.xipki.datasource.DataSourceWrapper;
import org.xipki.datasource.ScriptRunner;
import org.xipki.pkix.util.CertUtil;
import org.xipki.shell.Completion;
import org.xipki.shell.Sensitive;
import org.xipki.shell.completer.DirPathCompleter;
import org.xipki.shell.completer.FilePathCompleter;
import org.xipki.shell.security.XiShellBaseCommand;
import org.xipki.util.conf.ConfigurableProperties;
import org.xipki.util.misc.CollectionUtil;
import picocli.CommandLine.Command;
import picocli.CommandLine.Option;
import picocli.CommandLine.Parameters;

import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.security.GeneralSecurityException;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.SQLException;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;

/**
 * Actions to operate on databases directly.
 *
 * @author Lijun Liao (xipki)
 */
public class DbCommands {

  abstract static class DbCommand extends XiShellBaseCommand {

    protected final DataSourceFactory datasourceFactory = new DataSourceFactory();

    protected abstract DbWorker getDbWorker() throws Exception;

    protected char[] readZipPassword(String passwordHint)
        throws IOException, GeneralSecurityException {
      return readPasswordIfNotSet(
          "Please enter password to decrypt / encrypt the ZIP file", passwordHint);
    }

    @Override
    public void run() {
      ExecutorService executor = Executors.newFixedThreadPool(1);
      try {
        DbWorker myRun = getDbWorker();
        executor.execute(myRun);
        executor.shutdown();
        while (true) {
          try {
            if (executor.awaitTermination(1, TimeUnit.SECONDS)) {
              break;
            }
          } catch (InterruptedException ex) {
            myRun.setStopMe(true);
            Thread.currentThread().interrupt();
            break;
          }
        }

        Exception ex = myRun.exception();
        if (ex != null) {
          throw new RuntimeException(ex.getMessage(), ex);
        }
      } catch (Exception ex) {
        throw ex instanceof RuntimeException ? (RuntimeException) ex
            : new RuntimeException(ex.getMessage(), ex);
      }
    }
  }

  abstract static class DbPortCommand extends DbCommand {

    @Option(names = "--password", description = "password, as plaintext or PBE-encrypted")
    @Sensitive
    private String passwordHint;

    protected char[] readPassword() throws IOException, GeneralSecurityException {
      return readZipPassword(passwordHint);
    }
  }

  @Command(name = "export-ca", description = "export CA database", mixinStandardHelpOptions = true)
  static class ExportCaCommand extends DbPortCommand {

    @Option(names = "--caconf-db-conf", description = "CA configuration database file")
    @Completion(FilePathCompleter.class)
    private String caConfDbConfFile;

    @Option(names = "--db-conf", required = true, description = "CA database file")
    @Completion(FilePathCompleter.class)
    private String dbConfFile;

    @Option(names = "--out-dir", required = true, description = "output directory")
    @Completion(DirPathCompleter.class)
    private String outdir;

    @Option(names = "-n", description = "number of certificates in one zip file")
    @Completion(FilePathCompleter.class)
    private Integer numCertsInBundle = 10000;

    @Option(names = "-k", description = "number of certificates per SELECT")
    private Integer numCertsPerCommit = 100;

    @Option(names = "--resume", description = "resume from the last successful point")
    private boolean resume;

    @Override
    protected DbPortWorker getDbWorker() throws Exception {
      return new DbPortWorker.ExportCaDb(datasourceFactory, caConfDbConfFile,
          dbConfFile, outdir, resume, numCertsInBundle, numCertsPerCommit, readPassword());
    }
  }

  @Command(name = "export-ca-certstore",
      description = "export CA certstore database without the CA configuration",
      mixinStandardHelpOptions = true)
  static class ExportCaCertstoreCommand extends DbPortCommand {

    @Option(names = "--db-conf", required = true, description = "CA certstore database file")
    @Completion(FilePathCompleter.class)
    private String dbConfFile;

    @Option(names = "--out-dir", required = true, description = "output directory")
    @Completion(DirPathCompleter.class)
    private String outdir;

    @Option(names = "-n", description = "number of certificates in one zip file")
    @Completion(FilePathCompleter.class)
    private Integer numCertsInBundle = 10000;

    @Option(names = "-k", description = "number of certificates per SELECT")
    private Integer numCertsPerCommit = 100;

    @Option(names = "--resume", description = "resume from the last successful point")
    private boolean resume;

    @Override
    protected DbPortWorker getDbWorker() throws Exception {
      return new DbPortWorker.ExportCaCertStoreDb(datasourceFactory, dbConfFile,
          outdir, resume, numCertsInBundle, numCertsPerCommit, readPassword());
    }
  }

  @Command(name = "sql", description = "run SQL script", mixinStandardHelpOptions = true)
  static class SqlCommand extends XiShellBaseCommand {

    @Option(names = "--db-conf", required = true, description = "database configuration file")
    @Completion(FilePathCompleter.class)
    private String dbConfFile;

    @Parameters(index = "0", description = "SQL script file")
    @Completion(FilePathCompleter.class)
    private String scriptFile;

    @Option(names = "--cert-format",
        description = "certificate format to be set in the table DBSCHEMA after the execution "
            + "of the script, valid values are X509 and C509")
    private CertFormat certFormat;

    @Option(names = {"--force", "-f"}, description = "without prompt")
    private boolean force;

    @Override
    public void run() {
      try {
        ConfigurableProperties props = new ConfigurableProperties();
        try (InputStream is = Files.newInputStream(Paths.get(IoUtil.expandFilepath(dbConfFile)))) {
          props.load(is);
        }

        props.setProperty("minimumIdle", "1");
        try (DataSourceWrapper dataSource = new DataSourceFactory()
            .createDataSource("default", props)) {
          String type = CaMgmtUtil.dbTypeName(dataSource.databaseType());
          scriptFile = IoUtil.expandFilepath(scriptFile);
          Path p = CaMgmtUtil.resolveSqlScript(scriptFile, type);

          String boundary = CaMgmtUtil.printDbInfo(props, p.toString().length());
          println("script file: " + p);
          if (!force && !confirmYesNo("Do you want to execute the SQL script?")) {
            throw new RuntimeException("User cancelled");
          }

          println("Start executing script " + p);
          File logDir = new File("logs");
          logDir.mkdirs();
          Path createDbLogPath = new File(logDir, "create_db.log").toPath();
          Path createDbErrorLogPath = new File(logDir, "create_db_error.log").toPath();
          ScriptRunner.runScript(dataSource, p.toString(), createDbLogPath, createDbErrorLogPath);
          println("  End executing script " + p);
          if (certFormat != null) {
            setCertFormat(dataSource, certFormat);
            println("  Set certificate format to " + certFormat);
          }
          System.out.println(boundary);
        }
      } catch (Exception ex) {
        throw new RuntimeException("could not run SQL script: " + ex.getMessage(), ex);
      }
    }

    /** Adds or updates the entry CERTFORMAT in the table DBSCHEMA. */
    private static void setCertFormat(DataSourceWrapper dataSource, CertFormat certFormat)
        throws Exception {
      Connection conn = dataSource.getConnection();
      try {
        if (!executeUpdate(conn, "UPDATE DBSCHEMA SET VALUE2=? WHERE NAME=?", certFormat)) {
          executeUpdate(conn, "INSERT INTO DBSCHEMA (VALUE2,NAME) VALUES (?,?)", certFormat);
        }
        if (!conn.getAutoCommit()) {
          conn.commit();
        }
      } finally {
        dataSource.returnConnection(conn);
      }
    }

    private static boolean executeUpdate(Connection conn, String sql, CertFormat certFormat)
        throws SQLException {
      try (PreparedStatement ps = conn.prepareStatement(sql)) {
        ps.setString(1, certFormat.name());
        ps.setString(2, DbCertFormat.DBSCHEMA_CERTFORMAT);
        return ps.executeUpdate() > 0;
      }
    }

    private boolean confirmYesNo(String prompt) throws Exception {
      return confirmAction(prompt);
    }
  }

  @Command(name = "export-ocsp", description = "export OCSP database",
      mixinStandardHelpOptions = true)
  static class ExportOcspCommand extends DbPortCommand {

    @Option(names = "--db-conf", required = true, description = "database configuration file")
    @Completion(FilePathCompleter.class)
    private String dbconfFile;

    @Option(names = "--out-dir", required = true, description = "output directory")
    @Completion(DirPathCompleter.class)
    private String outdir;

    @Option(names = "-n", description = "number of certificates in one zip file")
    private Integer numCertsInBundle = 10000;

    @Option(names = "-k", description = "number of certificates per SELECT")
    private Integer numCertsPerSelect = 100;

    @Option(names = "--resume", description = "resume from the last successful point")
    private boolean resume;

    @Override
    protected DbPortWorker getDbWorker() throws Exception {
      return new DbPortWorker.ExportOcspDb(datasourceFactory, dbconfFile,
          outdir, resume, numCertsInBundle, numCertsPerSelect, readPassword());
    }
  }

  @Command(name = "import-ca", description = "import CA database", mixinStandardHelpOptions = true)
  static class ImportCaCommand extends DbPortCommand {

    @Option(names = "--caconf-db-conf", required = true, description = "CA configuration DB file")
    @Completion(CaCompleters.CaNameCompleter.class)
    private String caconfDbFile;

    @Option(names = "--db-conf", required = true, description = "CA database file")
    @Completion(FilePathCompleter.class)
    private String dbConfFile;

    @Option(names = "--in-dir", required = true, description = "input directory")
    @Completion(DirPathCompleter.class)
    private String indir;

    @Option(names = "-k", description = "number of certificates per commit")
    @Completion(FilePathCompleter.class)
    private Integer numCertsPerCommit = 100;

    @Option(names = "--resume", description = "resume from the last successful point")
    private boolean resume;

    @Override
    protected DbPortWorker getDbWorker() throws Exception {
      return new DbPortWorker.ImportCaDb(datasourceFactory, caconfDbFile,
          dbConfFile, resume, indir, numCertsPerCommit, readPassword());
    }
  }

  @Command(name = "import-ca-certstore",
      description = "import CA certstore database only without the CA configuration",
      mixinStandardHelpOptions = true)
  static class ImportCaCertstoreCommand extends DbPortCommand {

    @Option(names = "--db-conf", required = true, description = "CA certstore database file")
    @Completion(FilePathCompleter.class)
    private String dbConfFile;

    @Option(names = "--in-dir", required = true, description = "input directory")
    @Completion(DirPathCompleter.class)
    private String indir;

    @Option(names = "-k", description = "number of certificates per commit")
    private Integer numCertsPerCommit = 100;

    @Option(names = "--resume", description = "resume from the last successful point")
    private boolean resume;

    @Override
    protected DbPortWorker getDbWorker() throws Exception {
      return new DbPortWorker.ImportCaCertStoreDb(datasourceFactory,
          dbConfFile, resume, indir, numCertsPerCommit, readPassword());
    }
  }

  @Command(name = "import-ocsp", description = "import OCSP database",
      mixinStandardHelpOptions = true)
  static class ImportOcspCommand extends DbPortCommand {

    @Option(names = "--db-conf", required = true, description = "database configuration file")
    @Completion(FilePathCompleter.class)
    private String dbconfFile;

    @Option(names = "--in-dir", required = true, description = "input directory")
    @Completion(DirPathCompleter.class)
    private String indir;

    @Option(names = "-k", description = "number of certificates per commit")
    private Integer numCertsPerCommit = 100;

    @Option(names = "--resume", description = "resume from the last successful point")
    private boolean resume;

    @Override
    protected DbPortWorker getDbWorker() throws Exception {
      return new DbPortWorker.ImportOcspDb(datasourceFactory,
          dbconfFile, resume, indir, numCertsPerCommit, readPassword());
    }
  }

  @Command(name = "import-ocspfromca", description = "import OCSP database from CA data",
      mixinStandardHelpOptions = true)
  static class ImportOcspFromCaCommand extends DbPortCommand {

    @Option(names = "--db-conf", required = true, description = "database configuration file")
    @Completion(FilePathCompleter.class)
    private String dbconfFile;

    @Option(names = "--in-dir", required = true, description = "input directory")
    @Completion(DirPathCompleter.class)
    private String indir;

    @Option(names = "--publisher", description = "publisher name")
    @Completion(CaCompleters.PublisherNameCompleter.class)
    private String publisherName = "ocsp-publisher";

    @Option(names = "-k", description = "number of certificates per commit")
    private Integer numCertsPerCommit = 100;

    @Option(names = "--resume", description = "resume from the last successful point")
    private boolean resume;

    @Override
    protected DbPortWorker getDbWorker() throws Exception {
      return new DbPortWorker.ImportOcspFromCaDb(datasourceFactory, dbconfFile,
          publisherName, resume, indir, numCertsPerCommit, readPassword());
    }
  }

  abstract static class ExportTablesCommand extends DbPortCommand {

    @Option(names = "--db-conf", required = true, description = "database configuration file")
    @Completion(FilePathCompleter.class)
    protected String dbconfFile;

    @Option(names = "--out-dir", required = true, description = "output directory")
    @Completion(DirPathCompleter.class)
    protected String outdir;

    @Option(names = "-n", description = "number of table rows in one zip file")
    protected Integer numRowsInBundle = 10000;

    @Option(names = "-k", description = "number of table rows per SELECT")
    protected Integer numRowsPerSelect = 100;

    @Option(names = "--resume", description = "resume from the last successful point")
    protected boolean resume;
  }

  abstract static class ImportTablesCommand extends DbPortCommand {

    @Option(names = "--db-conf", required = true, description = "database configuration file")
    @Completion(FilePathCompleter.class)
    protected String dbconfFile;

    @Option(names = "--in-dir", required = true, description = "input directory")
    @Completion(DirPathCompleter.class)
    protected String indir;

    @Option(names = "-k", description = "number of table rows per commit")
    protected Integer numRowsPerCommit = 100;

    @Option(names = "--resume", description = "resume from the last successful point")
    protected boolean resume;
  }

  @Command(name = "export-mtc",
      description = "export MTC database (issuance logs of the Merkle Tree CAs). Stop the CA "
          + "first, and export the CA database at the same time: the MTC database refers to it",
      mixinStandardHelpOptions = true)
  static class ExportMtcCommand extends ExportTablesCommand {

    @Override
    protected DbPortWorker getDbWorker() throws Exception {
      return new DbPortWorker.ExportMtcDb(datasourceFactory, dbconfFile,
          outdir, resume, numRowsInBundle, numRowsPerSelect, readPassword());
    }
  }

  @Command(name = "import-mtc",
      description = "import MTC database to an empty database and verify the issuance logs",
      mixinStandardHelpOptions = true)
  static class ImportMtcCommand extends ImportTablesCommand {

    @Option(names = "--new-log",
        description = "continue with a new, empty issuance log for each CA. Required if a CA has "
            + "issued certificates after the export: otherwise it signs a second history of the "
            + "same log")
    private boolean newLog;

    @Override
    protected DbPortWorker getDbWorker() throws Exception {
      return new DbPortWorker.ImportMtcDb(datasourceFactory, dbconfFile,
          resume, indir, numRowsPerCommit, newLog, readPassword());
    }
  }

  @Command(name = "export-acme",
      description = "export ACME database (X.509 or C509). Stop the gateway first",
      mixinStandardHelpOptions = true)
  static class ExportAcmeCommand extends ExportTablesCommand {

    @Override
    protected DbPortWorker getDbWorker() throws Exception {
      return new DbPortWorker.ExportAcmeDb(datasourceFactory, dbconfFile,
          outdir, resume, numRowsInBundle, numRowsPerSelect, readPassword());
    }
  }

  @Command(name = "import-acme",
      description = "import ACME database (X.509 or C509) to an empty database",
      mixinStandardHelpOptions = true)
  static class ImportAcmeCommand extends ImportTablesCommand {

    @Override
    protected DbPortWorker getDbWorker() throws Exception {
      return new DbPortWorker.ImportAcmeDb(datasourceFactory, dbconfFile,
          resume, indir, numRowsPerCommit, readPassword());
    }
  }

  @Command(name = "diff-digest", description = "diff digest XiPKI database",
      mixinStandardHelpOptions = true)
  static class DiffDigestCommand extends DbCommand {

    @Option(names = "--ref-db", required = true, description = "reference database config file")
    @Completion(FilePathCompleter.class)
    private String refDbConf;

    @Option(names = "--target", required = true, description = "target database config file")
    @Completion(FilePathCompleter.class)
    private String dbconfFile;

    @Option(names = "--report-dir", required = true, description = "report directory")
    @Completion(DirPathCompleter.class)
    private String reportDir;

    @Option(names = "--revoked-only", description = "considers only revoked certificates")
    private boolean revokedOnly;

    @Option(names = "-k", description = "number of certificates per SELECT")
    private Integer numCertsPerSelect = 1000;

    @Option(names = "--target-threads", description = "number of target DB threads")
    private Integer numTargetThreads = 40;

    @Option(names = "--ca-cert", description = "CA certificate files to be considered")
    @Completion(FilePathCompleter.class)
    private List<String> caCertFiles;

    @Override
    protected DbWorker getDbWorker() throws Exception {
      Set<byte[]> caCerts = null;
      if (CollectionUtil.isNotEmpty(caCertFiles)) {
        caCerts = new HashSet<>(caCertFiles.size());
        for (String fileName : caCertFiles) {
          caCerts.add(CertUtil.parseCert(new File(fileName)).getEncoded());
        }
      }
      return new DigestDiffWorker(datasourceFactory, revokedOnly, refDbConf,
          dbconfFile, reportDir, numCertsPerSelect, numTargetThreads, caCerts);
    }
  }
}
