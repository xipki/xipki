// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.ocsp.server;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.xipki.codec.crypto.EmbedCertsMode;
import org.xipki.codec.exception.CodecException;
import org.xipki.codec.exception.InvalidConfException;
import org.xipki.codec.util.Args;
import org.xipki.codec.util.IoUtil;
import org.xipki.codec.util.StringUtil;
import org.xipki.datasource.DataSourceConf;
import org.xipki.datasource.DataSourceFactory;
import org.xipki.datasource.DataSourceWrapper;
import org.xipki.ocsp.api.CertStatusInfo.UnknownIssuerBehaviour;
import org.xipki.ocsp.api.OcspStore;
import org.xipki.ocsp.api.OcspStoreException;
import org.xipki.ocsp.server.OcspServerConf.Source;
import org.xipki.ocsp.server.store.ResponseCacher;
import org.xipki.pkix.SecurityFactory;
import org.xipki.util.conf.FileOrValue;
import org.xipki.util.misc.LogUtil;

import java.io.ByteArrayInputStream;
import java.io.Closeable;
import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedList;
import java.util.List;
import java.util.Map;
import java.util.Map.Entry;
import java.util.Set;
import java.util.concurrent.atomic.AtomicBoolean;

import static org.xipki.ocsp.server.OcspServerUtil.initSigner;
import static org.xipki.ocsp.server.OcspServerUtil.newStore;
import static org.xipki.ocsp.server.OcspServerUtil.parseConf;

/**
 * OCSP Server.
 *
 * @author Lijun Liao (xipki)
 */
public class OcspServer implements Closeable {

  private static final Logger LOG = LoggerFactory.getLogger(OcspServer.class);

  private final DataSourceFactory datasourceFactory;

  SecurityFactory securityFactory;

  private String confFile;

  boolean master;

  UnknownIssuerBehaviour unknownIssuerBehaviour = UnknownIssuerBehaviour.unknown;

  ResponseCacher responseCacher;

  private final Map<String, Responder> responders = new HashMap<>();

  private final Map<String, ResponseSigner> signers = new HashMap<>();

  private final Map<String, RequestOption> requestOptions = new HashMap<>();

  private final Map<String, OcspServerConf.ResponseOption> responseOptions = new HashMap<>();

  private final Map<String, OcspStore> stores = new HashMap<>();

  private final List<String> servletPaths = new ArrayList<>();

  private final Map<String, Responder> path2responderMap = new HashMap<>();

  private final X509OcspAnswerer x509Answerer = new X509OcspAnswerer(this);

  private final C509OcspAnswerer c509Answerer = new C509OcspAnswerer(this);

  private final AtomicBoolean initialized = new AtomicBoolean(false);

  static {
    LOG.info("XiPKI OCSP Responder version {}", StringUtil.getBundleVersion(OcspServer.class));
  } // method static

  private final String basedir;

  /**
   * Constructor.
   * @param basedir the base directory, against which relative paths in the configuration are
   *                resolved. May be {@code null}.
   */
  public OcspServer(String basedir) {
    this.basedir = basedir;
    this.datasourceFactory = new DataSourceFactory();
  }

  public void setSecurityFactory(SecurityFactory securityFactory) {
    this.securityFactory = securityFactory;
  }

  public void setConfFile(String confFile) {
    this.confFile = confFile;
  }

  public ResponderAndPath getResponderForPath(String path) {
    for (String servletPath : servletPaths) {
      if (path.startsWith(servletPath)) {
        return new ResponderAndPath(servletPath, path2responderMap.get(servletPath));
      }
    }
    return null;
  }

  public Responder getResponder(String name) {
    return responders.get(Args.notBlank(name, "name"));
  }

  public boolean isInitialized() {
    return initialized.get();
  }

  public void init(boolean force) throws OcspStoreException, InvalidConfException {
    LOG.info("starting OCSPResponder server ...");
    if (initialized.get()) {
      if (!force) {
        LOG.info("already started, skipping ...");
        return;
      }
    }

    init0();
    initialized.set(true);
    LOG.info("started OCSPResponder server");
  } // method init

  private void init0() throws OcspStoreException, InvalidConfException {
    if (confFile == null) {
      throw new IllegalStateException("confFile is not set");
    }
    if (securityFactory == null) {
      throw new IllegalStateException("securityFactory is not set");
    }

    initialized.set(false);

    // reset
    responseCacher = null;
    responders.clear();
    signers.clear();

    requestOptions.clear();
    responseOptions.clear();
    for (Entry<String, OcspStore> entry : stores.entrySet()) {
      OcspStore store = entry.getValue();
      try {
        store.close();
      } catch (IOException ex) {
        throw new OcspStoreException("could not close OCSP store " + entry.getKey(), ex);
      }
    }
    stores.clear();

    servletPaths.clear();
    path2responderMap.clear();

    OcspServerConf conf = parseConf(confFile, basedir);

    //-- check the duplication names
    Set<String> set = new HashSet<>();

    // Duplication name check: responder
    for (OcspServerConf.Responder m : conf.responders()) {
      String name = m.name();

      if (StringUtil.orEqualsIgnoreCase(name, "health", "mgmt")) {
        throw new InvalidConfException("responder name '" + name + "' is not permitted");
      }

      if (set.contains(name)) {
        throw new InvalidConfException("duplicated definition of responder '" + name + "'");
      }

      if (StringUtil.isBlank(name)) {
        throw new InvalidConfException("responder name may not be empty");
      }

      for (int i = 0; i < name.length(); i++) {
        char ch = name.charAt(i);
        if (!((ch >= '0' && ch <= '9') || (ch >= 'A' && ch <= 'Z')
            || (ch >= 'a' && ch <= 'z') || ch == '-' || ch == '_' || ch == '.')) {
          throw new InvalidConfException("invalid OCSP responder name '" + name + "'");
        }
      } // end for
      set.add(name);
    } // end for

    // Duplication name check: signer
    set.clear();
    for (OcspServerConf.Signer m : conf.signers()) {
      String name = m.name();
      if (set.contains(name)) {
        throw new InvalidConfException("duplicated definition of signer option '" + name + "'");
      }
      set.add(name);
    }

    // Duplication name check: requests
    set.clear();
    for (OcspServerConf.RequestOption m : conf.requestOptions()) {
      String name = m.name();
      if (set.contains(name)) {
        throw new InvalidConfException("duplicated definition of request option '" + name + "'");
      }
      set.add(name);
    }

    // Duplication name check: response
    set.clear();
    for (OcspServerConf.ResponseOption m : conf.responseOptions()) {
      String name = m.name();
      if (set.contains(name)) {
        throw new InvalidConfException("duplicated definition of response option '" + name + "'");
      }
      set.add(name);
    }

    // Duplication name check: store
    set.clear();
    for (OcspServerConf.Store m : conf.stores()) {
      String name = m.name();
      if (set.contains(name)) {
        throw new InvalidConfException("duplicated definition of store '" + name + "'");
      }
      set.add(name);
    }

    // Duplication name check: datasource
    set.clear();
    if (conf.datasources() != null) {
      for (DataSourceConf m : conf.datasources()) {
        String name = m.name();
        if (set.contains(name)) {
          throw new InvalidConfException("duplicated definition of datasource '" + name + "'");
        }
        set.add(name);
      }
    }

    // assert that one directory will not be used duplicated by the source of
    // type 'crl'
    Set<String> crlsDirs = new HashSet<>();
    for (OcspServerConf.Store m : conf.stores()) {
      Source source = m.source();
      if ("crl".equalsIgnoreCase(source.type())) {
        String canonicalPath;
        try {
          canonicalPath = new File(source.conf().getNnString("dir")).getCanonicalPath();
        } catch (IOException | CodecException ex) {
          throw new InvalidConfException("error get canonical dir:" + ex.getMessage());
        }

        if (crlsDirs.contains(canonicalPath)) {
          throw new InvalidConfException("duplicated use of dir '" +
              canonicalPath + "' in store " + m.name());
        } else {
          crlsDirs.add(canonicalPath);
        }
      }
    }

    this.master = conf.isMaster();
    this.unknownIssuerBehaviour = conf.unknownIssuerBehaviour();
    if (this.unknownIssuerBehaviour == null) {
      this.unknownIssuerBehaviour = UnknownIssuerBehaviour.unknown;
    }

    // Response Cache
    OcspServerConf.ResponseCache cacheType = conf.responseCache();
    if (cacheType != null) {
      DataSourceConf cacheSourceConf = cacheType.datasource();
      DataSourceWrapper datasource;
      try (InputStream dsStream = getInputStream(cacheSourceConf.conf())) {
        datasource = datasourceFactory.createDataSource(
            cacheSourceConf.name(), dsStream, basedir);
      } catch (IOException ex) {
        throw new InvalidConfException(ex.getMessage(), ex);
      }
      responseCacher = new ResponseCacher(datasource, master, cacheType.validity());
      responseCacher.init();
    }

    //-- initializes the responders
    // signers
    for (OcspServerConf.Signer m : conf.signers()) {
      signers.put(m.name(), initSigner(m, securityFactory, basedir));
    }

    // requests
    for (OcspServerConf.RequestOption m : conf.requestOptions()) {
      requestOptions.put(m.name(), new RequestOption(m, basedir));
    }

    // responses
    for (OcspServerConf.ResponseOption m : conf.responseOptions()) {
      responseOptions.put(m.name(), m);
    }

    // datasources
    Map<String, DataSourceWrapper> datasources = new HashMap<>();
    if (conf.datasources() != null) {
      for (DataSourceConf m : conf.datasources()) {
        String name = m.name();
        DataSourceWrapper datasource;
        try (InputStream dsStream = getInputStream(m.conf())) {
          datasource = datasourceFactory.createDataSource(name, dsStream, basedir);
        } catch (IOException ex) {
          throw new InvalidConfException(ex.getMessage(), ex);
        }
        datasources.put(name, datasource);
      } // end for
    } // end if

    // responders
    Map<String, ResponderOption> responderOptions = getResponderOptionMap(conf);

    // stores
    for (OcspServerConf.Store m : conf.stores()) {
      OcspStore store = newStore(m, datasources, basedir);
      stores.put(m.name(), store);
    }

    // responders
    for (Entry<String, ResponderOption> entry : responderOptions.entrySet()) {
      String name = entry.getKey();
      ResponderOption option = entry.getValue();

      List<OcspStore> statusStores = new ArrayList<>(option.storeNames().size());
      for (String storeName : option.storeNames()) {
        statusStores.add(stores.get(storeName));
      }

      OcspServerConf.ResponseOption responseOption =
          responseOptions.get(option.responseOptionName());
      ResponseSigner signer = signers.get(option.signerName());
      if (signer.isMacSigner()) {
        if (responseOption.isResponderIdByName()) {
          throw new InvalidConfException("could not use ResponderIdByName for signer " +
              option.signerName());
        }

        if (EmbedCertsMode.NONE != responseOption.embedCertsMode()) {
          throw new InvalidConfException("could not embed certificate in response for signer " +
              option.signerName());
        }
      }

      Responder responder = new Responder(name, option,
          requestOptions.get(option.requestOptionName()), responseOption, signer, statusStores);
      responders.put(name, responder);
    } // end for

    // servlet paths
    List<String> tmpList = new LinkedList<>();
    for (Entry<String, ResponderOption> entry : responderOptions.entrySet()) {
      String name = entry.getKey();
      Responder responder = responders.get(name);
      ResponderOption option = entry.getValue();
      List<String> strs = option.servletPaths();
      for (String path : strs) {
        if (path2responderMap.containsKey(path)) {
          throw new InvalidConfException("duplicated servlet path '" + path + "'");
        }
        tmpList.add(path);
        path2responderMap.put(path, responder);
      }
    }

    // Sort the servlet paths according to the length of path. The first one
    // is the longest, and the last one is the shortest.
    tmpList.sort((o1, o2) -> o2.length() - o1.length());
    this.servletPaths.clear();
    this.servletPaths.addAll(tmpList);
  } // method init0

  private Map<String, ResponderOption> getResponderOptionMap(OcspServerConf conf)
      throws InvalidConfException {
    Map<String, ResponderOption> responderOptions = new HashMap<>();

    for (OcspServerConf.Responder m : conf.responders()) {
      ResponderOption option = new ResponderOption(m);

      String optName = option.signerName();
      if (!signers.containsKey(optName)) {
        throw new InvalidConfException("no signer named '" + optName + "' is defined");
      }

      String reqOptName = option.requestOptionName();
      if (!requestOptions.containsKey(reqOptName)) {
        throw new InvalidConfException("no requestOption named '" + reqOptName + "' is defined");
      }

      String respOptName = option.responseOptionName();
      if (!responseOptions.containsKey(respOptName)) {
        throw new InvalidConfException("no responseOption named '" + respOptName + "' is defined");
      }

      responderOptions.put(m.name(), option);
    } // end for
    return responderOptions;
  }

  @Override
  public void close() {
    LOG.info("stopped OCSP Responder");
    if (responseCacher != null) {
      responseCacher.close();
    }

    for (OcspStore store : stores.values()) {
      try {
        store.close();
      } catch (Exception ex) {
        LogUtil.warn(LOG, ex, "shutdown store " + store.name());
      }
    }
  } // method close

  public OcspRespWithCacheInfo answer(
      OcspType type, Responder responder, byte[] request, boolean viaGet) {
    return type == OcspType.X509
        ? x509Answerer.answer(responder, request, viaGet)
        : c509Answerer.answer(responder, request, viaGet);
  }

  public boolean healthCheck(Responder responder) {
    for (OcspStore store : responder.stores()) {
      boolean storeHealthy = store.isHealthy();
      if (!storeHealthy) {
        return false;
      }
    }

    return responder.signer().isHealthy();
  } // method healthCheck

  private InputStream getInputStream(FileOrValue conf)
      throws IOException {
    return (conf.file() != null)
        ? Files.newInputStream(Paths.get(IoUtil.resolvePath(basedir, conf.file())))
        : new ByteArrayInputStream(StringUtil.toUtf8Bytes(conf.value()));
  }

}
