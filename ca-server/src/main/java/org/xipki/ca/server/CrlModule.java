// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.ca.server;

import org.xipki.asn1.x500.X500Name;
import org.xipki.asn1.x509.AuthorityKeyIdentifier;
import org.xipki.asn1.x509.X509CertificateList;
import org.xipki.asn1.x509.Extension;
import org.xipki.asn1.x509.Extensions;
import org.xipki.asn1.x509.GeneralName;
import org.xipki.asn1.x509.GeneralNames;
import org.xipki.asn1.x509.IssuingDistributionPoint;
import org.xipki.c509.crl.C509CRLBuilder;
import org.xipki.c509.crl.C509PerIssuerRevokedCertsBuilder;
import org.xipki.c509.ext.C509ExpiredCertsOnCRL;
import org.xipki.c509.registry.ConstExtensionId;
import org.xipki.ca.api.PublicCaInfo;
import org.xipki.ca.api.mgmt.CrlControl;
import org.xipki.ca.api.mgmt.RequestorInfo;
import org.xipki.ca.api.mgmt.entry.SignerEntry;
import org.xipki.ca.api.profile.ctrl.CaUris;
import org.xipki.ca.sdk.OperationException;
import org.xipki.ca.server.mgmt.CaManagerImpl;
import org.xipki.codec.exception.CodecException;
import org.xipki.codec.exception.GenerationException;
import org.xipki.codec.exception.InvalidConfException;
import org.xipki.codec.util.Args;
import org.xipki.asn1.x509.id.ExtensionOIDs;
import org.xipki.crypto.core.CertFormat;
import org.xipki.pkix.cert.C509Crl;
import org.xipki.pkix.cert.CertVariant;
import org.xipki.pkix.cert.CrlReason;
import org.xipki.pkix.cert.CrlVariant;
import org.xipki.pkix.cert.ExtensionValueVariant;
import org.xipki.pkix.cert.KeyUsage;
import org.xipki.pkix.cert.NameVariant;
import org.xipki.pkix.cert.X509Crl;
import org.xipki.pkix.sign.ConcurrentSigner;
import org.xipki.pkix.util.CertUtil;
import org.xipki.util.audit.AuditEvent;
import org.xipki.util.conf.HourMinute;
import org.xipki.util.misc.CollectionUtil;
import org.xipki.util.misc.DateUtil;
import org.xipki.util.misc.LogUtil;
import org.xipki.util.misc.RandomUtil;

import java.io.Closeable;
import java.math.BigInteger;
import java.security.SignatureException;
import java.security.cert.CRLException;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.time.ZonedDateTime;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedList;
import java.util.List;
import java.util.Optional;
import java.util.Random;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.ScheduledThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;

import static org.xipki.ca.sdk.CaAuditConstants.NAME_basecrl_number;
import static org.xipki.ca.sdk.CaAuditConstants.NAME_crl_number;
import static org.xipki.ca.sdk.CaAuditConstants.NAME_crl_type;
import static org.xipki.ca.sdk.CaAuditConstants.NAME_next_update;
import static org.xipki.ca.sdk.CaAuditConstants.NAME_num;
import static org.xipki.ca.sdk.CaAuditConstants.TYPE_cleanup_crl;
import static org.xipki.ca.sdk.CaAuditConstants.TYPE_downlaod_crl4number;
import static org.xipki.ca.sdk.CaAuditConstants.TYPE_download_crl;
import static org.xipki.ca.sdk.CaAuditConstants.TYPE_gen_crl;
import static org.xipki.ca.sdk.ErrorCode.CRL_FAILURE;
import static org.xipki.ca.sdk.ErrorCode.INVALID_EXTENSION;
import static org.xipki.ca.sdk.ErrorCode.NOT_PERMITTED;
import static org.xipki.ca.sdk.ErrorCode.SYSTEM_FAILURE;
import static org.xipki.ca.sdk.ErrorCode.SYSTEM_UNAVAILABLE;

/**
 * X509 Crl Module.
 *
 * @author Lijun Liao (xipki)
 */
public class CrlModule extends CaModule implements Closeable {

  private class CrlGenerationService implements Runnable {

    @Override
    public void run() {
      CrlControl crlControl = caInfo.crlControl();
      if (crlControl == null) {
        return;
      }

      if (!crlGenInProcess.compareAndSet(false, true)) {
        return;
      }

      try {
        run0();
      } catch (Throwable th) {
        LogUtil.error(LOG, th);
      } finally {
        crlGenInProcess.set(false);
      }
    } // method run

    private void run0() throws OperationException {
      CrlControl control = caInfo.crlControl();
      // In seconds
      long lastIssueTimeOfFullCrl = certstore.getThisUpdateOfCurrentCrl(caIdent, false);
      Instant now = Instant.now();

      boolean createFullCrlNow;
      if (lastIssueTimeOfFullCrl == 0L) {
        // still no CRL available. Create a new FullCRL
        createFullCrlNow = true;
      } else {
        Instant nearestScheduledCrlIssueTime = getScheduledCrlGenTimeNotAfter(
            Instant.ofEpochSecond(lastIssueTimeOfFullCrl));
        Instant nextScheduledCrlIssueTime = nearestScheduledCrlIssueTime.plus(
            (long) control.fullCrlIntervals() * control.intervalHours(), ChronoUnit.HOURS);
        // whether the next scheduled CRL should be generated before now.
        createFullCrlNow = nextScheduledCrlIssueTime.isBefore(now);

        if (createFullCrlNow) {
          // delay: shardId * 10 seconds
          if (Duration.between(nextScheduledCrlIssueTime, now).getSeconds() < shardId * 10L) {
            // wait, other instances with lower shardId may also generate the CRL.
            createFullCrlNow = false;
          }
        }
      }

      boolean createDeltaCrlNow = false;
      if (control.deltaCrlIntervals() > 0 && !createFullCrlNow) {
        // if no CRL will be issued, check whether it is time to generate
        // DeltaCRL. In seconds
        long lastIssueTimeOfDeltaCrl = certstore.getThisUpdateOfCurrentCrl(caIdent, true);
        long lastIssueTime = Math.max(lastIssueTimeOfDeltaCrl, lastIssueTimeOfFullCrl);

        Instant nearestScheduledCrlIssueTime = getScheduledCrlGenTimeNotAfter(
            Instant.ofEpochSecond(lastIssueTime));

        Instant nextScheduledCrlIssueTime = nearestScheduledCrlIssueTime.plus(
            (long) control.deltaCrlIntervals() * control.intervalHours(), ChronoUnit.HOURS);
        // whether the next scheduled CRL should be generated before now.
        createDeltaCrlNow = nextScheduledCrlIssueTime.isBefore(now);

        if (createDeltaCrlNow) {
          // delay: shardId * 10 seconds
          if (Duration.between(nextScheduledCrlIssueTime, now).getSeconds() < shardId * 10L) {
            // wait, other instances with lower shardId may also generate the CRL.
            createDeltaCrlNow = false;
          }
        }
      }

      if (!(createFullCrlNow || createDeltaCrlNow)) {
        LOG.debug("No CRL is needed to be created");
        return;
      }

      int intervals;
      if (createDeltaCrlNow) {
        intervals = control.deltaCrlIntervals();
      } else {
        if (!control.isExtendedNextUpdate() && control.deltaCrlIntervals() > 0) {
          intervals = control.deltaCrlIntervals();
        } else {
          intervals = control.fullCrlIntervals();
        }
      }

      Instant scheduledCrlGenTime = getScheduledCrlGenTimeNotAfter(now);
      Instant nextUpdate = scheduledCrlGenTime.plus(
          (long) intervals * control.intervalHours(), ChronoUnit.HOURS);
      // add overlap
      nextUpdate = control.overlap().add(nextUpdate);

      try {
        scheduledGenerateCrl(createDeltaCrlNow, now, nextUpdate);
      } catch (Throwable th) {
        LogUtil.error(LOG, th);
      }
    } // method run0

  } // class CrlGenerationService

  private final CertVariant caCert;

  private final int shardId;

  private final CertStore certstore;

  private final CaManagerImpl caManager;

  private final AtomicBoolean crlGenInProcess = new AtomicBoolean(false);

  private ScheduledFuture<?> crlGenerationService;

  private final PublisherModule publisher;

  CrlModule(CaManagerImpl caManager, CaInfo caInfo,
                CertStore certstore, PublisherModule publisher)
      throws OperationException {
    super(caInfo);

    this.shardId = caManager.shardId();
    this.publisher = publisher;
    this.caManager = Args.notNull(caManager, "caManager");
    this.caCert = caInfo.cert();
    this.certstore = Args.notNull(certstore, "certstore");

    try {
      CaUtil.checkCrlControl(caCert.certFormat(), caInfo.crlControl());
    } catch (InvalidConfException ex) {
      // configured before this was checked: CRLs are still better than no CRLs
      LOG.error("CA {}: {}", caIdent.name(), ex.getMessage());
    }

    if (caInfo.crlControl() != null) {
      CertVariant crlSignerCert;
      if (caInfo.crlSignerName() != null) {
        crlSignerCert = getCrlSigner().certificate();
      } else {
        // CA signs the CRL
        crlSignerCert = caCert;
      }

      if (!crlSignerCert.hasKeyusage(KeyUsage.cRLSign)) {
        final String msg = "CRL signer does not have keyusage cRLSign";
        LOG.error(msg);
        throw new OperationException(SYSTEM_FAILURE, msg);
      }
    }

    Random random = RandomUtil.random();
    ScheduledThreadPoolExecutor executor = caManager.scheduledThreadPoolExecutor();
    // CRL generation services
    this.crlGenerationService = executor.scheduleAtFixedRate(new CrlGenerationService(),
        60 + random.nextInt(60), 60, TimeUnit.SECONDS);
  } // constructor

  @Override
  public void close() {
    if (crlGenerationService != null) {
      crlGenerationService.cancel(false);
      crlGenerationService = null;
    }
  }

  public CrlVariant getCurrentCrl(RequestorInfo requestor) throws OperationException {
    return getCrl(requestor, null, null);
  }

  public CrlVariant getCrl(RequestorInfo requestor, Long crlNumber, String crlDp)
      throws OperationException {
    LOG.info("     START getCrl: ca={}, crlNumber={}", caIdent.name(), crlNumber);
    boolean successful = false;

    AuditEvent event = newAuditEvent(crlNumber == null ? TYPE_download_crl
        : TYPE_downlaod_crl4number, requestor);

    if (crlNumber != null) {
      event.addEventData(NAME_crl_number, crlNumber);
    }

    try {
      Boolean deltaCrl = null;
      if (crlDp != null) {
        CaUris uris = caInfo.publicCaInfo().caUris();
        boolean full = uris != null && contains(uris.crlUris(), crlDp);
        boolean delta = uris != null && contains(uris.deltaCrlUris(), crlDp);
        if (!full && !delta) {
          return null;
        }

        // full and delta CRL at the same distribution point: both match
        deltaCrl = (full && delta) ? null : (Boolean) delta;
      }

      byte[] encodedCrl = certstore.getEncodedCrl(caIdent, crlNumber, deltaCrl);
      if (encodedCrl == null) {
        return null;
      }

      try {
        CrlVariant crl = CertUtil.parseCrl(encodedCrl);
        successful = true;
        if (LOG.isInfoEnabled()) {
          LOG.info("SUCCESSFUL getCrl: ca={}, thisUpdate={}", caIdent.name(), crl.thisUpdate());
        }
        return crl;
      } catch (CRLException | RuntimeException ex) {
        throw new OperationException(SYSTEM_FAILURE, ex);
      }
    } finally {
      if (!successful) {
        LOG.info("    FAILED getCrl: ca={}", caIdent.name());
      }
      finish(event, successful);
    }
  } // method getCrl

  private static boolean contains(List<String> uris, String uri) {
    return uris != null && uris.contains(uri);
  }

  private void cleanupCrlsWithoutException() {
    try {
      int numCrls = caInfo.numCrls();
      LOG.info("     START cleanupCrls: ca={}, numCrls={}", caIdent.name(), numCrls);

      AuditEvent event0 = newAuditEvent(TYPE_cleanup_crl, null);
      boolean succ = false;
      try {
        int num = (numCrls <= 0) ? 0 : certstore.cleanupCrls(caIdent, caInfo.numCrls());
        succ = true;
        event0.addEventData(NAME_num, num);
        LOG.info("SUCCESSFUL cleanupCrls: ca={}, num={}", caIdent.name(), num);
      } finally {
        if (!succ) {
          LOG.info("    FAILED cleanupCrls: ca={}", caIdent.name());
        }
        finish(event0, succ);
      }
    } catch (Throwable th) {
      LOG.warn("could not cleanup CRLs.{}: {}", th.getClass().getName(), th.getMessage());
    }
  }

  public CrlVariant generateCrlOnDemand(RequestorInfo requestor)
      throws OperationException {
    CrlControl control = Optional.ofNullable(caInfo.crlControl())
        .orElseThrow(() -> new OperationException(NOT_PERMITTED, "CA could not generate CRL"));

    if (!crlGenInProcess.compareAndSet(false, true)) {
      throw new OperationException(SYSTEM_UNAVAILABLE, "TRY_LATER");
    }

    try {
      Instant thisUpdate = Instant.now();
      Instant nearestScheduledIssueTime = getScheduledCrlGenTimeNotAfter(thisUpdate);

      int intervals;
      if (!control.isExtendedNextUpdate() && control.deltaCrlIntervals() > 0) {
        intervals = control.deltaCrlIntervals();
      } else {
        intervals = control.fullCrlIntervals();
      }

      Instant nextUpdate = nearestScheduledIssueTime.plus(
          (long) intervals * control.intervalHours(), ChronoUnit.HOURS);
      // add overlap
      nextUpdate = control.overlap().add(nextUpdate);

      return generateCrl(false, requestor, false, thisUpdate, nextUpdate);
    } finally {
      crlGenInProcess.set(false);
    }
  } // method generateCrlOnDemand

  private void scheduledGenerateCrl(boolean deltaCrl, Instant thisUpdate, Instant nextUpdate)
      throws OperationException {
    AuditEvent event = newAuditEvent(TYPE_gen_crl, null);
    try {
      generateCrl0(true, deltaCrl, thisUpdate, nextUpdate, event);
      finish(event, true);
    } catch (OperationException ex) {
      finish(event, false);
      throw ex;
    }
  }

  private CrlVariant generateCrl(
      boolean scheduled, RequestorInfo requestor, boolean deltaCrl,
      Instant thisUpdate, Instant nextUpdate) throws OperationException {
    AuditEvent event = newAuditEvent(TYPE_gen_crl, requestor);
    try {
      CrlVariant ret = generateCrl0(scheduled, deltaCrl, thisUpdate, nextUpdate, event);
      finish(event, true);
      return ret;
    } catch (OperationException ex) {
      finish(event, false);
      throw ex;
    }
  }

  private CrlVariant generateCrl0(
      boolean scheduled, boolean deltaCrl,
      Instant thisUpdate, Instant nextUpdate, AuditEvent event)
      throws OperationException {
    CrlControl control = Optional.ofNullable(caInfo.crlControl())
        .orElseThrow(() -> new OperationException(NOT_PERMITTED, "CRL generation is not allowed"));

    Long baseCrlNumber = null;
    if (deltaCrl) {
      baseCrlNumber = Optional.ofNullable(caInfo.getMaxFullCrlNumber())
          .orElseThrow(() -> new OperationException(SYSTEM_FAILURE,
              "Should not happen. No FullCRL is available while generating DeltaCRL"));
    }

    LOG.info("     START generateCrl: ca={}, deltaCRL={}, thisUpdate={}, " +
            "nextUpdate={}, baseCRLNumber={}",
        caIdent.name(), deltaCrl, thisUpdate, nextUpdate, deltaCrl ? baseCrlNumber : "-");
    event.addEventData(NAME_crl_type, (deltaCrl ? "DELTA_CRL" : "FULL_CRL"));

    if (nextUpdate == null) {
      event.addEventData(NAME_next_update, "null");
    } else {
      event.addEventData(NAME_next_update, DateUtil.toUtcTimeyyyyMMddhhmmss(nextUpdate));
      if (nextUpdate.getEpochSecond() - thisUpdate.getEpochSecond() < 10 * 60) {
        // less than 10 minutes
        throw new OperationException(CRL_FAILURE, "nextUpdate and thisUpdate are too close");
      }
    }

    SignerEntry crlSigner = getCrlSigner();
    PublicCaInfo pci = caInfo.publicCaInfo();
    boolean withExpiredCerts = control.isIncludeExpiredcerts();
    // 10 minutes buffer
    Instant notExpiredAt = withExpiredCerts
        ? Instant.ofEpochSecond(0) : thisUpdate.minus(600L, ChronoUnit.SECONDS);

    boolean indirectCrl = (crlSigner != null);

    boolean successful = false;
    try {
      CrlVariant crl;
      AtomicLong crlNumber = new AtomicLong();
      if (caCert.hasX509()) {
        NameVariant crlIssuer = indirectCrl
            ? crlSigner.certificate().subject() : pci.subject();
        X509Crl x509Crl = doGenerateX509Crl(crlNumber, deltaCrl, indirectCrl,
            withExpiredCerts, notExpiredAt, event, crlIssuer, thisUpdate, nextUpdate,
            baseCrlNumber, control, pci, crlSigner);
        crl = CrlVariant.ofX509(x509Crl);
      } else {
        CertVariant crlIssuer = indirectCrl ? crlSigner.certificate() : pci.caCert();
        C509Crl c509Crl = doGenerateC509Crl(crlNumber, deltaCrl,
            withExpiredCerts, notExpiredAt, event, crlIssuer, thisUpdate, nextUpdate,
            baseCrlNumber, control, pci, crlSigner);
        crl = CrlVariant.ofC509(c509Crl);
      }

      // check again
      if (scheduled) {
        long lastIssueTimeOfFullCrl = certstore.getThisUpdateOfCurrentCrl(caIdent, deltaCrl);
        if (lastIssueTimeOfFullCrl > thisUpdate.getEpochSecond() - 10) {
          // CRL generated in the last time by other instance, ignore my own.
          successful = true;
          LOG.info("IGNORE generateCrl: ca={}", caIdent.name());
          return null;
        }
      }

      caInfo.setNextCrlNumber(crlNumber.get() + 1);
      caManager.commitNextCrlNo(caIdent, caInfo.getNextCrlNumber());
      publisher.publishCrl(crl);

      successful = true;
      LOG.info("SUCCESSFUL generateCrl: ca={}, crlNumber={}, thisUpdate={}",
          caIdent.name(), crlNumber, crl.thisUpdate());

      if (!deltaCrl) {
        // clean up the CRL
        cleanupCrlsWithoutException();
      }
      return crl;
    } finally {
      if (!successful) {
        LOG.info("    FAILED generateCrl: ca={}", caIdent.name());
      }
    }
  } // method generateCrl

  /**
   * Returns the entries of the CRL, sorted by the serial number ascending.
   */
  private List<CertRevInfoWithSerial> loadSortedRevInfos(
      boolean deltaCrl, Long baseCrlNumber, Instant notExpiredAt) throws OperationException {
    // we have to cache the serial entries to sort them
    // TODO: sort via SQL
    List<CertRevInfoWithSerial> allRevInfos = new LinkedList<>();

    if (deltaCrl) {
      allRevInfos.addAll(certstore.getCertsForDeltaCrl(caIdent, baseCrlNumber, notExpiredAt));
    } else {
      final int numEntries = 100;
      long startId = 1;

      List<CertRevInfoWithSerial> revInfos;
      do {
        revInfos = certstore.getRevokedCerts(caIdent, notExpiredAt, startId, numEntries);
        allRevInfos.addAll(revInfos);

        long maxId = 1;
        for (CertRevInfoWithSerial revInfo : revInfos) {
          if (revInfo.id() > maxId) {
            maxId = revInfo.id();
          }
        }
        startId = maxId + 1;
      } while (revInfos.size() >= numEntries);
    }

    Collections.sort(allRevInfos);
    return allRevInfos;
  }

  /**
   * Returns the value of the extension FreshestCRL, or null if the CRL shall not contain it. It
   * MUST NOT appear in delta CRLs (RFC 5280 section 5.2.6).
   */
  private static ExtensionValueVariant createFreshestCrl(
      CertFormat certFormat, boolean deltaCrl, CrlControl control, PublicCaInfo pci,
      NameVariant crlIssuer) {
    List<String> deltaCrlUris = pci.caUris().deltaCrlUris();
    return deltaCrl || control.deltaCrlIntervals() <= 0 || CollectionUtil.isEmpty(deltaCrlUris)
        ? null : ExtensionValueVariant.ofCrlDistributionPoints(
            certFormat, deltaCrlUris, pci.subject(), crlIssuer);
  }

  private X509Crl doGenerateX509Crl(
      AtomicLong crlNumber, boolean deltaCrl, boolean indirectCrl, boolean withExpiredCerts,
      Instant notExpiredAt, AuditEvent event, NameVariant crlIssuer, Instant thisUpdate,
      Instant nextUpdate, Long baseCrlNumber, CrlControl control, PublicCaInfo pci,
      SignerEntry crlSigner) throws OperationException {
    List<CertRevInfoWithSerial> allRevInfos =
        loadSortedRevInfos(deltaCrl, baseCrlNumber, notExpiredAt);

    X509CertificateList.V2CRLBuilder crlBuilder =
        new X509CertificateList.V2CRLBuilder(crlIssuer.x509(), thisUpdate);
    if (nextUpdate != null) {
      crlBuilder.setNextUpdate(nextUpdate);
    }

    if (indirectCrl && allRevInfos.isEmpty()) {
      // add dummy entry, see https://github.com/xipki/xipki/issues/189
      Extensions extensions = new Extensions(
          createCertificateIssuerExtension(pci.subject().x509()));

      crlBuilder.addCRLEntry(BigInteger.ZERO, Instant.ofEpochSecond(0), extensions);
      LOG.debug("added cert ca={} serial=0 to the indirect CRL", caIdent);
    } else {
      boolean isFirstCrlEntry = true;

      for (CertRevInfoWithSerial revInfo : allRevInfos) {
        CrlReason reason = revInfo.reason();
        if (control.isExcludeReason() && reason != CrlReason.REMOVE_FROM_CRL) {
          reason = CrlReason.UNSPECIFIED;
        }

        Instant revocationTime = revInfo.revocationTime();
        Instant invalidityTime = revInfo.invalidityTime();

        switch (control.invalidityDateMode()) {
          case forbidden:
            invalidityTime = null;
            break;
          case optional:
            break;
          case required:
            if (invalidityTime == null) {
              invalidityTime = revocationTime;
            }
            break;
          default:
            throw new IllegalStateException("unknown TripleState " + control.invalidityDateMode());
        }

        BigInteger serial = revInfo.serial();
        LOG.debug("added cert ca={} serial={} to CRL", caIdent, serial);

        if (!indirectCrl || !isFirstCrlEntry) {
          if (invalidityTime != null) {
            crlBuilder.addCRLEntry(serial, revocationTime, reason.asn1(), invalidityTime);
          } else {
            crlBuilder.addCRLEntry(serial, revocationTime, reason.asn1());
          }
          continue;
        }

        List<Extension> extensions = new ArrayList<>(3);
        if (reason != CrlReason.UNSPECIFIED) {
          Extension ext = Extension.ofReasonCode(false, reason.asn1());
          extensions.add(ext);
        }
        if (invalidityTime != null) {
          Extension ext = createInvalidityDateExtension(invalidityTime);
          extensions.add(ext);
        }

        Extension ext = createCertificateIssuerExtension(pci.subject().x509());
        extensions.add(ext);

        crlBuilder.addCRLEntry(serial, revocationTime,
            new Extensions(extensions.toArray(new Extension[0])));
        isFirstCrlEntry = false;
      }

      allRevInfos.clear(); // free the memory
    }

    crlNumber.set(caInfo.nextCrlNumber());
    event.addEventData(NAME_crl_number, crlNumber.get());
    if (baseCrlNumber != null) {
      event.addEventData(NAME_basecrl_number, baseCrlNumber);
    }

    try {
      // AuthorityKeyIdentifier
      byte[] akiValues = indirectCrl
          ? crlSigner.certificate().subjectKeyId() : pci.subjectKeyIdentifier();
      AuthorityKeyIdentifier aki = new AuthorityKeyIdentifier(akiValues);
      crlBuilder.addExtension(Extension.ofAuthorityKeyIdentifier(false, aki));

      // add extension CRL Number
      crlBuilder.addExtension(Extension.ofCRLNumber(false, crlNumber.get()));

      // IssuingDistributionPoint
      if (indirectCrl) {
        IssuingDistributionPoint idp = new IssuingDistributionPoint(
            null, // distributionPoint,
            false, // onlyContainsUserCerts,
            false, // onlyContainsCACerts,
            null, // onlySomeReasons,
            true, // indirectCRL,
            false); // onlyContainsAttributeCerts

        crlBuilder.addExtension(Extension.ofIssuingDistributionPoint(true, idp));
      }

      // Delta CRL Indicator
      if (deltaCrl) {
        crlBuilder.addExtension(Extension.ofDeltaCRLIndicator(true, baseCrlNumber));
      }

      ExtensionValueVariant freshestCrl =
          createFreshestCrl(CertFormat.X509, deltaCrl, control, pci, crlIssuer);
      if (freshestCrl != null) {
        crlBuilder.addExtension(
            Extension.create(ExtensionOIDs.freshestCRL, false, freshestCrl.x509()));
      }

      if (withExpiredCerts) {
        crlBuilder.addExtension(Extension.ofExpiredCertsOnCRL(false, caCert.notBefore()));
      }
    } catch (GenerationException | CodecException ex) {
      LogUtil.error(LOG, ex, "crlBuilder.addExtension");
      throw new OperationException(INVALID_EXTENSION, ex);
    }

    ConcurrentSigner concurrentSigner = (crlSigner == null)
        ? caInfo.getSigner(null) : crlSigner.signer();

    return new X509Crl(crlBuilder.build(concurrentSigner));
  }

  private C509Crl doGenerateC509Crl(
      AtomicLong crlNumber, boolean deltaCrl, boolean withExpiredCerts,
      Instant notExpiredAt, AuditEvent event, CertVariant crlIssuer, Instant thisUpdate,
      Instant nextUpdate, Long baseCrlNumber, CrlControl control, PublicCaInfo pci,
      SignerEntry crlSigner) throws OperationException {
    crlNumber.set(caInfo.nextCrlNumber());
    event.addEventData(NAME_crl_number, crlNumber);
    if (baseCrlNumber != null) {
      event.addEventData(NAME_basecrl_number, baseCrlNumber);
    }

    C509CRLBuilder crlBuilder = new C509CRLBuilder(
        crlNumber.get(), crlIssuer.c509().getCert(), thisUpdate, nextUpdate);
    if (baseCrlNumber != null) {
      crlBuilder.deltaOf(baseCrlNumber);
    }

    C509PerIssuerRevokedCertsBuilder perIssuerBuilder = crlBuilder.group(
        pci.caCert().c509().subject(), true,
        !control.isExcludeDate(), !control.isExcludeReason());

    List<CertRevInfoWithSerial> revokedRevInfos = new LinkedList<>();
    List<CertRevInfoWithSerial> removedFromCrlRevInfos = new LinkedList<>();

    for (CertRevInfoWithSerial revInfo
        : loadSortedRevInfos(deltaCrl, baseCrlNumber, notExpiredAt)) {
      if (revInfo.reason() == CrlReason.REMOVE_FROM_CRL) {
        removedFromCrlRevInfos.add(revInfo);
      } else {
        revokedRevInfos.add(revInfo);
      }
    }

    if (!removedFromCrlRevInfos.isEmpty()) {
      for (CertRevInfoWithSerial m : removedFromCrlRevInfos) {
        perIssuerBuilder.removed(m.serial(), m.revocationTime());
        LOG.debug("added cert ca={} serial={} to CRL.removedFromCRL", caIdent, m.serial());
      }
    }

    if (!revokedRevInfos.isEmpty()) {
      for (CertRevInfoWithSerial m : revokedRevInfos) {
        perIssuerBuilder.revoked(m.serial(), m.revocationTime(), m.reason().code());
        LOG.debug("added cert ca={} serial={} to CRL.revoked", caIdent, m.serial());
      }
    }

    if (withExpiredCerts) {
      crlBuilder.extension(ConstExtensionId.expiredCertsOnCRL, false,
          new C509ExpiredCertsOnCRL(caCert.notBefore()));
    }

    ExtensionValueVariant freshestCrl =
        createFreshestCrl(CertFormat.C509, deltaCrl, control, pci, crlIssuer.subject());
    if (freshestCrl != null) {
      crlBuilder.extension(ConstExtensionId.freshestCRL, false, freshestCrl.c509());
    }

    ConcurrentSigner concurrentSigner = (crlSigner == null)
        ? caInfo.getSigner(null) : crlSigner.signer();

    try {
      return new C509Crl(crlBuilder.build(concurrentSigner));
    } catch (SignatureException ex) {
      throw new OperationException(SYSTEM_FAILURE, "Error building CRL: " + ex.getMessage(), ex);
    }
  } // method generateCrl

  /**
   * Gets the nearest scheduled CRL generation time which is not after the
   * given {@code time}.
   *
   * @param date the reference time
   * @return the nearest scheduled time
   */
  private Instant getScheduledCrlGenTimeNotAfter(Instant date) {
    ZonedDateTime cal = ZonedDateTime.ofInstant(date, ZoneOffset.UTC);
    // time less than one day
    int minutesInDay = cal.getHour() * 60 + cal.getMinute();
    int intervalMinutes = caInfo.crlControl().intervalHours() * 60;

    HourMinute hm = caInfo.crlControl().intervalDayTime();
    int hmInMinutes = hm.hour() * 60 + hm.minute();

    Instant midNight = ZonedDateTime.of(cal.getYear(), cal.getMonthValue(),
        cal.getDayOfMonth(), 0, 0, 0, 0, cal.getZone()).toInstant();

    if (minutesInDay == hmInMinutes) {
      // If time == hm
      return midNight.plus(hmInMinutes, ChronoUnit.MINUTES);
    } else if (minutesInDay < hmInMinutes) {
      // If time is before hm, use the previous interval
      return midNight.plus(hmInMinutes - intervalMinutes, ChronoUnit.MINUTES);
    } else {
      // If time is after hm, use the nearest interval before reference time
      for (int i = 0; ; i++) {
        if (minutesInDay < (hmInMinutes + (i + 1) * intervalMinutes)) {
          return midNight.plus(hmInMinutes + (long) i * intervalMinutes, ChronoUnit.MINUTES);
        }
      }
    }
  }

  SignerEntry getCrlSigner() {
    if (caInfo.crlControl() == null) {
      return null;
    }

    String crlSignerName = caInfo.crlSignerName();
    return (crlSignerName == null) ? null : caManager.getSignerWrapper(crlSignerName);
  }

  boolean healthy() {
    SignerEntry signer = getCrlSigner();
    if (signer != null) {
      return signer.signerIsHealthy();
    }
    return true;
  }

  private static Extension createInvalidityDateExtension(Instant invalidityDate) {
    return Extension.ofInvalidityDate(false, invalidityDate);
  }

  private static Extension createCertificateIssuerExtension(X500Name certificateIssuer) {
    GeneralNames generalNames = new GeneralNames(GeneralName.ofDirectoryName(certificateIssuer));
    return Extension.ofCertificateIssuer(true, generalNames);
  }

}
