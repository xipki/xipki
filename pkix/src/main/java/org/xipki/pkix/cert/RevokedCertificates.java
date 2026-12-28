// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.pkix.cert;

import org.xipki.asn1.x500.X500Name;
import org.xipki.asn1.x509.CRLEntry;
import org.xipki.c509.crl.C509PerIssuerRevokedCerts;
import org.xipki.c509.name.C509NameVariant;
import org.xipki.codec.exception.CodecException;
import org.xipki.codec.util.Args;

import java.util.Iterator;
import java.util.List;
import java.util.NoSuchElementException;
import java.util.Objects;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * Revoked certificates of an X.509 or C509 CRL.
 *
 * @author Lijun Liao (xipki)
 */

public class RevokedCertificates implements Iterable<CrlEntryVariant> {

  private class MyIterator implements Iterator<CrlEntryVariant> {

    private final AtomicInteger position;

    public MyIterator() {
      this.position = new AtomicInteger(0);
    }

    @Override
    public boolean hasNext() {
      return position.get() < size;
    }

    @Override
    public CrlEntryVariant next() {
      int i = position.getAndIncrement();
      if (i >= size) {
        throw new NoSuchElementException();
      }

      return x509 != null ? CrlEntryVariant.ofX509(x509.get(i))
          : CrlEntryVariant.ofC509(c509.get(i));
    }
  }

  private final NameVariant issuer;

  private final List<CRLEntry> x509;

  private final List<C509PerIssuerRevokedCerts.Entry> c509;

  private final int size;

  public RevokedCertificates(X500Name issuer, List<CRLEntry> x509) {
    this.issuer = NameVariant.ofX509(Args.notNull(issuer, "issuer"));
    this.size = x509.size();
    this.c509 = null;
    this.x509 = Args.notNull(x509, "x509");
  }

  public RevokedCertificates(C509NameVariant issuer, List<C509PerIssuerRevokedCerts.Entry> c509) {
    Args.notNull(issuer, "issuer");
    if (issuer.c509Name() != null) {
      this.issuer = NameVariant.ofC509(issuer.c509Name());
    } else if (issuer.x509Name() != null) {
      try {
        this.issuer = NameVariant.ofX509(X500Name.fromEncoded(issuer.x509Name()));
      } catch (CodecException e) {
        throw new IllegalArgumentException(e);
      }
    } else {
      throw new IllegalArgumentException("unknown issuer.type " + issuer.type());
    }
    this.size = c509.size();
    this.x509 = null;
    this.c509 = Args.notNull(c509, "c509");
  }

  public int getSize() {
    return size;
  }

  public NameVariant getIssuer() {
    return issuer;
  }

  @Override
  public Iterator<CrlEntryVariant> iterator() {
    return new MyIterator();
  }

  public boolean hasX509() {
    return x509 != null;
  }

  public boolean hasC509() {
    return c509 != null;
  }

  public List<CRLEntry> x509() {
    if (x509 == null) {
      throw new IllegalStateException("x509 is not set");
    }
    return x509;
  }

  public List<C509PerIssuerRevokedCerts.Entry> c509() {
    if (c509 == null) {
      throw new IllegalStateException("c509 is not set");
    }
    return c509;
  }

  @Override
  public int hashCode() {
    return x509 != null ? x509.hashCode() : c509.hashCode();
  }

  @Override
  public String toString() {
    return x509 != null ? x509.toString() : c509.toString();
  }

  @Override
  public boolean equals(Object obj) {
    if (this == obj) {
      return true;
    }

    if (!(obj instanceof RevokedCertificates)) {
      return false;
    }

    RevokedCertificates b = (RevokedCertificates) obj;
    return Objects.equals(x509, b.x509)
        && Objects.equals(c509, b.c509);
  }

}
