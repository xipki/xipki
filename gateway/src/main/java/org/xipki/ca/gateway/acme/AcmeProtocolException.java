// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.ca.gateway.acme;

import org.xipki.ca.gateway.acme.type.AcmeError;
import org.xipki.codec.util.Args;

/**
 * ACME Protocol Exception type.
 *
 * @author Lijun Liao (xipki)
 */
public class AcmeProtocolException extends Exception {

    private final int httpError;

    private final AcmeError acmeError;

    private final String acmeDetail;

    private String link;

    private Integer retryAfter;

    public AcmeProtocolException(int httpError, AcmeError acmeError, String acmeDetail) {
        super(acmeError + ": " + acmeDetail);
        this.httpError = httpError;
        this.acmeError = Args.notNull(acmeError, "acmeError");
        this.acmeDetail = acmeDetail;
    }

    public int httpError() {
        return httpError;
    }

    public AcmeError acmeError() {
        return acmeError;
    }

    public String acmeDetail() {
        return acmeDetail;
    }

    /**
     * Returns the value of an additional header field Link of the error response, e.g.
     * {@code <https://example.org/tos>;rel="terms-of-service"}.
     *
     * @return the value, or {@code null}.
     */
    public String link() {
        return link;
    }

    public AcmeProtocolException setLink(String link) {
        this.link = link;
        return this;
    }

    /**
     * Returns the value in seconds of the header field Retry-After of the error response.
     *
     * @return the value, or {@code null}.
     */
    public Integer retryAfter() {
        return retryAfter;
    }

    public AcmeProtocolException setRetryAfter(Integer retryAfter) {
        this.retryAfter = retryAfter;
        return this;
    }
}
