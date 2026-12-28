// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.ocsp.client;

import org.xipki.codec.util.Args;
import org.xipki.crypto.core.HashAlgo;
import org.xipki.crypto.core.SignAlgo;

import java.util.Arrays;
import java.util.List;

/**
 * Request Options options.
 *
 * @author Lijun Liao (xipki)
 */
public class RequestOptions {

  private boolean signRequest;

  private boolean useNonce = true;

  private int nonceLen = 32;

  private int hashedIdLen = 16;

  private boolean allowNoNonceInResponse;

  private boolean useHttpGetForRequest;

  private HashAlgo hashAlgorithm = HashAlgo.SHA256;

  private List<SignAlgo> preferredSignatureAlgorithms;

  public RequestOptions() {
  }

  public boolean isUseNonce() {
    return useNonce;
  }

  public void setUseNonce(boolean useNonce) {
    this.useNonce = useNonce;
  }

  public int nonceLen() {
    return nonceLen;
  }

  public void setHashedIdLen(int hashedIdLen) {
    this.hashedIdLen = hashedIdLen;
  }

  public int hashedIdLen() {
    return hashedIdLen;
  }

  public void setNonceLen(int nonceLen) {
    this.nonceLen = Args.positive(nonceLen, "nonceLen");
  }

  public HashAlgo hashAlgorithm() {
    return hashAlgorithm;
  }

  public void setHashAlgorithm(HashAlgo hashAlgorithm) {
    this.hashAlgorithm = hashAlgorithm;
  }

  public List<SignAlgo> preferredSignatureAlgorithms() {
    return preferredSignatureAlgorithms;
  }

  public void setPreferredSignatureAlgorithms(SignAlgo[] preferredSignatureAlgorithms) {
    this.preferredSignatureAlgorithms = Arrays.asList(preferredSignatureAlgorithms);
  }

  public boolean isUseHttpGetForRequest() {
    return useHttpGetForRequest;
  }

  public void setUseHttpGetForRequest(boolean useHttpGetForRequest) {
    this.useHttpGetForRequest = useHttpGetForRequest;
  }

  public boolean isSignRequest() {
    return signRequest;
  }

  public void setSignRequest(boolean signRequest) {
    this.signRequest = signRequest;
  }

  public boolean isAllowNoNonceInResponse() {
    return allowNoNonceInResponse;
  }

  public void setAllowNoNonceInResponse(boolean allowNoNonceInResponse) {
    this.allowNoNonceInResponse = allowNoNonceInResponse;
  }

}
