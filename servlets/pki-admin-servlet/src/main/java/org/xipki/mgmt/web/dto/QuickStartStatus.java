// Copyright (c) 2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.mgmt.web.dto;

import org.xipki.mgmt.web.core.Json;

import java.util.List;
import java.util.Objects;

/**
 * Public, non-secret progress derived from the resources managed by Quick Start.
 *
 * @author palos.chen@trustasia.com
 */
public final class QuickStartStatus implements Json.Data {
  private final State state;
  private final boolean available;
  private final String caName;
  private final List<Step> steps;
  private final String message;

  public QuickStartStatus(State state, boolean available, String caName,
                          List<Step> steps, String message) {
    this.state = state;
    this.available = available;
    this.caName = caName;
    this.steps = steps;
    this.message = message;
  }

  public State state() {
    return state;
  }

  public boolean available() {
    return available;
  }

  public String caName() {
    return caName;
  }

  public List<Step> steps() {
    return steps;
  }

  public String message() {
    return message;
  }

  public enum State {
    AVAILABLE,
    IN_PROGRESS,
    COMPLETED,
    UNAVAILABLE,
    CONFLICT
  }

  public static final class Step implements Json.Data {
    private final String code;
    private final boolean complete;

    public Step(String code, boolean complete) {
      this.code = code;
      this.complete = complete;
    }

    public String code() {
      return code;
    }

    public boolean complete() {
      return complete;
    }

    @Override
    public boolean equals(Object obj) {
      if (this == obj) {
        return true;
      }
      if (!(obj instanceof Step)) {
        return false;
      }
      Step other = (Step) obj;
      return Objects.equals(code, other.code) && complete == other.complete;
    }

    @Override
    public int hashCode() {
      return Objects.hash(code, complete);
    }

    @Override
    public String toString() {
      return "Step[code=" + code + ", complete=" + complete + "]";
    }
  }

  @Override
  public boolean equals(Object obj) {
    if (this == obj) {
      return true;
    }
    if (!(obj instanceof QuickStartStatus)) {
      return false;
    }
    QuickStartStatus other = (QuickStartStatus) obj;
    return Objects.equals(state, other.state)
        && available == other.available
        && Objects.equals(caName, other.caName)
        && Objects.equals(steps, other.steps)
        && Objects.equals(message, other.message);
  }

  @Override
  public int hashCode() {
    return Objects.hash(state, available, caName, steps, message);
  }

  @Override
  public String toString() {
    return "QuickStartStatus[state=" + state
        + ", available=" + available
        + ", caName=" + caName
        + ", steps=" + steps
        + ", message=" + message
        + "]";
  }
}
