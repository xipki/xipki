-- Copyright (c) 2026 xipki. All rights reserved.
-- License Apache License 2.0

-- Database of the XiPKI PKI Admin, run in xipki-mgmt-cli with
--   source xipki/ca-setup/initdb-pki-admin.script <pki-admin-db.properties>
-- or
--   sql --db-conf <pki-admin-db.properties> xipki/sql/pki-admin-init.sql
-- The PKI Admin creates the first administrator at startup (WEB_ADMIN_USERNAME, WEB_ADMIN_PASSWORD).
-- The permissions and built-in roles must match PermissionCatalog and BuiltinRoles.

DROP TABLE IF EXISTS lite_session;
DROP TABLE IF EXISTS web_ca_enrollment;
DROP TABLE IF EXISTS web_login_throttle;
DROP TABLE IF EXISTS web_certificate_owner;
DROP TABLE IF EXISTS web_binding_profile;
DROP TABLE IF EXISTS web_role_binding;
DROP TABLE IF EXISTS web_authorization_lock;
DROP TABLE IF EXISTS web_audit_event;
DROP TABLE IF EXISTS web_role_permission;
DROP TABLE IF EXISTS web_permission;
DROP TABLE IF EXISTS web_role;
DROP TABLE IF EXISTS web_user;
DROP TABLE IF EXISTS web_schema_version;

-- changeset xipki:1
CREATE TABLE web_schema_version (
  version INT NOT NULL PRIMARY KEY,
  applied_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE web_user (
  id BIGINT NOT NULL AUTO_INCREMENT PRIMARY KEY,
  username VARCHAR(128) NOT NULL UNIQUE,
  password_hash VARCHAR(255) NOT NULL,
  display_name VARCHAR(255) NULL,
  enabled BOOLEAN NOT NULL DEFAULT TRUE,
  created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
  updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  last_login_at TIMESTAMP NULL,
  auth_version BIGINT NOT NULL DEFAULT 1,
  password_change_required BOOLEAN NOT NULL DEFAULT FALSE,
  reset_allowed_at TIMESTAMP(3) NULL
);

CREATE TABLE web_role (
  id BIGINT NOT NULL AUTO_INCREMENT PRIMARY KEY,
  name VARCHAR(64) NOT NULL UNIQUE,
  description VARCHAR(255) NOT NULL,
  display_name VARCHAR(128) NULL,
  role_type VARCHAR(16) NULL,
  builtin BOOLEAN NOT NULL DEFAULT FALSE,
  enabled BOOLEAN NOT NULL DEFAULT TRUE,
  deleted BOOLEAN NOT NULL DEFAULT FALSE,
  revision BIGINT NOT NULL DEFAULT 1
);

CREATE TABLE web_permission (
  id BIGINT NOT NULL AUTO_INCREMENT PRIMARY KEY,
  code VARCHAR(128) NOT NULL UNIQUE,
  description VARCHAR(255) NOT NULL
);

CREATE TABLE web_role_permission (
  role_id BIGINT NOT NULL,
  permission_id BIGINT NOT NULL,
  PRIMARY KEY (role_id, permission_id),
  CONSTRAINT fk_web_role_permission_role FOREIGN KEY (role_id) REFERENCES web_role(id),
  CONSTRAINT fk_web_role_permission_permission FOREIGN KEY (permission_id) REFERENCES web_permission(id)
);

CREATE TABLE web_audit_event (
  id BIGINT NOT NULL AUTO_INCREMENT PRIMARY KEY,
  event_time TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
  actor_user_id BIGINT NULL,
  actor_username VARCHAR(128) NULL,
  source_ip VARCHAR(64) NULL,
  request_id VARCHAR(128) NULL,
  http_method VARCHAR(16) NULL,
  request_path VARCHAR(512) NULL,
  resource_type VARCHAR(128) NULL,
  resource_id VARCHAR(255) NULL,
  action VARCHAR(128) NOT NULL,
  result VARCHAR(32) NOT NULL,
  failure_category VARCHAR(128) NULL,
  duration_ms BIGINT NULL,
  details_json TEXT NULL,
  permission_codes TEXT NULL,
  INDEX ix_web_audit_time (event_time),
  INDEX ix_web_audit_actor (actor_user_id, event_time),
  INDEX ix_web_audit_action (action, result, event_time)
);

CREATE TABLE web_authorization_lock (
  id INT NOT NULL PRIMARY KEY
);

CREATE TABLE web_role_binding (
  id BIGINT NOT NULL AUTO_INCREMENT PRIMARY KEY,
  user_id BIGINT NOT NULL,
  role_name VARCHAR(64) NOT NULL,
  scope_type VARCHAR(32) NOT NULL,
  ca_name VARCHAR(128) NULL,
  ca_fingerprint CHAR(64) NULL,
  all_profiles BOOLEAN NOT NULL DEFAULT FALSE,
  CONSTRAINT fk_web_binding_user FOREIGN KEY (user_id) REFERENCES web_user(id),
  INDEX ix_web_binding_user (user_id),
  INDEX ix_web_binding_ca (ca_name)
);

CREATE TABLE web_binding_profile (
  binding_id BIGINT NOT NULL,
  profile_name VARCHAR(128) NOT NULL,
  PRIMARY KEY (binding_id, profile_name),
  CONSTRAINT fk_web_binding_profile FOREIGN KEY (binding_id) REFERENCES web_role_binding(id) ON DELETE CASCADE
);

CREATE TABLE web_certificate_owner (
  ca_name VARCHAR(128) NOT NULL,
  ca_fingerprint CHAR(64) NOT NULL,
  serial_number VARCHAR(160) NOT NULL,
  user_id BIGINT NOT NULL,
  profile_name VARCHAR(128) NOT NULL,
  issued_at TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
  PRIMARY KEY (ca_name, ca_fingerprint, serial_number),
  INDEX ix_web_owner (user_id, ca_name, issued_at),
  CONSTRAINT fk_web_owner_user FOREIGN KEY (user_id) REFERENCES web_user(id)
);

CREATE TABLE web_login_throttle (
  throttle_key CHAR(64) NOT NULL PRIMARY KEY,
  attempts INT NOT NULL DEFAULT 0,
  window_start TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3)
);

CREATE TABLE web_ca_enrollment (
  operation_id CHAR(36) NOT NULL PRIMARY KEY,
  owner_id BIGINT NOT NULL,
  idempotency_key VARCHAR(128) NOT NULL,
  request_hash CHAR(64) NOT NULL,
  purpose VARCHAR(24) NOT NULL,
  status VARCHAR(32) NOT NULL,
  version BIGINT NOT NULL DEFAULT 0,
  public_json MEDIUMTEXT NOT NULL,
  created_at TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
  updated_at TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP(3),
  UNIQUE KEY enrollment_idempotency (owner_id, idempotency_key),
  KEY enrollment_owner (owner_id, status)
);

CREATE TABLE lite_session (
  token_hash CHAR(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL PRIMARY KEY,
  user_id BIGINT NOT NULL,
  auth_version BIGINT NOT NULL DEFAULT 0,
  csrf_token CHAR(43) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
  created_ms BIGINT NOT NULL,
  last_access_ms BIGINT NOT NULL,
  recent_auth_ms BIGINT NOT NULL DEFAULT 0,
  INDEX lite_session_expiry(last_access_ms),
  INDEX lite_session_user(user_id),
  CONSTRAINT lite_session_user_fk FOREIGN KEY(user_id) REFERENCES web_user(id) ON DELETE CASCADE
) ENGINE=InnoDB;

INSERT INTO web_schema_version (version) VALUES (6);
INSERT INTO web_authorization_lock (id) VALUES (1);

INSERT INTO web_permission (code, description) VALUES ('ROLE_READ', 'ROLE_READ');
INSERT INTO web_permission (code, description) VALUES ('ROLE_MANAGE', 'ROLE_MANAGE');
INSERT INTO web_permission (code, description) VALUES ('USER_ROLE_ASSIGN', 'USER_ROLE_ASSIGN');
INSERT INTO web_permission (code, description) VALUES ('USER_READ', 'USER_READ');
INSERT INTO web_permission (code, description) VALUES ('USER_CREATE', 'USER_CREATE');
INSERT INTO web_permission (code, description) VALUES ('USER_UPDATE', 'USER_UPDATE');
INSERT INTO web_permission (code, description) VALUES ('USER_STATUS_UPDATE', 'USER_STATUS_UPDATE');
INSERT INTO web_permission (code, description) VALUES ('USER_PASSWORD_RESET', 'USER_PASSWORD_RESET');
INSERT INTO web_permission (code, description) VALUES ('USER_SESSION_REVOKE', 'USER_SESSION_REVOKE');
INSERT INTO web_permission (code, description) VALUES ('SIGNER_READ', 'SIGNER_READ');
INSERT INTO web_permission (code, description) VALUES ('SIGNER_CREATE', 'SIGNER_CREATE');
INSERT INTO web_permission (code, description) VALUES ('SIGNER_UPDATE', 'SIGNER_UPDATE');
INSERT INTO web_permission (code, description) VALUES ('SIGNER_DELETE', 'SIGNER_DELETE');
INSERT INTO web_permission (code, description) VALUES ('REQUESTOR_READ', 'REQUESTOR_READ');
INSERT INTO web_permission (code, description) VALUES ('REQUESTOR_CREATE', 'REQUESTOR_CREATE');
INSERT INTO web_permission (code, description) VALUES ('REQUESTOR_UPDATE', 'REQUESTOR_UPDATE');
INSERT INTO web_permission (code, description) VALUES ('REQUESTOR_DELETE', 'REQUESTOR_DELETE');
INSERT INTO web_permission (code, description) VALUES ('PUBLISHER_READ', 'PUBLISHER_READ');
INSERT INTO web_permission (code, description) VALUES ('PUBLISHER_CREATE', 'PUBLISHER_CREATE');
INSERT INTO web_permission (code, description) VALUES ('PUBLISHER_UPDATE', 'PUBLISHER_UPDATE');
INSERT INTO web_permission (code, description) VALUES ('PUBLISHER_DELETE', 'PUBLISHER_DELETE');
INSERT INTO web_permission (code, description) VALUES ('PROFILE_READ', 'PROFILE_READ');
INSERT INTO web_permission (code, description) VALUES ('PROFILE_CONFIG_READ', 'PROFILE_CONFIG_READ');
INSERT INTO web_permission (code, description) VALUES ('PROFILE_CREATE', 'PROFILE_CREATE');
INSERT INTO web_permission (code, description) VALUES ('PROFILE_UPDATE', 'PROFILE_UPDATE');
INSERT INTO web_permission (code, description) VALUES ('PROFILE_DELETE', 'PROFILE_DELETE');
INSERT INTO web_permission (code, description) VALUES ('KEYPAIRGEN_READ', 'KEYPAIRGEN_READ');
INSERT INTO web_permission (code, description) VALUES ('KEYPAIRGEN_CREATE', 'KEYPAIRGEN_CREATE');
INSERT INTO web_permission (code, description) VALUES ('KEYPAIRGEN_UPDATE', 'KEYPAIRGEN_UPDATE');
INSERT INTO web_permission (code, description) VALUES ('KEYPAIRGEN_DELETE', 'KEYPAIRGEN_DELETE');
INSERT INTO web_permission (code, description) VALUES ('CA_CREATE_ROOT', 'CA_CREATE_ROOT');
INSERT INTO web_permission (code, description) VALUES ('CA_IMPORT', 'CA_IMPORT');
INSERT INTO web_permission (code, description) VALUES ('AUDIT_READ', 'AUDIT_READ');
INSERT INTO web_permission (code, description) VALUES ('AUDIT_EXPORT', 'AUDIT_EXPORT');
INSERT INTO web_permission (code, description) VALUES ('AUDIT_CONTEXT_READ', 'AUDIT_CONTEXT_READ');
INSERT INTO web_permission (code, description) VALUES ('SYSTEM_READ', 'SYSTEM_READ');
INSERT INTO web_permission (code, description) VALUES ('SYSTEM_RESTART', 'SYSTEM_RESTART');
INSERT INTO web_permission (code, description) VALUES ('SYSTEM_UNLOCK', 'SYSTEM_UNLOCK');
INSERT INTO web_permission (code, description) VALUES ('SYSTEM_NOTIFY_CHANGE', 'SYSTEM_NOTIFY_CHANGE');
INSERT INTO web_permission (code, description) VALUES ('TOKEN_READ', 'TOKEN_READ');
INSERT INTO web_permission (code, description) VALUES ('CONFIG_EXPORT', 'CONFIG_EXPORT');
INSERT INTO web_permission (code, description) VALUES ('CONFIG_IMPORT', 'CONFIG_IMPORT');
INSERT INTO web_permission (code, description) VALUES ('DBSCHEMA_READ', 'DBSCHEMA_READ');
INSERT INTO web_permission (code, description) VALUES ('DBSCHEMA_CREATE', 'DBSCHEMA_CREATE');
INSERT INTO web_permission (code, description) VALUES ('DBSCHEMA_UPDATE', 'DBSCHEMA_UPDATE');
INSERT INTO web_permission (code, description) VALUES ('DBSCHEMA_DELETE', 'DBSCHEMA_DELETE');
INSERT INTO web_permission (code, description) VALUES ('CA_READ', 'CA_READ');
INSERT INTO web_permission (code, description) VALUES ('CA_ISSUE_SUBCA', 'CA_ISSUE_SUBCA');
INSERT INTO web_permission (code, description) VALUES ('CA_DETAIL_READ', 'CA_DETAIL_READ');
INSERT INTO web_permission (code, description) VALUES ('CA_CONFIG_READ', 'CA_CONFIG_READ');
INSERT INTO web_permission (code, description) VALUES ('CA_CONFIG_UPDATE', 'CA_CONFIG_UPDATE');
INSERT INTO web_permission (code, description) VALUES ('CA_STATUS_UPDATE', 'CA_STATUS_UPDATE');
INSERT INTO web_permission (code, description) VALUES ('CA_KEY_REPLACE', 'CA_KEY_REPLACE');
INSERT INTO web_permission (code, description) VALUES ('CA_CERT_REPLACE', 'CA_CERT_REPLACE');
INSERT INTO web_permission (code, description) VALUES ('CA_CRYPTO_CONFIG_UPDATE', 'CA_CRYPTO_CONFIG_UPDATE');
INSERT INTO web_permission (code, description) VALUES ('CA_ENGINE_PERMISSIONS_UPDATE', 'CA_ENGINE_PERMISSIONS_UPDATE');
INSERT INTO web_permission (code, description) VALUES ('CA_RESTART', 'CA_RESTART');
INSERT INTO web_permission (code, description) VALUES ('CA_REVOKE', 'CA_REVOKE');
INSERT INTO web_permission (code, description) VALUES ('CA_UNREVOKE', 'CA_UNREVOKE');
INSERT INTO web_permission (code, description) VALUES ('CA_DELETE', 'CA_DELETE');
INSERT INTO web_permission (code, description) VALUES ('CA_ALIAS_CREATE', 'CA_ALIAS_CREATE');
INSERT INTO web_permission (code, description) VALUES ('CA_ALIAS_DELETE', 'CA_ALIAS_DELETE');
INSERT INTO web_permission (code, description) VALUES ('CA_PROFILE_READ', 'CA_PROFILE_READ');
INSERT INTO web_permission (code, description) VALUES ('CA_PROFILE_BIND', 'CA_PROFILE_BIND');
INSERT INTO web_permission (code, description) VALUES ('CA_PROFILE_UNBIND', 'CA_PROFILE_UNBIND');
INSERT INTO web_permission (code, description) VALUES ('CA_PUBLISHER_READ', 'CA_PUBLISHER_READ');
INSERT INTO web_permission (code, description) VALUES ('CA_PUBLISHER_BIND', 'CA_PUBLISHER_BIND');
INSERT INTO web_permission (code, description) VALUES ('CA_PUBLISHER_UNBIND', 'CA_PUBLISHER_UNBIND');
INSERT INTO web_permission (code, description) VALUES ('CA_REQUESTOR_READ', 'CA_REQUESTOR_READ');
INSERT INTO web_permission (code, description) VALUES ('CA_REQUESTOR_BIND', 'CA_REQUESTOR_BIND');
INSERT INTO web_permission (code, description) VALUES ('CA_REQUESTOR_UNBIND', 'CA_REQUESTOR_UNBIND');
INSERT INTO web_permission (code, description) VALUES ('CA_REQUESTOR_ACCESS_READ', 'CA_REQUESTOR_ACCESS_READ');
INSERT INTO web_permission (code, description) VALUES ('CA_REQUESTOR_ACCESS_UPDATE', 'CA_REQUESTOR_ACCESS_UPDATE');
INSERT INTO web_permission (code, description) VALUES ('CERT_READ', 'CERT_READ');
INSERT INTO web_permission (code, description) VALUES ('CERT_READ_ALL', 'CERT_READ_ALL');
INSERT INTO web_permission (code, description) VALUES ('CERT_ISSUE', 'CERT_ISSUE');
INSERT INTO web_permission (code, description) VALUES ('CERT_KEYGEN', 'CERT_KEYGEN');
INSERT INTO web_permission (code, description) VALUES ('CERT_CROSS', 'CERT_CROSS');
INSERT INTO web_permission (code, description) VALUES ('CERT_REVOKE', 'CERT_REVOKE');
INSERT INTO web_permission (code, description) VALUES ('CERT_SUSPEND', 'CERT_SUSPEND');
INSERT INTO web_permission (code, description) VALUES ('CERT_UNSUSPEND', 'CERT_UNSUSPEND');
INSERT INTO web_permission (code, description) VALUES ('CERT_DELETE', 'CERT_DELETE');
INSERT INTO web_permission (code, description) VALUES ('CERT_REPUBLISH', 'CERT_REPUBLISH');
INSERT INTO web_permission (code, description) VALUES ('CRL_READ', 'CRL_READ');
INSERT INTO web_permission (code, description) VALUES ('CRL_GENERATE', 'CRL_GENERATE');

INSERT INTO web_role (name, display_name, description, role_type, builtin) VALUES ('SUPER_ADMIN', 'SUPER_ADMIN', 'SUPER_ADMIN', 'PLATFORM', TRUE);
INSERT INTO web_role (name, display_name, description, role_type, builtin) VALUES ('USER_ADMIN', 'USER_ADMIN', 'USER_ADMIN', 'PLATFORM', TRUE);
INSERT INTO web_role (name, display_name, description, role_type, builtin) VALUES ('CA_ADMIN', 'CA_ADMIN', 'CA_ADMIN', 'CA', TRUE);
INSERT INTO web_role (name, display_name, description, role_type, builtin) VALUES ('CERT_REQUESTER', 'CERT_REQUESTER', 'CERT_REQUESTER', 'CA', TRUE);
INSERT INTO web_role (name, display_name, description, role_type, builtin) VALUES ('CERT_OPERATOR', 'CERT_OPERATOR', 'CERT_OPERATOR', 'CA', TRUE);
INSERT INTO web_role (name, display_name, description, role_type, builtin) VALUES ('AUDITOR', 'AUDITOR', 'AUDITOR', 'PLATFORM', TRUE);
INSERT INTO web_role (name, display_name, description, role_type, builtin) VALUES ('VIEWER', 'VIEWER', 'VIEWER', 'CA', TRUE);

INSERT INTO web_role_permission (role_id, permission_id) SELECT r.id, p.id FROM web_role r, web_permission p WHERE r.name = 'SUPER_ADMIN' AND p.code IN ('AUDIT_CONTEXT_READ', 'AUDIT_EXPORT', 'AUDIT_READ', 'CA_CONFIG', 'CA_CONFIG_READ', 'CA_CREATE', 'CA_DELETE', 'CA_READ', 'CERT_CROSS', 'CERT_DELETE', 'CERT_ISSUE', 'CERT_KEYGEN', 'CERT_READ', 'CERT_READ_ALL', 'CERT_REPUBLISH', 'CERT_REVOKE', 'CONFIG_EXPORT', 'CONFIG_IMPORT', 'CRL_MANAGE', 'ROLE_MANAGE', 'ROLE_READ', 'SHARED_CONFIG', 'SHARED_READ', 'SYSTEM_ADMIN', 'USER_MANAGE');
INSERT INTO web_role_permission (role_id, permission_id) SELECT r.id, p.id FROM web_role r, web_permission p WHERE r.name = 'USER_ADMIN' AND p.code IN ('ROLE_READ', 'USER_MANAGE');
INSERT INTO web_role_permission (role_id, permission_id) SELECT r.id, p.id FROM web_role r, web_permission p WHERE r.name = 'CA_ADMIN' AND p.code IN ('CA_CONFIG', 'CA_CONFIG_READ', 'CA_CREATE', 'CA_READ', 'SHARED_CONFIG', 'SHARED_READ');
INSERT INTO web_role_permission (role_id, permission_id) SELECT r.id, p.id FROM web_role r, web_permission p WHERE r.name = 'CERT_REQUESTER' AND p.code IN ('CA_READ', 'CERT_ISSUE', 'CERT_READ');
INSERT INTO web_role_permission (role_id, permission_id) SELECT r.id, p.id FROM web_role r, web_permission p WHERE r.name = 'CERT_OPERATOR' AND p.code IN ('CA_READ', 'CERT_READ', 'CERT_READ_ALL', 'CERT_REPUBLISH', 'CERT_REVOKE', 'CRL_MANAGE');
INSERT INTO web_role_permission (role_id, permission_id) SELECT r.id, p.id FROM web_role r, web_permission p WHERE r.name = 'AUDITOR' AND p.code IN ('AUDIT_CONTEXT_READ', 'AUDIT_EXPORT', 'AUDIT_READ', 'ROLE_READ');
INSERT INTO web_role_permission (role_id, permission_id) SELECT r.id, p.id FROM web_role r, web_permission p WHERE r.name = 'VIEWER' AND p.code IN ('CA_READ');
