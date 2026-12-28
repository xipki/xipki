DROP TABLE IF EXISTS DBSCHEMA;
DROP TABLE IF EXISTS MTC_LOG;
DROP TABLE IF EXISTS MTC_ENTRY;
DROP TABLE IF EXISTS MTC_TILE;
DROP TABLE IF EXISTS MTC_PENDING;
DROP TABLE IF EXISTS MTC_SUBTREE;
DROP TABLE IF EXISTS MTC_LANDMARK;
DROP TABLE IF EXISTS MTC_LEASE;

CREATE TABLE DBSCHEMA (
    NAME VARCHAR(45) NOT NULL COMMENT 'name of the property',
    VALUE2 VARCHAR(100) NOT NULL COMMENT 'value of the property',
    CONSTRAINT PK_DBSCHEMA PRIMARY KEY (NAME)
) COMMENT='database schema information';

INSERT INTO DBSCHEMA (NAME, VALUE2) VALUES ('VENDOR', 'XIPKI');
INSERT INTO DBSCHEMA (NAME, VALUE2) VALUES ('VERSION', '1');

CREATE TABLE MTC_LOG (
    ID INT NOT NULL COMMENT 'database ID of the log',
    CA_TAID VARCHAR(100) NOT NULL COMMENT 'CA ID, trust anchor ID in ASCII form',
    LOG_NO INT NOT NULL COMMENT 'log number, the log ID is <CA_TAID>.0.<LOG_NO>',
    ACTIVE SMALLINT NOT NULL COMMENT 'whether this is the current log of the CA',
    TREE_SIZE BIGINT NOT NULL COMMENT 'tree size of the latest checkpoint',
    CP_TIME BIGINT NULL COMMENT 'timestamp of the latest checkpoint, seconds since January 1, 1970, 00:00:00 GMT',
    CP_HASH CHAR(44) NULL COMMENT 'base64 encoded hash of the latest checkpoint',
    CP_SIG LONGTEXT NULL COMMENT 'base64 encoded cosignature of the latest checkpoint',
    CONSTRAINT PK_MTC_LOG PRIMARY KEY (ID)
) COMMENT='issuance logs of the Merkle Tree CAs';

ALTER TABLE MTC_LOG ADD CONSTRAINT CONST_MTC_CA_LOGNO UNIQUE (CA_TAID, LOG_NO);

CREATE TABLE MTC_ENTRY (
    LOG_ID INT NOT NULL COMMENT 'MTC_LOG.ID',
    IDX BIGINT NOT NULL COMMENT 'index of the entry in the log, the serial number is (LOG_NO << 48) | IDX',
    ETYPE SMALLINT NOT NULL COMMENT 'MTCLogEntryType, 0 for null_entry, 1 for tbs_cert_entry',
    LHASH CHAR(44) NOT NULL COMMENT 'base64 encoded leaf hash',
    ENTRY LONGTEXT NOT NULL COMMENT 'base64 encoded MTCLogEntry',
    CONSTRAINT PK_MTC_ENTRY PRIMARY KEY (LOG_ID, IDX)
) COMMENT='entries of the issuance logs, append-only';

CREATE TABLE MTC_TILE (
    LOG_ID INT NOT NULL COMMENT 'MTC_LOG.ID',
    TLEVEL SMALLINT NOT NULL COMMENT 'level of the tile, at least 1: hashes of the subtrees of 256^TLEVEL entries',
    TIDX BIGINT NOT NULL COMMENT 'index of the tile in its level, it covers the entries [TIDX * 256^(TLEVEL+1), (TIDX+1) * 256^(TLEVEL+1))',
    HASHES TEXT NOT NULL COMMENT 'base64 encoded concatenated hashes, 256 or fewer for the last tile of the level',
    CONSTRAINT PK_MTC_TILE PRIMARY KEY (LOG_ID, TLEVEL, TIDX)
) COMMENT='tiles of the issuance logs as in C2SP tlog-tiles, derived from MTC_ENTRY.LHASH';

CREATE TABLE MTC_PENDING (
    LOG_ID INT NOT NULL COMMENT 'MTC_LOG.ID',
    IDX BIGINT NOT NULL COMMENT 'MTC_ENTRY.IDX',
    SPKI LONGTEXT NOT NULL COMMENT 'base64 encoded SubjectPublicKeyInfo, to rebuild the certificate',
    PID SMALLINT COMMENT 'certificate profile id (CA database)',
    RID SMALLINT COMMENT 'requestor id (CA database)',
    TID VARCHAR(43) COMMENT 'base64 encoded transactionId',
    CONSTRAINT PK_MTC_PENDING PRIMARY KEY (LOG_ID, IDX)
) COMMENT='certificate entries whose certificates are not yet known to be recorded in the CA database';

CREATE TABLE MTC_SUBTREE (
    LOG_ID INT NOT NULL COMMENT 'MTC_LOG.ID',
    START2 BIGINT NOT NULL COMMENT 'start index of the subtree, inclusive',
    END2 BIGINT NOT NULL COMMENT 'end index of the subtree, exclusive',
    HASH CHAR(44) NOT NULL COMMENT 'base64 encoded hash of the subtree',
    SIG LONGTEXT NOT NULL COMMENT 'base64 encoded cosignature of the subtree',
    COSIGS LONGTEXT COMMENT 'base64 encoded cosignatures of the external cosigners (as in MTCProof), NULL if none',
    CONSTRAINT PK_MTC_SUBTREE PRIMARY KEY (LOG_ID, START2, END2)
) COMMENT='subtrees signed by the CA cosigner with timestamp 0';

CREATE TABLE MTC_LANDMARK (
    LOG_ID INT NOT NULL COMMENT 'MTC_LOG.ID',
    LM_NO INT NOT NULL COMMENT 'landmark number',
    TREE_SIZE BIGINT NOT NULL COMMENT 'tree size of the landmark',
    EXPIRY BIGINT NOT NULL COMMENT 'seconds since January 1, 1970, 00:00:00 GMT',
    CONSTRAINT PK_MTC_LANDMARK PRIMARY KEY (LOG_ID, LM_NO)
) COMMENT='landmarks of the issuance logs';

CREATE TABLE MTC_LEASE (
    CA_TAID VARCHAR(100) NOT NULL COMMENT 'CA ID, trust anchor ID in ASCII form',
    OWNER VARCHAR(200) NOT NULL COMMENT 'identifier of the CA instance',
    EXPIRY BIGINT NOT NULL COMMENT 'milliseconds since January 1, 1970, 00:00:00 GMT',
    CONSTRAINT PK_MTC_LEASE PRIMARY KEY (CA_TAID)
) COMMENT='the CA instance which writes the issuance log of a Merkle Tree CA';
