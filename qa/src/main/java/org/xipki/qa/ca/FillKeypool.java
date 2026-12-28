// Copyright (c) 2013-2026 xipki. All rights reserved.
// License Apache License 2.0

package org.xipki.qa.ca;

import org.xipki.codec.Base64;
import org.xipki.codec.exception.InvalidConfException;
import org.xipki.codec.util.Args;
import org.xipki.codec.util.IoUtil;
import org.xipki.codec.x509.PrivateKeyInfo;
import org.xipki.codec.x509.SubjectPublicKeyInfo;
import org.xipki.crypto.api.CryptoApi;
import org.xipki.crypto.api.CryptoApiFactory;
import org.xipki.crypto.core.KeySpec;
import org.xipki.crypto.core.XiSecurityException;
import org.xipki.datasource.DataSourceFactory;
import org.xipki.datasource.DataSourceWrapper;
import org.xipki.pkix.cert.KeyInfoPair;
import org.xipki.pkix.util.KeyUtil;
import org.xipki.util.misc.RandomUtil;

import javax.crypto.Cipher;
import javax.crypto.SecretKey;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.PBEKeySpec;
import javax.crypto.spec.SecretKeySpec;
import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.SecureRandom;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.SQLException;
import java.sql.Statement;
import java.time.Clock;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.StringTokenizer;

/**
 * Fill Keypool.
 *
 * @author Lijun Liao (xipki)
 */
public class FillKeypool implements AutoCloseable {

  private static final CryptoApi cryptoApi = CryptoApiFactory.get();

  private static final int ENCALG_AES128GCM = 1;

  private static final int ENCALG_AES192GCM = 2;

  private static final int ENCALG_AES256GCM = 3;

  protected final DataSourceWrapper datasource;

  public FillKeypool(DataSourceFactory datasourceFactory, String dbConfFile)
      throws InvalidConfException, IOException {
    try (InputStream dbConfStream =
            Files.newInputStream(Paths.get(IoUtil.expandFilepath(dbConfFile)))) {
      this.datasource = datasourceFactory.createDataSource("ds-" + dbConfFile, dbConfStream);
    }
  }

  @Override
  public void close() {
    if (datasource != null) {
      datasource.close();
    }
  }

  public void execute(int numKeypairs, String encAlg, char[] password, List<KeySpec> keySpecs)
      throws Exception {
    Args.notNull(password, "password");

    boolean withExplicitKeySpecs = keySpecs != null;
    if (!withExplicitKeySpecs) {
      keySpecs = List.of(KeySpec.values());
    }

    int encAlgCode;
    int keyLength;
    if (encAlg == null || "AES128/GCM".equalsIgnoreCase(encAlg)) {
      encAlgCode = ENCALG_AES128GCM;
      keyLength = 128;
    } else if ("AES192/GCM".equalsIgnoreCase(encAlg)) {
      encAlgCode = ENCALG_AES192GCM;
      keyLength = 192;
    } else if ("AES256/GCM".equalsIgnoreCase(encAlg)) {
      encAlgCode = ENCALG_AES256GCM;
      keyLength = 256;
    } else {
      throw new IllegalArgumentException("invalid encAlg " + encAlg);
    }

    Connection conn = null;
    PreparedStatement ps = null;
    Statement stmt = null;
    String sql = null;
    SecureRandom rnd = RandomUtil.random();

    try {
      // PBE salt and iteration
      conn = datasource.getConnection();
      Map<String, String> dbSchema = datasource.getDbSchema(conn);

      Map<String, String> newDbSchema = new HashMap<>(2);
      byte[] salt;
      String b64Salt = dbSchema.get("PBE_SALT");
      if (b64Salt != null) {
        salt = Base64.decodeFast(b64Salt);
      } else {
        salt = new byte[20];
        rnd.nextBytes(salt);
        newDbSchema.put("PBE_SALT", Base64.encodeToString(salt));
      }

      String iterationStr = dbSchema.get("PBE_ITERATION");
      int iteration;
      if (iterationStr != null) {
        iteration = Integer.parseInt(iterationStr);
        if (iteration < 10000) {
          throw new XiSecurityException("Invalid PBE_ITERATION " + iteration);
        }
      } else {
        iteration = 100000;
        newDbSchema.put("PBE_ITERATION", Integer.toString(iteration));
      }

      if (!newDbSchema.isEmpty()) {
        datasource.addDbSchema(conn, newDbSchema);
      }

      stmt = conn.createStatement();

      PBEKeySpec spec = new PBEKeySpec(password, salt, iteration, keyLength);
      SecretKeyFactory factory = cryptoApi.newSecretKeyFactory("PBKDF2WithHmacSHA256");
      SecretKey key = new SecretKeySpec(factory.generateSecret(spec).getEncoded(), "AES");
      Cipher cipher = cryptoApi.newCipher("AES/GCM/NoPadding");

      sql = "DELETE FROM KEYPOOL";
      stmt.executeUpdate(sql);

      sql = "DELETE FROM KEYSPEC";
      stmt.executeUpdate(sql);

      Map<KeySpec, Integer> keyspecToIdMap = new HashMap<>();

      int incrementKid = 1;
      for (KeySpec keyspec : keySpecs) {
        keyspecToIdMap.put(keyspec, incrementKid++);
      }

      sql = "INSERT INTO KEYSPEC (ID,KEYSPEC) VALUES (?,?)";
      ps = datasource.prepareStatement(sql);
      for (KeySpec keyspec : keySpecs) {
        int kid = keyspecToIdMap.get(keyspec);
        ps.setInt(1, kid);
        ps.setString(2, keyspec.text());
        ps.addBatch();
      }
      ps.executeBatch();
      ps.close();
      ps = null;

      sql = "INSERT INTO KEYPOOL (ID,KID,SHARD_ID,ENC_ALG,ENC_META," +
          "DATA,PUKDATA) VALUES(?,?,?,?,?,?,?)";

      ps = datasource.prepareStatement(sql);
      int id = 1;

      // loading the RSA pre-generated keypairs
      Map<KeySpec, List<KeyInfoPair>> preKeysMap = new HashMap<>();
      for (KeySpec keyspec : keySpecs) {
        String fn = "/keypool/" + keyspec.name() + ".txt";

        try (InputStream in = FillKeypool.class.getResourceAsStream(fn)) {
          if (in == null) {
            continue;
          }

          BufferedReader reader = new BufferedReader(new InputStreamReader(in));
          List<KeyInfoPair> keys = new ArrayList<>(10);
          preKeysMap.put(keyspec, keys);
          String line;
          while ((line = reader.readLine()) != null) {
            line = line.trim();
            if (line.isEmpty() || line.startsWith("#")) {
              continue;
            }

            StringTokenizer tokenizer = new StringTokenizer(line, ":");
            String b64Sk = tokenizer.nextToken();
            String b64Pk = tokenizer.nextToken();
            byte[] skBytes = Base64.decodeFast(b64Sk);
            byte[] pkBytes = Base64.decodeFast(b64Pk);
            PrivateKeyInfo skInfo = PrivateKeyInfo.fromEncoded(skBytes);
            SubjectPublicKeyInfo pkInfo = SubjectPublicKeyInfo.fromEncoded(pkBytes);
            keys.add(new KeyInfoPair(pkInfo, skInfo));
          }
        }
      }

      for (KeySpec keyspec : keySpecs) {
        int kid = keyspecToIdMap.get(keyspec);
        List<KeyInfoPair> preKeys = preKeysMap.get(keyspec);

        long start = Clock.systemUTC().millis();

        int i = 0;
        for (; i < numKeypairs; i++) {
          KeyInfoPair keyInfoPair;
          if (preKeys != null) {
            keyInfoPair = preKeys.get(i % preKeys.size());
          } else {
            try {
              KeyPair kp = KeyUtil.generateKeyPair(keyspec);
              keyInfoPair = new KeyInfoPair(SubjectPublicKeyInfo.fromPublicKey(kp.getPublic()),
                PrivateKeyInfo.fromPrivateKey(kp.getPrivate()));
            } catch (GeneralSecurityException ex) {
              continue;
            }
          }

          byte[] nonce = new byte[12];
          rnd.nextBytes(nonce);
          GCMParameterSpec gcmSpec = new GCMParameterSpec(128, nonce);

          cipher.init(Cipher.ENCRYPT_MODE, key, gcmSpec);
          byte[] encryptedData = cipher.doFinal(keyInfoPair.getPrivate().getEncoded());

          int idx = 1;
          ps.setInt(idx++, id++);
          ps.setInt(idx++, kid);
          ps.setInt(idx++, 0); // SHARD_ID
          ps.setInt(idx++, encAlgCode); // AES128/GCM
          ps.setString(idx++, Base64.encodeToString(nonce));
          ps.setString(idx++, Base64.encodeToString(encryptedData));
          // the public key; the private key is stored only encrypted
          ps.setString(idx,   Base64.encodeToString(keyInfoPair.getPublic().getEncoded()));
          ps.addBatch();

          if ((i == numKeypairs - 1) || (i % 100 == 0)) {
            ps.executeBatch();
          }
        } // end for

        long duration = Clock.systemUTC().millis() - start;
        System.out.println(keyspec.text() + ": " +
            (preKeys != null ? "loaded " : "generated ") +
            i + " keypairs, took " + duration + " ms");
      } // end for
    } catch (SQLException ex) {
      throw datasource.translate(sql, ex);
    } finally {
      datasource.releaseResources(stmt, null, false);
      datasource.releaseResources(ps, null, false);
      datasource.returnConnection(conn);
    }
  }

}
