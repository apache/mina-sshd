/*
 * Licensed to the Apache Software Foundation (ASF) under one
 * or more contributor license agreements. See the NOTICE file
 * distributed with this work for additional information
 * regarding copyright ownership. The ASF licenses this file
 * to you under the Apache License, Version 2.0 (the
 * "License"); you may not use this file except in compliance
 * with the License. You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing,
 * software distributed under the License is distributed on an
 * "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY
 * KIND, either express or implied. See the License for the
 * specific language governing permissions and limitations
 * under the License.
 */
package org.apache.sshd.common.util.security.mldsa;

import java.io.IOException;
import java.io.InputStream;
import java.security.GeneralSecurityException;
import java.security.InvalidKeyException;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.NoSuchAlgorithmException;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.spec.InvalidKeySpecException;
import java.util.Arrays;
import java.util.Collections;
import java.util.Locale;
import java.util.Objects;

import org.apache.sshd.common.config.keys.FilePasswordProvider;
import org.apache.sshd.common.config.keys.KeyEntryResolver;
import org.apache.sshd.common.config.keys.impl.AbstractPrivateKeyEntryDecoder;
import org.apache.sshd.common.session.SessionContext;
import org.apache.sshd.common.util.GenericUtils;
import org.apache.sshd.common.util.io.IoUtils;
import org.apache.sshd.common.util.io.output.SecureByteArrayOutputStream;
import org.apache.sshd.common.util.security.MLDSAParameterSets;
import org.apache.sshd.common.util.security.SecurityUtils;

public class MLDSAPrivateKeyEntryDecoder extends AbstractPrivateKeyEntryDecoder {

    public static final MLDSAPrivateKeyEntryDecoder ML_DSA_44 = new MLDSAPrivateKeyEntryDecoder(MLDSAParameterSets.ML_DSA_44);

    public static final MLDSAPrivateKeyEntryDecoder ML_DSA_65 = new MLDSAPrivateKeyEntryDecoder(MLDSAParameterSets.ML_DSA_65);

    public static final MLDSAPrivateKeyEntryDecoder ML_DSA_87 = new MLDSAPrivateKeyEntryDecoder(MLDSAParameterSets.ML_DSA_87);

    protected final MLDSAParameterSets variant;

    protected MLDSAPrivateKeyEntryDecoder(MLDSAParameterSets variant) {
        super(Collections.singleton(variant.getSshName()));
        this.variant = variant;
    }

    @Override
    public PrivateKey decodePrivateKey(
            SessionContext session, String keyType, FilePasswordProvider passwordProvider,
            InputStream keyData) throws IOException, GeneralSecurityException {
        if (!variant.getSshName().equals(keyType)) {
            throw new InvalidKeyException("Unsupported key type: " + keyType);
        }

        if (!SecurityUtils.isMLDSASupported(variant.getJceName())) {
            throw new NoSuchAlgorithmException(variant.getJceName() + " provider not supported");
        }
        byte[] sk = GenericUtils.EMPTY_BYTE_ARRAY;
        try {
            int pkSize = variant.getPublicKeySize();
            byte[] pk = KeyEntryResolver.readRLEBytes(keyData, pkSize);
            if (pk.length != pkSize) {
                throw new InvalidKeyException(
                        String.format(Locale.ROOT, "Unexpected pk size: %d (expected %d)", pk.length, pkSize));
            }
            // OQS-OpenSSH stores the full expanded private key here. Other implementations might only store the seed.
            // Accept either.
            int skSize = KeyEntryResolver.decodeInt(keyData);
            if (skSize != variant.getPrivateKeySize() && skSize != MLDSAParameterSets.SEED_SIZE) {
                throw new InvalidKeyException(String.format(Locale.ROOT,
                        "Unexpected sk size: %d (expected %d or a %d byte seed)", skSize, variant.getPrivateKeySize(),
                        MLDSAParameterSets.SEED_SIZE));
            }
            sk = new byte[skSize];
            IoUtils.readFully(keyData, sk);

            PrivateKey privateKey = MLDSAUtils.getPrivateKey(variant, sk);
            return privateKey;
        } finally {
            Arrays.fill(sk, (byte) 0);
        }
    }

    @Override
    public String encodePrivateKey(SecureByteArrayOutputStream s, PrivateKey key, PublicKey pubKey) throws IOException {
        Objects.requireNonNull(key, "No private key provided");

        byte[] sk = GenericUtils.EMPTY_BYTE_ARRAY;
        try {
            byte[] pk = MLDSAUtils.getRawBytes(pubKey);
            sk = MLDSAUtils.getRawBytes(key);
            Objects.requireNonNull(sk, "No seed");

            KeyEntryResolver.writeRLEBytes(s, pk);
            KeyEntryResolver.writeRLEBytes(s, sk);
        } catch (InvalidKeySpecException e) {
            throw new IOException(e.getLocalizedMessage(), e);
        } finally {
            Arrays.fill(sk, (byte) 0);
        }
        return variant.getSshName();
    }

    @Override
    public KeyPairGenerator getKeyPairGenerator() throws GeneralSecurityException {
        return SecurityUtils.getKeyPairGenerator(variant.getJceName());
    }

    @Override
    public KeyPair generateKeyPair(int keySize) throws GeneralSecurityException {
        return getKeyPairGenerator().generateKeyPair();
    }

    @Override
    public KeyFactory getKeyFactoryInstance() throws GeneralSecurityException {
        return SecurityUtils.getKeyFactory(variant.getJceName());
    }
}
