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
package org.apache.sshd.common.util.security.bouncycastle;

import java.security.PrivateKey;

import org.bouncycastle.jcajce.interfaces.MLDSAPrivateKey;

public final class BouncyCastleMLDSAAccessor {

    public static final BouncyCastleMLDSAAccessor INSTANCE = new BouncyCastleMLDSAAccessor();

    private BouncyCastleMLDSAAccessor() {
        super();
    }

    public byte[] getRawBytes(PrivateKey key) {
        try {
            return Inner.getRawBytes(key);
        } catch (Throwable t) {
            return null;
        }
    }

    private static final class Inner {

        private Inner() {
            super();
        }

        static byte[] getRawBytes(PrivateKey key) {
            if (key instanceof MLDSAPrivateKey) {
                MLDSAPrivateKey sk = (MLDSAPrivateKey) key;
                byte[] result = sk.getSeed();
                if (result == null) {
                    result = sk.getEncoded();
                }
                return result;
            }
            return null;
        }

    }
}
