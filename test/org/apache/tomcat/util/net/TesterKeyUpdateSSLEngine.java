/*
 * Licensed to the Apache Software Foundation (ASF) under one or more
 * contributor license agreements.  See the NOTICE file distributed with
 * this work for additional information regarding copyright ownership.
 * The ASF licenses this file to You under the Apache License, Version 2.0
 * (the "License"); you may not use this file except in compliance with
 * the License.  You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package org.apache.tomcat.util.net;

import java.nio.ByteBuffer;

import javax.net.ssl.SSLEngine;
import javax.net.ssl.SSLEngineResult;
import javax.net.ssl.SSLEngineResult.HandshakeStatus;
import javax.net.ssl.SSLEngineResult.Status;
import javax.net.ssl.SSLSession;

/**
 * Minimal {@link SSLEngine} for an established TLS 1.3 connection where every
 * byte of network input is a client KeyUpdate message that requests an update.
 * Each unwrap() consumes one such message, queues the KeyUpdate response and
 * reports {@link HandshakeStatus#NEED_WRAP}. The queued responses are only
 * released by the next wrap(), which writes one byte per queued response
 * followed by the (unencrypted) application data. This mirrors how the JSSE
 * engine queues post-handshake messages until the next wrap() and lets tests
 * observe how large that queue grows (CVE-2024-38286).
 */
class TesterKeyUpdateSSLEngine extends SSLEngine {

    private int pendingKeyUpdates = 0;
    private int maxPendingKeyUpdates = 0;
    private int wrapCount = 0;


    synchronized int getPendingKeyUpdates() {
        return pendingKeyUpdates;
    }


    synchronized int getMaxPendingKeyUpdates() {
        return maxPendingKeyUpdates;
    }


    synchronized int getWrapCount() {
        return wrapCount;
    }


    @Override
    public synchronized SSLEngineResult unwrap(ByteBuffer src, ByteBuffer[] dsts, int offset, int length) {
        if (!src.hasRemaining()) {
            return new SSLEngineResult(Status.BUFFER_UNDERFLOW, HandshakeStatus.NOT_HANDSHAKING, 0, 0);
        }
        // One KeyUpdate message (update_requested) per byte
        src.get();
        pendingKeyUpdates++;
        if (pendingKeyUpdates > maxPendingKeyUpdates) {
            maxPendingKeyUpdates = pendingKeyUpdates;
        }
        return new SSLEngineResult(Status.OK, HandshakeStatus.NEED_WRAP, 1, 0);
    }


    @Override
    public synchronized SSLEngineResult wrap(ByteBuffer[] srcs, int offset, int length, ByteBuffer dst) {
        wrapCount++;
        int produced = 0;
        // Any queued handshake data is always included in the next wrap
        while (pendingKeyUpdates > 0 && dst.hasRemaining()) {
            dst.put((byte) 0);
            pendingKeyUpdates--;
            produced++;
        }
        int consumed = 0;
        for (int i = offset; i < offset + length; i++) {
            while (srcs[i].hasRemaining() && dst.hasRemaining()) {
                dst.put(srcs[i].get());
                consumed++;
            }
        }
        produced += consumed;
        return new SSLEngineResult(Status.OK, HandshakeStatus.NOT_HANDSHAKING, consumed, produced);
    }


    @Override
    public synchronized HandshakeStatus getHandshakeStatus() {
        return pendingKeyUpdates > 0 ? HandshakeStatus.NEED_WRAP : HandshakeStatus.NOT_HANDSHAKING;
    }


    @Override
    public Runnable getDelegatedTask() {
        return null;
    }


    @Override
    public void closeInbound() {
        // NO-OP
    }


    @Override
    public boolean isInboundDone() {
        return false;
    }


    @Override
    public void closeOutbound() {
        // NO-OP
    }


    @Override
    public boolean isOutboundDone() {
        return false;
    }


    @Override
    public String[] getSupportedCipherSuites() {
        return new String[0];
    }


    @Override
    public String[] getEnabledCipherSuites() {
        return new String[0];
    }


    @Override
    public void setEnabledCipherSuites(String[] suites) {
        // NO-OP
    }


    @Override
    public String[] getSupportedProtocols() {
        return new String[] { Constants.SSL_PROTO_TLSv1_3 };
    }


    @Override
    public String[] getEnabledProtocols() {
        return getSupportedProtocols();
    }


    @Override
    public void setEnabledProtocols(String[] protocols) {
        // NO-OP
    }


    @Override
    public SSLSession getSession() {
        return null;
    }


    @Override
    public void beginHandshake() {
        // NO-OP
    }


    @Override
    public void setUseClientMode(boolean mode) {
        // NO-OP
    }


    @Override
    public boolean getUseClientMode() {
        return false;
    }


    @Override
    public void setNeedClientAuth(boolean need) {
        // NO-OP
    }


    @Override
    public boolean getNeedClientAuth() {
        return false;
    }


    @Override
    public void setWantClientAuth(boolean want) {
        // NO-OP
    }


    @Override
    public boolean getWantClientAuth() {
        return false;
    }


    @Override
    public void setEnableSessionCreation(boolean flag) {
        // NO-OP
    }


    @Override
    public boolean getEnableSessionCreation() {
        return false;
    }
}
