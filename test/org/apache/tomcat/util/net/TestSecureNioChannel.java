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

import java.io.Closeable;
import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.ByteBuffer;
import java.nio.channels.ServerSocketChannel;
import java.nio.channels.SocketChannel;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collection;
import java.util.List;

import org.junit.After;
import org.junit.Assert;
import org.junit.Before;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.junit.runners.Parameterized;
import org.junit.runners.Parameterized.Parameter;

import org.apache.tomcat.util.res.StringManager;

/**
 * Tests the handling of TLS 1.3 client initiated re-keying (KeyUpdate) by
 * {@link SecureNioChannel} (CVE-2024-38286). Without that handling the
 * responses to the client's KeyUpdate messages are queued in the SSLEngine
 * until the server next writes, so a client that keeps sending KeyUpdate
 * messages can grow that queue without limit.
 */
@RunWith(Parameterized.class)
public class TestSecureNioChannel {

    private static final StringManager sm = StringManager.getManager(TestSecureNioChannel.class);

    private static final byte[] DATA = "Hello".getBytes(StandardCharsets.ISO_8859_1);

    private static final int FLOOD = 200;

    @Parameterized.Parameters(name = "{index}: scatteringRead[{0}]")
    public static Collection<Object[]> parameters() {
        List<Object[]> parameterSets = new ArrayList<>();

        parameterSets.add(new Object[] { Boolean.FALSE });
        parameterSets.add(new Object[] { Boolean.TRUE });

        return parameterSets;
    }


    @Parameter(0)
    public boolean scatteringRead;

    private ServerSocketChannel serverChannel;
    private SocketChannel clientChannel;
    private SocketChannel serverSideChannel;
    private SecureNioChannel channel;
    private TesterKeyUpdateSSLEngine engine;


    @Before
    public void setUp() throws IOException {
        serverChannel = ServerSocketChannel.open();
        serverChannel.socket().bind(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0));
        clientChannel = SocketChannel.open(new InetSocketAddress(InetAddress.getLoopbackAddress(),
                serverChannel.socket().getLocalPort()));
        serverSideChannel = serverChannel.accept();
        // The TLS records under test are placed directly in the network input
        // buffer so network reads must not block
        serverSideChannel.configureBlocking(false);

        channel = new SecureNioChannel(new SocketBufferHandler(8192, 8192, false),
                new NioSelectorPool(), new NioEndpoint());
        startConnection();
    }


    @After
    public void tearDown() {
        close(serverSideChannel);
        close(clientChannel);
        close(serverChannel);
    }


    /*
     * Client floods KeyUpdate messages while the server has nothing to write.
     * Each KeyUpdate must be answered as soon as it is read rather than queued.
     */
    @Test
    public void testKeyUpdateFloodIsAnsweredImmediately() throws IOException {
        receiveKeyUpdates(FLOOD);

        Assert.assertEquals(FLOOD, engine.getWrapCount());
        Assert.assertEquals(0, engine.getPendingKeyUpdates());
        Assert.assertEquals(1, engine.getMaxPendingKeyUpdates());
        Assert.assertFalse(channel.needHandshakeWrap);
    }


    /*
     * Client floods KeyUpdate messages while the server's network output can't
     * be flushed (e.g. because the client isn't reading). The responses can't
     * be sent so the connection must be closed rather than queuing them.
     */
    @Test
    public void testKeyUpdateFloodWithPendingOutputClosesConnection() {
        setOutboundPending();

        try {
            receiveKeyUpdates(FLOOD);
            Assert.fail("Connection not closed after " + engine.getPendingKeyUpdates() +
                    " KeyUpdate responses were queued");
        } catch (IOException ioe) {
            Assert.assertEquals(sm.getString("channel.nio.ssl.handshakeWrapPending"), ioe.getMessage());
        }

        Assert.assertTrue(engine.getMaxPendingKeyUpdates() <= 2);
    }


    /*
     * A single KeyUpdate received while network output is pending is answered
     * with the next write. That write must clear the pending flag so a later
     * KeyUpdate does not close the connection.
     */
    @Test
    public void testDeferredKeyUpdateIsSentWithNextWrite() throws IOException {
        doTestDeferredKeyUpdateIsSentWithNextWrite(false);
    }


    @Test
    public void testDeferredKeyUpdateIsSentWithNextGatheringWrite() throws IOException {
        doTestDeferredKeyUpdateIsSentWithNextWrite(true);
    }


    private void doTestDeferredKeyUpdateIsSentWithNextWrite(boolean gathering) throws IOException {
        setOutboundPending();
        receiveKeyUpdates(1);
        Assert.assertTrue(channel.needHandshakeWrap);
        Assert.assertEquals(1, engine.getPendingKeyUpdates());
        Assert.assertEquals(0, engine.getWrapCount());

        if (gathering) {
            ByteBuffer[] srcs = new ByteBuffer[] { ByteBuffer.wrap(DATA) };
            Assert.assertEquals(DATA.length, channel.write(srcs, 0, srcs.length));
        } else {
            Assert.assertEquals(DATA.length, channel.write(ByteBuffer.wrap(DATA)));
        }

        Assert.assertFalse(channel.needHandshakeWrap);
        Assert.assertEquals(0, engine.getPendingKeyUpdates());

        // Another single KeyUpdate while output is pending must not close the
        // connection
        setOutboundPending();
        receiveKeyUpdates(1);
        Assert.assertTrue(channel.needHandshakeWrap);
    }


    /*
     * A channel is recycled for new connections so a pending flag left by the
     * previous connection must not close the next one.
     */
    @Test
    public void testResetClearsPendingHandshakeWrap() throws IOException {
        setOutboundPending();
        receiveKeyUpdates(1);
        Assert.assertTrue(channel.needHandshakeWrap);

        // New connection
        startConnection();
        Assert.assertFalse(channel.needHandshakeWrap);

        setOutboundPending();
        receiveKeyUpdates(1);
        Assert.assertTrue(channel.needHandshakeWrap);
    }


    private void startConnection() throws IOException {
        channel.reset(serverSideChannel, null);
        // Set the state at the end of a successful TLS handshake
        engine = new TesterKeyUpdateSSLEngine();
        channel.sslEngine = engine;
        channel.handshakeComplete = true;
        channel.netOutBuffer.clear();
        channel.netOutBuffer.limit(0);
    }


    private void setOutboundPending() {
        // Network output that has not yet been flushed
        channel.netOutBuffer.clear();
        channel.netOutBuffer.put((byte) 0);
        channel.netOutBuffer.flip();
    }


    private void receiveKeyUpdates(int count) throws IOException {
        channel.netInBuffer.put(new byte[count]);
        ByteBuffer dst = ByteBuffer.allocate(8192);
        long read;
        if (scatteringRead) {
            read = channel.read(new ByteBuffer[] { dst }, 0, 1);
        } else {
            read = channel.read(dst);
        }
        Assert.assertEquals(0, read);
        Assert.assertEquals(0, channel.netInBuffer.position());
    }


    private static void close(Closeable closeable) {
        if (closeable != null) {
            try {
                closeable.close();
            } catch (IOException ioe) {
                // Ignore
            }
        }
    }
}
