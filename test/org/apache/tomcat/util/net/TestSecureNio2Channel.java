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
import java.lang.reflect.Field;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.ByteBuffer;
import java.nio.channels.AsynchronousServerSocketChannel;
import java.nio.channels.AsynchronousSocketChannel;
import java.nio.channels.CompletionHandler;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collection;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;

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
 * {@link SecureNio2Channel} (CVE-2024-38286). The responses to the client's
 * KeyUpdate messages are queued in the SSLEngine until the server next writes
 * so the length of that queue must be limited.
 */
@RunWith(Parameterized.class)
public class TestSecureNio2Channel {

    private static final StringManager sm = StringManager.getManager(TestSecureNio2Channel.class);

    private static final byte[] DATA = "Hello".getBytes(StandardCharsets.ISO_8859_1);

    // Same value as SecureNio2Channel.HANDSHAKE_WRAP_QUEUE_LENGTH_LIMIT
    private static final int LIMIT = 100;

    private static final int FLOOD = 1000;

    private static final long TIMEOUT_SECONDS = 10;

    enum ReadType {
        FUTURE,
        COMPLETION_HANDLER,
        SCATTERING
    }

    @Parameterized.Parameters(name = "{index}: read[{0}]")
    public static Collection<Object[]> parameters() {
        List<Object[]> parameterSets = new ArrayList<>();

        for (ReadType readType : ReadType.values()) {
            parameterSets.add(new Object[] { readType });
        }

        return parameterSets;
    }


    @Parameter(0)
    public ReadType readType;

    private AsynchronousServerSocketChannel serverChannel;
    private AsynchronousSocketChannel clientChannel;
    private AsynchronousSocketChannel serverSideChannel;
    private SecureNio2Channel channel;
    private TesterKeyUpdateSSLEngine engine;


    @Before
    public void setUp() throws Exception {
        serverChannel = AsynchronousServerSocketChannel.open();
        serverChannel.bind(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0));
        Future<AsynchronousSocketChannel> accepted = serverChannel.accept();
        clientChannel = AsynchronousSocketChannel.open();
        clientChannel.connect(serverChannel.getLocalAddress()).get(TIMEOUT_SECONDS, TimeUnit.SECONDS);
        serverSideChannel = accepted.get(TIMEOUT_SECONDS, TimeUnit.SECONDS);

        channel = new SecureNio2Channel(new SocketBufferHandler(8192, 8192, false), new Nio2Endpoint());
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
     * The queue of KeyUpdate responses must be bounded and the connection
     * closed once the limit is exceeded.
     */
    @Test
    public void testKeyUpdateFloodClosesConnection() throws Exception {
        assertQueueTooLong(receiveKeyUpdates(FLOOD));
        Assert.assertEquals(LIMIT + 1, engine.getMaxPendingKeyUpdates());
    }


    /*
     * The flood is spread across multiple reads.
     */
    @Test
    public void testKeyUpdateFloodAcrossReadsClosesConnection() throws Exception {
        int received = 0;
        Throwable t = null;
        while (t == null && received < FLOOD) {
            t = receiveKeyUpdates(10);
            received += 10;
        }
        assertQueueTooLong(t);
        Assert.assertEquals(LIMIT + 10, received);
        Assert.assertEquals(LIMIT + 1, engine.getMaxPendingKeyUpdates());
    }


    @Test
    public void testKeyUpdatesUpToLimit() throws Exception {
        Assert.assertNull(receiveKeyUpdates(LIMIT));
        Assert.assertEquals(LIMIT, engine.getPendingKeyUpdates());

        assertQueueTooLong(receiveKeyUpdates(1));
    }


    /*
     * Writes include the queued KeyUpdate responses so they must reset the
     * queue length.
     */
    @Test
    public void testWriteResetsQueue() throws Exception {
        Assert.assertNull(receiveKeyUpdates(LIMIT - 10));

        Future<Integer> written = channel.write(ByteBuffer.wrap(DATA));
        Assert.assertEquals(Integer.valueOf(DATA.length), written.get(TIMEOUT_SECONDS, TimeUnit.SECONDS));

        assertQueueResetByWrite();
    }


    @Test
    public void testCompletionHandlerWriteResetsQueue() throws Exception {
        Assert.assertNull(receiveKeyUpdates(LIMIT - 10));

        Result<Integer> result = new Result<>();
        channel.write(ByteBuffer.wrap(DATA), TIMEOUT_SECONDS, TimeUnit.SECONDS, null, result);
        Assert.assertEquals(Integer.valueOf(DATA.length), result.get());

        assertQueueResetByWrite();
    }


    @Test
    public void testGatheringWriteResetsQueue() throws Exception {
        Assert.assertNull(receiveKeyUpdates(LIMIT - 10));

        Result<Long> result = new Result<>();
        ByteBuffer[] srcs = new ByteBuffer[] { ByteBuffer.wrap(DATA) };
        channel.write(srcs, 0, srcs.length, TIMEOUT_SECONDS, TimeUnit.SECONDS, null, result);
        Assert.assertEquals(Long.valueOf(DATA.length), result.get());

        assertQueueResetByWrite();
    }


    /*
     * A channel is recycled for new connections so the queue length of the
     * previous connection must not be carried over to the next one.
     */
    @Test
    public void testResetClearsQueue() throws Exception {
        Assert.assertNull(receiveKeyUpdates(LIMIT - 10));

        // New connection
        startConnection();

        Assert.assertNull(receiveKeyUpdates(LIMIT - 10));
    }


    private void assertQueueResetByWrite() throws Exception {
        Assert.assertEquals(1, engine.getWrapCount());
        Assert.assertEquals(0, engine.getPendingKeyUpdates());

        Assert.assertNull(receiveKeyUpdates(LIMIT - 10));
    }


    private void startConnection() throws Exception {
        channel.reset(serverSideChannel, null);
        // Set the state at the end of a successful TLS handshake
        engine = new TesterKeyUpdateSSLEngine();
        channel.sslEngine = engine;
        Field handshakeComplete = SecureNio2Channel.class.getDeclaredField("handshakeComplete");
        handshakeComplete.setAccessible(true);
        handshakeComplete.setBoolean(channel, true);
        channel.netOutBuffer.clear();
        channel.netOutBuffer.limit(0);
    }


    /*
     * Returns the failure if the read failed, else null.
     */
    private Throwable receiveKeyUpdates(int count) throws Exception {
        channel.netInBuffer.put(new byte[count]);
        ByteBuffer dst = ByteBuffer.allocate(8192);
        long read;
        try {
            switch (readType) {
                case FUTURE: {
                    read = channel.read(dst).get(TIMEOUT_SECONDS, TimeUnit.SECONDS).longValue();
                    break;
                }
                case COMPLETION_HANDLER: {
                    Result<Integer> result = new Result<>();
                    channel.read(dst, TIMEOUT_SECONDS, TimeUnit.SECONDS, null, result);
                    read = result.get().longValue();
                    break;
                }
                case SCATTERING: {
                    Result<Long> result = new Result<>();
                    ByteBuffer[] dsts = new ByteBuffer[] { dst };
                    channel.read(dsts, 0, dsts.length, TIMEOUT_SECONDS, TimeUnit.SECONDS, null, result);
                    read = result.get().longValue();
                    break;
                }
                default:
                    throw new IllegalStateException();
            }
        } catch (ExecutionException ee) {
            return ee;
        }
        Assert.assertEquals(0, read);
        Assert.assertEquals(0, channel.netInBuffer.position());
        return null;
    }


    private static void assertQueueTooLong(Throwable t) {
        Assert.assertNotNull("Connection not closed", t);
        Throwable cause = t;
        while (cause != null && !(cause instanceof IOException)) {
            cause = cause.getCause();
        }
        Assert.assertNotNull(t.toString(), cause);
        Assert.assertEquals(sm.getString("channel.nio.ssl.handshakeWrapQueueTooLong"), cause.getMessage());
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


    private static class Result<V> implements CompletionHandler<V, Void> {

        private final CountDownLatch latch = new CountDownLatch(1);
        private volatile V value;
        private volatile Throwable failure;

        @Override
        public void completed(V result, Void attachment) {
            value = result;
            latch.countDown();
        }

        @Override
        public void failed(Throwable exc, Void attachment) {
            failure = exc;
            latch.countDown();
        }

        public V get() throws InterruptedException, ExecutionException {
            Assert.assertTrue("Operation did not complete", latch.await(TIMEOUT_SECONDS, TimeUnit.SECONDS));
            if (failure != null) {
                throw new ExecutionException(failure);
            }
            return value;
        }
    }
}
