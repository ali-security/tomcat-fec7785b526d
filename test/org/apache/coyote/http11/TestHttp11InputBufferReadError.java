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
package org.apache.coyote.http11;

import java.io.IOException;
import java.lang.reflect.Field;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;

import org.junit.Assert;
import org.junit.Test;

import org.apache.coyote.Request;
import org.apache.tomcat.util.http.parser.HttpParser;
import org.apache.tomcat.util.net.ApplicationBufferHandler;
import org.apache.tomcat.util.net.SocketWrapperBase;
import org.easymock.EasyMock;
import org.easymock.IAnswer;

/**
 * Regression tests for CVE-2024-21733. When the socket read used to fill the
 * HTTP/1.1 input buffer failed, the buffer was left with its limit at its
 * capacity. The next read of the request body (for example the read triggered
 * after {@code isReady()} / {@code available()} reported data following a
 * failed non-blocking read) then returned whatever bytes were left in the
 * buffer from previous requests on the connection instead of reporting the
 * error.
 */
public class TestHttp11InputBufferReadError {

    private static final int HEADER_BUFFER_SIZE = 8192;
    private static final int SOCKET_BUFFER_SIZE = 8192;

    /*
     * Marker for data from a previous request that is still present in the
     * buffer's backing array.
     */
    private static final byte STALE = (byte) 'S';

    /*
     * End of the current request's headers in the buffer.
     */
    private static final int END = 100;


    @Test
    public void testReadErrorDoesNotExposeStaleData() throws Exception {
        SocketWrapperBase<?> wrapper = createWrapper(new IAnswer<Integer>() {
            @Override
            public Integer answer() throws Throwable {
                throw new IOException("Connection reset by peer");
            }
        });
        Http11InputBuffer inputBuffer = createInputBuffer(wrapper);
        TesterBufferHandler handler = new TesterBufferHandler();

        // First read of the body fails
        assertReadFails(inputBuffer, handler);

        // A subsequent read must not return data left over from previous
        // requests
        assertReadFails(inputBuffer, handler);
    }


    @Test
    public void testPartialReadErrorDoesNotExposeStaleData() throws Exception {
        final byte[] partial = "abc".getBytes(StandardCharsets.ISO_8859_1);
        SocketWrapperBase<?> wrapper = createWrapper(new IAnswer<Integer>() {
            @Override
            public Integer answer() throws Throwable {
                ByteBuffer to = (ByteBuffer) EasyMock.getCurrentArguments()[1];
                to.put(partial);
                throw new IOException("Connection reset by peer");
            }
        });
        Http11InputBuffer inputBuffer = createInputBuffer(wrapper);
        TesterBufferHandler handler = new TesterBufferHandler();

        assertReadFails(inputBuffer, handler);

        // Only the bytes actually received may be returned...
        int read = inputBuffer.doRead(handler);
        if (read > 0) {
            Assert.assertTrue("Stale data returned: " + read + " bytes", read <= partial.length);
            byte[] data = new byte[read];
            handler.getByteBuffer().get(data);
            Assert.assertArrayEquals(Arrays.copyOf(partial, read), data);
        }

        // ... followed by the error
        assertReadFails(inputBuffer, handler);
    }


    /*
     * Some error conditions (e.g. NIO2) result in the position being reset to
     * zero which also invalidates the mark.
     * https://bz.apache.org/bugzilla/show_bug.cgi?id=65677
     */
    @Test
    public void testReadErrorWithPositionResetDoesNotExposeStaleData() throws Exception {
        SocketWrapperBase<?> wrapper = createWrapper(new IAnswer<Integer>() {
            @Override
            public Integer answer() throws Throwable {
                ByteBuffer to = (ByteBuffer) EasyMock.getCurrentArguments()[1];
                to.position(0);
                throw new IOException("Connection reset by peer");
            }
        });
        Http11InputBuffer inputBuffer = createInputBuffer(wrapper);
        TesterBufferHandler handler = new TesterBufferHandler();

        // The original IOException must be reported (not an
        // InvalidMarkException) ...
        assertReadFails(inputBuffer, handler);

        // ... and the buffer must not expose any previous data
        assertReadFails(inputBuffer, handler);
    }


    /*
     * Negative control. A successful read must still return the data read.
     */
    @Test
    public void testSuccessfulRead() throws Exception {
        final byte[] body = "hello".getBytes(StandardCharsets.ISO_8859_1);
        SocketWrapperBase<?> wrapper = createWrapper(new IAnswer<Integer>() {
            @Override
            public Integer answer() throws Throwable {
                ByteBuffer to = (ByteBuffer) EasyMock.getCurrentArguments()[1];
                to.put(body);
                return Integer.valueOf(body.length);
            }
        });
        Http11InputBuffer inputBuffer = createInputBuffer(wrapper);
        TesterBufferHandler handler = new TesterBufferHandler();

        int read = inputBuffer.doRead(handler);
        Assert.assertEquals(body.length, read);
        byte[] data = new byte[read];
        handler.getByteBuffer().get(data);
        Assert.assertArrayEquals(body, data);
    }


    private static void assertReadFails(Http11InputBuffer inputBuffer, TesterBufferHandler handler) {
        int read;
        try {
            read = inputBuffer.doRead(handler);
        } catch (IOException expected) {
            return;
        }
        String data = "";
        if (read > 0) {
            byte[] bytes = new byte[Math.min(read, 32)];
            handler.getByteBuffer().get(bytes);
            data = new String(bytes, StandardCharsets.ISO_8859_1);
        }
        Assert.fail("Read returned [" + read + "] bytes starting [" + data + "] rather than an IOException");
    }


    private static SocketWrapperBase<?> createWrapper(IAnswer<Integer> readAnswer) throws IOException {
        SocketWrapperBase<?> wrapper = EasyMock.createMock(SocketWrapperBase.class);
        EasyMock.expect(Integer.valueOf(wrapper.read(EasyMock.anyBoolean(),
                EasyMock.anyObject(ByteBuffer.class)))).andAnswer(readAnswer).anyTimes();
        EasyMock.replay(wrapper);
        return wrapper;
    }


    private static Http11InputBuffer createInputBuffer(SocketWrapperBase<?> wrapper) throws Exception {
        Http11InputBuffer inputBuffer = new Http11InputBuffer(new Request(), HEADER_BUFFER_SIZE, false,
                new HttpParser(null, null));

        // The connection has previously been used for other requests. The
        // data from those requests is still present in the buffer.
        byte[] backing = new byte[HEADER_BUFFER_SIZE + SOCKET_BUFFER_SIZE];
        Arrays.fill(backing, STALE);
        ByteBuffer byteBuffer = ByteBuffer.wrap(backing);
        // The headers of the current request have been parsed and all the
        // body data received so far has been read.
        byteBuffer.position(END);
        byteBuffer.limit(END);
        inputBuffer.setByteBuffer(byteBuffer);

        setField(inputBuffer, "wrapper", wrapper);
        setField(inputBuffer, "parsingHeader", Boolean.FALSE);
        setField(inputBuffer, "end", Integer.valueOf(END));

        return inputBuffer;
    }


    private static void setField(Object target, String name, Object value) throws Exception {
        Field f = Http11InputBuffer.class.getDeclaredField(name);
        f.setAccessible(true);
        f.set(target, value);
    }


    private static class TesterBufferHandler implements ApplicationBufferHandler {

        private ByteBuffer byteBuffer;

        @Override
        public void setByteBuffer(ByteBuffer buffer) {
            byteBuffer = buffer;
        }

        @Override
        public ByteBuffer getByteBuffer() {
            return byteBuffer;
        }

        @Override
        public void expand(int size) {
            // NO-OP
        }
    }
}
