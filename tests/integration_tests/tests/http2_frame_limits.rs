/*
 *
 * Copyright 2025 gRPC authors.
 *
 * Permission is hereby granted, free of charge, to any person obtaining a copy
 * of this software and associated documentation files (the "Software"), to
 * deal in the Software without restriction, including without limitation the
 * rights to use, copy, modify, merge, publish, distribute, sublicense, and/or
 * sell copies of the Software, and to permit persons to whom the Software is
 * furnished to do so, subject to the following conditions:
 *
 * The above copyright notice and this permission notice shall be included in
 * all copies or substantial portions of the Software.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
 * FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
 * AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
 * LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING
 * FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS
 * IN THE SOFTWARE.
 *
 */

//! The server's DATA frame limits close the connection with `GOAWAY(ENHANCE_YOUR_CALM)`.

use std::{
    pin::Pin,
    task::{Context, Poll},
    time::Duration,
};

use bytes::Bytes;
use integration_tests::pb::{
    test_bidi_stream_server::{TestBidiStream, TestBidiStreamServer},
    InputStream, OutputStream,
};
use tokio::net::{TcpListener, TcpStream};
use tokio_stream::Stream;
use tonic::{transport::Server, Request, Response, Status, Streaming};

/// A bidi call that holds its input unread, so every DATA frame stays buffered.
struct Unread;

#[tonic::async_trait]
impl TestBidiStream for Unread {
    type BidiCallStream = HeldInput;

    async fn bidi_call(
        &self,
        request: Request<Streaming<InputStream>>,
    ) -> Result<Response<Self::BidiCallStream>, Status> {
        Ok(Response::new(HeldInput {
            _input: request.into_inner(),
        }))
    }
}

/// A response stream that never yields and keeps the call's input alive and unread.
struct HeldInput {
    _input: Streaming<InputStream>,
}

impl Stream for HeldInput {
    type Item = Result<OutputStream, Status>;

    fn poll_next(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        Poll::Pending
    }
}

/// Serves `Unread` with `server` and sends `frames` DATA frames on one bidi call from a raw
/// HTTP/2 client, returning how the client's connection ended.
async fn send_frames(server: Server, frames: usize, payload: &'static [u8]) -> h2::Error {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let incoming = tonic::transport::server::TcpIncoming::from(listener);
    let mut server = server;
    let serving = tokio::spawn(
        server
            .add_service(TestBidiStreamServer::new(Unread))
            .serve_with_incoming(incoming),
    );

    let tcp = TcpStream::connect(addr).await.unwrap();
    let (mut client, connection) = h2::client::handshake(tcp).await.unwrap();
    let connection = tokio::spawn(connection);
    let request = http::Request::post(format!("http://{addr}/stream.TestBidiStream/BidiCall"))
        .header("content-type", "application/grpc")
        .header("te", "trailers")
        .body(())
        .unwrap();
    let (_response, mut stream) = client.send_request(request, false).unwrap();
    for _ in 0..frames {
        stream
            .send_data(Bytes::from_static(payload), false)
            .unwrap();
    }

    let ended = tokio::time::timeout(Duration::from_secs(5), connection)
        .await
        .expect("the server did not close the connection")
        .unwrap();
    serving.abort();
    ended.expect_err("the connection ended without an error")
}

#[tokio::test]
async fn data_frame_budget_closes_the_connection() {
    // Each one-byte frame is charged 255 bytes of the 512-byte budget.
    let error = send_frames(Server::builder().http2_data_frame_budget(512), 3, b"a").await;
    assert_eq!(error.reason(), Some(h2::Reason::ENHANCE_YOUR_CALM));
}

#[tokio::test]
async fn max_empty_data_frames_closes_the_connection() {
    // The stream's allowance, then the configured 3, then one more.
    let error = send_frames(Server::builder().http2_max_empty_data_frames(3), 5, b"").await;
    assert_eq!(error.reason(), Some(h2::Reason::ENHANCE_YOUR_CALM));
}
