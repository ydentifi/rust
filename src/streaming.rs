//! The stream a streaming call returns.

use std::collections::VecDeque;
use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll};

use futures_core::{FusedStream, Stream};
use futures_util::stream::Fuse;
use futures_util::{FutureExt, StreamExt};
use tokio::sync::watch;
use tokio::time::Instant;

use crate::client::Client;
use crate::error::Error;

type BoxFuture<T> = Pin<Box<dyn Future<Output = T> + Send>>;
type BoxStream<T> = Pin<Box<dyn Stream<Item = T> + Send>>;

/// The items of a streaming call, read with a `Stream` combinator such as
/// `next` of `futures::StreamExt` or `tokio_stream::StreamExt`.
///
/// The call starts at the first read, and an error ends the stream after it
/// is returned; a stream that has ended returns `None` however often it is
/// read. The stream keeps its client's connection open, whether or not the
/// client is still held. Dropping the stream ends the call: the server is
/// told that it ended.
#[must_use = "a stream makes its call only when it is read"]
pub struct Streaming<T> {
    inner: Fuse<BoxStream<Result<T, Error>>>,
}

impl<T> fmt::Debug for Streaming<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Streaming").finish_non_exhaustive()
    }
}

impl<T> Stream for Streaming<T> {
    type Item = Result<T, Error>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        self.inner.poll_next_unpin(cx)
    }
}

impl<T> FusedStream for Streaming<T> {
    fn is_terminated(&self) -> bool {
        self.inner.is_terminated()
    }
}

/// What a stream needs to start its call: the gRPC stream of the call's
/// messages, and the instant the call ends at, if any.
pub(crate) struct Started<M> {
    pub(crate) messages: BoxFuture<Result<tonic::Streaming<M>, Error>>,
    pub(crate) deadline: Option<Instant>,
}

/// A call the server has answered: its messages, and what the stream holds
/// for the caller.
struct Reading<M, T, C> {
    messages: BoxStream<Result<M, tonic::Status>>,
    held: Held<T, C>,
    deadline: Option<Instant>,
    closed: watch::Receiver<bool>,
    /// The client the stream belongs to, kept while the stream reads.
    _owner: Client,
}

/// What a stream holds for the caller: the items converted from the
/// messages received that the caller has not read, and the error that ends
/// the stream after them, or whether the server ended it.
struct Held<T, C> {
    pending: VecDeque<T>,
    failure: Option<Error>,
    /// Whether the server ended the stream, read with the messages that
    /// came before the deadline or the close; the stream ends after the
    /// pending items.
    ended: bool,
    convert: C,
}

impl<T: Send + 'static> Streaming<T> {
    /// Returns the stream of a call of `owner` that `start` makes at the
    /// first read, keeping `owner` while the stream reads. Each message of
    /// the server is converted into items, and an error after them; the
    /// stream ends with an error at its deadline, or when the client is
    /// closed, after the messages already received.
    pub(crate) fn new<M, C>(
        owner: Client,
        start: impl FnOnce() -> Result<Started<M>, Error> + Send + 'static,
        convert: C,
    ) -> Self
    where
        M: Send + 'static,
        C: FnMut(M) -> (Vec<T>, Option<Error>) + Send + 'static,
    {
        let mut closed = owner.closed_signal();
        let opened = async move {
            let opened = open(start, &mut closed).await;
            (opened, closed, owner, convert)
        };
        let inner: BoxStream<Result<T, Error>> =
            Box::pin(futures_util::stream::once(opened).flat_map(
                |(opened, closed, owner, convert)| match opened {
                    Ok((messages, deadline)) => {
                        let reading = Reading {
                            messages: Box::pin(messages),
                            held: Held::new(convert),
                            deadline,
                            closed,
                            _owner: owner,
                        };
                        futures_util::stream::unfold(Some(reading), next).left_stream()
                    }
                    Err(err) => futures_util::stream::iter([Err(err)]).right_stream(),
                },
            ));
        Streaming {
            inner: inner.fuse(),
        }
    }
}

/// Starts the call and waits for the server's answer: its messages, and the
/// instant the call ends at.
async fn open<M>(
    start: impl FnOnce() -> Result<Started<M>, Error>,
    closed: &mut watch::Receiver<bool>,
) -> Result<(tonic::Streaming<M>, Option<Instant>), Error> {
    if *closed.borrow_and_update() {
        return Err(Error::closed());
    }
    let started = start()?;
    let messages = until_closed_or_deadline(closed, started.deadline, started.messages).await?;
    Ok((messages, started.deadline))
}

/// Returns the stream's next item and the state after it. An item that ends
/// the stream is returned with no state, and the read after it gets `None`.
async fn next<M, T, C>(
    state: Option<Reading<M, T, C>>,
) -> Option<(Result<T, Error>, Option<Reading<M, T, C>>)>
where
    C: FnMut(M) -> (Vec<T>, Option<Error>),
{
    let mut state = state?;
    loop {
        match state.held.next() {
            Next::Item(item) => return Some((Ok(item), Some(state))),
            Next::Failure(failure) => return Some((Err(failure), None)),
            Next::End => return None,
            Next::Read => {}
        }
        match read(&mut state).await {
            Read::Message(Ok(Some(message))) => state.held.accept(message),
            Read::Message(Ok(None)) => return None,
            Read::Message(Err(err)) => return Some((Err(err), None)),
            Read::Closed => state.drain(Cut::Closed),
            Read::DeadlinePassed => state.drain(Cut::Deadline),
        }
    }
}

/// What cut a stream short before the server ended it.
#[derive(Clone, Copy)]
enum Cut {
    Deadline,
    Closed,
}

/// What a stream yields next from what it holds.
enum Next<T> {
    Item(T),
    /// The error that ends the stream.
    Failure(Error),
    /// The end of a stream that the server ended.
    End,
    /// Nothing is held: the next message is read.
    Read,
}

/// What a read of a stream's messages, made without waiting, found.
enum Received<M> {
    Message(M),
    /// The failure that ended the messages, converted.
    Failure(Error),
    /// The server's end of the stream.
    End,
    /// Nothing that had arrived.
    Nothing,
}

/// What a wait for a stream's next message ended with.
enum Read<M> {
    /// The next message, `None` when the server ended the stream, or the
    /// failure that ended it.
    Message(Result<Option<M>, Error>),
    Closed,
    DeadlinePassed,
}

/// Waits for the stream's next message, unless the client is closed or the
/// deadline passes first; both are checked before the message is.
async fn read<M, T, C>(state: &mut Reading<M, T, C>) -> Read<M> {
    let deadline = state.deadline;
    let Reading {
        messages, closed, ..
    } = state;
    let message = async {
        match messages.next().await {
            Some(Ok(message)) => Ok(Some(message)),
            // The server answered the call before this failure.
            Some(Err(status)) => Err(Error::from_status(status)
                .after_answer()
                .at_deadline(deadline.map(Instant::into_std))),
            None => Ok(None),
        }
    };
    tokio::select! {
        biased;
        Ok(_) = closed.wait_for(|closed| *closed) => Read::Closed,
        () = sleep_until(deadline) => Read::DeadlinePassed,
        message = message => Read::Message(message),
    }
}

impl<M, T, C> Reading<M, T, C>
where
    C: FnMut(M) -> (Vec<T>, Option<Error>),
{
    /// Takes, once the deadline has passed or the client is closed, the
    /// messages the transport had received, without waiting for more, as
    /// [`Held::cut`] says.
    fn drain(&mut self, cut: Cut) {
        let deadline = self.deadline.map(Instant::into_std);
        loop {
            let received = match self.messages.next().now_or_never() {
                Some(Some(Ok(message))) => Received::Message(message),
                Some(Some(Err(status))) => Received::Failure(
                    Error::from_status(status)
                        .after_answer()
                        .at_deadline(deadline),
                ),
                Some(None) => Received::End,
                None => Received::Nothing,
            };
            if !self.held.cut(cut, received) {
                return;
            }
        }
    }
}

impl<T, C> Held<T, C> {
    fn new(convert: C) -> Self {
        Held {
            pending: VecDeque::new(),
            failure: None,
            ended: false,
            convert,
        }
    }

    /// Returns what the stream yields next: the pending items, in order,
    /// then the error after them, or the end when the server ended the
    /// stream.
    fn next(&mut self) -> Next<T> {
        if let Some(item) = self.pending.pop_front() {
            return Next::Item(item);
        }
        if let Some(failure) = self.failure.take() {
            return Next::Failure(failure);
        }
        if self.ended {
            return Next::End;
        }
        Next::Read
    }

    /// Converts a message into the items to yield, and the error that ends
    /// the stream after them, if any.
    fn accept<M>(&mut self, message: M)
    where
        C: FnMut(M) -> (Vec<T>, Option<Error>),
    {
        let (items, failure) = (self.convert)(message);
        self.pending.extend(items);
        self.failure = failure;
    }

    /// Takes what a read made without waiting found after `cut`, and
    /// returns whether to read again. The messages received are yielded
    /// before the error of the cut, with which the stream ends at the first
    /// message the client has not received; a stream the server had ended
    /// ends without one. Past the deadline, a failure received first is its
    /// error instead; after the close, it is the close's.
    fn cut<M>(&mut self, cut: Cut, received: Received<M>) -> bool
    where
        C: FnMut(M) -> (Vec<T>, Option<Error>),
    {
        match received {
            Received::Message(message) => {
                self.accept(message);
                self.failure.is_none()
            }
            Received::Failure(failure) => {
                self.failure = Some(match cut {
                    Cut::Deadline => failure,
                    Cut::Closed => Error::closed(),
                });
                false
            }
            Received::End => {
                self.ended = true;
                false
            }
            Received::Nothing => {
                self.failure = Some(match cut {
                    Cut::Deadline => Error::deadline_exceeded(),
                    Cut::Closed => Error::closed(),
                });
                false
            }
        }
    }
}

/// Waits for `event`, unless the client is closed or the deadline passes
/// first; both are checked before `event` is polled.
async fn until_closed_or_deadline<E>(
    closed: &mut watch::Receiver<bool>,
    deadline: Option<Instant>,
    event: impl Future<Output = Result<E, Error>>,
) -> Result<E, Error> {
    tokio::select! {
        biased;
        Ok(_) = closed.wait_for(|closed| *closed) => Err(Error::closed()),
        () = sleep_until(deadline) => Err(Error::deadline_exceeded()),
        event = event => event,
    }
}

/// Waits until the deadline, or for ever when there is none.
async fn sleep_until(deadline: Option<Instant>) {
    match deadline {
        Some(deadline) => tokio::time::sleep_until(deadline).await,
        None => std::future::pending().await,
    }
}

#[cfg(test)]
mod tests {
    use futures_core::FusedStream;
    use futures_util::StreamExt;

    use super::{Cut, Held, Next, Received, Started, Streaming};
    use crate::client::Client;
    use crate::error::{Error, ErrorKind};

    #[tokio::test]
    async fn a_stream_that_ended_stays_ended() {
        let mut stream: Streaming<u32> = Streaming::new(
            Client::for_tests(),
            || -> Result<Started<u32>, Error> { Err(Error::invalid_argument("refused")) },
            |m: u32| (vec![m], None),
        );
        assert_eq!(
            stream.next().await.unwrap().unwrap_err().kind(),
            ErrorKind::InvalidArgument
        );
        for _ in 0..3 {
            assert!(stream.next().await.is_none());
        }
        assert!(stream.is_terminated());
        assert_eq!(format!("{stream:?}"), "Streaming { .. }");
    }

    #[tokio::test]
    async fn a_closed_client_never_starts_the_call() {
        let client = Client::for_tests();
        client.close();
        let mut stream: Streaming<u32> = Streaming::new(
            client,
            || -> Result<Started<u32>, Error> { panic!("the call started") },
            |m: u32| (vec![m], None),
        );
        let err = stream.next().await.unwrap().unwrap_err();
        assert_eq!(err.kind(), ErrorKind::Cancelled);
        assert!(stream.next().await.is_none());
    }

    type Convert = fn(u32) -> (Vec<u32>, Option<Error>);

    /// What a stream holds whose message `m` becomes the items `m` and
    /// `m + 1`; the message 7 also carries an error.
    fn holding() -> Held<u32, Convert> {
        Held::new(|m| {
            let failure = (m == 7).then(|| Error::invalid_argument("the summary is refused"));
            (vec![m, m + 1], failure)
        })
    }

    /// What the stream yields from what `held` holds, as the stream reads
    /// it: the items, then its end, `Ok` at the server's end and the error
    /// otherwise; `None` when the next message is read first.
    fn yielded(held: &mut Held<u32, Convert>) -> (Vec<u32>, Option<Result<(), Error>>) {
        let mut items = Vec::new();
        loop {
            match held.next() {
                Next::Item(item) => items.push(item),
                Next::Failure(err) => return (items, Some(Err(err))),
                Next::End => return (items, Some(Ok(()))),
                Next::Read => return (items, None),
            }
        }
    }

    /// The kind of the error that ends what was yielded.
    fn error_kind(end: Option<Result<(), Error>>) -> ErrorKind {
        end.expect("the stream goes on")
            .expect_err("the stream ends without an error")
            .kind()
    }

    #[test]
    fn items_come_in_order_and_an_error_after_the_items_of_its_message() {
        let mut held = holding();
        assert!(
            matches!(held.next(), Next::Read),
            "nothing is held at first"
        );
        held.accept(1);
        let (items, end) = yielded(&mut held);
        assert_eq!(items, [1, 2]);
        assert!(end.is_none(), "{end:?}");
        held.accept(7);
        let (items, end) = yielded(&mut held);
        assert_eq!(items, [7, 8]);
        let err = end.unwrap().unwrap_err();
        assert_eq!(err.to_string(), "the summary is refused");
    }

    /// After the close, the items the caller has not read and the messages
    /// the transport had received are yielded, in order, before
    /// `Cancelled`; a stream the server had ended ends without an error,
    /// and a failure received after the close is the close's.
    #[test]
    fn the_messages_received_before_the_close_come_before_its_error() {
        let read_one = || {
            let mut held = holding();
            held.accept(1);
            assert!(matches!(held.next(), Next::Item(1)));
            held
        };

        let mut held = read_one();
        assert!(held.cut(Cut::Closed, Received::Message(3)));
        assert!(!held.cut(Cut::Closed, Received::Nothing));
        let (items, end) = yielded(&mut held);
        assert_eq!(items, [2, 3, 4]);
        assert_eq!(error_kind(end), ErrorKind::Cancelled);

        let mut held = read_one();
        assert!(held.cut(Cut::Closed, Received::Message(3)));
        assert!(!held.cut(Cut::Closed, Received::End));
        let (items, end) = yielded(&mut held);
        assert_eq!(items, [2, 3, 4]);
        assert!(matches!(end, Some(Ok(()))), "{end:?}");

        let mut held = read_one();
        assert!(!held.cut(Cut::Closed, Received::Failure(Error::deadline_exceeded())));
        let (items, end) = yielded(&mut held);
        assert_eq!(items, [2]);
        assert_eq!(error_kind(end), ErrorKind::Cancelled);
    }

    /// Once the deadline has passed, the messages the transport had
    /// received are yielded, in order, before its error.
    #[test]
    fn the_messages_received_before_the_deadline_come_before_its_error() {
        let mut held = holding();
        assert!(held.cut(Cut::Deadline, Received::Message(1)));
        assert!(held.cut(Cut::Deadline, Received::Message(3)));
        assert!(!held.cut(Cut::Deadline, Received::Nothing));
        let (items, end) = yielded(&mut held);
        assert_eq!(items, [1, 2, 3, 4]);
        assert_eq!(error_kind(end), ErrorKind::DeadlineExceeded);

        // A stream the server had ended before the deadline ends without
        // an error.
        let mut held = holding();
        assert!(held.cut(Cut::Deadline, Received::Message(1)));
        assert!(!held.cut(Cut::Deadline, Received::End));
        let (items, end) = yielded(&mut held);
        assert_eq!(items, [1, 2]);
        assert!(matches!(end, Some(Ok(()))), "{end:?}");

        // A conversion that fails ends the stream with its own error, and
        // no message after it is taken.
        let mut held = holding();
        assert!(!held.cut(Cut::Deadline, Received::Message(7)));
        let (items, end) = yielded(&mut held);
        assert_eq!(items, [7, 8]);
        assert_eq!(error_kind(end), ErrorKind::InvalidArgument);

        // A failure received first is the error of the stream.
        let mut held = holding();
        assert!(!held.cut(
            Cut::Deadline,
            Received::Failure(Error::malformed("unreadable"))
        ));
        let (items, end) = yielded(&mut held);
        assert!(items.is_empty());
        assert_eq!(error_kind(end), ErrorKind::MalformedResponse);
    }
}
