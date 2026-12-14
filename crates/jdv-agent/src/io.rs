//! Agent I/O over the local channel, framed on `jdv_proto::local_channel`'s closed tables: the local
//! socket's reader thread, its writer and the monotonic clock (spec/local-channel.md §2, §3). No `unsafe`.

use std::io::{self, Read, Write};
use std::sync::mpsc::{Receiver, SyncSender, sync_channel};
use std::thread::{self, JoinHandle};

use jdv_proto::header::{FLAG_CBOR, HEADER_LEN, Header, HeaderError};
use jdv_proto::local_channel::{self, LocalDirection, LocalType};
use jdv_proto::message_type;

/// Depth of the local channel reader's queue.
pub const INBOX_DEPTH: usize = 256;

/// One message from jdvd: its row of the jdvd → agent table, body not yet decoded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Message {
    pub ty: &'static LocalType,
    pub body: Vec<u8>,
}

/// Why reading or writing failed. Any of these ends the agent with a non-zero exit.
#[derive(Debug)]
pub enum IoError {
    /// The stream ended inside a header.
    PartialHeader,
    /// The stream ended inside a body.
    PartialBody,
    /// The header failed validation.
    Malformed(HeaderError),
    /// The body to send exceeds the channel's limit.
    TooLarge,
    Io(io::Error),
}

impl std::fmt::Display for IoError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            IoError::PartialHeader => write!(f, "stream ended inside a header"),
            IoError::PartialBody => write!(f, "stream ended inside a body"),
            IoError::Malformed(e) => write!(f, "malformed message: {e:?}"),
            IoError::TooLarge => write!(f, "body exceeds the channel limit"),
            IoError::Io(e) => write!(f, "i/o error: {e}"),
        }
    }
}

impl From<io::Error> for IoError {
    fn from(e: io::Error) -> Self {
        IoError::Io(e)
    }
}

/// Reads until `buf` is full. Returns how many bytes were read (less only at EOF).
fn read_full<R: Read>(r: &mut R, buf: &mut [u8]) -> io::Result<usize> {
    let mut n = 0;
    while n < buf.len() {
        match r.read(&mut buf[n..]) {
            Ok(0) => break,
            Ok(k) => n += k,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(n)
}

/// Reads the next message. `Ok(None)` is a clean EOF at a message boundary. A header outside the
/// closed jdvd → agent table is an error, never skipped, before the body is allocated.
pub fn read_message<R: Read>(r: &mut R) -> Result<Option<Message>, IoError> {
    let mut hb = [0u8; HEADER_LEN];
    match read_full(r, &mut hb)? {
        0 => return Ok(None),
        HEADER_LEN => {}
        _ => return Err(IoError::PartialHeader),
    }
    let header = Header::decode(&hb).map_err(IoError::Malformed)?;
    let ty = local_channel::validate_header(LocalDirection::JdvdToAgent, &header)
        .map_err(IoError::Malformed)?;
    // Within the row's limit, so at most a clipboard body.
    let mut body = vec![0u8; header.length as usize];
    if read_full(r, &mut body)? != body.len() {
        return Err(IoError::PartialBody);
    }
    Ok(Some(Message { ty, body }))
}

fn pump<R: Read>(mut r: R, tx: &SyncSender<Message>) -> Result<(), IoError> {
    while let Some(m) = read_message(&mut r)? {
        if tx.send(m).is_err() {
            break; // receiver gone: the agent is shutting down
        }
    }
    Ok(())
}

/// Starts the reader thread. The channel closes at EOF or on error; join the handle to learn
/// which. An error is logged to stderr before the thread ends; the caller exits non-zero.
pub fn spawn_reader<R: Read + Send + 'static>(
    r: R,
) -> (Receiver<Message>, JoinHandle<Result<(), IoError>>) {
    let (tx, rx) = sync_channel(INBOX_DEPTH);
    let handle = thread::spawn(move || {
        let res = pump(r, &tx);
        if let Err(e) = &res {
            eprintln!("jdv-agent: local channel: {e}");
        }
        res
    });
    (rx, handle)
}

/// Writes one `video_frame` (channel 1, 8 MiB limit).
pub fn write_video_frame<W: Write>(w: &mut W, body: &[u8]) -> Result<(), IoError> {
    write_local(w, message_type::VIDEO_FRAME, body)
}

/// Writes one agent → jdvd message of type `id`, with the channel, flags and body limit of its
/// row; a type outside that table is refused. Header then body, so the body is not copied.
pub fn write_local<W: Write>(w: &mut W, id: u16, body: &[u8]) -> Result<(), IoError> {
    let ty = local_channel::table(LocalDirection::AgentToJdvd)
        .iter()
        .find(|t| t.id == id);
    let ty = ty.ok_or(IoError::Malformed(HeaderError::WrongChannelOrDir))?;
    if body.len() > ty.limit as usize {
        return Err(IoError::TooLarge);
    }
    let header = Header {
        channel: ty.channel,
        message_type: id,
        flags: if ty.cbor { FLAG_CBOR } else { 0 },
        length: body.len() as u32, // <= the row's limit, checked above
    };
    w.write_all(&header.encode())?;
    w.write_all(body)?;
    w.flush()?;
    Ok(())
}

/// A jdvd → agent message of type `id` with `body`, for tests: its row of the table.
#[cfg(test)]
pub(crate) fn msg(id: u16, body: Vec<u8>) -> Message {
    let ty = jdv_proto::testing::local_type(LocalDirection::JdvdToAgent, id);
    Message { ty, body }
}

#[cfg(windows)]
pub use crate::windows::platform::monotonic_us;
#[cfg(unix)]
pub use jdv_clock::monotonic_us;

#[cfg(test)]
mod tests {
    use super::*;
    use jdv_proto::local_channel::{Ack, Backpressure, Codec, LayoutReport, LocalKeyframeRequest};
    use jdv_proto::local_channel::{Ready, Start, Started};
    use std::io::Cursor;

    fn hex(s: &str) -> Vec<u8> {
        let b = s.split_whitespace().map(|b| u8::from_str_radix(b, 16));
        b.collect::<Result<_, _>>().unwrap()
    }

    // The golden vectors of crates/jdv-proto/src/local.rs, header plus body.
    const ACK: &str = "00 05 7f 00 18 00 00 00 01 00 00 00 00 00 00 00 \
        02 00 00 00 00 00 00 00 03 00 00 00 00 00 00 00";
    const START: &str = "00 01 7f 01 32 00 00 00 a4 65 65 70 6f 63 68 01 65 63 6f 64 65 63 64 \
        68 32 36 34 6f 6d 61 78 5f 62 69 74 72 61 74 65 5f 62 70 73 1a 01 31 2d 00 67 6d 61 78 \
        5f 66 70 73 18 1e";
    const TILE_DROPPED: &str = "00 06 7f 00 08 00 00 00 07 00 00 00 00 00 00 00";
    const FROM_JDVD: [(&str, &str); 7] = [
        ("backpressure", "00 00 7f 00 01 00 00 00 01"),
        ("pause", "00 02 7f 00 00 00 00 00"),
        ("shutdown", "00 03 7f 00 00 00 00 00"),
        ("local_keyframe_request", "00 04 7f 00 02 00 00 00 02 00"),
        ("relayed_frame_ack", ACK),
        ("tile_dropped", TILE_DROPPED),
        ("start", START),
    ];
    const READY: &str = "00 07 7f 01 20 00 00 00 a2 70 70 72 6f 74 6f 63 6f 6c 5f 76 65 72 73 69 6f 6e 01 \
        66 63 6f 64 65 63 73 81 64 68 32 36 34";
    const STARTED: &str = "00 08 7f 01 08 00 00 00 a1 65 65 70 6f 63 68 01";
    const LAYOUT_REPORT: &str = "00 10 7f 01 0b 00 00 00 a1 68 6d 6f 6e 69 74 6f 72 73 80";

    fn read(v: &str) -> Message {
        read_message(&mut Cursor::new(hex(v))).unwrap().unwrap()
    }

    /// The header error that `read_message` gives for `v`.
    fn malformed(v: &str) -> HeaderError {
        match read_message(&mut Cursor::new(hex(v))) {
            Err(IoError::Malformed(e)) => e,
            r => panic!("{v}: {r:?}"),
        }
    }

    #[test]
    fn reads_each_jdvd_type_from_its_vector() {
        for (name, v) in FROM_JDVD {
            assert_eq!(read(v).ty.name, name);
        }
        let b = read(FROM_JDVD[0].1).body;
        assert_eq!(Backpressure::decode(&b), Ok(Backpressure::Full));
        let k = LocalKeyframeRequest::decode(&read(FROM_JDVD[3].1).body);
        assert_eq!(k, Ok(LocalKeyframeRequest { monitor_id: 2 }));
        let a = Ack::decode(&read(ACK).body).unwrap();
        let got = (a.frame_seq, a.client_decoded_us, a.jdvd_recv_us);
        assert_eq!(got, (1, 2, 3));
        let s = Start::decode(&read(START).body).unwrap();
        assert_eq!((s.epoch, s.codec, s.max_fps), (1, Codec::H264, 30));
    }

    #[test]
    fn writes_each_agent_type_as_its_vector() {
        let ready = Ready {
            protocol_version: 1,
            codecs: vec![Codec::H264],
            audio: vec![],
        };
        let layout = LayoutReport { monitors: vec![] };
        for (id, body, v) in [
            (0x7F07, ready.encode(), READY),
            (0x7F08, Started { epoch: 1 }.encode(), STARTED),
            (0x7F10, layout.encode(), LAYOUT_REPORT),
        ] {
            let mut out = Vec::new();
            write_local(&mut out, id, &body).unwrap();
            assert_eq!(out, hex(v));
        }
        // jdvd-only and unknown types, and an over-limit body, are refused before writing.
        let mut out = Vec::new();
        assert!(write_local(&mut out, 0x7F05, &[0; 24]).is_err());
        assert!(write_local(&mut out, 0x7F09, &[]).is_err());
        let r = write_local(&mut out, 0x7F08, &[0; 65]);
        assert!(matches!(r, Err(IoError::TooLarge)));
        assert!(out.is_empty());
    }

    #[test]
    fn rejects_malformed() {
        let bad = |b: Vec<u8>| read_message(&mut Cursor::new(b)).unwrap_err();
        assert!(matches!(bad(vec![0; 5]), IoError::PartialHeader));
        let mut b = hex(ACK);
        b.truncate(HEADER_LEN + 3);
        assert!(matches!(bad(b), IoError::PartialBody));
        // The client protocol's frame_ack, an agent → jdvd type, an unknown local type and ack on
        // channel 1 are refused, never skipped; then ack with the CBOR flag, and one byte over its
        // limit.
        let wrong = HeaderError::WrongChannelOrDir;
        assert_eq!(malformed("00 02 01 00 10 00 00 00"), wrong);
        assert_eq!(malformed("00 07 7f 01 00 00 00 00"), wrong);
        assert_eq!(malformed("00 09 7f 00 00 00 00 00"), wrong);
        assert_eq!(malformed("01 05 7f 00 00 00 00 00"), wrong);
        let flags = malformed("00 05 7f 01 00 00 00 00");
        assert_eq!(flags, HeaderError::FlagMismatch);
        assert_eq!(malformed("00 05 7f 00 41 00 00 00"), HeaderError::TooLarge);
    }

    #[test]
    fn reader_thread_delivers_then_reports() {
        let mut b = hex(ACK);
        b.extend([1, 2, 3]); // partial header
        let (rx, h) = spawn_reader(Cursor::new(b));
        assert_eq!(rx.recv().unwrap().ty.name, "relayed_frame_ack");
        assert!(rx.recv().is_err());
        assert!(matches!(h.join().unwrap(), Err(IoError::PartialHeader)));

        let (rx, h) = spawn_reader(Cursor::new(hex(ACK)));
        assert_eq!(rx.iter().count(), 1);
        assert!(h.join().unwrap().is_ok());
    }

    #[test]
    fn writes_video_frame_and_enforces_limit() {
        let mut out = Vec::new();
        write_video_frame(&mut out, &[5, 6]).unwrap();
        let h = Header::decode(&out).unwrap();
        assert_eq!(
            (h.channel, h.message_type, h.flags, h.length),
            (1, 0x0100, 0, 2)
        );
        assert_eq!(
            local_channel::validate_header(LocalDirection::AgentToJdvd, &h)
                .unwrap()
                .name,
            "video_frame"
        );
        assert_eq!(&out[HEADER_LEN..], &[5, 6]);

        let mut out = Vec::new();
        assert!(write_video_frame(&mut out, &vec![0; 8 << 20]).is_ok());
        let mut out = Vec::new();
        let r = write_video_frame(&mut out, &vec![0; (8 << 20) + 1]);
        assert!(matches!(r, Err(IoError::TooLarge)));
        assert!(out.is_empty());
    }

    #[test]
    fn monotonic_advances() {
        let a = monotonic_us();
        assert!(a > 0);
        assert!(monotonic_us() >= a);
    }
}
