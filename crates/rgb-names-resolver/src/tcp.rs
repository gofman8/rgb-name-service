//! DNS messages over one TCP connection, with one time limit for all of them.
use std::io::{self, ErrorKind, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::time::{Duration, Instant};

/// A connection that ends at a fixed time, however slowly the bytes arrive.
pub struct Line(Timed);

impl Line {
    pub fn open(server: SocketAddr, limit: Duration) -> io::Result<Self> {
        let end = Instant::now().checked_add(limit).ok_or(ErrorKind::InvalidInput)?;
        let stream = TcpStream::connect_timeout(&server, limit)?;
        stream.set_nodelay(true)?;
        Ok(Line(Timed { stream, end }))
    }

    /// Sends one message behind its length.
    pub fn send(&mut self, message: &[u8]) -> io::Result<()> {
        let length = u16::try_from(message.len()).map_err(|_| ErrorKind::InvalidInput)?;
        self.0.write_all(&[&length.to_be_bytes(), message].concat())
    }

    /// Reads one message and refuses a longer one before it reads its content.
    pub fn receive(&mut self, longest: u16) -> io::Result<Vec<u8>> {
        let mut length = [0; 2];
        self.0.read_exact(&mut length)?;
        let length = u16::from_be_bytes(length);
        if length > longest {
            return Err(ErrorKind::FileTooLarge.into());
        }
        let mut message = vec![0; length.into()];
        self.0.read_exact(&mut message)?;
        Ok(message)
    }
}

struct Timed {
    stream: TcpStream,
    end: Instant,
}

impl Timed {
    fn left(&self) -> io::Result<Option<Duration>> {
        let left = self.end.saturating_duration_since(Instant::now());
        // the system refuses a time of zero, and rounds a shorter one
        if left < Duration::from_millis(1) { Err(ErrorKind::TimedOut.into()) } else { Ok(Some(left)) }
    }
}

/// Some systems report the end of a time as `WouldBlock`.
fn timed(result: io::Result<usize>) -> io::Result<usize> {
    result.map_err(|e| if e.kind() == ErrorKind::WouldBlock { ErrorKind::TimedOut.into() } else { e })
}

impl Read for Timed {
    fn read(&mut self, part: &mut [u8]) -> io::Result<usize> {
        self.stream.set_read_timeout(self.left()?)?;
        timed(self.stream.read(part))
    }
}

impl Write for Timed {
    fn write(&mut self, part: &[u8]) -> io::Result<usize> {
        self.stream.set_write_timeout(self.left()?)?;
        timed(self.stream.write(part))
    }

    fn flush(&mut self) -> io::Result<()> {
        self.stream.flush()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;
    use std::thread;

    /// A server that reads one message and then sends each part after a pause.
    fn server(parts: Vec<Vec<u8>>, pause: Duration) -> SocketAddr {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            stream.read_exact(&mut [0; 5]).unwrap();
            for part in parts {
                thread::sleep(pause);
                if stream.write_all(&part).is_err() {
                    return;
                }
            }
        });
        address
    }

    fn ask(server: SocketAddr, limit: Duration) -> Result<Vec<u8>, ErrorKind> {
        let mut line = Line::open(server, limit).map_err(|e| e.kind())?;
        line.send(b"abc").map_err(|e| e.kind())?;
        line.receive(10).map_err(|e| e.kind())
    }

    #[test]
    fn whole_cut_and_long_messages() {
        let long = Duration::from_secs(20);
        let answer = |parts: &[&[u8]]| ask(server(parts.iter().map(|p| p.to_vec()).collect(), Duration::ZERO), long);
        assert_eq!(answer(&[&[0], &[3, 1], &[2, 3, 4]]), Ok(vec![1, 2, 3]));
        assert_eq!(answer(&[&[0, 0]]), Ok(vec![]));
        assert_eq!(answer(&[&[0, 3, 1, 2]]), Err(ErrorKind::UnexpectedEof));
        assert_eq!(answer(&[]), Err(ErrorKind::UnexpectedEof));
        assert_eq!(answer(&[&[0, 10], &[7; 10]]), Ok(vec![7; 10]));
        assert_eq!(answer(&[&[0, 11], &[7; 11]]), Err(ErrorKind::FileTooLarge));
    }

    #[test]
    fn a_slow_server_does_not_extend_the_time() {
        let parts = [vec![0, 10]].into_iter().chain((0..10).map(|i| vec![i])).collect();
        let slow = server(parts, Duration::from_millis(100));
        let start = Instant::now();
        assert_eq!(ask(slow, Duration::from_millis(450)), Err(ErrorKind::TimedOut));
        assert!((400..900).contains(&start.elapsed().as_millis()), "{:?}", start.elapsed());
    }
}
