// Copyright (c) 2026 IOTA Stiftung
// SPDX-License-Identifier: Apache-2.0

use std::{
    io::{Read, Write},
    net::TcpStream,
};

use super::{ApduAnswer, ApduCommand, Transport, TransportFuture};
use crate::{Ledger, LedgerError};

/// The largest answer payload an APDU can carry, excluding the status word: an extended APDU's
/// two-byte Le field encodes 1 to 65 536 bytes, with 0 standing for the maximum.
const MAX_ANSWER_LEN: usize = u16::MAX as usize + 1;

impl Ledger {
    /// Connect to the APDU port of a Speculos emulator (by default this is `127.0.0.1:9999` in the
    /// emulator).
    ///
    /// Calls through this connection block the thread polling them until the emulator answers.
    pub fn new_speculos(host: &str, port: u16) -> Self {
        Self::new(SpeculosTransport::new(host, port))
    }
}

/// Talks to the APDU port of the Speculos emulator over TCP, one connection per exchange.
struct SpeculosTransport {
    address: String,
}

impl SpeculosTransport {
    fn new(host: &str, port: u16) -> Self {
        Self {
            address: format!("{host}:{port}"),
        }
    }

    fn request(stream: &mut TcpStream, command: &[u8]) -> std::io::Result<Vec<u8>> {
        // Both directions are prefixed with the payload length as a 32-bit big-endian integer; the
        // answer length excludes its status word.
        stream.write_all(&(command.len() as u32).to_be_bytes())?;
        stream.write_all(command)?;

        let mut len = [0u8; 4];
        stream.read_exact(&mut len)?;
        let len = u32::from_be_bytes(len) as usize;
        if len > MAX_ANSWER_LEN {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("APDU answer length {len} exceeds {MAX_ANSWER_LEN} bytes"),
            ));
        }
        let mut answer = vec![0u8; len + 2];
        stream.read_exact(&mut answer)?;
        Ok(answer)
    }
}

impl Transport for SpeculosTransport {
    fn exchange<'a>(&'a self, command: &'a ApduCommand) -> TransportFuture<'a, ApduAnswer> {
        Box::pin(async move {
            let mut stream = TcpStream::connect(&self.address).map_err(LedgerError::transport)?;
            let answer =
                Self::request(&mut stream, &command.to_bytes()).map_err(LedgerError::transport)?;
            ApduAnswer::from_bytes(answer)
        })
    }

    fn can_switch_apps(&self) -> bool {
        false
    }
}

#[cfg(test)]
mod tests {
    use std::{io::ErrorKind, net::TcpListener, thread};

    use super::*;

    /// Send one request to a peer that reads the framed command and replies with the raw `answer`.
    fn request_against(answer: Vec<u8>) -> std::io::Result<Vec<u8>> {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let peer = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut command = [0u8; 4 + 5];
            stream.read_exact(&mut command).unwrap();
            stream.write_all(&answer).unwrap();
        });
        let result = SpeculosTransport::request(
            &mut TcpStream::connect(address).unwrap(),
            &[0xe0, 0x00, 0x00, 0x00, 0x00],
        );
        peer.join().unwrap();
        result
    }

    #[test]
    fn reads_answer_and_status_word() {
        let answer = request_against(vec![0, 0, 0, 3, 1, 2, 3, 0x90, 0x00]).unwrap();
        assert_eq!(answer, [1, 2, 3, 0x90, 0x00]);
    }

    #[test]
    fn rejects_oversized_answer_length() {
        let error = request_against(u32::MAX.to_be_bytes().to_vec()).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::InvalidData);
    }
}
