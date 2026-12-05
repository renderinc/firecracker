// Copyright 2026 Render Services, Inc.
// SPDX-License-Identifier: Apache-2.0

//! The guest side of virtio-vsock: accepts host connections and carries bytes both ways.

use serde::{Deserialize, Serialize};

use super::Ctx;
use super::mem::Mem;
use super::mmio::{Bump, Device, F_VERSION_1, Io};
use super::virtq::Buf;

pub(crate) const DEVICE_ID: u32 = 19;
pub(crate) const FEATURES: u64 = F_VERSION_1;

const HDR: usize = 44;
const BUF: u32 = 4096;
const RX_BUFS: usize = 32;
const TX_BUFS: usize = 64;
const EVENT_BUFS: usize = 4;
const BUF_ALLOC: u32 = 256 << 10;

const Q_RX: usize = 0;
const Q_TX: usize = 1;
const Q_EVENT: usize = 2;

const TYPE_STREAM: u16 = 1;
const OP_REQUEST: u16 = 1;
const OP_RESPONSE: u16 = 2;
const OP_RST: u16 = 3;
const OP_SHUTDOWN: u16 = 4;
const OP_RW: u16 = 5;
const OP_CREDIT_UPDATE: u16 = 6;
const OP_CREDIT_REQUEST: u16 = 7;
const SHUTDOWN_BOTH: u32 = 3;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct Hdr {
    src_cid: u64,
    dst_cid: u64,
    src_port: u32,
    dst_port: u32,
    len: u32,
    op: u16,
    flags: u32,
    buf_alloc: u32,
    fwd_cnt: u32,
}

impl Hdr {
    fn parse(b: &[u8]) -> Option<Hdr> {
        if b.len() < HDR {
            return None;
        }
        let u32_at = |o: usize| u32::from_le_bytes(b[o..o + 4].try_into().unwrap_or_default());
        let u64_at = |o: usize| u64::from_le_bytes(b[o..o + 8].try_into().unwrap_or_default());
        Some(Hdr {
            src_cid: u64_at(0),
            dst_cid: u64_at(8),
            src_port: u32_at(16),
            dst_port: u32_at(20),
            len: u32_at(24),
            op: u16::from_le_bytes([b[30], b[31]]),
            flags: u32_at(32),
            buf_alloc: u32_at(36),
            fwd_cnt: u32_at(40),
        })
    }

    fn bytes(&self) -> [u8; HDR] {
        let mut b = [0u8; HDR];
        b[0..8].copy_from_slice(&self.src_cid.to_le_bytes());
        b[8..16].copy_from_slice(&self.dst_cid.to_le_bytes());
        b[16..20].copy_from_slice(&self.src_port.to_le_bytes());
        b[20..24].copy_from_slice(&self.dst_port.to_le_bytes());
        b[24..28].copy_from_slice(&self.len.to_le_bytes());
        b[28..30].copy_from_slice(&TYPE_STREAM.to_le_bytes());
        b[30..32].copy_from_slice(&self.op.to_le_bytes());
        b[32..36].copy_from_slice(&self.flags.to_le_bytes());
        b[36..40].copy_from_slice(&self.buf_alloc.to_le_bytes());
        b[40..44].copy_from_slice(&self.fwd_cnt.to_le_bytes());
        b
    }
}

/// One stream, keyed by the host's port and ours.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct Conn {
    pub peer_port: u32,
    pub local_port: u32,
    peer_cid: u64,
    peer_buf_alloc: u32,
    peer_fwd_cnt: u32,
    tx_cnt: u32,
    rx_cnt: u32,
    rx_reported: u32,
    pub inbuf: Vec<u8>,
    outbuf: Vec<u8>,
    closing: bool,
}

/// What the device side did to connections during one `service` call.
#[derive(Debug, Default)]
pub(crate) struct Events {
    /// Connections that received bytes, by index into `conns`.
    pub readable: Vec<usize>,
    pub resets: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct Vsock {
    pub dev: Device,
    cid: u64,
    listen: Vec<u32>,
    tx_free: Vec<u64>,
    pub conns: Vec<Conn>,
}

impl Vsock {
    pub(crate) fn new(ctx: &Ctx, mem: &Mem, bump: &mut Bump, dev: Device, listen: Vec<u32>) -> Io<Option<Self>> {
        if dev.queues.len() < 3 {
            return Ok(None);
        }
        let cid = dev.config_u64(ctx, 0)?;
        let mut v = Vsock { dev, cid, listen, tx_free: Vec::new(), conns: Vec::new() };
        for _ in 0..TX_BUFS {
            let Some(a) = bump.alloc(u64::from(BUF), 16) else { return Ok(None) };
            v.tx_free.push(a);
        }
        for (q, n, len) in [(Q_RX, RX_BUFS, BUF), (Q_EVENT, EVENT_BUFS, 8)] {
            for _ in 0..n {
                let Some(a) = bump.alloc(u64::from(len), 16) else { return Ok(None) };
                v.dev.queues[q].add(mem, &[Buf { addr: a, len, writable: true }]);
            }
            v.dev.notify(ctx, q as u16);
        }
        Ok(Some(v))
    }

    /// Takes what the device finished with. Returns which connections got data.
    pub(crate) fn service(&mut self, ctx: &Ctx, mem: &Mem) -> Events {
        let mut ev = Events::default();
        while let Some((head, _)) = self.dev.queues[Q_TX].pop_used(mem) {
            self.tx_free.push(self.dev.queues[Q_TX].head_addr(mem, head));
        }
        let mut reset = false;
        while let Some((head, _)) = self.dev.queues[Q_EVENT].pop_used(mem) {
            // The only event is TRANSPORT_RESET, sent when a snapshot is taken.
            let addr = self.dev.queues[Q_EVENT].head_addr(mem, head);
            self.dev.queues[Q_EVENT].add(mem, &[Buf { addr, len: 8, writable: true }]);
            reset = true;
        }
        if reset {
            ev.resets += 1;
            self.conns.clear();
            self.dev.notify(ctx, Q_EVENT as u16);
        }
        let mut reposted = false;
        while let Some((head, len)) = self.dev.queues[Q_RX].pop_used(mem) {
            let addr = self.dev.queues[Q_RX].head_addr(mem, head);
            let pkt = mem.read_vec(addr, (len as usize).min(BUF as usize));
            self.dev.queues[Q_RX].add(mem, &[Buf { addr, len: BUF, writable: true }]);
            reposted = true;
            if let Some(h) = Hdr::parse(&pkt) {
                let end = (HDR + h.len as usize).min(pkt.len());
                self.on_packet(ctx, mem, &h, &pkt[HDR..end], &mut ev);
            }
        }
        if reposted {
            self.dev.notify(ctx, Q_RX as u16);
        }
        self.flush(ctx, mem);
        ev
    }

    fn find(&self, h: &Hdr) -> Option<usize> {
        self.conns.iter().position(|c| c.peer_port == h.src_port && c.local_port == h.dst_port)
    }

    fn on_packet(&mut self, ctx: &Ctx, mem: &Mem, h: &Hdr, data: &[u8], ev: &mut Events) {
        if h.dst_cid != self.cid {
            return;
        }
        let idx = self.find(h);
        if let Some(i) = idx {
            self.conns[i].peer_buf_alloc = h.buf_alloc;
            self.conns[i].peer_fwd_cnt = h.fwd_cnt;
        }
        match (h.op, idx) {
            (OP_REQUEST, None) if self.listen.contains(&h.dst_port) => {
                self.conns.push(Conn {
                    peer_port: h.src_port,
                    local_port: h.dst_port,
                    peer_cid: h.src_cid,
                    peer_buf_alloc: h.buf_alloc,
                    peer_fwd_cnt: h.fwd_cnt,
                    tx_cnt: 0,
                    rx_cnt: 0,
                    rx_reported: 0,
                    inbuf: Vec::new(),
                    outbuf: Vec::new(),
                    closing: false,
                });
                let i = self.conns.len() - 1;
                self.send_ctl(ctx, mem, i, OP_RESPONSE, 0);
            }
            (OP_RW, Some(i)) => {
                let c = &mut self.conns[i];
                c.inbuf.extend_from_slice(data);
                c.rx_cnt = c.rx_cnt.wrapping_add(data.len() as u32);
                if c.rx_cnt.wrapping_sub(c.rx_reported) > BUF_ALLOC / 2 {
                    self.send_ctl(ctx, mem, i, OP_CREDIT_UPDATE, 0);
                }
                if !ev.readable.contains(&i) {
                    ev.readable.push(i);
                }
            }
            (OP_CREDIT_REQUEST, Some(i)) => self.send_ctl(ctx, mem, i, OP_CREDIT_UPDATE, 0),
            (OP_SHUTDOWN, Some(i)) => {
                self.send_ctl(ctx, mem, i, OP_RST, 0);
                self.conns.remove(i);
                ev.readable.retain(|&r| r != i);
                for r in &mut ev.readable {
                    if *r > i {
                        *r -= 1;
                    }
                }
            }
            (OP_RST, Some(i)) => {
                self.conns.remove(i);
                ev.readable.retain(|&r| r != i);
                for r in &mut ev.readable {
                    if *r > i {
                        *r -= 1;
                    }
                }
            }
            (OP_RST, None) | (OP_CREDIT_UPDATE, _) | (OP_RESPONSE, _) => {}
            _ => {
                // Unknown stream or op: refuse it, as a guest kernel would.
                let rst = Hdr {
                    src_cid: self.cid,
                    dst_cid: h.src_cid,
                    src_port: h.dst_port,
                    dst_port: h.src_port,
                    op: OP_RST,
                    buf_alloc: BUF_ALLOC,
                    ..Default::default()
                };
                self.send_raw(ctx, mem, &rst, &[]);
            }
        }
    }

    /// Queues bytes on a connection; `close` shuts it down once they're sent.
    pub(crate) fn write(&mut self, ctx: &Ctx, mem: &Mem, i: usize, data: &[u8], close: bool) {
        let c = &mut self.conns[i];
        c.outbuf.extend_from_slice(data);
        c.closing |= close;
        self.flush(ctx, mem);
    }

    fn hdr(&self, i: usize, op: u16, len: u32, flags: u32) -> Hdr {
        let c = &self.conns[i];
        Hdr {
            src_cid: self.cid,
            dst_cid: c.peer_cid,
            src_port: c.local_port,
            dst_port: c.peer_port,
            len,
            op,
            flags,
            buf_alloc: BUF_ALLOC,
            fwd_cnt: c.rx_cnt,
        }
    }

    fn send_ctl(&mut self, ctx: &Ctx, mem: &Mem, i: usize, op: u16, flags: u32) {
        let h = self.hdr(i, op, 0, flags);
        if self.send_raw(ctx, mem, &h, &[]) {
            self.conns[i].rx_reported = self.conns[i].rx_cnt;
        }
    }

    fn send_raw(&mut self, ctx: &Ctx, mem: &Mem, h: &Hdr, data: &[u8]) -> bool {
        let Some(addr) = self.tx_free.pop() else { return false };
        mem.write(addr, &h.bytes());
        mem.write(addr + HDR as u64, data);
        let len = (HDR + data.len()) as u32;
        if self.dev.queues[Q_TX].add(mem, &[Buf { addr, len, writable: false }]).is_none() {
            self.tx_free.push(addr);
            return false;
        }
        self.dev.notify(ctx, Q_TX as u16);
        true
    }

    /// Sends what the peer has credit for, then the shutdown of closing connections.
    fn flush(&mut self, ctx: &Ctx, mem: &Mem) {
        for i in 0..self.conns.len() {
            loop {
                let c = &self.conns[i];
                let credit = c.peer_buf_alloc.saturating_sub(c.tx_cnt.wrapping_sub(c.peer_fwd_cnt));
                let n = c.outbuf.len().min(credit as usize).min(BUF as usize - HDR);
                if n == 0 || self.tx_free.is_empty() {
                    break;
                }
                let chunk: Vec<u8> = c.outbuf[..n].to_vec();
                let h = self.hdr(i, OP_RW, n as u32, 0);
                if !self.send_raw(ctx, mem, &h, &chunk) {
                    break;
                }
                let c = &mut self.conns[i];
                c.outbuf.drain(..n);
                c.tx_cnt = c.tx_cnt.wrapping_add(n as u32);
                c.rx_reported = c.rx_cnt;
            }
            let c = &self.conns[i];
            if c.closing && c.outbuf.is_empty() {
                self.send_ctl(ctx, mem, i, OP_SHUTDOWN, SHUTDOWN_BOTH);
                self.conns[i].closing = false;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_hdr_round_trip() {
        let h = Hdr {
            src_cid: 2,
            dst_cid: 3,
            src_port: 1234,
            dst_port: 8080,
            len: 17,
            op: OP_RW,
            flags: 0,
            buf_alloc: 1 << 18,
            fwd_cnt: 99,
        };
        assert_eq!(Hdr::parse(&h.bytes()), Some(h));
        assert_eq!(Hdr::parse(&[0; HDR - 1]), None);
    }
}
