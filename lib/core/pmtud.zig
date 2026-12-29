const std = @import("std");

/// RFC 8899 Datagram Packetization Layer Path MTU Discovery (DPLPMTUD).
pub const Pmtud = struct {
    pub const BASE_MTU: usize = 1200;
    pub const PROBE_STEPS = [_]usize{ 1350, 1420, 1452, 4000, 8900 };
    const MAX_ATTEMPTS: u8 = 3;
    const PROBE_INTERVAL_US: u64 = 1_000_000;
    const REPROBE_INTERVAL_US: u64 = 600_000_000;

    current_mtu: usize = BASE_MTU,
    step_idx: usize = 0,
    attempts: u8 = 0,
    probe_in_flight_pn: ?u32 = null,
    probe_size: usize = 0,
    last_probe_us: u64 = 0,
    done: bool = false,
    consecutive_large_losses: u8 = 0,

    pub fn currentMtu(self: *const Pmtud) usize {
        return self.current_mtu;
    }

    pub fn maxPayload(self: *const Pmtud, header_and_tag_overhead: usize) usize {
        if (self.current_mtu <= header_and_tag_overhead + 64) return 1024;
        return self.current_mtu - header_and_tag_overhead;
    }

    pub fn nextProbeSize(self: *Pmtud, now_us: u64) ?usize {
        if (self.probe_in_flight_pn != null) return null;
        if (self.done) {
            if (now_us < self.last_probe_us + REPROBE_INTERVAL_US) return null;
            self.done = false;
            self.attempts = 0;
        }
        if (self.step_idx >= PROBE_STEPS.len) {
            self.done = true;
            return null;
        }
        if (self.last_probe_us > 0 and now_us < self.last_probe_us + PROBE_INTERVAL_US) return null;
        return PROBE_STEPS[self.step_idx];
    }

    pub fn onProbeSent(self: *Pmtud, pn: u32, size: usize, now_us: u64) void {
        self.probe_in_flight_pn = pn;
        self.probe_size = size;
        self.attempts += 1;
        self.last_probe_us = now_us;
    }

    pub fn onPacketAcked(self: *Pmtud, pn: u32, size: usize) bool {
        if (size > BASE_MTU) self.consecutive_large_losses = 0;
        if (self.probe_in_flight_pn) |ppn| {
            if (pn == ppn) {
                self.probe_in_flight_pn = null;
                if (self.probe_size > self.current_mtu) {
                    self.current_mtu = self.probe_size;
                }
                self.step_idx += 1;
                self.attempts = 0;
                if (self.step_idx >= PROBE_STEPS.len) self.done = true;
                return true;
            }
        }
        return false;
    }

    pub fn onPacketLost(self: *Pmtud, pn: u32, size: usize) void {
        if (self.probe_in_flight_pn) |ppn| {
            if (pn == ppn) {
                self.probe_in_flight_pn = null;
                if (self.attempts >= MAX_ATTEMPTS) {
                    self.done = true;
                }
                return;
            }
        }
        if (size > BASE_MTU and self.current_mtu > BASE_MTU) {
            self.consecutive_large_losses += 1;
            if (self.consecutive_large_losses >= 6) {
                self.current_mtu = BASE_MTU;
                self.step_idx = 0;
                self.attempts = 0;
                self.consecutive_large_losses = 0;
                self.done = true;
            }
        }
    }

    pub fn onPathChange(self: *Pmtud) void {
        self.current_mtu = BASE_MTU;
        self.step_idx = 0;
        self.attempts = 0;
        self.probe_in_flight_pn = null;
        self.done = false;
        self.consecutive_large_losses = 0;
    }
};

test "Pmtud climbs steps on ACK and falls back on blackhole" {
    var p: Pmtud = .{};
    const s1 = p.nextProbeSize(2_000_000).?;
    try std.testing.expectEqual(@as(usize, 1350), s1);
    p.onProbeSent(10, s1, 2_000_000);
    try std.testing.expect(p.onPacketAcked(10, s1));
    try std.testing.expectEqual(@as(usize, 1350), p.currentMtu());

    for (0..6) |i| p.onPacketLost(@intCast(20 + i), 1350);
    try std.testing.expectEqual(Pmtud.BASE_MTU, p.currentMtu());
}
