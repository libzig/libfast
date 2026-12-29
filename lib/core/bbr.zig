const std = @import("std");
const NewReno = @import("congestion.zig").CongestionController;

pub const CcAlgorithm = enum {
    new_reno,
    cubic,
    bbr,
};

pub const BbrMode = enum {
    startup,
    drain,
    probe_bw,
    probe_rtt,
};

const BwSample = struct {
    bw_bps: u64 = 0,
    round: u64 = 0,
};

/// Windowed-max bandwidth estimator (10 RTT rounds).
const MaxBwFilter = struct {
    samples: [3]BwSample = .{ .{}, .{}, .{} },

    pub fn update(self: *MaxBwFilter, bw_bps: u64, round: u64) void {
        if (bw_bps == 0) return;
        const win: u64 = 10;
        if (self.samples[0].bw_bps == 0 or bw_bps >= self.samples[0].bw_bps or round -| self.samples[0].round > win) {
            self.samples[0] = .{ .bw_bps = bw_bps, .round = round };
            self.samples[1] = self.samples[0];
            self.samples[2] = self.samples[0];
            return;
        }
        if (bw_bps >= self.samples[1].bw_bps) {
            self.samples[1] = .{ .bw_bps = bw_bps, .round = round };
            self.samples[2] = self.samples[1];
        } else if (bw_bps >= self.samples[2].bw_bps) {
            self.samples[2] = .{ .bw_bps = bw_bps, .round = round };
        }
        if (round -| self.samples[0].round > win) {
            self.samples[0] = self.samples[1];
            self.samples[1] = self.samples[2];
            self.samples[2] = .{ .bw_bps = bw_bps, .round = round };
        } else if (self.samples[1].round == self.samples[0].round and round -| self.samples[1].round > win / 4) {
            self.samples[1] = .{ .bw_bps = bw_bps, .round = round };
            self.samples[2] = self.samples[1];
        } else if (self.samples[2].round == self.samples[1].round and round -| self.samples[2].round > win / 2) {
            self.samples[2] = .{ .bw_bps = bw_bps, .round = round };
        }
    }

    pub fn best(self: *const MaxBwFilter) u64 {
        return self.samples[0].bw_bps;
    }
};

/// BBRv2-style bottleneck bandwidth & RTT congestion controller.
pub const BbrController = struct {
    mode: BbrMode = .startup,
    max_datagram_size: u64 = 1200,
    cwnd: u64 = 32 * 1200,
    bytes_in_flight: u64 = 0,
    min_rtt_us: u64 = 0,
    min_rtt_stamp_us: u64 = 0,
    probe_rtt_end_us: u64 = 0,
    bw_filter: MaxBwFilter = .{},
    round_count: u64 = 0,
    next_round_delivered: u64 = 0,
    delivered_bytes: u64 = 0,
    full_bw: u64 = 0,
    full_bw_rounds: u8 = 0,
    cycle_idx: usize = 0,
    cycle_stamp_us: u64 = 0,
    inflight_hi: u64 = std.math.maxInt(u64),
    loss_in_round: u64 = 0,
    delivered_in_round: u64 = 0,

    // ProbeBW pacing gain multipliers in eighths: 1.25, 0.75, 1, 1, 1, 1, 1, 1.
    const PROBE_BW_GAINS = [8]u64{ 10, 6, 8, 8, 8, 8, 8, 8 };
    const STARTUP_GAIN_NUM: u64 = 289; // ~2.89x
    const STARTUP_GAIN_DEN: u64 = 100;
    const DRAIN_GAIN_NUM: u64 = 35; // ~0.35x
    const DRAIN_GAIN_DEN: u64 = 100;
    const MIN_RTT_WINDOW_US: u64 = 10_000_000;
    const PROBE_RTT_DUR_US: u64 = 200_000;
    const MAX_CWND: u64 = 32 * 1024 * 1024;

    pub fn init(max_datagram_size: u64) BbrController {
        const mss: u64 = if (max_datagram_size > 1200) max_datagram_size else 1200;
        return .{
            .max_datagram_size = mss,
            .cwnd = mss * 64,
        };
    }

    pub fn updateMss(self: *BbrController, mss: u64) void {
        self.max_datagram_size = @max(mss, 1200);
    }

    pub fn onPacketSent(self: *BbrController, bytes: u64) void {
        self.bytes_in_flight += bytes;
    }

    pub fn availableWindow(self: *const BbrController) u64 {
        const eff_cwnd = @min(self.cwnd, self.inflight_hi);
        if (self.bytes_in_flight >= eff_cwnd) return 0;
        return eff_cwnd - self.bytes_in_flight;
    }

    pub fn canSend(self: *const BbrController) bool {
        return self.availableWindow() > 0;
    }

    pub fn bandwidthBps(self: *const BbrController) u64 {
        const bw = self.bw_filter.best();
        if (bw > 0) return bw;
        const rtt_us = if (self.min_rtt_us > 0) self.min_rtt_us else 20_000;
        return (self.cwnd * 1_000_000) / @max(rtt_us, 500);
    }

    pub fn pacingRateBytesPerSec(self: *const BbrController) u64 {
        const bw = self.bandwidthBps();
        const rate: u64 = switch (self.mode) {
            .startup => @max((bw * STARTUP_GAIN_NUM) / STARTUP_GAIN_DEN, 25 * 1024 * 1024),
            .drain => (bw * DRAIN_GAIN_NUM) / DRAIN_GAIN_DEN,
            .probe_bw => (bw * PROBE_BW_GAINS[self.cycle_idx]) / 8,
            .probe_rtt => bw,
        };
        return @max(rate, 256 * 1024);
    }

    pub fn onAck(
        self: *BbrController,
        bytes_acked: u64,
        rtt_us: u64,
        now_us: u64,
        sample_delivered: u64,
        sample_interval_us: u64,
    ) void {
        self.bytes_in_flight -|= bytes_acked;
        self.delivered_bytes += bytes_acked;
        self.delivered_in_round += bytes_acked;

        const clamped_rtt = @max(rtt_us, 200);
        const min_rtt_expired = self.min_rtt_us > 0 and now_us > self.min_rtt_stamp_us + MIN_RTT_WINDOW_US;
        if (self.min_rtt_us == 0 or clamped_rtt <= self.min_rtt_us or min_rtt_expired) {
            self.min_rtt_us = clamped_rtt;
            self.min_rtt_stamp_us = now_us;
        }

        const round_start = self.delivered_bytes >= self.next_round_delivered;
        if (round_start) {
            self.round_count += 1;
            self.next_round_delivered = self.delivered_bytes + @max(self.cwnd, 4 * self.max_datagram_size);
            self.loss_in_round = 0;
            self.delivered_in_round = 0;
        }

        if (sample_delivered > 0 and sample_interval_us > 0) {
            const bw = (sample_delivered * 1_000_000) / @max(sample_interval_us, 200);
            self.bw_filter.update(bw, self.round_count);
        }

        switch (self.mode) {
            .startup => {
                // Only advance startup exit check when pipe is actually filled (not app-limited idle).
                if (round_start and self.delivered_in_round >= self.cwnd / 2) {
                    const bw = self.bw_filter.best();
                    if (bw >= (self.full_bw * 5) / 4) {
                        self.full_bw = bw;
                        self.full_bw_rounds = 0;
                    } else {
                        self.full_bw_rounds += 1;
                        if (self.full_bw_rounds >= 3) {
                            self.mode = .drain;
                        }
                    }
                }
            },
            .drain => {
                const bdp = self.targetBdp();
                if (self.bytes_in_flight <= bdp) {
                    self.mode = .probe_bw;
                    self.cycle_idx = 2;
                    self.cycle_stamp_us = now_us;
                }
            },
            .probe_bw => {
                if (now_us >= self.cycle_stamp_us + @max(self.min_rtt_us, 10_000)) {
                    self.cycle_idx = (self.cycle_idx + 1) % PROBE_BW_GAINS.len;
                    self.cycle_stamp_us = now_us;
                    if (self.cycle_idx == 0 and self.inflight_hi < std.math.maxInt(u64)) {
                        self.inflight_hi = @min(MAX_CWND, self.inflight_hi + (self.inflight_hi / 8) + 4 * self.max_datagram_size);
                    }
                }
                if (min_rtt_expired and self.bytes_in_flight > 4 * self.max_datagram_size) {
                    self.mode = .probe_rtt;
                    self.probe_rtt_end_us = now_us + PROBE_RTT_DUR_US;
                }
            },
            .probe_rtt => {
                if (now_us >= self.probe_rtt_end_us) {
                    self.min_rtt_stamp_us = now_us;
                    self.mode = .probe_bw;
                    self.cycle_idx = 2;
                    self.cycle_stamp_us = now_us;
                }
            },
        }

        self.updateCwnd(bytes_acked);
    }

    pub fn onLoss(self: *BbrController, bytes_lost: u64) void {
        self.bytes_in_flight -|= bytes_lost;
        self.loss_in_round += bytes_lost;
        // Only cap inflight_hi when loss exceeds 2% of delivered volume (ignores random Wi-Fi drops).
        const total = self.delivered_in_round + self.loss_in_round;
        if (total >= 16 * self.max_datagram_size and (self.loss_in_round * 50) > total) {
            const target = @max(8 * self.max_datagram_size, (self.cwnd * 7) / 10);
            self.inflight_hi = @min(self.inflight_hi, target);
            if (self.mode == .startup) {
                self.mode = .drain;
            }
        }
    }

    pub fn onPersistentCongestion(self: *BbrController) void {
        self.cwnd = 4 * self.max_datagram_size;
        self.inflight_hi = std.math.maxInt(u64);
        self.mode = .startup;
        self.full_bw = 0;
        self.full_bw_rounds = 0;
    }

    fn targetBdp(self: *const BbrController) u64 {
        const bw = self.bw_filter.best();
        if (bw == 0 or self.min_rtt_us == 0) return 32 * self.max_datagram_size;
        return @max(8 * self.max_datagram_size, (bw * self.min_rtt_us) / 1_000_000);
    }

    fn updateCwnd(self: *BbrController, bytes_acked: u64) void {
        const min_cwnd = 4 * self.max_datagram_size;
        if (self.mode == .probe_rtt) {
            self.cwnd = min_cwnd;
            return;
        }
        const bdp = self.targetBdp();
        const target = @min(MAX_CWND, @max(min_cwnd, bdp * 2 + 4 * self.max_datagram_size));
        if (self.mode == .startup) {
            self.cwnd = @min(MAX_CWND, @max(self.cwnd + bytes_acked, target));
        } else {
            if (self.cwnd < target) {
                self.cwnd = @min(target, self.cwnd + bytes_acked);
            } else {
                self.cwnd = target;
            }
        }
    }
};

/// RFC 8312 CUBIC congestion controller.
pub const CubicController = struct {
    max_datagram_size: u64 = 1200,
    cwnd: u64 = 32 * 1200,
    bytes_in_flight: u64 = 0,
    ssthresh: u64 = std.math.maxInt(u64),
    w_max: f64 = 0,
    epoch_start_us: u64 = 0,
    recovery_end_pn: ?u64 = null,

    const BETA: f64 = 0.7;
    const C_FACTOR: f64 = 0.4;
    const MAX_CWND: u64 = 32 * 1024 * 1024;

    pub fn init(max_datagram_size: u64) CubicController {
        const mss: u64 = if (max_datagram_size > 1200) max_datagram_size else 1200;
        return .{ .max_datagram_size = mss, .cwnd = mss * 32 };
    }

    pub fn updateMss(self: *CubicController, mss: u64) void {
        self.max_datagram_size = @max(mss, 1200);
    }

    pub fn onPacketSent(self: *CubicController, bytes: u64) void {
        self.bytes_in_flight += bytes;
    }

    pub fn availableWindow(self: *const CubicController) u64 {
        if (self.bytes_in_flight >= self.cwnd) return 0;
        return self.cwnd - self.bytes_in_flight;
    }

    pub fn canSend(self: *const CubicController) bool {
        return self.availableWindow() > 0;
    }

    pub fn onAck(self: *CubicController, bytes_acked: u64, pn: u64, rtt_us: u64, now_us: u64) void {
        self.bytes_in_flight -|= bytes_acked;
        if (self.recovery_end_pn) |end_pn| {
            if (pn <= end_pn) return;
            self.recovery_end_pn = null;
        }
        if (self.cwnd < self.ssthresh) {
            self.cwnd = @min(MAX_CWND, self.cwnd + bytes_acked);
            return;
        }
        if (self.epoch_start_us == 0) {
            self.epoch_start_us = now_us;
            const cur_pkts: f64 = @as(f64, @floatFromInt(self.cwnd)) / @as(f64, @floatFromInt(self.max_datagram_size));
            if (self.w_max < cur_pkts) self.w_max = cur_pkts;
        }
        const t_sec: f64 = @as(f64, @floatFromInt(now_us -| self.epoch_start_us)) / 1_000_000.0;
        const rtt_sec: f64 = @as(f64, @floatFromInt(@max(rtt_us, 1_000))) / 1_000_000.0;
        const k: f64 = std.math.cbrt((self.w_max * (1.0 - BETA)) / C_FACTOR);
        const dt = (t_sec + rtt_sec) - k;
        const w_cubic = C_FACTOR * dt * dt * dt + self.w_max;
        const target_bytes: u64 = @intFromFloat(@max(2.0, w_cubic) * @as(f64, @floatFromInt(self.max_datagram_size)));
        if (target_bytes > self.cwnd) {
            const inc = @max(self.max_datagram_size / 4, ((target_bytes - self.cwnd) * bytes_acked) / @max(self.cwnd, 1));
            self.cwnd = @min(MAX_CWND, self.cwnd + inc);
        } else {
            self.cwnd = @min(MAX_CWND, self.cwnd + @max(1, (self.max_datagram_size * bytes_acked) / @max(self.cwnd, 1)));
        }
    }

    pub fn onLoss(self: *CubicController, bytes_lost: u64, largest_lost_pn: u64) void {
        self.bytes_in_flight -|= bytes_lost;
        if (self.recovery_end_pn) |end_pn| {
            if (largest_lost_pn <= end_pn) return;
        }
        self.recovery_end_pn = largest_lost_pn;
        self.epoch_start_us = 0;
        self.w_max = @as(f64, @floatFromInt(self.cwnd)) / @as(f64, @floatFromInt(self.max_datagram_size));
        const reduced: u64 = @intFromFloat(@as(f64, @floatFromInt(self.cwnd)) * BETA);
        self.ssthresh = @max(4 * self.max_datagram_size, reduced);
        self.cwnd = self.ssthresh;
    }

    pub fn onPersistentCongestion(self: *CubicController) void {
        self.cwnd = 4 * self.max_datagram_size;
        self.ssthresh = std.math.maxInt(u64);
        self.epoch_start_us = 0;
        self.recovery_end_pn = null;
    }
};

/// Unified selectable congestion control engine.
pub const CcEngine = union(CcAlgorithm) {
    new_reno: NewReno,
    cubic: CubicController,
    bbr: BbrController,

    pub fn init(algo: CcAlgorithm, mss: u64) CcEngine {
        return switch (algo) {
            .new_reno => .{ .new_reno = NewReno.init(mss) },
            .cubic => .{ .cubic = CubicController.init(mss) },
            .bbr => .{ .bbr = BbrController.init(mss) },
        };
    }

    pub fn updateMss(self: *CcEngine, mss: u64) void {
        switch (self.*) {
            .new_reno => |*c| c.max_datagram_size = @max(mss, 1200),
            .cubic => |*c| c.updateMss(mss),
            .bbr => |*c| c.updateMss(mss),
        }
    }

    pub fn onPacketSent(self: *CcEngine, bytes: u64) void {
        switch (self.*) {
            .new_reno => |*c| c.onPacketSent(bytes),
            .cubic => |*c| c.onPacketSent(bytes),
            .bbr => |*c| c.onPacketSent(bytes),
        }
    }

    pub fn availableWindow(self: *CcEngine) u64 {
        return switch (self.*) {
            .new_reno => |*c| c.availableWindow(),
            .cubic => |*c| c.availableWindow(),
            .bbr => |*c| c.availableWindow(),
        };
    }

    pub fn bytesInFlight(self: *const CcEngine) u64 {
        return switch (self.*) {
            .new_reno => |c| c.bytes_in_flight,
            .cubic => |c| c.bytes_in_flight,
            .bbr => |c| c.bytes_in_flight,
        };
    }

    pub fn cwnd(self: *const CcEngine) u64 {
        return switch (self.*) {
            .new_reno => |c| c.congestion_window,
            .cubic => |c| c.cwnd,
            .bbr => |c| c.cwnd,
        };
    }

    pub fn pacingRateBytesPerSec(self: *const CcEngine, srtt_us: u64) u64 {
        return switch (self.*) {
            .bbr => |c| c.pacingRateBytesPerSec(),
            .new_reno, .cubic => blk: {
                const w = self.cwnd();
                const rtt = @max(srtt_us, 1_000);
                break :blk @max(256 * 1024, (w * 2_000_000) / rtt);
            },
        };
    }

    pub fn bandwidthBps(self: *const CcEngine, srtt_us: u64) u64 {
        return switch (self.*) {
            .bbr => |c| c.bandwidthBps(),
            .new_reno, .cubic => (self.cwnd() * 1_000_000) / @max(srtt_us, 1_000),
        };
    }

    pub fn onAck(
        self: *CcEngine,
        bytes_acked: u64,
        pn: u64,
        rtt_us: u64,
        now_us: u64,
        sample_delivered: u64,
        sample_interval_us: u64,
    ) void {
        switch (self.*) {
            .new_reno => |*c| c.onPacketAcked(bytes_acked, pn),
            .cubic => |*c| c.onAck(bytes_acked, pn, rtt_us, now_us),
            .bbr => |*c| c.onAck(bytes_acked, rtt_us, now_us, sample_delivered, sample_interval_us),
        }
    }

    pub fn onLoss(self: *CcEngine, bytes_lost: u64, largest_lost_pn: u64) void {
        switch (self.*) {
            .new_reno => |*c| c.onPacketsLost(bytes_lost, largest_lost_pn),
            .cubic => |*c| c.onLoss(bytes_lost, largest_lost_pn),
            .bbr => |*c| c.onLoss(bytes_lost),
        }
    }

    pub fn onPersistentCongestion(self: *CcEngine) void {
        switch (self.*) {
            .new_reno => |*c| c.onPersistentCongestion(),
            .cubic => |*c| c.onPersistentCongestion(),
            .bbr => |*c| c.onPersistentCongestion(),
        }
    }
};

test "BbrController maintains throughput under 1% random loss and tracks BDP" {
    var bbr = BbrController.init(1200);
    var now_us: u64 = 1_000_000;
    for (0..40) |i| {
        bbr.onPacketSent(12000);
        now_us += 10_000;
        bbr.onAck(12000, 10_000, now_us, 120_000, 10_000);
        if (i == 20) bbr.onLoss(1200);
    }
    try std.testing.expect(bbr.bandwidthBps() >= 10_000_000);
    try std.testing.expect(bbr.cwnd >= 100_000);
    try std.testing.expectEqual(@as(u64, std.math.maxInt(u64)), bbr.inflight_hi);
}

test "CubicController reduces cwnd by 30% on loss and recovers" {
    var cub = CubicController.init(1200);
    cub.cwnd = 120_000;
    cub.onPacketSent(1200);
    cub.onLoss(1200, 10);
    try std.testing.expectEqual(@as(u64, 84_000), cub.cwnd);
    cub.onAck(1200, 11, 20_000, 2_000_000);
    try std.testing.expect(cub.cwnd > 84_000);
}
