const std = @import("std");

/// Microsecond token-bucket packet pacer to avoid router/Wi-Fi burst drops.
pub const Pacer = struct {
    rate_bps: u64 = 20 * 1024 * 1024,
    max_burst_bytes: u64 = 12 * 1200,
    tokens: u64 = 12 * 1200,
    last_refill_us: u64 = 0,

    pub fn init(mss: u64) Pacer {
        const m: u64 = if (mss > 1200) mss else 1200;
        const burst: u64 = m * 12;
        return .{
            .max_burst_bytes = burst,
            .tokens = burst,
        };
    }

    pub fn updateRate(self: *Pacer, bytes_per_sec: u64, mss: u64) void {
        const m: u64 = if (mss > 1200) mss else 1200;
        self.rate_bps = if (bytes_per_sec > 256 * 1024) bytes_per_sec else 256 * 1024;
        self.max_burst_bytes = m * 12;
        if (self.tokens > self.max_burst_bytes) self.tokens = self.max_burst_bytes;
    }

    fn refill(self: *Pacer, now_us: u64) void {
        if (self.last_refill_us == 0) {
            self.last_refill_us = now_us;
            self.tokens = self.max_burst_bytes;
            return;
        }
        if (now_us <= self.last_refill_us) return;
        const dt_us = now_us - self.last_refill_us;
        const added: u128 = (@as(u128, self.rate_bps) * @as(u128, dt_us)) / 1_000_000;
        if (added > 0) {
            self.tokens = @min(self.max_burst_bytes, self.tokens + @as(u64, @intCast(@min(added, self.max_burst_bytes))));
            self.last_refill_us = now_us;
        }
    }

    pub fn canSend(self: *Pacer, now_us: u64, bytes: u64) bool {
        self.refill(now_us);
        return self.tokens >= bytes or self.tokens >= self.max_burst_bytes;
    }

    pub fn onSent(self: *Pacer, now_us: u64, bytes: u64) void {
        self.refill(now_us);
        self.tokens -|= bytes;
    }

    pub fn nextSendDelayUs(self: *Pacer, now_us: u64, bytes: u64) u64 {
        self.refill(now_us);
        if (self.tokens >= bytes) return 0;
        const deficit = bytes - self.tokens;
        return @max(100, (deficit * 1_000_000) / @max(self.rate_bps, 1));
    }
};

test "Pacer enforces burst cap and refills smoothly over time" {
    var p = Pacer.init(1200);
    p.updateRate(1_000_000, 1200); // 1 MB/s
    try std.testing.expect(p.canSend(1000, 1200));
    for (0..12) |_| p.onSent(1000, 1200);
    try std.testing.expect(!p.canSend(1000, 1200));
    try std.testing.expect(p.nextSendDelayUs(1000, 1200) >= 1000);
    try std.testing.expect(p.canSend(3000, 1200));
}
