const std = @import("std");

/// RFC 9218 stream priority (urgency 0 = highest, 7 = lowest; incremental = round-robin).
pub const StreamPriority = struct {
    urgency: u3 = 3,
    incremental: bool = true,

    pub const CONTROL: StreamPriority = .{ .urgency = 0, .incremental = false };
    pub const INTERACTIVE: StreamPriority = .{ .urgency = 1, .incremental = true };
    pub const RPC: StreamPriority = .{ .urgency = 2, .incremental = true };
    pub const BULK: StreamPriority = .{ .urgency = 4, .incremental = true };
    pub const SCAVENGER: StreamPriority = .{ .urgency = 7, .incremental = true };
};

pub const SchedEntry = struct {
    stream_id: u64,
    priority: StreamPriority,
};

/// Selects the next writable stream in strict urgency order with per-urgency round-robin.
pub const PriorityScheduler = struct {
    rr_cursor: [8]u64 = @splat(0),

    pub fn pickNext(self: *PriorityScheduler, entries: []const SchedEntry) ?SchedEntry {
        if (entries.len == 0) return null;

        var best_urg: u3 = 7;
        var found_any = false;
        for (entries) |e| {
            if (!found_any or e.priority.urgency < best_urg) {
                best_urg = e.priority.urgency;
                found_any = true;
            }
        }
        if (!found_any) return null;

        const cursor = self.rr_cursor[best_urg];
        var next_after: ?SchedEntry = null;
        var smallest: ?SchedEntry = null;
        for (entries) |e| {
            if (e.priority.urgency != best_urg) continue;
            if (smallest == null or e.stream_id < smallest.?.stream_id) smallest = e;
            if (e.stream_id > cursor) {
                if (next_after == null or e.stream_id < next_after.?.stream_id) next_after = e;
            }
        }
        const chosen = next_after orelse smallest orelse return null;
        if (chosen.priority.incremental) {
            self.rr_cursor[best_urg] = chosen.stream_id;
        }
        return chosen;
    }
};

test "PriorityScheduler strictly preempts bulk with interactive and round-robins peers" {
    var sched: PriorityScheduler = .{};
    const mixed = [_]SchedEntry{
        .{ .stream_id = 4, .priority = StreamPriority.BULK },
        .{ .stream_id = 8, .priority = StreamPriority.INTERACTIVE },
        .{ .stream_id = 0, .priority = StreamPriority.CONTROL },
    };
    try std.testing.expectEqual(@as(u64, 0), sched.pickNext(&mixed).?.stream_id);

    const bulk_only = [_]SchedEntry{
        .{ .stream_id = 4, .priority = StreamPriority.BULK },
        .{ .stream_id = 8, .priority = StreamPriority.BULK },
        .{ .stream_id = 12, .priority = StreamPriority.BULK },
    };
    try std.testing.expectEqual(@as(u64, 4), sched.pickNext(&bulk_only).?.stream_id);
    try std.testing.expectEqual(@as(u64, 8), sched.pickNext(&bulk_only).?.stream_id);
    try std.testing.expectEqual(@as(u64, 12), sched.pickNext(&bulk_only).?.stream_id);
    try std.testing.expectEqual(@as(u64, 4), sched.pickNext(&bulk_only).?.stream_id);
}
