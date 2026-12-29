const std = @import("std");
const Allocator = std.mem.Allocator;
const scheduler = @import("core/scheduler.zig");

/// O(1) growable circular byte buffer avoiding per-chunk `copyForwards` shifts.
pub const ByteRing = struct {
    buf: []u8 = &.{},
    head: usize = 0,
    len: usize = 0,

    pub fn deinit(self: *ByteRing, allocator: Allocator) void {
        if (self.buf.len > 0) allocator.free(self.buf);
        self.* = .{};
    }

    pub fn ensureUnusedCapacity(self: *ByteRing, allocator: Allocator, extra: usize) !void {
        const needed = self.len + extra;
        if (needed <= self.buf.len) return;
        var new_cap: usize = if (self.buf.len == 0) 4096 else self.buf.len;
        while (new_cap < needed) new_cap *= 2;
        const new_buf = try allocator.alloc(u8, new_cap);
        if (self.len > 0) {
            const first = @min(self.len, self.buf.len - self.head);
            @memcpy(new_buf[0..first], self.buf[self.head .. self.head + first]);
            if (self.len > first) {
                @memcpy(new_buf[first..self.len], self.buf[0 .. self.len - first]);
            }
        }
        if (self.buf.len > 0) allocator.free(self.buf);
        self.buf = new_buf;
        self.head = 0;
    }

    pub fn appendSlice(self: *ByteRing, allocator: Allocator, data: []const u8) !void {
        if (data.len == 0) return;
        try self.ensureUnusedCapacity(allocator, data.len);
        const mask = self.buf.len - 1;
        const tail = (self.head + self.len) & mask;
        const first = @min(data.len, self.buf.len - tail);
        @memcpy(self.buf[tail .. tail + first], data[0..first]);
        if (data.len > first) {
            @memcpy(self.buf[0 .. data.len - first], data[first..]);
        }
        self.len += data.len;
    }

    /// Return the longest contiguous readable prefix up to `max_len`.
    pub fn peekContiguous(self: *const ByteRing, max_len: usize) []const u8 {
        if (self.len == 0 or max_len == 0) return &.{};
        const take = @min(self.len, @min(max_len, self.buf.len - self.head));
        return self.buf[self.head .. self.head + take];
    }

    /// Copy up to `dst.len` bytes out of the ring and advance `head` in O(1).
    pub fn readInto(self: *ByteRing, dst: []u8) usize {
        const take = @min(dst.len, self.len);
        if (take == 0) return 0;
        const first = @min(take, self.buf.len - self.head);
        @memcpy(dst[0..first], self.buf[self.head .. self.head + first]);
        if (take > first) {
            @memcpy(dst[first..take], self.buf[0 .. take - first]);
        }
        self.consume(take);
        return take;
    }

    pub fn consume(self: *ByteRing, n: usize) void {
        const take = @min(n, self.len);
        if (take == 0) return;
        const mask = self.buf.len - 1;
        self.head = (self.head + take) & mask;
        self.len -= take;
        if (self.len == 0) self.head = 0;
    }

    pub fn clear(self: *ByteRing) void {
        self.head = 0;
        self.len = 0;
    }
};

/// QUIC Stream State
pub const StreamState = enum {
    open,
    half_closed_local,
    half_closed_remote,
    closed,
};

/// Bidirectional QUIC Stream with O(1) ring buffers, RFC 9218 priority, and dynamic windowing.
pub const Stream = struct {
    allocator: Allocator,
    stream_id: u64,
    state: StreamState,

    // Send side
    send_ring: ByteRing = .{},
    send_offset: u64,
    send_max: u64,
    fin_sent: bool = false,
    priority: scheduler.StreamPriority = .{},
    reset_code: ?u64 = null,
    reset_sent: bool = false,
    stop_sending_code: ?u64 = null,
    stop_sending_sent: bool = false,
    reset_received: bool = false,
    stop_sending_received: bool = false,

    // Receive side
    recv_ring: ByteRing = .{},
    recv_offset: u64,
    recv_max: u64,
    recv_window_size: u64 = initial_window,
    remote_final_size: ?u64 = null,

    // Out-of-order received data (offset -> data)
    recv_chunks: std.AutoHashMap(u64, []u8),

    pub const initial_window: u64 = 2 * 1024 * 1024;
    pub const max_window: u64 = 16 * 1024 * 1024;

    const Self = @This();

    pub fn init(allocator: Allocator, stream_id: u64) !Self {
        return Self{
            .allocator = allocator,
            .stream_id = stream_id,
            .state = .open,
            .send_offset = 0,
            .send_max = initial_window,
            .recv_offset = 0,
            .recv_max = initial_window,
            .recv_window_size = initial_window,
            .recv_chunks = std.AutoHashMap(u64, []u8).init(allocator),
        };
    }

    pub fn deinit(self: *Self) void {
        self.send_ring.deinit(self.allocator);
        self.recv_ring.deinit(self.allocator);
        var it = self.recv_chunks.valueIterator();
        while (it.next()) |chunk| self.allocator.free(chunk.*);
        self.recv_chunks.deinit();
    }

    pub fn sendPendingLen(self: *const Self) usize {
        return self.send_ring.len;
    }

    pub fn recvPendingLen(self: *const Self) usize {
        return self.recv_ring.len;
    }

    pub fn ensureSendUnusedCapacity(self: *Self, extra: usize) !void {
        try self.send_ring.ensureUnusedCapacity(self.allocator, extra);
    }

    pub fn setRecvWindowSize(self: *Self, target_bytes: u64) void {
        self.recv_window_size = @min(max_window, @max(initial_window, target_bytes));
    }

    pub fn write(self: *Self, data: []const u8) !void {
        if (self.state != .open and self.state != .half_closed_remote) {
            return error.StreamClosed;
        }
        const future_offset = self.send_offset + self.send_ring.len + data.len;
        if (future_offset > self.send_max) {
            return error.FlowControlViolation;
        }
        try self.send_ring.appendSlice(self.allocator, data);
    }

    pub fn read(self: *Self, buffer: []u8) !usize {
        if (self.recv_ring.len == 0) {
            if (self.state == .closed or self.state == .half_closed_remote) {
                return error.StreamClosed;
            }
            return 0;
        }
        return self.recv_ring.readInto(buffer);
    }

    pub fn dataToSend(self: *const Self, max_len: usize) ?struct { offset: u64, data: []const u8 } {
        const slice = self.send_ring.peekContiguous(max_len);
        if (slice.len == 0) return null;
        return .{ .offset = self.send_offset, .data = slice };
    }

    pub fn markSent(self: *Self, bytes: usize) !void {
        if (bytes > self.send_ring.len) return error.InvalidSentLength;
        self.send_offset += bytes;
        self.send_ring.consume(bytes);
    }

    pub fn receiveData(self: *Self, offset: u64, data: []const u8) !void {
        if (self.state != .open and self.state != .half_closed_local) {
            return error.StreamClosed;
        }
        if (offset == self.recv_offset) {
            try self.recv_ring.appendSlice(self.allocator, data);
            self.recv_offset += data.len;
            try self.deliverBufferedChunks();
            if (self.remote_final_size) |fin_sz| {
                if (self.recv_offset >= fin_sz) self.closeRemote();
            }
        } else if (offset > self.recv_offset) {
            if (self.recv_chunks.contains(offset)) return;
            const chunk = try self.allocator.dupe(u8, data);
            try self.recv_chunks.put(offset, chunk);
        }
    }

    fn deliverBufferedChunks(self: *Self) !void {
        while (self.recv_chunks.get(self.recv_offset)) |chunk| {
            try self.recv_ring.appendSlice(self.allocator, chunk);
            self.recv_offset += chunk.len;
            _ = self.recv_chunks.remove(self.recv_offset - chunk.len);
            self.allocator.free(chunk);
        }
    }

    pub fn requestReset(self: *Self, err_code: u64) void {
        if (self.reset_code == null) self.reset_code = err_code;
        self.send_ring.clear();
        self.closeLocal();
    }

    pub fn requestStopSending(self: *Self, err_code: u64) void {
        if (self.stop_sending_code == null) self.stop_sending_code = err_code;
        self.closeRemote();
    }

    pub fn onResetReceived(self: *Self) void {
        self.reset_received = true;
        self.closeRemote();
    }

    pub fn onStopSendingReceived(self: *Self) void {
        self.stop_sending_received = true;
        self.send_ring.clear();
        self.closeLocal();
    }

    pub fn closeLocal(self: *Self) void {
        self.state = switch (self.state) {
            .open => .half_closed_local,
            .half_closed_remote => .closed,
            else => self.state,
        };
    }

    pub fn markRemoteFin(self: *Self, final_offset: u64) void {
        self.remote_final_size = final_offset;
        if (self.recv_offset >= final_offset) self.closeRemote();
    }

    pub fn closeRemote(self: *Self) void {
        self.state = switch (self.state) {
            .open => .half_closed_remote,
            .half_closed_local => .closed,
            else => self.state,
        };
    }

    pub fn updateSendMax(self: *Self, new_max: u64) void {
        if (new_max > self.send_max) self.send_max = new_max;
    }

    pub fn hasDataToSend(self: *const Self) bool {
        return self.send_ring.len > 0;
    }

    pub fn shouldSendFin(self: *const Self) bool {
        return !self.fin_sent and
            self.reset_code == null and
            (self.state == .half_closed_local or self.state == .closed) and
            self.send_ring.len == 0;
    }

    pub fn markFinSent(self: *Self) void {
        self.fin_sent = true;
    }

    pub fn hasDataToRead(self: *const Self) bool {
        return self.recv_ring.len > 0;
    }

    pub fn needsMaxStreamDataUpdate(self: *const Self) bool {
        const remaining = if (self.recv_max > self.recv_offset) self.recv_max - self.recv_offset else 0;
        return remaining < self.recv_window_size / 2;
    }

    pub fn slideRecvWindow(self: *Self) u64 {
        self.recv_max = self.recv_offset + self.recv_window_size;
        return self.recv_max;
    }
};

test "ByteRing wraps around across power-of-two boundary" {
    const testing = std.testing;
    const alloc = testing.allocator;
    var r: ByteRing = .{};
    defer r.deinit(alloc);

    var chunk: [3000]u8 = undefined;
    for (&chunk, 0..) |*b, i| b.* = @intCast(i & 0xff);
    try r.appendSlice(alloc, &chunk);
    var out: [2000]u8 = undefined;
    try testing.expectEqual(@as(usize, 2000), r.readInto(&out));
    try testing.expectEqualSlices(u8, chunk[0..2000], &out);

    // Append past 4096 wrap boundary without reallocation.
    try r.appendSlice(alloc, chunk[0..2500]);
    var rest: [3500]u8 = undefined;
    try testing.expectEqual(@as(usize, 3500), r.readInto(&rest));
    try testing.expectEqualSlices(u8, chunk[2000..3000], rest[0..1000]);
    try testing.expectEqualSlices(u8, chunk[0..2500], rest[1000..3500]);
}

test "Stream - basic write, read, out-of-order, and flow control" {
    const testing = std.testing;
    const allocator = testing.allocator;
    var stream = try Stream.init(allocator, 4);
    defer stream.deinit();

    try stream.write("Hello, ");
    try stream.write("QUIC!");
    const to_send = stream.dataToSend(100).?;
    try testing.expectEqual(@as(u64, 0), to_send.offset);
    try testing.expectEqualSlices(u8, "Hello, QUIC!", to_send.data);
    try stream.markSent(to_send.data.len);
    try testing.expectEqual(@as(usize, 0), stream.sendPendingLen());

    try stream.receiveData(6, "World");
    try stream.receiveData(0, "Hello ");
    var buf: [64]u8 = undefined;
    const n = try stream.read(&buf);
    try testing.expectEqualSlices(u8, "Hello World", buf[0..n]);

    stream.send_max = stream.send_offset + 5;
    try stream.write("12345");
    try testing.expectError(error.FlowControlViolation, stream.write("X"));
}
