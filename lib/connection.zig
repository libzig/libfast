const std = @import("std");
const Allocator = std.mem.Allocator;
const Stream = @import("stream.zig").Stream;
const frame = @import("frame.zig");
const scheduler = @import("core/scheduler.zig");

pub const PeerCidEntry = struct {
    seq: u64 = 0,
    cid: [8]u8 = @splat(0),
    active: bool = false,
};

/// 256-packet sliding receive bitmap producing exact RFC 9000 multi-range ACK frames.
pub const RecvPacketWindow = struct {
    pub const WINDOW_BITS: u32 = 256;
    has_any: bool = false,
    largest: u32 = 0,
    bits: [4]u64 = @splat(0),

    fn setBit(self: *RecvPacketWindow, delta: u32) void {
        if (delta >= WINDOW_BITS) return;
        self.bits[delta >> 6] |= (@as(u64, 1) << @intCast(delta & 63));
    }

    pub fn hasBit(self: *const RecvPacketWindow, delta: u32) bool {
        if (delta >= WINDOW_BITS) return false;
        return ((self.bits[delta >> 6] >> @intCast(delta & 63)) & 1) != 0;
    }

    fn shiftLeft(self: *RecvPacketWindow, shift: u32) void {
        if (shift == 0) return;
        if (shift >= WINDOW_BITS) {
            self.bits = @splat(0);
            return;
        }
        const word_shift = shift >> 6;
        const bit_shift: u6 = @intCast(shift & 63);
        var next: [4]u64 = @splat(0);
        for (0..4) |i| {
            if (i < word_shift) continue;
            const src_i = i - word_shift;
            var v = self.bits[src_i] << bit_shift;
            if (bit_shift != 0 and src_i > 0) {
                v |= self.bits[src_i - 1] >> @intCast(64 - @as(u7, bit_shift));
            }
            next[i] = v;
        }
        self.bits = next;
    }

    pub fn record(self: *RecvPacketWindow, pn: u32) void {
        if (!self.has_any) {
            self.has_any = true;
            self.largest = pn;
            self.bits = .{ 1, 0, 0, 0 };
            return;
        }
        if (pn > self.largest) {
            self.shiftLeft(pn - self.largest);
            self.largest = pn;
            self.setBit(0);
        } else {
            self.setBit(self.largest - pn);
        }
    }

    pub fn buildAckFrameV2(self: *const RecvPacketWindow, ack_delay_us: u64) frame.AckFrameV2 {
        var out = frame.AckFrameV2{
            .largest_acknowledged = self.largest,
            .ack_delay_us = ack_delay_us,
        };
        if (!self.has_any) return out;

        const max_d: u32 = @min(WINDOW_BITS - 1, self.largest);
        var d: u32 = 0;
        while (d <= max_d and self.hasBit(d)) : (d += 1) {}
        out.first_ack_range = if (d > 0) d - 1 else 0;

        while (d <= max_d and out.range_count < frame.AckFrameV2.MAX_RANGES) {
            var gap_zeros: u32 = 0;
            while (d <= max_d and !self.hasBit(d)) : (d += 1) gap_zeros += 1;
            if (d > max_d) break;
            var ones: u32 = 0;
            while (d <= max_d and self.hasBit(d)) : (d += 1) ones += 1;
            if (ones == 0 or gap_zeros == 0) break;
            out.ranges[out.range_count] = .{
                .gap = gap_zeros - 1,
                .ack_range_len = ones - 1,
            };
            out.range_count += 1;
        }
        return out;
    }
};

/// QUIC Connection
///
/// Manages multiple streams, packet numbering, and connection state.
pub const Connection = struct {
    allocator: Allocator,
    is_server: bool,

    /// Active streams (stream_id -> Stream)
    streams: std.AutoHashMap(u64, *Stream),

    /// Next stream ID to use (client: 0,4,8... server: 1,5,9...)
    next_stream_id: u64,

    /// Packet number tracking
    next_packet_number: u32,
    largest_received_packet: u32,
    largest_acked_packet: u32,
    has_received_packet: bool = false,
    recv_mask: u64 = 0,
    recv_window: RecvPacketWindow = .{},

    /// Connection-level flow control (RFC 9000 §4.1)
    conn_send_max: u64 = 32 * 1024 * 1024,
    conn_sent_data: u64 = 0,
    conn_recv_max: u64 = 32 * 1024 * 1024,
    conn_recv_data: u64 = 0,
    conn_recv_window_size: u64 = 32 * 1024 * 1024,

    /// Peer CID pool for unlinkable active migration
    peer_cids: [8]PeerCidEntry = @splat(.{}),
    active_peer_cid_seq: u64 = 0,
    next_local_cid_seq: u64 = 1,

    /// Recently reaped closed stream IDs so late packets never resurrect closed streams
    reaped_streams: [512]u64 = @splat(0),
    reaped_cursor: usize = 0,
    reaped_count: usize = 0,

    /// Connection IDs
    local_conn_id: []const u8,
    remote_conn_id: []const u8,

    pub const SACK_FLAG: u64 = @as(u64, 1) << 61;
    pub const SACK_MASK: u64 = SACK_FLAG - 1;
    pub const SACK_BITS: u32 = 61;

    const Self = @This();

    /// Initialize connection
    pub fn init(
        allocator: Allocator,
        local_conn_id: []const u8,
        remote_conn_id: []const u8,
        is_server: bool,
    ) !Self {
        // Stream 0 is reserved for authentication (implicitly used)
        // Client channel streams: 4, 8, 12... (bidirectional, client-initiated)
        // Server channel streams: 5, 9, 13... (bidirectional, server-initiated)
        const initial_stream_id: u64 = if (is_server) 5 else 4;

        var streams = std.AutoHashMap(u64, *Stream).init(allocator);
        errdefer streams.deinit();

        // Pre-create stream 0 for authentication (both client and server need it)
        const stream0 = try allocator.create(Stream);
        errdefer allocator.destroy(stream0);

        stream0.* = try Stream.init(allocator, 0);
        stream0.priority = scheduler.StreamPriority.CONTROL;
        errdefer stream0.deinit();

        try streams.put(0, stream0);

        return Self{
            .allocator = allocator,
            .is_server = is_server,
            .streams = streams,
            .next_stream_id = initial_stream_id,
            .next_packet_number = 0,
            .largest_received_packet = 0,
            .largest_acked_packet = 0,
            .local_conn_id = local_conn_id,
            .remote_conn_id = remote_conn_id,
        };
    }

    pub fn deinit(self: *Self) void {
        // Clean up all streams
        var it = self.streams.valueIterator();
        while (it.next()) |stream| {
            stream.*.deinit();
            self.allocator.destroy(stream.*);
        }
        self.streams.deinit();
    }

    /// Open a new bidirectional stream
    ///
    /// Returns stream ID
    pub fn openStream(self: *Self) !u64 {
        const stream_id = self.next_stream_id;

        // Create stream
        const stream = try self.allocator.create(Stream);
        errdefer self.allocator.destroy(stream);

        stream.* = try Stream.init(self.allocator, stream_id);
        errdefer stream.deinit();

        // Add to map
        try self.streams.put(stream_id, stream);

        // Increment stream ID (bidirectional streams increment by 4)
        self.next_stream_id += 4;

        return stream_id;
    }

    pub fn isStreamReaped(self: *const Self, stream_id: u64) bool {
        if (stream_id == 0 or self.reaped_count == 0) return false;
        const limit = @min(self.reaped_count, self.reaped_streams.len);
        for (self.reaped_streams[0..limit]) |rid| {
            if (rid == stream_id) return true;
        }
        return false;
    }

    pub fn activeStreamCount(self: *const Self) usize {
        var n: usize = 0;
        var it = self.streams.valueIterator();
        while (it.next()) |sp| {
            if (sp.*.state != .closed) n += 1;
        }
        return n;
    }

    /// Reclaim closed streams whose send/recv buffers are fully drained.
    pub fn reapClosedStreams(self: *Self) usize {
        var to_reap: [64]u64 = undefined;
        var n: usize = 0;
        var it = self.streams.iterator();
        while (it.next()) |e| {
            const sid = e.key_ptr.*;
            if (sid == 0) continue;
            const s = e.value_ptr.*;
            const send_done = s.sendPendingLen() == 0 and (s.fin_sent or s.reset_sent);
            const recv_done = s.recv_ring.len == 0 and s.recv_chunks.count() == 0;
            if (s.state == .closed and send_done and recv_done) {
                to_reap[n] = sid;
                n += 1;
                if (n >= to_reap.len) break;
            }
        }
        for (to_reap[0..n]) |sid| {
            if (self.streams.fetchRemove(sid)) |kv| {
                kv.value.deinit();
                self.allocator.destroy(kv.value);
                self.reaped_streams[self.reaped_cursor] = sid;
                self.reaped_cursor = (self.reaped_cursor + 1) % self.reaped_streams.len;
                if (self.reaped_count < self.reaped_streams.len) self.reaped_count += 1;
            }
        }
        return n;
    }

    /// Get existing stream or create if it doesn't exist
    ///
    /// Used for accepting peer-initiated streams
    pub fn getOrCreateStream(self: *Self, stream_id: u64) !*Stream {
        // Check if stream already exists
        if (self.streams.get(stream_id)) |stream| {
            return stream;
        }
        if (self.isStreamReaped(stream_id)) return error.StreamClosed;

        // Validate stream ID parity
        const is_client_stream = (stream_id % 2) == 0;
        const peer_initiated = if (self.is_server) is_client_stream else !is_client_stream;

        if (!peer_initiated) {
            // Can't create stream that should be initiated by us
            return error.InvalidStreamId;
        }

        // Create new stream
        const stream = try self.allocator.create(Stream);
        errdefer self.allocator.destroy(stream);

        stream.* = try Stream.init(self.allocator, stream_id);
        errdefer stream.deinit();

        try self.streams.put(stream_id, stream);

        return stream;
    }

    /// Get stream by ID
    pub fn getStream(self: *Self, stream_id: u64) ?*Stream {
        return self.streams.get(stream_id);
    }

    /// Close a stream
    pub fn closeStream(self: *Self, stream_id: u64) !void {
        if (self.streams.get(stream_id)) |stream| {
            stream.closeLocal();
        } else {
            return error.StreamNotFound;
        }
    }

    /// Allocate next packet number
    pub fn nextPacketNumber(self: *Self) u32 {
        const pn = self.next_packet_number;
        self.next_packet_number += 1;
        return pn;
    }

    /// Record received packet number in both the 61-bit v1 SACK bitmap and 256-bit v2 range window.
    pub fn recordReceivedPacket(self: *Self, packet_number: u32) void {
        self.recv_window.record(packet_number);
        if (!self.has_received_packet) {
            self.has_received_packet = true;
            self.largest_received_packet = packet_number;
            self.recv_mask = 1;
            return;
        }
        if (packet_number > self.largest_received_packet) {
            const shift = packet_number - self.largest_received_packet;
            self.recv_mask = if (shift >= SACK_BITS)
                1
            else
                ((self.recv_mask << @intCast(shift)) | 1) & SACK_MASK;
            self.largest_received_packet = packet_number;
        } else {
            const delta = self.largest_received_packet - packet_number;
            if (delta < SACK_BITS) {
                self.recv_mask |= (@as(u64, 1) << @intCast(delta));
            }
        }
    }

    pub fn addPeerCid(self: *Self, seq: u64, cid: [8]u8) void {
        for (&self.peer_cids) |*e| {
            if (e.active and e.seq == seq) {
                e.cid = cid;
                return;
            }
        }
        for (&self.peer_cids) |*e| {
            if (!e.active) {
                e.* = .{ .seq = seq, .cid = cid, .active = true };
                return;
            }
        }
    }

    pub fn takeUnusedPeerCid(self: *Self) ?PeerCidEntry {
        for (&self.peer_cids) |*e| {
            if (e.active and e.seq > self.active_peer_cid_seq) {
                self.active_peer_cid_seq = e.seq;
                return e.*;
            }
        }
        return null;
    }

    pub fn retirePeerCidsPriorTo(self: *Self, seq: u64) void {
        for (&self.peer_cids) |*e| {
            if (e.active and e.seq < seq) e.active = false;
        }
    }

    pub fn needsConnMaxDataUpdate(self: *const Self) bool {
        const remaining = self.conn_recv_max -| self.conn_recv_data;
        return remaining < self.conn_recv_window_size / 2;
    }

    pub fn slideConnRecvWindow(self: *Self) u64 {
        self.conn_recv_max = self.conn_recv_data + self.conn_recv_window_size;
        return self.conn_recv_max;
    }

    pub fn connSendCredit(self: *const Self) u64 {
        return self.conn_send_max -| self.conn_sent_data;
    }

    /// Encode the SACK sentinel flag and 61-bit receive bitmap.
    pub fn getSackField(self: *const Self) u64 {
        return SACK_FLAG | (self.recv_mask & SACK_MASK);
    }

    /// Record ACKed packet
    pub fn recordAckedPacket(self: *Self, packet_number: u32) void {
        if (packet_number > self.largest_acked_packet) {
            self.largest_acked_packet = packet_number;
        }
    }

    /// Get all streams that have data to send or need to send FIN
    pub fn streamsWithDataToSend(self: *Self) ![]u64 {
        var stream_ids: std.ArrayList(u64) = .empty;
        errdefer stream_ids.deinit(self.allocator);

        var it = self.streams.iterator();
        while (it.next()) |entry| {
            const stream = entry.value_ptr.*;
            // Include streams with data OR streams that need to send FIN
            if (stream.hasDataToSend() or stream.shouldSendFin()) {
                try stream_ids.append(self.allocator, stream.stream_id);
            }
        }

        return stream_ids.toOwnedSlice(self.allocator);
    }

    /// Check if connection needs to send ACK
    pub fn needsAck(self: *const Self) bool {
        // Send ACK if we've received packets that haven't been acked
        return self.largest_received_packet > self.largest_acked_packet;
    }

    /// Get packet number to acknowledge
    pub fn getAckNumber(self: *const Self) u32 {
        return self.largest_received_packet;
    }
};

// ============================================================================
// Tests
// ============================================================================

test "Connection - client stream IDs" {
    const testing = std.testing;
    const allocator = testing.allocator;

    var conn = try Connection.init(
        allocator,
        "client-conn",
        "server-conn",
        false, // client
    );
    defer conn.deinit();

    // Client should get even stream IDs: 4, 8, 12... (0 reserved for auth)
    const stream1 = try conn.openStream();
    const stream2 = try conn.openStream();
    const stream3 = try conn.openStream();

    try testing.expectEqual(@as(u64, 4), stream1);
    try testing.expectEqual(@as(u64, 8), stream2);
    try testing.expectEqual(@as(u64, 12), stream3);
}

test "Connection - server stream IDs" {
    const testing = std.testing;
    const allocator = testing.allocator;

    var conn = try Connection.init(
        allocator,
        "server-conn",
        "client-conn",
        true, // server
    );
    defer conn.deinit();

    // Server should get odd stream IDs: 5, 9, 13... (1 reserved for server auth if needed)
    const stream1 = try conn.openStream();
    const stream2 = try conn.openStream();
    const stream3 = try conn.openStream();

    try testing.expectEqual(@as(u64, 5), stream1);
    try testing.expectEqual(@as(u64, 9), stream2);
    try testing.expectEqual(@as(u64, 13), stream3);
}

test "Connection - packet number tracking" {
    const testing = std.testing;
    const allocator = testing.allocator;

    var conn = try Connection.init(
        allocator,
        "local",
        "remote",
        false,
    );
    defer conn.deinit();

    // Allocate packet numbers
    try testing.expectEqual(@as(u32, 0), conn.nextPacketNumber());
    try testing.expectEqual(@as(u32, 1), conn.nextPacketNumber());
    try testing.expectEqual(@as(u32, 2), conn.nextPacketNumber());

    // Record received packets
    conn.recordReceivedPacket(5);
    conn.recordReceivedPacket(10);
    conn.recordReceivedPacket(7); // Out of order

    try testing.expectEqual(@as(u32, 10), conn.largest_received_packet);
}

test "Connection - getOrCreateStream" {
    const testing = std.testing;
    const allocator = testing.allocator;

    var conn = try Connection.init(
        allocator,
        "server-conn",
        "client-conn",
        true, // server
    );
    defer conn.deinit();

    // Server receives client-initiated stream 0 (authentication)
    const stream0 = try conn.getOrCreateStream(0);
    try testing.expectEqual(@as(u64, 0), stream0.stream_id);

    // Server receives client-initiated stream 4 (first channel)
    const stream4 = try conn.getOrCreateStream(4);
    try testing.expectEqual(@as(u64, 4), stream4.stream_id);

    // Getting stream 0 again should return same stream
    const stream0_again = try conn.getOrCreateStream(0);
    try testing.expect(stream0 == stream0_again);

    // Server can't create odd streams via getOrCreateStream (those are server-initiated)
    const result = conn.getOrCreateStream(5);
    try testing.expectError(error.InvalidStreamId, result);
}
