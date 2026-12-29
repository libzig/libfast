const std = @import("std");

/// QUIC Frame Types
///
/// For SSH/QUIC, we need:
/// - STREAM frames (carry SSH data)
/// - MAX_STREAM_DATA frames (flow control)
/// - ACK frames (acknowledge packets)
/// - CONNECTION_CLOSE frames (teardown)

pub const FrameType = enum(u8) {
    ping = 0x01,
    stream = 0x08, // Base type, actual value varies with flags
    max_stream_data = 0x05,
    ack = 0x02,
    connection_close = 0x1c,
    datagram = 0x30, // 0x30 (no length) or 0x31 (with length)

    pub fn encode(self: FrameType, buffer: []u8) !usize {
        if (buffer.len < 1) return error.BufferTooSmall;
        buffer[0] = @intFromEnum(self);
        return 1;
    }

    pub fn decode(buffer: []const u8) !FrameType {
        if (buffer.len < 1) return error.BufferTooSmall;
        const type_byte = buffer[0];

        // STREAM frames are 0x08-0x0F (with various flag combinations)
        if (type_byte >= 0x08 and type_byte <= 0x0F) {
            return .stream;
        }
        if (type_byte == 0x30 or type_byte == 0x31) {
            return .datagram;
        }

        return std.enums.fromInt(FrameType, type_byte) orelse error.UnknownFrameType;
    }
};

/// RFC 9221 DATAGRAM Frame (0x30 / 0x31)
pub const DatagramFrame = struct {
    data: []const u8,

    pub fn encodedSize(self: DatagramFrame) usize {
        return 1 + varIntSize(self.data.len) + self.data.len;
    }

    pub fn encodeInto(self: DatagramFrame, buffer: []u8) !usize {
        const size = self.encodedSize();
        if (buffer.len < size) return error.BufferTooSmall;
        var offset: usize = 0;
        buffer[offset] = 0x31;
        offset += 1;
        offset += encodeVarInt(self.data.len, buffer[offset..]);
        @memcpy(buffer[offset .. offset + self.data.len], self.data);
        return size;
    }

    pub fn encode(self: DatagramFrame, allocator: std.mem.Allocator) ![]u8 {
        const buffer = try allocator.alloc(u8, self.encodedSize());
        errdefer allocator.free(buffer);
        _ = try self.encodeInto(buffer);
        return buffer;
    }

    pub fn decodeSlice(buffer: []const u8) !struct { data: []const u8, consumed: usize } {
        if (buffer.len < 1) return error.BufferTooSmall;
        const type_byte = buffer[0];
        if (type_byte != 0x30 and type_byte != 0x31) return error.UnknownFrameType;
        var offset: usize = 1;
        var data_len: usize = 0;
        if (type_byte == 0x31) {
            const len_res = try decodeVarInt(buffer[offset..]);
            data_len = @intCast(len_res.value);
            offset += len_res.bytes;
        } else {
            data_len = buffer.len - offset;
        }
        if (offset + data_len > buffer.len) return error.BufferTooSmall;
        return .{ .data = buffer[offset .. offset + data_len], .consumed = offset + data_len };
    }

    pub fn decode(allocator: std.mem.Allocator, buffer: []const u8) !struct { frame: DatagramFrame, consumed: usize } {
        const res = try decodeSlice(buffer);
        const data = try allocator.dupe(u8, res.data);
        return .{ .frame = .{ .data = data }, .consumed = res.consumed };
    }
};

/// STREAM Frame
///
/// Format:
/// - Type (0x08-0x0F based on flags)
/// - Stream ID (variable length integer)
/// - [Offset] (if OFF flag set)
/// - [Length] (if LEN flag set)
/// - Stream Data
///
/// Flags (in type byte):
/// - 0x01: FIN (last frame for stream)
/// - 0x02: LEN (length field present)
/// - 0x04: OFF (offset field present)
pub const StreamFrame = struct {
    stream_id: u64,
    offset: u64 = 0,
    data: []const u8,
    fin: bool = false,

    pub fn headerSize(stream_id: u64, off: u64, data_len: usize) usize {
        var sz: usize = 1 + varIntSize(stream_id) + varIntSize(data_len);
        if (off > 0) sz += varIntSize(off);
        return sz;
    }

    pub fn encodedSize(self: StreamFrame) usize {
        return headerSize(self.stream_id, self.offset, self.data.len) + self.data.len;
    }

    pub fn encodeInto(self: StreamFrame, buffer: []u8) !usize {
        const size = self.encodedSize();
        if (buffer.len < size) return error.BufferTooSmall;
        const has_offset = self.offset > 0;
        var type_byte: u8 = 0x0A; // STREAM + LEN
        if (self.fin) type_byte |= 0x01;
        if (has_offset) type_byte |= 0x04;

        var pos: usize = 0;
        buffer[pos] = type_byte;
        pos += 1;
        pos += encodeVarInt(self.stream_id, buffer[pos..]);
        if (has_offset) pos += encodeVarInt(self.offset, buffer[pos..]);
        pos += encodeVarInt(self.data.len, buffer[pos..]);
        if (self.data.len > 0) {
            @memcpy(buffer[pos .. pos + self.data.len], self.data);
            pos += self.data.len;
        }
        return pos;
    }

    pub fn encode(self: StreamFrame, allocator: std.mem.Allocator) ![]u8 {
        const buffer = try allocator.alloc(u8, self.encodedSize());
        errdefer allocator.free(buffer);
        const n = try self.encodeInto(buffer);
        return buffer[0..n];
    }

    pub fn decodeSlice(buffer: []const u8) !struct { frame: StreamFrame, consumed: usize } {
        if (buffer.len < 2) return error.BufferTooSmall;
        var pos: usize = 0;
        const type_byte = buffer[pos];
        pos += 1;
        const fin = (type_byte & 0x01) != 0;
        const has_len = (type_byte & 0x02) != 0;
        const has_off = (type_byte & 0x04) != 0;

        const sid_res = try decodeVarInt(buffer[pos..]);
        pos += sid_res.bytes;
        var stream_offset: u64 = 0;
        if (has_off) {
            const off_res = try decodeVarInt(buffer[pos..]);
            stream_offset = off_res.value;
            pos += off_res.bytes;
        }
        var data_len: usize = 0;
        if (has_len) {
            const len_res = try decodeVarInt(buffer[pos..]);
            data_len = @intCast(len_res.value);
            pos += len_res.bytes;
        } else {
            data_len = buffer.len - pos;
        }
        if (pos + data_len > buffer.len) return error.BufferTooSmall;
        return .{
            .frame = .{
                .stream_id = sid_res.value,
                .offset = stream_offset,
                .data = buffer[pos .. pos + data_len],
                .fin = fin,
            },
            .consumed = pos + data_len,
        };
    }

    pub fn decode(allocator: std.mem.Allocator, buffer: []const u8) !StreamFrame {
        const res = try decodeSlice(buffer);
        const data = try allocator.dupe(u8, res.frame.data);
        return StreamFrame{
            .stream_id = res.frame.stream_id,
            .offset = res.frame.offset,
            .data = data,
            .fin = res.frame.fin,
        };
    }
};

/// MAX_STREAM_DATA Frame (flow control)
pub const MaxStreamDataFrame = struct {
    stream_id: u64,
    maximum_stream_data: u64,

    pub fn encode(self: MaxStreamDataFrame, buffer: []u8) !usize {
        if (buffer.len < 17) return error.BufferTooSmall; // Max size

        var offset: usize = 0;

        // Type
        buffer[offset] = @intFromEnum(FrameType.max_stream_data);
        offset += 1;

        // Stream ID
        offset += encodeVarInt(self.stream_id, buffer[offset..]);

        // Maximum Data
        offset += encodeVarInt(self.maximum_stream_data, buffer[offset..]);

        return offset;
    }

    pub fn decode(buffer: []const u8) !MaxStreamDataFrame {
        if (buffer.len < 3) return error.BufferTooSmall;

        var offset: usize = 1; // Skip type byte

        // Stream ID
        const stream_id_result = try decodeVarInt(buffer[offset..]);
        offset += stream_id_result.bytes;

        // Maximum Data
        const max_data_result = try decodeVarInt(buffer[offset..]);

        return MaxStreamDataFrame{
            .stream_id = stream_id_result.value,
            .maximum_stream_data = max_data_result.value,
        };
    }
};

/// ACK Frame with optional 61-bit selective ACK mask in `ack_delay`.
pub const AckFrame = struct {
    largest_acknowledged: u64,
    ack_delay: u64 = 0,

    pub fn encode(self: AckFrame, buffer: []u8) !usize {
        const needed = 1 + varIntSize(self.largest_acknowledged) + varIntSize(self.ack_delay) + 1;
        if (buffer.len < needed) return error.BufferTooSmall;

        var offset: usize = 0;
        buffer[offset] = @intFromEnum(FrameType.ack);
        offset += 1;
        offset += encodeVarInt(self.largest_acknowledged, buffer[offset..]);
        offset += encodeVarInt(self.ack_delay, buffer[offset..]);
        offset += encodeVarInt(0, buffer[offset..]);
        return offset;
    }

    pub fn decode(buffer: []const u8) !AckFrame {
        if (buffer.len < 2) return error.BufferTooSmall;

        var offset: usize = 1;
        const largest_ack_result = try decodeVarInt(buffer[offset..]);
        offset += largest_ack_result.bytes;

        var ack_delay: u64 = 0;
        if (offset < buffer.len) {
            const delay_result = try decodeVarInt(buffer[offset..]);
            ack_delay = delay_result.value;
        }

        return AckFrame{
            .largest_acknowledged = largest_ack_result.value,
            .ack_delay = ack_delay,
        };
    }
};

/// RFC 9000 + RFC 9221 + Multipath v2 frame types.
pub const V2FrameType = enum(u8) {
    padding = 0x00,
    ping = 0x01,
    ack = 0x02,
    reset_stream = 0x04,
    stop_sending = 0x05,
    stream = 0x08,
    max_data = 0x10,
    max_stream_data = 0x11,
    max_streams_bidi = 0x12,
    new_connection_id = 0x18,
    retire_connection_id = 0x19,
    path_challenge = 0x1A,
    path_response = 0x1B,
    connection_close = 0x1C,
    datagram = 0x30,
    path_status = 0x3E,

    pub fn decode(buffer: []const u8) !V2FrameType {
        if (buffer.len < 1) return error.BufferTooSmall;
        const b = buffer[0];
        if (b >= 0x08 and b <= 0x0F) return .stream;
        if (b == 0x30 or b == 0x31) return .datagram;
        return std.enums.fromInt(V2FrameType, b) orelse error.UnknownFrameType;
    }
};

pub const AckRangeV2 = struct {
    gap: u64 = 0,
    ack_range_len: u64 = 0,
};

/// RFC 9000 multi-range ACK frame (zero-alloc decode into fixed array).
pub const AckFrameV2 = struct {
    pub const MAX_RANGES: usize = 16;

    largest_acknowledged: u64 = 0,
    ack_delay_us: u64 = 0,
    first_ack_range: u64 = 0,
    range_count: usize = 0,
    ranges: [MAX_RANGES]AckRangeV2 = @splat(.{}),

    pub fn encodeInto(self: *const AckFrameV2, buffer: []u8) !usize {
        var need: usize = 1 + varIntSize(self.largest_acknowledged) + varIntSize(self.ack_delay_us) +
            varIntSize(self.range_count) + varIntSize(self.first_ack_range);
        for (self.ranges[0..self.range_count]) |r| {
            need += varIntSize(r.gap) + varIntSize(r.ack_range_len);
        }
        if (buffer.len < need) return error.BufferTooSmall;
        var pos: usize = 0;
        buffer[pos] = @intFromEnum(V2FrameType.ack);
        pos += 1;
        pos += encodeVarInt(self.largest_acknowledged, buffer[pos..]);
        pos += encodeVarInt(self.ack_delay_us, buffer[pos..]);
        pos += encodeVarInt(self.range_count, buffer[pos..]);
        pos += encodeVarInt(self.first_ack_range, buffer[pos..]);
        for (self.ranges[0..self.range_count]) |r| {
            pos += encodeVarInt(r.gap, buffer[pos..]);
            pos += encodeVarInt(r.ack_range_len, buffer[pos..]);
        }
        return pos;
    }

    pub fn decode(buffer: []const u8) !struct { frame: AckFrameV2, consumed: usize } {
        if (buffer.len < 5 or buffer[0] != @intFromEnum(V2FrameType.ack)) return error.InvalidFrame;
        var pos: usize = 1;
        const la = try decodeVarInt(buffer[pos..]);
        pos += la.bytes;
        const delay = try decodeVarInt(buffer[pos..]);
        pos += delay.bytes;
        const rc = try decodeVarInt(buffer[pos..]);
        pos += rc.bytes;
        if (rc.value > MAX_RANGES) return error.InvalidFrame;
        const first = try decodeVarInt(buffer[pos..]);
        pos += first.bytes;
        var out = AckFrameV2{
            .largest_acknowledged = la.value,
            .ack_delay_us = delay.value,
            .first_ack_range = first.value,
            .range_count = @intCast(rc.value),
        };
        for (0..out.range_count) |i| {
            const g = try decodeVarInt(buffer[pos..]);
            pos += g.bytes;
            const l = try decodeVarInt(buffer[pos..]);
            pos += l.bytes;
            out.ranges[i] = .{ .gap = g.value, .ack_range_len = l.value };
        }
        return .{ .frame = out, .consumed = pos };
    }

    pub fn contains(self: *const AckFrameV2, pn: u64) bool {
        if (pn > self.largest_acknowledged) return false;
        const low0 = self.largest_acknowledged -| self.first_ack_range;
        if (pn >= low0) return true;
        var cursor = low0;
        for (self.ranges[0..self.range_count]) |r| {
            const gap_skip = r.gap + 2;
            if (cursor < gap_skip) return false;
            const high = cursor - gap_skip;
            const low = high -| r.ack_range_len;
            if (pn >= low and pn <= high) return true;
            cursor = low;
        }
        return false;
    }
};

pub const ResetStreamFrame = struct {
    stream_id: u64,
    error_code: u64,
    final_size: u64,

    pub fn encodeInto(self: ResetStreamFrame, buffer: []u8) !usize {
        const need = 1 + varIntSize(self.stream_id) + varIntSize(self.error_code) + varIntSize(self.final_size);
        if (buffer.len < need) return error.BufferTooSmall;
        var pos: usize = 0;
        buffer[pos] = @intFromEnum(V2FrameType.reset_stream);
        pos += 1;
        pos += encodeVarInt(self.stream_id, buffer[pos..]);
        pos += encodeVarInt(self.error_code, buffer[pos..]);
        pos += encodeVarInt(self.final_size, buffer[pos..]);
        return pos;
    }

    pub fn decode(buffer: []const u8) !struct { frame: ResetStreamFrame, consumed: usize } {
        if (buffer.len < 4 or buffer[0] != @intFromEnum(V2FrameType.reset_stream)) return error.InvalidFrame;
        var pos: usize = 1;
        const sid = try decodeVarInt(buffer[pos..]);
        pos += sid.bytes;
        const ec = try decodeVarInt(buffer[pos..]);
        pos += ec.bytes;
        const fs = try decodeVarInt(buffer[pos..]);
        pos += fs.bytes;
        return .{ .frame = .{ .stream_id = sid.value, .error_code = ec.value, .final_size = fs.value }, .consumed = pos };
    }
};

pub const StopSendingFrame = struct {
    stream_id: u64,
    error_code: u64,

    pub fn encodeInto(self: StopSendingFrame, buffer: []u8) !usize {
        const need = 1 + varIntSize(self.stream_id) + varIntSize(self.error_code);
        if (buffer.len < need) return error.BufferTooSmall;
        var pos: usize = 0;
        buffer[pos] = @intFromEnum(V2FrameType.stop_sending);
        pos += 1;
        pos += encodeVarInt(self.stream_id, buffer[pos..]);
        pos += encodeVarInt(self.error_code, buffer[pos..]);
        return pos;
    }

    pub fn decode(buffer: []const u8) !struct { frame: StopSendingFrame, consumed: usize } {
        if (buffer.len < 3 or buffer[0] != @intFromEnum(V2FrameType.stop_sending)) return error.InvalidFrame;
        var pos: usize = 1;
        const sid = try decodeVarInt(buffer[pos..]);
        pos += sid.bytes;
        const ec = try decodeVarInt(buffer[pos..]);
        pos += ec.bytes;
        return .{ .frame = .{ .stream_id = sid.value, .error_code = ec.value }, .consumed = pos };
    }
};

pub const MaxDataFrame = struct {
    maximum_data: u64,

    pub fn encodeInto(self: MaxDataFrame, buffer: []u8) !usize {
        const need = 1 + varIntSize(self.maximum_data);
        if (buffer.len < need) return error.BufferTooSmall;
        buffer[0] = @intFromEnum(V2FrameType.max_data);
        return 1 + encodeVarInt(self.maximum_data, buffer[1..]);
    }

    pub fn decode(buffer: []const u8) !struct { frame: MaxDataFrame, consumed: usize } {
        if (buffer.len < 2 or buffer[0] != @intFromEnum(V2FrameType.max_data)) return error.InvalidFrame;
        const v = try decodeVarInt(buffer[1..]);
        return .{ .frame = .{ .maximum_data = v.value }, .consumed = 1 + v.bytes };
    }
};

pub const MaxStreamDataFrameV2 = struct {
    stream_id: u64,
    maximum_stream_data: u64,

    pub fn encodeInto(self: MaxStreamDataFrameV2, buffer: []u8) !usize {
        const need = 1 + varIntSize(self.stream_id) + varIntSize(self.maximum_stream_data);
        if (buffer.len < need) return error.BufferTooSmall;
        var pos: usize = 0;
        buffer[pos] = @intFromEnum(V2FrameType.max_stream_data);
        pos += 1;
        pos += encodeVarInt(self.stream_id, buffer[pos..]);
        pos += encodeVarInt(self.maximum_stream_data, buffer[pos..]);
        return pos;
    }

    pub fn decode(buffer: []const u8) !struct { frame: MaxStreamDataFrameV2, consumed: usize } {
        if (buffer.len < 3 or buffer[0] != @intFromEnum(V2FrameType.max_stream_data)) return error.InvalidFrame;
        var pos: usize = 1;
        const sid = try decodeVarInt(buffer[pos..]);
        pos += sid.bytes;
        const max_v = try decodeVarInt(buffer[pos..]);
        pos += max_v.bytes;
        return .{ .frame = .{ .stream_id = sid.value, .maximum_stream_data = max_v.value }, .consumed = pos };
    }
};

pub const MaxStreamsFrame = struct {
    maximum_streams: u64,

    pub fn encodeInto(self: MaxStreamsFrame, buffer: []u8) !usize {
        const need = 1 + varIntSize(self.maximum_streams);
        if (buffer.len < need) return error.BufferTooSmall;
        buffer[0] = @intFromEnum(V2FrameType.max_streams_bidi);
        return 1 + encodeVarInt(self.maximum_streams, buffer[1..]);
    }

    pub fn decode(buffer: []const u8) !struct { frame: MaxStreamsFrame, consumed: usize } {
        if (buffer.len < 2 or buffer[0] != @intFromEnum(V2FrameType.max_streams_bidi)) return error.InvalidFrame;
        const v = try decodeVarInt(buffer[1..]);
        return .{ .frame = .{ .maximum_streams = v.value }, .consumed = 1 + v.bytes };
    }
};

pub const NewConnectionIdFrame = struct {
    sequence: u64,
    retire_prior_to: u64,
    cid: [8]u8,
    reset_token: [16]u8 = @splat(0),

    pub fn encodeInto(self: NewConnectionIdFrame, buffer: []u8) !usize {
        const need = 1 + varIntSize(self.sequence) + varIntSize(self.retire_prior_to) + 1 + 8 + 16;
        if (buffer.len < need) return error.BufferTooSmall;
        var pos: usize = 0;
        buffer[pos] = @intFromEnum(V2FrameType.new_connection_id);
        pos += 1;
        pos += encodeVarInt(self.sequence, buffer[pos..]);
        pos += encodeVarInt(self.retire_prior_to, buffer[pos..]);
        buffer[pos] = 8;
        pos += 1;
        @memcpy(buffer[pos .. pos + 8], &self.cid);
        pos += 8;
        @memcpy(buffer[pos .. pos + 16], &self.reset_token);
        pos += 16;
        return pos;
    }

    pub fn decode(buffer: []const u8) !struct { frame: NewConnectionIdFrame, consumed: usize } {
        if (buffer.len < 28 or buffer[0] != @intFromEnum(V2FrameType.new_connection_id)) return error.InvalidFrame;
        var pos: usize = 1;
        const seq = try decodeVarInt(buffer[pos..]);
        pos += seq.bytes;
        const rpt = try decodeVarInt(buffer[pos..]);
        pos += rpt.bytes;
        if (pos + 1 > buffer.len) return error.BufferTooSmall;
        const cid_len = buffer[pos];
        pos += 1;
        if (cid_len != 8 or pos + 24 > buffer.len) return error.InvalidFrame;
        const cid = buffer[pos..][0..8].*;
        pos += 8;
        const tok = buffer[pos..][0..16].*;
        pos += 16;
        return .{ .frame = .{ .sequence = seq.value, .retire_prior_to = rpt.value, .cid = cid, .reset_token = tok }, .consumed = pos };
    }
};

pub const RetireConnectionIdFrame = struct {
    sequence: u64,

    pub fn encodeInto(self: RetireConnectionIdFrame, buffer: []u8) !usize {
        const need = 1 + varIntSize(self.sequence);
        if (buffer.len < need) return error.BufferTooSmall;
        buffer[0] = @intFromEnum(V2FrameType.retire_connection_id);
        return 1 + encodeVarInt(self.sequence, buffer[1..]);
    }

    pub fn decode(buffer: []const u8) !struct { frame: RetireConnectionIdFrame, consumed: usize } {
        if (buffer.len < 2 or buffer[0] != @intFromEnum(V2FrameType.retire_connection_id)) return error.InvalidFrame;
        const v = try decodeVarInt(buffer[1..]);
        return .{ .frame = .{ .sequence = v.value }, .consumed = 1 + v.bytes };
    }
};

pub const PathTokenFrame = struct {
    is_response: bool,
    data: [8]u8,

    pub fn encodeInto(self: PathTokenFrame, buffer: []u8) !usize {
        if (buffer.len < 9) return error.BufferTooSmall;
        buffer[0] = if (self.is_response) @intFromEnum(V2FrameType.path_response) else @intFromEnum(V2FrameType.path_challenge);
        @memcpy(buffer[1..9], &self.data);
        return 9;
    }

    pub fn decode(buffer: []const u8) !struct { frame: PathTokenFrame, consumed: usize } {
        if (buffer.len < 9) return error.BufferTooSmall;
        const is_resp = switch (buffer[0]) {
            0x1A => false,
            0x1B => true,
            else => return error.InvalidFrame,
        };
        return .{ .frame = .{ .is_response = is_resp, .data = buffer[1..9].* }, .consumed = 9 };
    }
};

pub const PathStatusCode = enum(u8) {
    active = 0,
    standby = 1,
    abandon = 2,
};

pub const PathStatusFrame = struct {
    path_id: u64,
    status: PathStatusCode,

    pub fn encodeInto(self: PathStatusFrame, buffer: []u8) !usize {
        const need = 1 + varIntSize(self.path_id) + 1;
        if (buffer.len < need) return error.BufferTooSmall;
        var pos: usize = 0;
        buffer[pos] = @intFromEnum(V2FrameType.path_status);
        pos += 1;
        pos += encodeVarInt(self.path_id, buffer[pos..]);
        buffer[pos] = @intFromEnum(self.status);
        pos += 1;
        return pos;
    }

    pub fn decode(buffer: []const u8) !struct { frame: PathStatusFrame, consumed: usize } {
        if (buffer.len < 3 or buffer[0] != @intFromEnum(V2FrameType.path_status)) return error.InvalidFrame;
        var pos: usize = 1;
        const pid = try decodeVarInt(buffer[pos..]);
        pos += pid.bytes;
        if (pos >= buffer.len) return error.BufferTooSmall;
        const st = std.enums.fromInt(PathStatusCode, buffer[pos]) orelse return error.InvalidFrame;
        return .{ .frame = .{ .path_id = pid.value, .status = st }, .consumed = pos + 1 };
    }
};

// ============================================================================
// Variable Length Integer Encoding (QUIC-specific)
// ============================================================================

/// Encode variable-length integer (QUIC format)
///
/// Returns bytes written
fn encodeVarInt(value: u64, buffer: []u8) usize {
    if (value <= 63) {
        // 1 byte: 00xxxxxx
        buffer[0] = @intCast(value);
        return 1;
    } else if (value <= 16383) {
        // 2 bytes: 01xxxxxx xxxxxxxx
        const val16: u16 = @intCast(value);
        std.mem.writeInt(u16, buffer[0..2], val16 | 0x4000, .big);
        return 2;
    } else if (value <= 1073741823) {
        // 4 bytes: 10xxxxxx ...
        const val32: u32 = @intCast(value);
        std.mem.writeInt(u32, buffer[0..4], val32 | 0x80000000, .big);
        return 4;
    } else {
        // 8 bytes: 11xxxxxx ...
        std.mem.writeInt(u64, buffer[0..8], value | 0xC000000000000000, .big);
        return 8;
    }
}

/// Decode variable-length integer
///
/// Returns (value, bytes_consumed)
fn decodeVarInt(buffer: []const u8) !struct { value: u64, bytes: usize } {
    if (buffer.len < 1) return error.BufferTooSmall;

    const first_byte = buffer[0];
    const prefix = first_byte >> 6;

    return switch (prefix) {
        0b00 => .{ .value = first_byte, .bytes = 1 },
        0b01 => {
            if (buffer.len < 2) return error.BufferTooSmall;
            const val = std.mem.readInt(u16, buffer[0..2], .big) & 0x3FFF;
            return .{ .value = val, .bytes = 2 };
        },
        0b10 => {
            if (buffer.len < 4) return error.BufferTooSmall;
            const val = std.mem.readInt(u32, buffer[0..4], .big) & 0x3FFFFFFF;
            return .{ .value = val, .bytes = 4 };
        },
        0b11 => {
            if (buffer.len < 8) return error.BufferTooSmall;
            const val = std.mem.readInt(u64, buffer[0..8], .big) & 0x3FFFFFFFFFFFFFFF;
            return .{ .value = val, .bytes = 8 };
        },
        else => unreachable, // prefix is only 2 bits, all cases covered
    };
}

/// Calculate bytes needed for variable-length integer
fn varIntSize(value: u64) usize {
    if (value <= 63) return 1;
    if (value <= 16383) return 2;
    if (value <= 1073741823) return 4;
    return 8;
}

// ============================================================================
// Tests
// ============================================================================

test "StreamFrame - encode and decode" {
    const testing = std.testing;
    const allocator = testing.allocator;

    const original = StreamFrame{
        .stream_id = 4,
        .offset = 1024,
        .data = "Hello QUIC!",
        .fin = true,
    };

    // Encode
    const encoded = try original.encode(allocator);
    defer allocator.free(encoded);

    // Decode
    const decoded = try StreamFrame.decode(allocator, encoded);
    defer allocator.free(decoded.data);

    // Verify
    try testing.expectEqual(original.stream_id, decoded.stream_id);
    try testing.expectEqual(original.offset, decoded.offset);
    try testing.expectEqual(original.fin, decoded.fin);
    try testing.expectEqualSlices(u8, original.data, decoded.data);
}

test "varInt encoding" {
    const testing = std.testing;

    var buffer: [8]u8 = undefined;

    // Test 1-byte encoding
    _ = encodeVarInt(42, &buffer);
    const result1 = try decodeVarInt(&buffer);
    try testing.expectEqual(@as(u64, 42), result1.value);
    try testing.expectEqual(@as(usize, 1), result1.bytes);

    // Test 2-byte encoding
    _ = encodeVarInt(1000, &buffer);
    const result2 = try decodeVarInt(&buffer);
    try testing.expectEqual(@as(u64, 1000), result2.value);
    try testing.expectEqual(@as(usize, 2), result2.bytes);

    // Test 4-byte encoding
    _ = encodeVarInt(100000, &buffer);
    const result4 = try decodeVarInt(&buffer);
    try testing.expectEqual(@as(u64, 100000), result4.value);
    try testing.expectEqual(@as(usize, 4), result4.bytes);
}

test "AckFrameV2 multi-range encode, decode, and membership" {
    const testing = std.testing;
    // Received: 20..18 (first_ack_range=2), gap=1 (17,16 missing -> gap=1 means skip 1+2=3 -> 15), 15..12 (len=3), gap=0 (11 missing -> 10), 10..10 (len=0)
    var ack = AckFrameV2{
        .largest_acknowledged = 20,
        .ack_delay_us = 420,
        .first_ack_range = 2,
        .range_count = 2,
    };
    ack.ranges[0] = .{ .gap = 1, .ack_range_len = 3 };
    ack.ranges[1] = .{ .gap = 0, .ack_range_len = 0 };

    var buf: [64]u8 = undefined;
    const n = try ack.encodeInto(&buf);
    const dec = try AckFrameV2.decode(buf[0..n]);
    try testing.expectEqual(n, dec.consumed);
    try testing.expect(dec.frame.contains(20));
    try testing.expect(dec.frame.contains(18));
    try testing.expect(!dec.frame.contains(17));
    try testing.expect(!dec.frame.contains(16));
    try testing.expect(dec.frame.contains(15));
    try testing.expect(dec.frame.contains(12));
    try testing.expect(!dec.frame.contains(11));
    try testing.expect(dec.frame.contains(10));
    try testing.expect(!dec.frame.contains(9));
}
