const std = @import("std");
const Allocator = std.mem.Allocator;
const posix = std.posix;
const linux = std.os.linux;

const sock_compat = struct {
    fn socket(domain: u32, sock_type: u32, protocol: u32) !posix.socket_t {
        const rc = linux.socket(domain, sock_type, protocol);
        if (linux.errno(rc) != .SUCCESS) return error.SystemResources;
        return @intCast(rc);
    }

    fn close(fd: posix.fd_t) void {
        _ = linux.close(fd);
    }

    fn setsockopt(fd: posix.socket_t, level: i32, optname: u32, opt: []const u8) !void {
        const rc = linux.setsockopt(fd, level, optname, opt.ptr, @intCast(opt.len));
        if (linux.errno(rc) != .SUCCESS) return error.Unexpected;
    }

    fn sendto(fd: posix.socket_t, buf: []const u8, flags: u32, dest_addr: ?*const posix.sockaddr, addrlen: posix.socklen_t) !usize {
        while (true) {
            const rc = linux.sendto(fd, buf.ptr, buf.len, flags, dest_addr, addrlen);
            switch (linux.errno(rc)) {
                .SUCCESS => return rc,
                .INTR => continue,
                .AGAIN => return error.WouldBlock,
                .CONNREFUSED => return error.ConnectionRefused,
                .CONNRESET => return error.ConnectionResetByPeer,
                .NETUNREACH, .HOSTUNREACH => return error.NetworkUnreachable,
                .PIPE => return error.BrokenPipe,
                else => return error.Unexpected,
            }
        }
    }

    fn recvfrom(fd: posix.socket_t, buf: []u8, flags: u32, src_addr: ?*posix.sockaddr, addrlen: ?*posix.socklen_t) !usize {
        while (true) {
            const rc = linux.recvfrom(fd, buf.ptr, buf.len, flags, src_addr, addrlen);
            switch (linux.errno(rc)) {
                .SUCCESS => return rc,
                .INTR => continue,
                .AGAIN => return error.WouldBlock,
                .CONNREFUSED => return error.ConnectionRefused,
                .CONNRESET => return error.ConnectionResetByPeer,
                .NETUNREACH, .HOSTUNREACH => return error.NetworkUnreachable,
                else => return error.Unexpected,
            }
        }
    }
};

const packet = @import("packet.zig");
const frame = @import("frame.zig");
const Stream = @import("stream.zig").Stream;
const Connection = @import("connection.zig").Connection;
const PacketProtection = @import("crypto.zig").PacketProtection;

const SentStreamFrame = struct {
    pn: u32,
    sent_ms: i64,
    encoded: []u8,
    fast_retransmit: bool = false,
};

fn monotonicMs() i64 {
    var ts: linux.timespec = undefined;
    _ = linux.clock_gettime(.MONOTONIC, &ts);
    return @as(i64, ts.sec) * 1000 + @divTrunc(@as(i64, ts.nsec), 1_000_000);
}

/// QUIC Transport with UDP Integration
///
/// This is the missing piece! Connects UDP I/O with QUIC state machine.
pub const QuicTransport = struct {
    allocator: Allocator,
    socket: posix.socket_t,
    connection: *Connection,
    crypto: PacketProtection,
    is_server: bool,

    // For server: track client address
    // For client: track server address
    peer_address: ?posix.sockaddr.storage = null,
    remote_closed: bool = false,
    incoming_datagrams: std.ArrayList([]u8) = .empty,
    new_remote_streams: std.ArrayList(u64) = .empty,
    unacked_frames: std.ArrayList(SentStreamFrame) = .empty,
    last_ack_sent: u32 = 0,
    ack_needed: bool = false,
    packets_since_ack: u32 = 0,

    const Self = @This();

    /// Initialize QUIC transport with SSH-derived secrets
    ///
    /// socket: UDP socket (from key exchange or newly created)
    /// client_secret/server_secret: From SSH key exchange
    /// peer_addr: Optional peer address (required for clients)
    pub fn init(
        allocator: Allocator,
        socket: posix.socket_t,
        local_conn_id: []const u8,
        remote_conn_id: []const u8,
        client_secret: [32]u8,
        server_secret: [32]u8,
        is_server: bool,
        peer_addr: ?posix.sockaddr.storage,
    ) !Self {
        const connection = try allocator.create(Connection);
        errdefer allocator.destroy(connection);

        connection.* = try Connection.init(
            allocator,
            local_conn_id,
            remote_conn_id,
            is_server,
        );
        errdefer connection.deinit();

        const crypto = PacketProtection.init(client_secret, server_secret, is_server);

        return Self{
            .allocator = allocator,
            .socket = socket,
            .connection = connection,
            .crypto = crypto,
            .is_server = is_server,
            .peer_address = peer_addr,
        };
    }

    pub fn deinit(self: *Self) void {
        for (self.unacked_frames.items) |f| {
            self.allocator.free(f.encoded);
        }
        self.unacked_frames.deinit(self.allocator);
        for (self.incoming_datagrams.items) |dgram| {
            self.allocator.free(dgram);
        }
        self.incoming_datagrams.deinit(self.allocator);
        self.new_remote_streams.deinit(self.allocator);
        self.connection.deinit();
        self.allocator.destroy(self.connection);
        // Note: socket is NOT closed here - caller owns it
    }

    /// Open a new bidirectional stream
    pub fn openStream(self: *Self) !u64 {
        return try self.connection.openStream();
    }

    /// Send data on a stream
    ///
    /// Blocks if the flow control window is full, polling for
    /// MAX_STREAM_DATA from the peer (like SSH WINDOW_ADJUST).
    pub fn sendOnStream(self: *Self, stream_id: u64, data: []const u8) !void {
        const stream = self.connection.getStream(stream_id) orelse return error.StreamNotFound;

        var written: usize = 0;
        var stall_count: u32 = 0;
        while (written < data.len) {
            // How much can we write within the flow control window?
            const total_produced = stream.send_offset + stream.send_buffer.items.len;
            const available = if (stream.send_max > total_produced)
                @as(usize, @intCast(stream.send_max - total_produced))
            else
                0;

            if (available == 0) {
                // Window full — flush pending data, then poll for window updates
                stall_count += 1;
                if (stall_count > 3000) {
                    // ~30 seconds with no window progress — peer is likely dead
                    return error.ConnectionStalled;
                }
                try self.flush();
                self.poll(10) catch |err| {
                    if (err == error.ConnectionRefused or
                        err == error.ConnectionResetByPeer or
                        err == error.NetworkUnreachable)
                        return err;
                };
                continue;
            }

            stall_count = 0;
            const chunk = @min(data.len - written, available);
            try stream.write(data[written .. written + chunk]);
            written += chunk;

            // Flush each chunk so the peer sees data and can send window updates
            try self.flush();
        }
    }

    /// Receive data from a stream
    ///
    /// Non-blocking - returns 0 if no data available.
    /// Call poll() first to receive and process packets.
    pub fn receiveFromStream(self: *Self, stream_id: u64, buffer: []u8) !usize {
        const stream = self.connection.getStream(stream_id) orelse return error.StreamNotFound;
        return try stream.read(buffer);
    }

    /// Send an unreliable QUIC DATAGRAM frame (RFC 9221)
    pub fn sendDatagram(self: *Self, data: []const u8) !void {
        if (data.len > 1400) return error.DatagramTooLarge;
        const dgram_frame = frame.DatagramFrame{ .data = data };
        const encoded = try dgram_frame.encode(self.allocator);
        defer self.allocator.free(encoded);
        try self.sendPacket(encoded);
    }

    /// Pop the next received QUIC DATAGRAM payload (caller owns slice)
    pub fn recvDatagram(self: *Self) ?[]u8 {
        if (self.incoming_datagrams.items.len == 0) return null;
        return self.incoming_datagrams.orderedRemove(0);
    }

    /// Pop the next peer-initiated stream ID (excluding stream 0)
    pub fn acceptRemoteStream(self: *Self) ?u64 {
        if (self.new_remote_streams.items.len == 0) return null;
        return self.new_remote_streams.orderedRemove(0);
    }

    /// Feed a raw UDP packet into this transport (for shared-socket demuxing)
    pub fn feedPacket(self: *Self, data: []const u8, src_addr: ?posix.sockaddr.storage) !void {
        const had_addr = self.peer_address != null;
        if (!had_addr and src_addr != null) {
            self.peer_address = src_addr;
        }
        try self.processPacketStrict(data);
        if (src_addr) |addr| {
            self.peer_address = addr;
        }
        if (self.ack_needed and self.packets_since_ack >= 16) {
            self.sendAck() catch {};
            self.ack_needed = false;
            self.packets_since_ack = 0;
            self.last_ack_sent = self.connection.largest_received_packet;
        }
        self.sendWindowUpdates() catch {};
    }

    /// Send CONNECTION_CLOSE frame to peer
    pub fn sendClose(self: *Self) !void {
        const close_payload = [_]u8{@intFromEnum(frame.FrameType.connection_close)};
        try self.sendPacket(&close_payload);
    }

    /// Check if peer closed the connection
    pub fn isRemoteClosed(self: *const Self) bool {
        return self.remote_closed;
    }

    /// Close a stream (send FIN)
    pub fn closeStream(self: *Self, stream_id: u64) !void {
        try self.connection.closeStream(stream_id);
        try self.flush(); // Send FIN immediately
    }

    /// Poll for incoming packets and process them
    ///
    /// timeout_ms: milliseconds to wait (0 = non-blocking)
    pub fn poll(self: *Self, timeout_ms: u32) !void {
        // Set socket timeout for the first recv (blocking wait)
        const timeout = posix.timeval{
            .sec = @intCast(timeout_ms / 1000),
            .usec = @intCast((timeout_ms % 1000) * 1000),
        };

        try sock_compat.setsockopt(
            self.socket,
            posix.SOL.SOCKET,
            posix.SO.RCVTIMEO,
            std.mem.asBytes(&timeout),
        );

        var packet_buffer: [2048]u8 = undefined;
        var src_addr: posix.sockaddr.storage = undefined;
        var src_addr_len: posix.socklen_t = @sizeOf(posix.sockaddr.storage);
        var packets_processed: u32 = 0;

        // First recv: block up to timeout_ms
        const first_len = sock_compat.recvfrom(
            self.socket,
            &packet_buffer,
            0,
            @ptrCast(&src_addr),
            &src_addr_len,
        ) catch |err| {
            if (err == error.WouldBlock) return;
            return err;
        };

        if (first_len == 0) return;

        if (self.peer_address == null) {
            self.peer_address = src_addr;
        }

        self.processPacket(packet_buffer[0..first_len]) catch {};
        packets_processed = 1;

        while (packets_processed < 64) {
            src_addr_len = @sizeOf(posix.sockaddr.storage);
            const recv_len = sock_compat.recvfrom(
                self.socket,
                &packet_buffer,
                posix.MSG.DONTWAIT,
                @ptrCast(&src_addr),
                &src_addr_len,
            ) catch break; // WouldBlock or error — done draining

            if (recv_len == 0) break;

            self.processPacket(packet_buffer[0..recv_len]) catch {};
            packets_processed += 1;
        }

        // Send MAX_STREAM_DATA updates after processing all received data
        self.sendWindowUpdates() catch {};
    }

    /// Process received QUIC packet (silent on malformed packets for poll)
    fn processPacket(self: *Self, data: []const u8) !void {
        self.processPacketStrict(data) catch return;
    }

    /// Process received QUIC packet and return error if header/auth fails
    fn processPacketStrict(self: *Self, data: []const u8) !void {
        const conn_id_len = self.connection.local_conn_id.len;
        const min_packet_size = 1 + conn_id_len + 1 + 16;
        if (data.len < min_packet_size) return error.PacketTooSmall;

        const header_result = try packet.ShortHeader.decode(data, conn_id_len);
        const header = header_result.header;
        const header_len = header_result.consumed;

        if (!std.mem.eql(u8, header.destination_conn_id, self.connection.local_conn_id)) {
            return error.ConnectionIdMismatch;
        }

        const ciphertext = data[header_len..];
        if (ciphertext.len < 16) return error.PacketTooSmall;

        const payload = try self.crypto.decryptPacket(
            header.packet_number,
            data[0..header_len],
            ciphertext,
            self.allocator,
        );
        defer self.allocator.free(payload);

        self.connection.recordReceivedPacket(header.packet_number);
        try self.processFrames(payload);
    }

    /// Process QUIC frames from decrypted payload
    fn processFrames(self: *Self, payload: []const u8) !void {
        if (payload.len == 0) {
            std.log.debug("Empty payload, nothing to process", .{});
            return;
        }

        var offset: usize = 0;
        var ack_eliciting = false;

        while (offset < payload.len) {
            const frame_type = frame.FrameType.decode(payload[offset..]) catch |err| {
                std.log.warn("Failed to decode frame type: {}, payload size: {}", .{ err, payload.len });
                return; // Stop processing on malformed frame
            };

            switch (frame_type) {
                .ping => {
                    ack_eliciting = true;
                    offset += 1;
                },

                .stream => {
                    ack_eliciting = true;
                    const stream_frame = frame.StreamFrame.decode(
                        self.allocator,
                        payload[offset..],
                    ) catch |err| {
                        std.log.warn("Failed to decode stream frame: {}", .{err});
                        return; // Stop processing on malformed frame
                    };
                    defer self.allocator.free(stream_frame.data);

                    const existed = self.connection.getStream(stream_frame.stream_id) != null;

                    // Get or create stream
                    const stream = self.connection.getOrCreateStream(stream_frame.stream_id) catch |err| {
                        std.log.warn("Failed to get/create stream {}: {}", .{ stream_frame.stream_id, err });
                        return;
                    };

                    if (!existed and stream_frame.stream_id != 0) {
                        self.new_remote_streams.append(self.allocator, stream_frame.stream_id) catch {};
                    }

                    // Deliver data
                    stream.receiveData(stream_frame.offset, stream_frame.data) catch |err| {
                        std.log.warn("Failed to deliver data to stream {}: {}", .{ stream_frame.stream_id, err });
                    };
                    // Handle FIN (respecting final stream offset if FIN arrived out-of-order)
                    if (stream_frame.fin) {
                        stream.markRemoteFin(stream_frame.offset + stream_frame.data.len);
                    }

                    offset += try streamFrameLength(payload[offset..]);
                },

                .datagram => {
                    ack_eliciting = true;
                    const decoded = frame.DatagramFrame.decode(self.allocator, payload[offset..]) catch return;
                    if (self.incoming_datagrams.items.len < 512) {
                        self.incoming_datagrams.append(self.allocator, @constCast(decoded.frame.data)) catch {
                            self.allocator.free(decoded.frame.data);
                        };
                    } else {
                        self.allocator.free(decoded.frame.data);
                    }
                    offset += decoded.consumed;
                },

                .max_stream_data => {
                    ack_eliciting = true;
                    const max_data_frame = try frame.MaxStreamDataFrame.decode(payload[offset..]);
                    if (self.connection.getStream(max_data_frame.stream_id)) |stream| {
                        stream.updateSendMax(max_data_frame.maximum_stream_data);
                    }
                    offset += try maxStreamDataFrameLength(payload[offset..]);
                },

                .ack => {
                    const ack_frame = try frame.AckFrame.decode(payload[offset..]);
                    const ack_pn: u32 = @intCast(ack_frame.largest_acknowledged);
                    const has_sack = (ack_frame.ack_delay & Connection.SACK_FLAG) != 0;
                    const sack_mask = ack_frame.ack_delay & Connection.SACK_MASK;
                    self.connection.recordAckedPacket(ack_pn);
                    self.pruneAckedFrames(ack_pn, has_sack, sack_mask);
                    offset += try ackFrameLength(payload[offset..]);
                },

                .connection_close => {
                    self.remote_closed = true;
                    return;
                },
            }
        }
        if (ack_eliciting) {
            self.ack_needed = true;
            self.packets_since_ack += 1;
        }
    }

    fn streamFrameLength(buffer: []const u8) !usize {
        if (buffer.len < 2) return error.BufferTooSmall;

        var idx: usize = 1;
        const type_byte = buffer[0];
        const has_len = (type_byte & 0x02) != 0;
        const has_off = (type_byte & 0x04) != 0;

        const stream_id_varint = try decodeVarIntMeta(buffer[idx..]);
        idx += stream_id_varint.bytes;

        if (has_off) {
            const off_varint = try decodeVarIntMeta(buffer[idx..]);
            idx += off_varint.bytes;
        }

        if (has_len) {
            const len_varint = try decodeVarIntMeta(buffer[idx..]);
            idx += len_varint.bytes;
            const data_len: usize = @intCast(len_varint.value);
            if (idx + data_len > buffer.len) return error.BufferTooSmall;
            return idx + data_len;
        }

        return buffer.len;
    }

    fn maxStreamDataFrameLength(buffer: []const u8) !usize {
        if (buffer.len < 1) return error.BufferTooSmall;
        var idx: usize = 1;

        const stream_id_varint = try decodeVarIntMeta(buffer[idx..]);
        idx += stream_id_varint.bytes;

        const max_data_varint = try decodeVarIntMeta(buffer[idx..]);
        idx += max_data_varint.bytes;

        return idx;
    }

    fn ackFrameLength(buffer: []const u8) !usize {
        if (buffer.len < 1) return error.BufferTooSmall;
        var idx: usize = 1;

        const largest_ack = try decodeVarIntMeta(buffer[idx..]);
        idx += largest_ack.bytes;

        const ack_delay = try decodeVarIntMeta(buffer[idx..]);
        idx += ack_delay.bytes;

        const ack_range_count = try decodeVarIntMeta(buffer[idx..]);
        idx += ack_range_count.bytes;

        return idx;
    }

    fn decodeVarIntMeta(buffer: []const u8) !struct { value: u64, bytes: usize } {
        if (buffer.len < 1) return error.BufferTooSmall;

        const prefix = buffer[0] >> 6;
        const size: usize = switch (prefix) {
            0b00 => 1,
            0b01 => 2,
            0b10 => 4,
            0b11 => 8,
            else => unreachable,
        };

        if (buffer.len < size) return error.BufferTooSmall;

        return switch (size) {
            1 => .{ .value = buffer[0] & 0x3F, .bytes = 1 },
            2 => .{ .value = std.mem.readInt(u16, buffer[0..2], .big) & 0x3FFF, .bytes = 2 },
            4 => .{ .value = std.mem.readInt(u32, buffer[0..4], .big) & 0x3FFFFFFF, .bytes = 4 },
            8 => .{ .value = std.mem.readInt(u64, buffer[0..8], .big) & 0x3FFFFFFFFFFFFFFF, .bytes = 8 },
            else => unreachable,
        };
    }

    /// Flush pending data - send all queued frames
    pub fn flush(self: *Self) !void {
        // Get streams with data to send
        const stream_ids = try self.connection.streamsWithDataToSend();
        defer self.allocator.free(stream_ids);

        // Send data from each stream
        for (stream_ids) |stream_id| {
            const stream = self.connection.getStream(stream_id).?;

            while (stream.hasDataToSend()) {
                // Get data to send (up to 1200 bytes to fit in UDP packet)
                const to_send = stream.dataToSend(1200) orelse break;

                // Check if we should send FIN with this frame:
                // - Stream is closing (half_closed_local or closed)
                // - This is the last data in send buffer
                const is_last_data = to_send.data.len == stream.send_buffer.items.len;
                const is_closing = (stream.state == .half_closed_local or stream.state == .closed);
                const fin = is_closing and is_last_data;

                // Create STREAM frame
                const stream_frame = frame.StreamFrame{
                    .stream_id = stream_id,
                    .offset = to_send.offset,
                    .data = to_send.data,
                    .fin = fin,
                };

                // Encode frame
                const frame_data = try stream_frame.encode(self.allocator);
                errdefer self.allocator.free(frame_data);

                // Send packet and retain encoded frame for loss retransmission until ACKed.
                const pn = try self.sendPacketReturnPn(frame_data);
                try self.unacked_frames.append(self.allocator, .{
                    .pn = pn,
                    .sent_ms = monotonicMs(),
                    .encoded = frame_data,
                });

                // Mark data as sent
                try stream.markSent(to_send.data.len);
                if (fin) stream.markFinSent();
            }

            // If stream should send FIN but has no data left, send FIN-only frame
            if (stream.shouldSendFin()) {
                const stream_frame = frame.StreamFrame{
                    .stream_id = stream_id,
                    .offset = stream.send_offset,
                    .data = &[_]u8{}, // Empty data
                    .fin = true,
                };

                const frame_data = try stream_frame.encode(self.allocator);
                errdefer self.allocator.free(frame_data);

                const pn = try self.sendPacketReturnPn(frame_data);
                try self.unacked_frames.append(self.allocator, .{
                    .pn = pn,
                    .sent_ms = monotonicMs(),
                    .encoded = frame_data,
                });
                stream.markFinSent();
            }
        }

        // Retransmit fast-retransmit or expired unacked frames.
        try self.retransmitExpired();

        // Send SACK if ack-eliciting packets arrived since last ACK.
        if (self.ack_needed) {
            try self.sendAck();
            self.ack_needed = false;
            self.packets_since_ack = 0;
            self.last_ack_sent = self.connection.largest_received_packet;
        }

        // Send MAX_STREAM_DATA updates (tracked for reliable delivery).
        try self.sendWindowUpdates();
    }

    fn pruneAckedFrames(self: *Self, ack_pn: u32, has_sack: bool, sack_mask: u64) void {
        var i: usize = 0;
        while (i < self.unacked_frames.items.len) {
            const item = &self.unacked_frames.items[i];
            if (item.pn <= ack_pn) {
                if (!has_sack) {
                    self.allocator.free(item.encoded);
                    _ = self.unacked_frames.orderedRemove(i);
                    continue;
                }
                const delta = ack_pn - item.pn;
                if (delta < Connection.SACK_BITS and ((sack_mask >> @intCast(delta)) & 1) != 0) {
                    self.allocator.free(item.encoded);
                    _ = self.unacked_frames.orderedRemove(i);
                    continue;
                }
                if (delta >= 3) {
                    item.fast_retransmit = true;
                }
            }
            i += 1;
        }
    }

    fn retransmitExpired(self: *Self) !void {
        if (self.unacked_frames.items.len == 0) return;
        const now = monotonicMs();
        var resent: usize = 0;
        for (self.unacked_frames.items) |*item| {
            const age = now - item.sent_ms;
            if ((item.fast_retransmit and age >= 15) or age >= 120) {
                item.pn = try self.sendPacketReturnPn(item.encoded);
                item.sent_ms = now;
                item.fast_retransmit = false;
                resent += 1;
                if (resent >= 32) break;
            }
        }
    }

    /// Send MAX_STREAM_DATA frames for streams whose receive window is running low
    fn sendWindowUpdates(self: *Self) !void {
        var stream_it = self.connection.streams.iterator();
        while (stream_it.next()) |entry| {
            const stream = entry.value_ptr.*;
            if (stream.state != .open and stream.state != .half_closed_local) continue;
            if (stream.needsMaxStreamDataUpdate()) {
                const new_max = stream.slideRecvWindow();
                const max_data_frame = frame.MaxStreamDataFrame{
                    .stream_id = stream.stream_id,
                    .maximum_stream_data = new_max,
                };
                var max_data_buf: [17]u8 = undefined;
                const encoded_len = try max_data_frame.encode(&max_data_buf);
                const owned = try self.allocator.dupe(u8, max_data_buf[0..encoded_len]);
                errdefer self.allocator.free(owned);
                const pn = try self.sendPacketReturnPn(owned);
                try self.unacked_frames.append(self.allocator, .{
                    .pn = pn,
                    .sent_ms = monotonicMs(),
                    .encoded = owned,
                });
            }
        }
    }

    /// Send a QUIC packet with given payload
    fn sendPacket(self: *Self, payload: []const u8) !void {
        _ = try self.sendPacketReturnPn(payload);
    }

    fn sendPacketReturnPn(self: *Self, payload: []const u8) !u32 {
        var packet_buffer: [2048]u8 = undefined;
        const pn = self.connection.nextPacketNumber();
        const header = packet.ShortHeader{
            .destination_conn_id = self.connection.remote_conn_id,
            .packet_number = pn,
        };
        const header_len = try header.encode(&packet_buffer);
        const ciphertext = try self.crypto.encryptPacket(
            pn,
            packet_buffer[0..header_len],
            payload,
            self.allocator,
        );
        defer self.allocator.free(ciphertext);

        @memcpy(packet_buffer[header_len .. header_len + ciphertext.len], ciphertext);
        const total_len = header_len + ciphertext.len;

        if (self.peer_address) |addr| {
            const addr_len: posix.socklen_t = switch (addr.family) {
                posix.AF.INET => @sizeOf(posix.sockaddr.in),
                posix.AF.INET6 => @sizeOf(posix.sockaddr.in6),
                else => @sizeOf(posix.sockaddr.storage),
            };
            _ = try sock_compat.sendto(
                self.socket,
                packet_buffer[0..total_len],
                0,
                @ptrCast(&addr),
                addr_len,
            );
            return pn;
        } else {
            std.log.err("No peer address set, cannot send packet", .{});
            return error.NoPeerAddress;
        }
    }

    /// Send ACK frame with 61-bit selective ACK mask
    fn sendAck(self: *Self) !void {
        const ack_frame = frame.AckFrame{
            .largest_acknowledged = @intCast(self.connection.getAckNumber()),
            .ack_delay = self.connection.getSackField(),
        };

        var buffer: [64]u8 = undefined;
        const encoded_len = try ack_frame.encode(&buffer);

        try self.sendPacket(buffer[0..encoded_len]);
    }

    /// Send a keepalive probe (QUIC PING frame).
    ///
    /// Sending a UDP packet to a dead peer provokes an ICMP
    /// port-unreachable response.  The next poll() delivers that
    /// as ConnectionRefused so the caller can detect a dead peer.
    pub fn sendKeepalive(self: *Self) !void {
        const ping_payload = [_]u8{0x01}; // PING frame
        try self.sendPacket(&ping_payload);
    }

    /// Check if connection is ready
    pub fn isReady(self: *const Self) bool {
        _ = self;
        return true; // Always ready after SSH key exchange
    }

    /// Check if using SSH mode (always true for SSH/QUIC)
    pub fn isSshMode(self: *const Self) bool {
        _ = self;
        return true; // Always in SSH mode (vs TLS mode in standard QUIC)
    }
};

// ============================================================================
// Tests
// ============================================================================

test "QuicTransport - basic initialization" {
    const testing = std.testing;
    const allocator = testing.allocator;

    // Create a dummy socket (won't actually be used in test)
    const sock = try sock_compat.socket(posix.AF.INET, posix.SOCK.DGRAM, 0);
    defer sock_compat.close(sock);

    const client_secret: [32]u8 = @splat(0xAA);
    const server_secret: [32]u8 = @splat(0xBB);

    var transport = try QuicTransport.init(
        allocator,
        sock,
        "local-conn",
        "remote-conn",
        client_secret,
        server_secret,
        false, // client
        null, // no peer address for test
    );
    defer transport.deinit();

    try testing.expect(transport.isReady());
}

test "QuicTransport - process ACK and STREAM in one payload" {
    const testing = std.testing;
    const allocator = testing.allocator;

    const sock = try sock_compat.socket(posix.AF.INET, posix.SOCK.DGRAM, 0);
    defer sock_compat.close(sock);

    const client_secret: [32]u8 = @splat(0xAA);
    const server_secret: [32]u8 = @splat(0xBB);

    var transport = try QuicTransport.init(
        allocator,
        sock,
        "local-conn",
        "remote-conn",
        client_secret,
        server_secret,
        false,
        null,
    );
    defer transport.deinit();

    var ack_buf: [64]u8 = undefined;
    const ack_len = try (frame.AckFrame{ .largest_acknowledged = 7 }).encode(&ack_buf);

    const stream_encoded = try (frame.StreamFrame{
        .stream_id = 0,
        .offset = 0,
        .data = "hello",
        .fin = false,
    }).encode(allocator);
    defer allocator.free(stream_encoded);

    var payload: std.ArrayList(u8) = .empty;
    defer payload.deinit(allocator);
    try payload.appendSlice(allocator, ack_buf[0..ack_len]);
    try payload.appendSlice(allocator, stream_encoded);

    try transport.processFrames(payload.items);

    var read_buf: [16]u8 = undefined;
    const read_len = try transport.receiveFromStream(0, &read_buf);
    try testing.expectEqual(@as(usize, 5), read_len);
    try testing.expectEqualSlices(u8, "hello", read_buf[0..read_len]);
}

test "QuicTransport - localhost UDP streams and RFC 9221 datagrams" {
    const testing = std.testing;
    const allocator = testing.allocator;

    const srv_sock = try sock_compat.socket(posix.AF.INET, posix.SOCK.DGRAM, 0);
    defer sock_compat.close(srv_sock);
    const cli_sock = try sock_compat.socket(posix.AF.INET, posix.SOCK.DGRAM, 0);
    defer sock_compat.close(cli_sock);

    var srv_bind = posix.sockaddr.in{
        .family = posix.AF.INET,
        .port = 0,
        .addr = std.mem.nativeToBig(u32, 0x7f000001),
    };
    if (linux.errno(linux.bind(srv_sock, @ptrCast(&srv_bind), @sizeOf(posix.sockaddr.in))) != .SUCCESS) {
        return error.BindFailed;
    }
    var srv_actual: posix.sockaddr.storage = std.mem.zeroes(posix.sockaddr.storage);
    var srv_actual_len: posix.socklen_t = @sizeOf(posix.sockaddr.storage);
    if (linux.errno(linux.getsockname(srv_sock, @ptrCast(&srv_actual), &srv_actual_len)) != .SUCCESS) {
        return error.GetsocknameFailed;
    }

    const client_secret: [32]u8 = @splat(0x42);
    const server_secret: [32]u8 = @splat(0x99);
    const cid_c = "cid-cli1";
    const cid_s = "cid-srv1";

    var server = try QuicTransport.init(allocator, srv_sock, cid_s, cid_c, client_secret, server_secret, true, null);
    defer server.deinit();
    var client = try QuicTransport.init(allocator, cli_sock, cid_c, cid_s, client_secret, server_secret, false, srv_actual);
    defer client.deinit();

    const sid = try client.openStream();
    try client.sendOnStream(sid, "knot-quic-stream");
    try client.sendDatagram("\x01ip-packet-payload");

    try server.poll(200);
    const accepted = server.acceptRemoteStream();
    try testing.expectEqual(@as(?u64, sid), accepted);

    var buf: [64]u8 = undefined;
    const n = try server.receiveFromStream(sid, &buf);
    try testing.expectEqualSlices(u8, "knot-quic-stream", buf[0..n]);

    const dgram = server.recvDatagram().?;
    defer allocator.free(dgram);
    try testing.expectEqualSlices(u8, "\x01ip-packet-payload", dgram);

    try server.sendClose();
    try client.poll(200);
    try testing.expect(client.isRemoteClosed());
}

test "QuicTransport - recovers from dropped mid-burst stream packets via SACK" {
    const testing = std.testing;
    const allocator = testing.allocator;

    const srv_sock = try sock_compat.socket(posix.AF.INET, posix.SOCK.DGRAM, 0);
    defer sock_compat.close(srv_sock);
    const cli_sock = try sock_compat.socket(posix.AF.INET, posix.SOCK.DGRAM, 0);
    defer sock_compat.close(cli_sock);

    var srv_bind = posix.sockaddr.in{
        .family = posix.AF.INET,
        .port = 0,
        .addr = std.mem.nativeToBig(u32, 0x7f000001),
    };
    if (linux.errno(linux.bind(srv_sock, @ptrCast(&srv_bind), @sizeOf(posix.sockaddr.in))) != .SUCCESS) return error.BindFailed;
    var srv_addr: posix.sockaddr.storage = std.mem.zeroes(posix.sockaddr.storage);
    var srv_len: posix.socklen_t = @sizeOf(posix.sockaddr.storage);
    if (linux.errno(linux.getsockname(srv_sock, @ptrCast(&srv_addr), &srv_len)) != .SUCCESS) return error.GetsocknameFailed;

    var cli_bind = posix.sockaddr.in{
        .family = posix.AF.INET,
        .port = 0,
        .addr = std.mem.nativeToBig(u32, 0x7f000001),
    };
    if (linux.errno(linux.bind(cli_sock, @ptrCast(&cli_bind), @sizeOf(posix.sockaddr.in))) != .SUCCESS) return error.BindFailed;
    var cli_addr: posix.sockaddr.storage = std.mem.zeroes(posix.sockaddr.storage);
    var cli_len: posix.socklen_t = @sizeOf(posix.sockaddr.storage);
    if (linux.errno(linux.getsockname(cli_sock, @ptrCast(&cli_addr), &cli_len)) != .SUCCESS) return error.GetsocknameFailed;

    const client_secret: [32]u8 = @splat(0x55);
    const server_secret: [32]u8 = @splat(0x66);

    var server = try QuicTransport.init(allocator, srv_sock, "srv-loss", "cli-loss", client_secret, server_secret, true, cli_addr);
    defer server.deinit();
    var client = try QuicTransport.init(allocator, cli_sock, "cli-loss", "srv-loss", client_secret, server_secret, false, srv_addr);
    defer client.deinit();

    const sid = try client.openStream();
    const payload = try allocator.alloc(u8, 20 * 1200);
    defer allocator.free(payload);
    for (payload, 0..) |*b, idx| b.* = @intCast((idx * 17 + 3) & 0xff);

    const stream = client.connection.getStream(sid).?;
    try stream.write(payload);
    try client.flush();

    // Drain initial burst from server UDP socket, deliberately dropping packets 2, 5, 9, 14.
    var pkt_buf: [2048]u8 = undefined;
    var pkt_idx: usize = 0;
    while (true) {
        const n = sock_compat.recvfrom(srv_sock, &pkt_buf, posix.MSG.DONTWAIT, null, null) catch break;
        const drop = (pkt_idx == 2 or pkt_idx == 5 or pkt_idx == 9 or pkt_idx == 14);
        pkt_idx += 1;
        if (drop) continue;
        try server.feedPacket(pkt_buf[0..n], cli_addr);
    }
    try testing.expect(pkt_idx >= 20);
    try server.flush();

    var received: std.ArrayList(u8) = .empty;
    defer received.deinit(allocator);
    var rbuf: [8192]u8 = undefined;

    const deadline = monotonicMs() + 2000;
    while (received.items.len < payload.len and monotonicMs() < deadline) {
        try client.poll(15);
        try client.flush();
        try server.poll(15);
        try server.flush();
        while (true) {
            const rn = server.receiveFromStream(sid, &rbuf) catch 0;
            if (rn == 0) break;
            try received.appendSlice(allocator, rbuf[0..rn]);
        }
    }

    try testing.expectEqual(payload.len, received.items.len);
    try testing.expectEqualSlices(u8, payload, received.items);
}

test "QuicTransport - retransmits dropped MAX_STREAM_DATA window update" {
    const testing = std.testing;
    const allocator = testing.allocator;

    const srv_sock = try sock_compat.socket(posix.AF.INET, posix.SOCK.DGRAM, 0);
    defer sock_compat.close(srv_sock);
    const cli_sock = try sock_compat.socket(posix.AF.INET, posix.SOCK.DGRAM, 0);
    defer sock_compat.close(cli_sock);

    var srv_bind = posix.sockaddr.in{
        .family = posix.AF.INET,
        .port = 0,
        .addr = std.mem.nativeToBig(u32, 0x7f000001),
    };
    if (linux.errno(linux.bind(srv_sock, @ptrCast(&srv_bind), @sizeOf(posix.sockaddr.in))) != .SUCCESS) return error.BindFailed;
    var srv_addr: posix.sockaddr.storage = std.mem.zeroes(posix.sockaddr.storage);
    var srv_len: posix.socklen_t = @sizeOf(posix.sockaddr.storage);
    if (linux.errno(linux.getsockname(srv_sock, @ptrCast(&srv_addr), &srv_len)) != .SUCCESS) return error.GetsocknameFailed;

    var cli_bind = posix.sockaddr.in{
        .family = posix.AF.INET,
        .port = 0,
        .addr = std.mem.nativeToBig(u32, 0x7f000001),
    };
    if (linux.errno(linux.bind(cli_sock, @ptrCast(&cli_bind), @sizeOf(posix.sockaddr.in))) != .SUCCESS) return error.BindFailed;
    var cli_addr: posix.sockaddr.storage = std.mem.zeroes(posix.sockaddr.storage);
    var cli_len: posix.socklen_t = @sizeOf(posix.sockaddr.storage);
    if (linux.errno(linux.getsockname(cli_sock, @ptrCast(&cli_addr), &cli_len)) != .SUCCESS) return error.GetsocknameFailed;

    const client_secret: [32]u8 = @splat(0x77);
    const server_secret: [32]u8 = @splat(0x88);

    var server = try QuicTransport.init(allocator, srv_sock, "srv-win1", "cli-win1", client_secret, server_secret, true, cli_addr);
    defer server.deinit();
    var client = try QuicTransport.init(allocator, cli_sock, "cli-win1", "srv-win1", client_secret, server_secret, false, srv_addr);
    defer client.deinit();

    const sid = try client.openStream();
    const s_cli = client.connection.getStream(sid).?;
    try s_cli.write("init");
    try client.flush();
    try server.poll(50);

    // Simulate server consuming past half the initial window so MAX_STREAM_DATA fires, then drop it.
    const s_srv = server.connection.getStream(sid).?;
    s_srv.recv_offset = Stream.initial_window / 2 + 4096;
    const expected_max = s_srv.recv_offset + Stream.initial_window;
    try server.sendWindowUpdates();

    // Discard the first MAX_STREAM_DATA packet on the client UDP socket.
    var drop_buf: [2048]u8 = undefined;
    const dropped = sock_compat.recvfrom(cli_sock, &drop_buf, posix.MSG.DONTWAIT, null, null) catch 0;
    try testing.expect(dropped > 0);
    try testing.expectEqual(Stream.initial_window, s_cli.send_max);

    // Wait for retransmission to deliver MAX_STREAM_DATA and advance send_max.
    const deadline = monotonicMs() + 1000;
    while (s_cli.send_max < expected_max and monotonicMs() < deadline) {
        try server.flush();
        try client.poll(25);
        try client.flush();
        try server.poll(25);
    }
    try testing.expectEqual(expected_max, s_cli.send_max);
}
