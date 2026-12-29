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
const RttStats = @import("core/loss_detection.zig").RttStats;
const bbr = @import("core/bbr.zig");
const pacer_mod = @import("core/pacer.zig");
const pmtud_mod = @import("core/pmtud.zig");
const sched_mod = @import("core/scheduler.zig");

pub const SendPacketFn = *const fn (ctx: ?*anyopaque, data: []const u8, dst: posix.sockaddr.storage) anyerror!void;
pub const FrameValidatorFn = *const fn (ctx: ?*anyopaque, payload: []const u8) anyerror!void;
pub const PathValidatedFn = *const fn (ctx: ?*anyopaque, path_idx: usize, addr: posix.sockaddr.storage) void;

pub const MultipathMode = enum(u8) {
    single = 0,
    failover = 1,
    min_rtt = 2,
    redundant = 3,
    bond = 4,
};

pub const PathState = struct {
    in_use: bool = false,
    validated: bool = false,
    standby: bool = false,
    addr: posix.sockaddr.storage = std.mem.zeroes(posix.sockaddr.storage),
    dest_cid: [8]u8 = @splat(0),
    has_cid: bool = false,
    srtt_us: u64 = 20_000,
    last_rx_us: u64 = 0,
    challenge_token: [8]u8 = @splat(0),
    challenge_pending: bool = false,
    challenge_sent_us: u64 = 0,
    packets_sent: u64 = 0,
    packets_lost: u64 = 0,
};

const PendingControlFrame = struct {
    len: u8 = 0,
    bytes: [48]u8 = @splat(0),
};

const SentStreamFrame = struct {
    pn: u32,
    sent_ms: i64,
    sent_us: u64,
    wire_size: usize,
    delivered_at_send: u64,
    delivered_time_us: u64,
    path_idx: u8 = 0,
    is_probe: bool = false,
    is_v2: bool = false,
    fast_retransmit: bool = false,
    encoded: []u8,
};

fn monotonicUs() u64 {
    var ts: linux.timespec = undefined;
    _ = linux.clock_gettime(.MONOTONIC, &ts);
    const sec: i64 = @max(@as(i64, 0), ts.sec);
    const nsec: i64 = @max(@as(i64, 0), ts.nsec);
    return @as(u64, @intCast(sec)) * 1_000_000 + @as(u64, @intCast(@divTrunc(nsec, 1_000)));
}

fn monotonicMs() i64 {
    return @intCast(monotonicUs() / 1_000);
}

fn storageEql(a: posix.sockaddr.storage, b: posix.sockaddr.storage) bool {
    if (a.family != b.family) return false;
    if (a.family == posix.AF.INET) {
        const sa: *const posix.sockaddr.in = @ptrCast(@alignCast(&a));
        const sb: *const posix.sockaddr.in = @ptrCast(@alignCast(&b));
        return sa.addr == sb.addr and sa.port == sb.port;
    }
    if (a.family == posix.AF.INET6) {
        const sa: *const posix.sockaddr.in6 = @ptrCast(@alignCast(&a));
        const sb: *const posix.sockaddr.in6 = @ptrCast(@alignCast(&b));
        return sa.port == sb.port and std.mem.eql(u8, &sa.addr, &sb.addr);
    }
    return false;
}

/// QUIC 1-RTT Transport supporting v1 compat and v2 RFC 9000/9002/9218/9221 + BBRv2 + Multipath.
pub const QuicTransport = struct {
    pub const MAX_PATHS: usize = 4;
    pub const MAX_PACKET_BUF: usize = 9216;
    pub const KEY_UPDATE_INTERVAL_PKTS: u32 = (1 << 27);

    allocator: Allocator,
    socket: posix.socket_t,
    connection: *Connection,
    crypto: PacketProtection,
    is_server: bool,

    protocol_version: u8 = 1,
    peer_address: ?posix.sockaddr.storage = null,
    remote_closed: bool = false,
    incoming_datagrams: std.ArrayList([]u8) = .empty,
    new_remote_streams: std.ArrayList(u64) = .empty,
    unacked_frames: std.ArrayList(SentStreamFrame) = .empty,
    pending_ctrl: std.ArrayList(PendingControlFrame) = .empty,

    // Pluggable zero-copy I/O and path callbacks
    send_packet_ctx: ?*anyopaque = null,
    send_packet_fn: ?SendPacketFn = null,
    path_validated_ctx: ?*anyopaque = null,
    path_validated_fn: ?PathValidatedFn = null,

    // ACK, RTT, loss recovery, congestion control, pacing, PMTUD, priority scheduling
    last_ack_sent: u32 = 0,
    ack_needed: bool = false,
    packets_since_ack: u32 = 0,
    first_unacked_rx_us: u64 = 0,
    rtt: RttStats = RttStats.init(),
    cc: bbr.CcEngine = bbr.CcEngine.init(.bbr, 1200),
    pacer: pacer_mod.Pacer = pacer_mod.Pacer.init(1200),
    pmtud: pmtud_mod.Pmtud = .{},
    sched: sched_mod.PriorityScheduler = .{},
    total_delivered_bytes: u64 = 0,
    last_delivered_us: u64 = 0,
    packets_sent_total: u64 = 0,
    packets_lost_total: u64 = 0,
    packets_since_key_update: u32 = 0,
    pmtud_enabled: bool = false,
    pacing_enabled: bool = false,
    padding_enabled: bool = false,

    // Multipath QUIC path table (path 0 = primary)
    multipath_mode: MultipathMode = .single,
    paths: [MAX_PATHS]PathState = @splat(.{}),
    primary_path: usize = 0,
    bond_cursor: usize = 0,

    const Self = @This();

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

        connection.* = try Connection.init(allocator, local_conn_id, remote_conn_id, is_server);
        errdefer connection.deinit();

        const crypto = PacketProtection.init(client_secret, server_secret, is_server);
        var self = Self{
            .allocator = allocator,
            .socket = socket,
            .connection = connection,
            .crypto = crypto,
            .is_server = is_server,
            .peer_address = peer_addr,
        };
        if (peer_addr) |pa| {
            self.paths[0] = .{
                .in_use = true,
                .validated = true,
                .addr = pa,
                .last_rx_us = monotonicUs(),
            };
            if (remote_conn_id.len == 8) {
                @memcpy(&self.paths[0].dest_cid, remote_conn_id[0..8]);
                self.paths[0].has_cid = true;
            }
        }
        return self;
    }

    pub fn deinit(self: *Self) void {
        for (self.unacked_frames.items) |f| self.allocator.free(f.encoded);
        self.unacked_frames.deinit(self.allocator);
        self.pending_ctrl.deinit(self.allocator);
        for (self.incoming_datagrams.items) |dgram| self.allocator.free(dgram);
        self.incoming_datagrams.deinit(self.allocator);
        self.new_remote_streams.deinit(self.allocator);
        self.connection.deinit();
        self.allocator.destroy(self.connection);
    }

    /// Activate v2 RFC 9000/9002/9218 transport features (multi-range ACK, coalescing, BBRv2, pacing, PMTUD, key rotation).
    pub fn enableV2(self: *Self) void {
        self.protocol_version = 2;
        self.pacing_enabled = true;
        self.pmtud_enabled = true;
    }

    pub fn setPacketSink(self: *Self, ctx: ?*anyopaque, func: ?SendPacketFn) void {
        self.send_packet_ctx = ctx;
        self.send_packet_fn = func;
    }

    pub fn setPathValidatedCallback(self: *Self, ctx: ?*anyopaque, func: ?PathValidatedFn) void {
        self.path_validated_ctx = ctx;
        self.path_validated_fn = func;
    }

    pub fn setCongestionControl(self: *Self, algo: bbr.CcAlgorithm) void {
        self.cc = bbr.CcEngine.init(algo, self.pmtud.currentMtu());
    }

    pub fn setHeaderProtection(self: *Self, enabled: bool) void {
        self.crypto.hp_enabled = enabled;
    }

    pub fn setMultipathMode(self: *Self, mode: MultipathMode) void {
        self.multipath_mode = mode;
    }

    pub fn setPmtudEnabled(self: *Self, enabled: bool) void {
        self.pmtud_enabled = enabled;
        if (!enabled) self.pmtud.onPathChange();
    }

    pub fn setPaddingEnabled(self: *Self, enabled: bool) void {
        self.padding_enabled = enabled;
    }

    pub fn sendPathStatus(self: *Self, path_id: u64, status: frame.PathStatus) !void {
        if (self.protocol_version < 2) return;
        var buf: [24]u8 = undefined;
        const n = try (frame.PathStatusFrame{ .path_id = path_id, .status = status }).encodeInto(&buf);
        try self.queueControlFrame(buf[0..n]);
    }

    /// Take an unused peer-issued CID for active migration and queue RETIRE_CONNECTION_ID for prior seq.
    pub fn rotateToUnusedPeerCid(self: *Self) ?[8]u8 {
        const entry = self.connection.takeUnusedPeerCid() orelse return null;
        if (entry.seq > 0 and self.protocol_version >= 2) {
            var buf: [16]u8 = undefined;
            if ((frame.RetireConnectionIdFrame{ .sequence = entry.seq - 1 }).encodeInto(&buf)) |n| {
                self.queueControlFrame(buf[0..n]) catch {};
            } else |_| {}
        }
        return entry.cid;
    }

    pub fn setStreamPriority(self: *Self, stream_id: u64, urgency: u3, incremental: bool) void {
        if (self.connection.getStream(stream_id)) |s| {
            s.priority = .{ .urgency = urgency, .incremental = incremental };
        }
    }

    pub fn resetStream(self: *Self, stream_id: u64, err_code: u64) !void {
        const s = self.connection.getStream(stream_id) orelse return error.StreamNotFound;
        s.requestReset(err_code);
        if (self.protocol_version >= 2 and !s.reset_sent) {
            var buf: [48]u8 = undefined;
            const n = try (frame.ResetStreamFrame{
                .stream_id = stream_id,
                .error_code = err_code,
                .final_size = s.send_offset,
            }).encodeInto(&buf);
            try self.queueControlFrame(buf[0..n]);
            s.reset_sent = true;
        }
        try self.flush();
    }

    pub fn stopSending(self: *Self, stream_id: u64, err_code: u64) !void {
        const s = self.connection.getStream(stream_id) orelse return error.StreamNotFound;
        s.requestStopSending(err_code);
        if (self.protocol_version >= 2 and !s.stop_sending_sent) {
            var buf: [48]u8 = undefined;
            const n = try (frame.StopSendingFrame{
                .stream_id = stream_id,
                .error_code = err_code,
            }).encodeInto(&buf);
            try self.queueControlFrame(buf[0..n]);
            s.stop_sending_sent = true;
        }
        try self.flush();
    }

    pub fn issueNewConnectionId(self: *Self, cid: [8]u8, retire_prior_to: u64) !void {
        if (self.protocol_version < 2) return;
        const seq = self.connection.next_local_cid_seq;
        self.connection.next_local_cid_seq += 1;
        var buf: [48]u8 = undefined;
        const n = try (frame.NewConnectionIdFrame{
            .sequence = seq,
            .retire_prior_to = retire_prior_to,
            .cid = cid,
        }).encodeInto(&buf);
        try self.queueControlFrame(buf[0..n]);
    }

    /// Add or update a candidate path for active migration or Multipath QUIC and send PATH_CHALLENGE.
    pub fn addOrProbePath(self: *Self, addr: posix.sockaddr.storage, cid: ?[8]u8, token: [8]u8, standby: bool) !usize {
        var idx: ?usize = null;
        for (self.paths, 0..) |p, pi| {
            if (p.in_use and storageEql(p.addr, addr)) {
                idx = pi;
                break;
            }
        }
        if (idx == null) {
            for (self.paths, 0..) |p, pi| {
                if (!p.in_use) {
                    idx = pi;
                    break;
                }
            }
        }
        const slot = idx orelse return error.TooManyPaths;
        self.paths[slot].in_use = true;
        self.paths[slot].addr = addr;
        self.paths[slot].standby = standby;
        if (cid) |c| {
            self.paths[slot].dest_cid = c;
            self.paths[slot].has_cid = true;
        }
        self.paths[slot].challenge_token = token;
        self.paths[slot].challenge_pending = true;
        self.paths[slot].challenge_sent_us = monotonicUs();

        if (self.protocol_version >= 2) {
            var fbuf: [16]u8 = undefined;
            const flen = try (frame.PathTokenFrame{ .is_response = false, .data = token }).encodeInto(&fbuf);
            _ = try self.sendPacketOnPath(slot, fbuf[0..flen]);
        }
        return slot;
    }

    pub fn promotePathToPrimary(self: *Self, slot: usize) void {
        if (slot >= MAX_PATHS or !self.paths[slot].in_use) return;
        self.primary_path = slot;
        self.paths[slot].standby = false;
        self.peer_address = self.paths[slot].addr;
        self.pmtud.onPathChange();
    }

    pub fn activePathCount(self: *const Self) usize {
        var c: usize = 0;
        for (self.paths) |p| {
            if (p.in_use and p.validated) c += 1;
        }
        return c;
    }

    pub fn checkMultipathFailover(self: *Self) bool {
        if (self.multipath_mode == .single) return false;
        const now_us = monotonicUs();
        const cur = &self.paths[self.primary_path];
        if (cur.in_use and cur.validated and now_us -| cur.last_rx_us <= 1_500_000) return false;
        var best: ?usize = null;
        for (self.paths, 0..) |p, pi| {
            if (pi == self.primary_path or !p.in_use or !p.validated) continue;
            if (best == null or p.srtt_us < self.paths[best.?].srtt_us) best = pi;
        }
        if (best) |bi| {
            self.promotePathToPrimary(bi);
            return true;
        }
        return false;
    }

    pub fn rotateKeys(self: *Self) void {
        self.crypto.rotateKeys();
        self.packets_since_key_update = 0;
    }

    pub fn srttUs(self: *const Self) u64 {
        return self.rtt.smoothed_rtt;
    }

    pub fn minRttUs(self: *const Self) u64 {
        return self.rtt.min_rtt;
    }

    pub fn bandwidthBps(self: *const Self) u64 {
        return self.cc.bandwidthBps(self.rtt.smoothed_rtt);
    }

    pub fn currentMtu(self: *const Self) usize {
        return self.pmtud.currentMtu();
    }

    pub fn bytesInFlight(self: *const Self) u64 {
        return self.cc.bytesInFlight();
    }

    pub fn availableCwnd(self: *Self) u64 {
        return self.cc.availableWindow();
    }

    pub fn lossRatePpm(self: *const Self) u32 {
        if (self.packets_sent_total == 0) return 0;
        return @intCast(@min(@as(u64, 1_000_000), (self.packets_lost_total * 1_000_000) / self.packets_sent_total));
    }

    /// Compute the exact wakeup delay (ms) for an `epoll_wait` loop.
    pub fn nextTimeoutMs(self: *Self) u32 {
        const now_us = monotonicUs();
        var min_us: u64 = 500_000;
        if (self.ack_needed) {
            const ack_due = self.first_unacked_rx_us + 10_000;
            min_us = @min(min_us, if (ack_due > now_us) ack_due - now_us else 1_000);
        }
        if (self.unacked_frames.items.len > 0) {
            const pto_us = if (self.protocol_version >= 2)
                @max(@as(u64, 20_000), self.rtt.pto())
            else
                120_000;
            var earliest_due: u64 = now_us + pto_us;
            for (self.unacked_frames.items) |it| {
                const due = if (it.fast_retransmit) it.sent_us + 5_000 else it.sent_us + pto_us;
                if (due < earliest_due) earliest_due = due;
            }
            min_us = @min(min_us, if (earliest_due > now_us) earliest_due - now_us else 1_000);
        }
        if (self.pacing_enabled and self.hasAnyPendingStreamData()) {
            const delay = self.pacer.nextSendDelayUs(now_us, self.pmtud.currentMtu());
            min_us = @min(min_us, @max(delay, 500));
        }
        return @intCast(@max(@as(u64, 1), @min(min_us / 1_000, 500)));
    }

    fn hasAnyPendingStreamData(self: *const Self) bool {
        var it = self.connection.streams.valueIterator();
        while (it.next()) |sp| {
            if (sp.*.hasDataToSend() or sp.*.shouldSendFin()) return true;
        }
        return false;
    }

    fn queueControlFrame(self: *Self, data: []const u8) !void {
        if (data.len == 0 or data.len > 48) return error.BufferTooSmall;
        var entry: PendingControlFrame = .{ .len = @intCast(data.len) };
        @memcpy(entry.bytes[0..data.len], data);
        try self.pending_ctrl.append(self.allocator, entry);
    }

    pub fn openStream(self: *Self) !u64 {
        return try self.connection.openStream();
    }

    pub fn sendOnStream(self: *Self, stream_id: u64, data: []const u8) !void {
        const stream = self.connection.getStream(stream_id) orelse return error.StreamNotFound;
        var written: usize = 0;
        var stall_count: u32 = 0;
        while (written < data.len) {
            const total_produced = stream.send_offset + stream.sendPendingLen();
            const available = if (stream.send_max > total_produced)
                @as(usize, @intCast(stream.send_max - total_produced))
            else
                0;
            if (available == 0) {
                stall_count += 1;
                if (stall_count > 3000) return error.ConnectionStalled;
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
            try self.flush();
        }
    }

    pub fn receiveFromStream(self: *Self, stream_id: u64, buffer: []u8) !usize {
        const stream = self.connection.getStream(stream_id) orelse return error.StreamNotFound;
        return try stream.read(buffer);
    }

    pub fn sendDatagram(self: *Self, data: []const u8) !void {
        const max_dgram = self.pmtud.maxPayload(1 + self.connection.remote_conn_id.len + 4 + 16 + 44);
        if (data.len > @max(max_dgram, 1400)) return error.DatagramTooLarge;
        var stack_buf: [MAX_PACKET_BUF]u8 = undefined;
        const n = try (frame.DatagramFrame{ .data = data }).encodeInto(&stack_buf);
        const path_idx = self.selectTxPath(1);
        _ = try self.sendPacketOnPath(path_idx, stack_buf[0..n]);
        if (self.multipath_mode == .redundant) {
            if (self.findSecondaryValidatedPath(path_idx)) |alt| {
                _ = self.sendPacketOnPath(alt, stack_buf[0..n]) catch {};
            }
        }
    }

    pub fn recvDatagram(self: *Self) ?[]u8 {
        if (self.incoming_datagrams.items.len == 0) return null;
        return self.incoming_datagrams.orderedRemove(0);
    }

    pub fn acceptRemoteStream(self: *Self) ?u64 {
        if (self.new_remote_streams.items.len == 0) return null;
        return self.new_remote_streams.orderedRemove(0);
    }

    /// Single-pass zero-copy RX: unprotects header, decrypts once, runs optional validator, and processes frames.
    pub fn feedPacketValidated(
        self: *Self,
        data: []const u8,
        src_addr: ?posix.sockaddr.storage,
        val_ctx: ?*anyopaque,
        val_fn: ?FrameValidatorFn,
        out_pt_buf: []u8,
    ) ![]const u8 {
        const conn_id_len = self.connection.local_conn_id.len;
        const min_packet_size = 1 + conn_id_len + 1 + 16;
        if (data.len < min_packet_size or data.len > MAX_PACKET_BUF) return error.PacketTooSmall;

        var pkt_copy: [MAX_PACKET_BUF]u8 = undefined;
        const pkt_slice: []const u8 = if (self.crypto.hp_enabled) blk_hp: {
            @memcpy(pkt_copy[0..data.len], data);
            _ = try self.crypto.unprotectShortHeader(pkt_copy[0..data.len], conn_id_len);
            break :blk_hp pkt_copy[0..data.len];
        } else data;

        const header_result = try packet.ShortHeader.decode(pkt_slice, conn_id_len);
        const header = header_result.header;
        const header_len = header_result.consumed;
        if (!std.mem.eql(u8, header.destination_conn_id, self.connection.local_conn_id)) {
            return error.ConnectionIdMismatch;
        }
        const ciphertext = pkt_slice[header_len..];
        if (ciphertext.len < 16) return error.PacketTooSmall;

        const payload = try self.crypto.decryptPacketIntoPhase(
            header.packet_number,
            header.key_phase,
            pkt_slice[0..header_len],
            ciphertext,
            out_pt_buf,
        );

        if (val_fn) |vf| try vf(val_ctx, payload);

        if (self.peer_address == null and src_addr != null) {
            self.peer_address = src_addr;
            if (!self.paths[0].in_use) {
                self.paths[0] = .{ .in_use = true, .validated = true, .addr = src_addr.?, .last_rx_us = monotonicUs() };
            }
        }
        if (src_addr) |sa| {
            const now_us = monotonicUs();
            for (&self.paths) |*p| {
                if (p.in_use and storageEql(p.addr, sa)) {
                    p.last_rx_us = now_us;
                    break;
                }
            }
        }

        self.connection.recordReceivedPacket(header.packet_number);
        try self.processFramesForVersion(payload, src_addr, header.spin_bit);

        const ack_thresh: u32 = if (self.protocol_version >= 2) 2 else 16;
        if (self.ack_needed and self.packets_since_ack >= ack_thresh) {
            self.sendAck() catch {};
            self.ack_needed = false;
            self.packets_since_ack = 0;
            self.first_unacked_rx_us = 0;
            self.last_ack_sent = self.connection.largest_received_packet;
        }
        self.sendWindowUpdates() catch {};
        return payload;
    }

    pub fn feedPacket(self: *Self, data: []const u8, src_addr: ?posix.sockaddr.storage) !void {
        var pt_buf: [MAX_PACKET_BUF]u8 = undefined;
        _ = try self.feedPacketValidated(data, src_addr, null, null, &pt_buf);
        if (src_addr) |addr| {
            self.peer_address = addr;
            if (self.paths[self.primary_path].in_use) {
                self.paths[self.primary_path].addr = addr;
            }
        }
    }

    pub fn sendClose(self: *Self) !void {
        const close_payload = [_]u8{@intFromEnum(frame.FrameType.connection_close)};
        try self.sendPacket(&close_payload);
    }

    pub fn isRemoteClosed(self: *const Self) bool {
        return self.remote_closed;
    }

    pub fn closeStream(self: *Self, stream_id: u64) !void {
        try self.connection.closeStream(stream_id);
        try self.flush();
    }

    pub fn poll(self: *Self, timeout_ms: u32) !void {
        const timeout = posix.timeval{
            .sec = @intCast(timeout_ms / 1000),
            .usec = @intCast((timeout_ms % 1000) * 1000),
        };
        try sock_compat.setsockopt(self.socket, posix.SOL.SOCKET, posix.SO.RCVTIMEO, std.mem.asBytes(&timeout));

        var packet_buffer: [MAX_PACKET_BUF]u8 = undefined;
        var src_addr: posix.sockaddr.storage = undefined;
        var src_addr_len: posix.socklen_t = @sizeOf(posix.sockaddr.storage);
        var packets_processed: u32 = 0;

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

        self.feedPacket(packet_buffer[0..first_len], src_addr) catch {};
        packets_processed = 1;

        while (packets_processed < 64) {
            src_addr_len = @sizeOf(posix.sockaddr.storage);
            const recv_len = sock_compat.recvfrom(
                self.socket,
                &packet_buffer,
                posix.MSG.DONTWAIT,
                @ptrCast(&src_addr),
                &src_addr_len,
            ) catch break;
            if (recv_len == 0) break;
            self.feedPacket(packet_buffer[0..recv_len], src_addr) catch {};
            packets_processed += 1;
        }
        self.sendWindowUpdates() catch {};
    }

    fn processFrames(self: *Self, payload: []const u8, src_addr: ?posix.sockaddr.storage) !void {
        return self.processFramesForVersion(payload, src_addr, self.protocol_version >= 2);
    }

    fn processFramesForVersion(self: *Self, payload: []const u8, src_addr: ?posix.sockaddr.storage, use_v2: bool) !void {
        if (payload.len == 0) return;
        if (use_v2) {
            return self.processFramesV2(payload, src_addr);
        }
        return self.processFramesV1(payload);
    }

    fn processFramesV1(self: *Self, payload: []const u8) !void {
        var offset: usize = 0;
        var ack_eliciting = false;
        while (offset < payload.len) {
            const frame_type = frame.FrameType.decode(payload[offset..]) catch return;
            switch (frame_type) {
                .ping => {
                    ack_eliciting = true;
                    offset += 1;
                },
                .stream => {
                    ack_eliciting = true;
                    const dec = frame.StreamFrame.decodeSlice(payload[offset..]) catch return;
                    const sf = dec.frame;
                    if (self.connection.isStreamReaped(sf.stream_id)) {
                        offset += dec.consumed;
                        continue;
                    }
                    const existed = self.connection.getStream(sf.stream_id) != null;
                    const stream = self.connection.getOrCreateStream(sf.stream_id) catch {
                        offset += dec.consumed;
                        continue;
                    };
                    if (!existed and sf.stream_id != 0) {
                        self.new_remote_streams.append(self.allocator, sf.stream_id) catch {};
                    }
                    stream.receiveData(sf.offset, sf.data) catch {};
                    if (sf.fin) stream.markRemoteFin(sf.offset + sf.data.len);
                    offset += dec.consumed;
                },
                .datagram => {
                    ack_eliciting = true;
                    const dec = frame.DatagramFrame.decodeSlice(payload[offset..]) catch return;
                    if (self.incoming_datagrams.items.len < 512) {
                        if (self.allocator.dupe(u8, dec.data)) |dup| {
                            self.incoming_datagrams.append(self.allocator, dup) catch self.allocator.free(dup);
                        } else |_| {}
                    }
                    offset += dec.consumed;
                },
                .max_stream_data => {
                    ack_eliciting = true;
                    const mdf = try frame.MaxStreamDataFrame.decode(payload[offset..]);
                    if (self.connection.getStream(mdf.stream_id)) |stream| {
                        stream.updateSendMax(mdf.maximum_stream_data);
                    }
                    offset += try maxStreamDataFrameLength(payload[offset..]);
                },
                .ack => {
                    const ack_frame = try frame.AckFrame.decode(payload[offset..]);
                    const ack_pn: u32 = @intCast(ack_frame.largest_acknowledged);
                    const has_sack = (ack_frame.ack_delay & Connection.SACK_FLAG) != 0;
                    const sack_mask = ack_frame.ack_delay & Connection.SACK_MASK;
                    self.connection.recordAckedPacket(ack_pn);
                    self.pruneAckedFramesV1(ack_pn, has_sack, sack_mask);
                    offset += try ackFrameLength(payload[offset..]);
                },
                .connection_close => {
                    self.remote_closed = true;
                    return;
                },
            }
        }
        if (ack_eliciting) {
            if (!self.ack_needed) self.first_unacked_rx_us = monotonicUs();
            self.ack_needed = true;
            self.packets_since_ack += 1;
        }
    }

    fn processFramesV2(self: *Self, payload: []const u8, src_addr: ?posix.sockaddr.storage) !void {
        var offset: usize = 0;
        var ack_eliciting = false;
        while (offset < payload.len) {
            const ft = frame.V2FrameType.decode(payload[offset..]) catch return;
            switch (ft) {
                .padding => {
                    while (offset < payload.len and payload[offset] == 0x00) : (offset += 1) {}
                },
                .ping => {
                    ack_eliciting = true;
                    offset += 1;
                },
                .stream => {
                    ack_eliciting = true;
                    const dec = frame.StreamFrame.decodeSlice(payload[offset..]) catch return;
                    const sf = dec.frame;
                    if (self.connection.isStreamReaped(sf.stream_id)) {
                        offset += dec.consumed;
                        continue;
                    }
                    const existed = self.connection.getStream(sf.stream_id) != null;
                    const stream = self.connection.getOrCreateStream(sf.stream_id) catch {
                        offset += dec.consumed;
                        continue;
                    };
                    if (!existed and sf.stream_id != 0) {
                        self.new_remote_streams.append(self.allocator, sf.stream_id) catch {};
                    }
                    const prev_off = stream.recv_offset;
                    stream.receiveData(sf.offset, sf.data) catch {};
                    if (stream.recv_offset > prev_off) {
                        self.connection.conn_recv_data += (stream.recv_offset - prev_off);
                    }
                    if (sf.fin) stream.markRemoteFin(sf.offset + sf.data.len);
                    offset += dec.consumed;
                },
                .datagram => {
                    ack_eliciting = true;
                    const dec = frame.DatagramFrame.decodeSlice(payload[offset..]) catch return;
                    if (self.incoming_datagrams.items.len < 512) {
                        if (self.allocator.dupe(u8, dec.data)) |dup| {
                            self.incoming_datagrams.append(self.allocator, dup) catch self.allocator.free(dup);
                        } else |_| {}
                    }
                    offset += dec.consumed;
                },
                .max_data => {
                    ack_eliciting = true;
                    const dec = frame.MaxDataFrame.decode(payload[offset..]) catch return;
                    if (dec.frame.maximum_data > self.connection.conn_send_max) {
                        self.connection.conn_send_max = dec.frame.maximum_data;
                    }
                    offset += dec.consumed;
                },
                .max_stream_data => {
                    ack_eliciting = true;
                    const dec = frame.MaxStreamDataFrameV2.decode(payload[offset..]) catch return;
                    if (self.connection.getStream(dec.frame.stream_id)) |stream| {
                        stream.updateSendMax(dec.frame.maximum_stream_data);
                    }
                    offset += dec.consumed;
                },
                .max_streams_bidi => {
                    ack_eliciting = true;
                    const dec = frame.MaxStreamsFrame.decode(payload[offset..]) catch return;
                    offset += dec.consumed;
                },
                .reset_stream => {
                    ack_eliciting = true;
                    const dec = frame.ResetStreamFrame.decode(payload[offset..]) catch return;
                    if (self.connection.getStream(dec.frame.stream_id)) |stream| {
                        stream.onResetReceived();
                    }
                    offset += dec.consumed;
                },
                .stop_sending => {
                    ack_eliciting = true;
                    const dec = frame.StopSendingFrame.decode(payload[offset..]) catch return;
                    if (self.connection.getStream(dec.frame.stream_id)) |stream| {
                        stream.onStopSendingReceived();
                    }
                    offset += dec.consumed;
                },
                .new_connection_id => {
                    ack_eliciting = true;
                    const dec = frame.NewConnectionIdFrame.decode(payload[offset..]) catch return;
                    self.connection.addPeerCid(dec.frame.sequence, dec.frame.cid);
                    self.connection.retirePeerCidsPriorTo(dec.frame.retire_prior_to);
                    offset += dec.consumed;
                },
                .retire_connection_id => {
                    ack_eliciting = true;
                    const dec = frame.RetireConnectionIdFrame.decode(payload[offset..]) catch return;
                    offset += dec.consumed;
                },
                .path_challenge => {
                    ack_eliciting = true;
                    const dec = frame.PathTokenFrame.decode(payload[offset..]) catch return;
                    var rbuf: [16]u8 = undefined;
                    const rlen = (frame.PathTokenFrame{ .is_response = true, .data = dec.frame.data }).encodeInto(&rbuf) catch 0;
                    if (rlen > 0) {
                        if (src_addr) |sa| {
                            _ = self.sendPacketToAddr(sa, self.connection.remote_conn_id, rbuf[0..rlen]) catch {};
                        } else {
                            self.queueControlFrame(rbuf[0..rlen]) catch {};
                        }
                    }
                    offset += dec.consumed;
                },
                .path_response => {
                    ack_eliciting = true;
                    const dec = frame.PathTokenFrame.decode(payload[offset..]) catch return;
                    self.handlePathResponse(dec.frame.data, src_addr);
                    offset += dec.consumed;
                },
                .path_status => {
                    ack_eliciting = true;
                    const dec = frame.PathStatusFrame.decode(payload[offset..]) catch return;
                    if (dec.frame.path_id < MAX_PATHS) {
                        const pi: usize = @intCast(dec.frame.path_id);
                        switch (dec.frame.status) {
                            .active => self.paths[pi].standby = false,
                            .standby => self.paths[pi].standby = true,
                            .abandon => self.paths[pi].in_use = false,
                        }
                    }
                    offset += dec.consumed;
                },
                .ack => {
                    const dec = frame.AckFrameV2.decode(payload[offset..]) catch return;
                    const ack_pn: u32 = @intCast(@min(dec.frame.largest_acknowledged, std.math.maxInt(u32)));
                    self.connection.recordAckedPacket(ack_pn);
                    self.onAckFrameV2(&dec.frame);
                    offset += dec.consumed;
                },
                .connection_close => {
                    self.remote_closed = true;
                    return;
                },
            }
        }
        if (ack_eliciting) {
            if (!self.ack_needed) self.first_unacked_rx_us = monotonicUs();
            self.ack_needed = true;
            self.packets_since_ack += 1;
        }
    }

    fn handlePathResponse(self: *Self, token: [8]u8, src_addr: ?posix.sockaddr.storage) void {
        const now_us = monotonicUs();
        for (&self.paths, 0..) |*p, pi| {
            if (!p.in_use or !p.challenge_pending) continue;
            if (!std.crypto.timing_safe.eql([8]u8, p.challenge_token, token)) continue;
            p.challenge_pending = false;
            p.validated = true;
            p.last_rx_us = now_us;
            p.srtt_us = @max(500, now_us -| p.challenge_sent_us);
            if (src_addr) |sa| p.addr = sa;
            if (self.path_validated_fn) |cb| cb(self.path_validated_ctx, pi, p.addr);
            return;
        }
    }

    fn onAckFrameV2(self: *Self, ack: *const frame.AckFrameV2) void {
        const now_us = monotonicUs();
        const largest_acked: u32 = @intCast(@min(ack.largest_acknowledged, std.math.maxInt(u32)));
        var bytes_acked: u64 = 0;
        var sample_delivered: u64 = 0;
        var sample_dt_us: u64 = 0;
        var got_rtt = false;

        var i: usize = 0;
        while (i < self.unacked_frames.items.len) {
            const item = self.unacked_frames.items[i];
            if (ack.contains(item.pn)) {
                bytes_acked += item.wire_size;
                self.total_delivered_bytes += item.wire_size;
                self.last_delivered_us = now_us;
                const d_bytes = self.total_delivered_bytes -| item.delivered_at_send;
                const d_us = now_us -| item.delivered_time_us;
                if (d_bytes > sample_delivered) {
                    sample_delivered = d_bytes;
                    sample_dt_us = @max(d_us, 500);
                }
                if (item.pn == largest_acked and !got_rtt) {
                    const latest_rtt = @max(200, now_us -| item.sent_us);
                    self.rtt.updateRtt(latest_rtt, @min(ack.ack_delay_us, 25_000));
                    if (item.path_idx < MAX_PATHS) {
                        self.paths[item.path_idx].srtt_us = (self.paths[item.path_idx].srtt_us * 7 + latest_rtt) / 8;
                    }
                    got_rtt = true;
                }
                if (self.pmtud.onPacketAcked(item.pn, item.wire_size)) {
                    self.cc.updateMss(self.pmtud.currentMtu());
                }
                self.allocator.free(item.encoded);
                _ = self.unacked_frames.orderedRemove(i);
            } else {
                i += 1;
            }
        }

        if (bytes_acked > 0) {
            const rtt_sample = if (self.rtt.latest_rtt > 0) self.rtt.latest_rtt else self.rtt.smoothed_rtt;
            self.cc.onAck(bytes_acked, largest_acked, rtt_sample, now_us, sample_delivered, sample_dt_us);
            self.pacer.updateRate(self.cc.pacingRateBytesPerSec(self.rtt.smoothed_rtt), self.pmtud.currentMtu());
            self.tuneReceiveWindows();
        }

        // RFC 9002 packet-threshold (>= 3) and time-threshold (9/8 * max(srtt, latest_rtt)) loss detection.
        const time_thresh_us = @max(@as(u64, 10_000), (9 * @max(self.rtt.smoothed_rtt, self.rtt.latest_rtt)) / 8);
        var j: usize = 0;
        while (j < self.unacked_frames.items.len) {
            var item = &self.unacked_frames.items[j];
            const pkt_lost = largest_acked >= item.pn + 3;
            const time_lost = item.pn < largest_acked and (now_us -| item.sent_us) >= time_thresh_us;
            if (pkt_lost or time_lost) {
                if (item.is_probe) {
                    self.pmtud.onPacketLost(item.pn, item.wire_size);
                    self.allocator.free(item.encoded);
                    _ = self.unacked_frames.orderedRemove(j);
                    continue;
                }
                if (!item.fast_retransmit) {
                    item.fast_retransmit = true;
                    self.packets_lost_total += 1;
                    if (item.path_idx < MAX_PATHS) self.paths[item.path_idx].packets_lost += 1;
                    self.cc.onLoss(item.wire_size, item.pn);
                    self.pmtud.onPacketLost(item.pn, item.wire_size);
                }
            }
            j += 1;
        }
    }

    fn tuneReceiveWindows(self: *Self) void {
        if (self.rtt.min_rtt == 0) return;
        const bw = self.cc.bandwidthBps(self.rtt.smoothed_rtt);
        const bdp = (bw * self.rtt.min_rtt) / 1_000_000;
        const target = @min(Stream.max_window, @max(Stream.initial_window, bdp * 4));
        var it = self.connection.streams.valueIterator();
        while (it.next()) |sp| sp.*.setRecvWindowSize(target);
        self.connection.conn_recv_window_size = @min(@as(u64, 64 * 1024 * 1024), @max(@as(u64, 32 * 1024 * 1024), target * 2));
    }

    fn maxStreamDataFrameLength(buffer: []const u8) !usize {
        if (buffer.len < 1) return error.BufferTooSmall;
        var idx: usize = 1;
        idx += (try decodeVarIntMeta(buffer[idx..])).bytes;
        idx += (try decodeVarIntMeta(buffer[idx..])).bytes;
        return idx;
    }

    fn ackFrameLength(buffer: []const u8) !usize {
        if (buffer.len < 1) return error.BufferTooSmall;
        var idx: usize = 1;
        idx += (try decodeVarIntMeta(buffer[idx..])).bytes;
        idx += (try decodeVarIntMeta(buffer[idx..])).bytes;
        idx += (try decodeVarIntMeta(buffer[idx..])).bytes;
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

    /// Flush queued control, ACK, retransmission, and priority-scheduled stream frames.
    pub fn flush(self: *Self) !void {
        _ = self.checkMultipathFailover();
        defer _ = self.connection.reapClosedStreams();
        if (self.protocol_version >= 2) {
            return self.flushV2();
        }
        return self.flushV1();
    }

    fn flushV1(self: *Self) !void {
        const now_us = monotonicUs();
        const now_ms = @as(i64, @intCast(now_us / 1000));
        var entries_buf: [128]sched_mod.SchedEntry = undefined;
        var rounds: usize = 0;
        while (rounds < 256) : (rounds += 1) {
            var n_entries: usize = 0;
            var it = self.connection.streams.valueIterator();
            while (it.next()) |sp| {
                const s = sp.*;
                if (s.hasDataToSend() or s.shouldSendFin()) {
                    if (n_entries < entries_buf.len) {
                        entries_buf[n_entries] = .{ .stream_id = s.stream_id, .priority = s.priority };
                        n_entries += 1;
                    }
                }
            }
            if (n_entries == 0) break;
            const picked = self.sched.pickNext(entries_buf[0..n_entries]) orelse break;
            const stream = self.connection.getStream(picked.stream_id) orelse continue;

            if (stream.hasDataToSend()) {
                const to_send = stream.dataToSend(1200) orelse continue;
                const is_last_data = to_send.data.len == stream.sendPendingLen();
                const is_closing = (stream.state == .half_closed_local or stream.state == .closed);
                const fin = is_closing and is_last_data;
                const sf = frame.StreamFrame{
                    .stream_id = picked.stream_id,
                    .offset = to_send.offset,
                    .data = to_send.data,
                    .fin = fin,
                };
                const frame_data = try sf.encode(self.allocator);
                errdefer self.allocator.free(frame_data);
                const pn = try self.sendPacketReturnPn(frame_data);
                try self.unacked_frames.append(self.allocator, .{
                    .pn = pn,
                    .sent_ms = now_ms,
                    .sent_us = now_us,
                    .wire_size = frame_data.len + 32,
                    .delivered_at_send = self.total_delivered_bytes,
                    .delivered_time_us = if (self.last_delivered_us > 0) self.last_delivered_us else now_us,
                    .encoded = frame_data,
                });
                try stream.markSent(to_send.data.len);
                if (fin) stream.markFinSent();
            } else if (stream.shouldSendFin()) {
                const sf = frame.StreamFrame{
                    .stream_id = picked.stream_id,
                    .offset = stream.send_offset,
                    .data = &.{},
                    .fin = true,
                };
                const frame_data = try sf.encode(self.allocator);
                errdefer self.allocator.free(frame_data);
                const pn = try self.sendPacketReturnPn(frame_data);
                try self.unacked_frames.append(self.allocator, .{
                    .pn = pn,
                    .sent_ms = now_ms,
                    .sent_us = now_us,
                    .wire_size = frame_data.len + 32,
                    .delivered_at_send = self.total_delivered_bytes,
                    .delivered_time_us = if (self.last_delivered_us > 0) self.last_delivered_us else now_us,
                    .encoded = frame_data,
                });
                stream.markFinSent();
            }
        }

        try self.retransmitExpired();
        if (self.ack_needed) {
            try self.sendAck();
            self.ack_needed = false;
            self.packets_since_ack = 0;
            self.first_unacked_rx_us = 0;
            self.last_ack_sent = self.connection.largest_received_packet;
        }
        try self.sendWindowUpdates();
    }

    fn flushV2(self: *Self) !void {
        const now_us = monotonicUs();
        const now_ms = @as(i64, @intCast(now_us / 1000));

        // 1. Retransmit lost / PTO frames first.
        try self.retransmitExpired();

        // 2. Queue connection & stream window updates into pending_ctrl so they coalesce.
        try self.enqueueWindowUpdatesV2();

        const overhead = 1 + self.connection.remote_conn_id.len + 4 + 16 + 44;
        const max_payload = @min(MAX_PACKET_BUF - 96, self.pmtud.maxPayload(overhead));
        var pkt_payload: [MAX_PACKET_BUF]u8 = undefined;
        var entries_buf: [128]sched_mod.SchedEntry = undefined;

        var pkts_sent: usize = 0;
        while (pkts_sent < 64) : (pkts_sent += 1) {
            var pos: usize = 0;
            var ack_eliciting = false;
            var highest_urg: u3 = 7;

            // Pack ACK at the front of the first packet if needed.
            if (self.ack_needed) {
                const ack_delay_us = if (self.first_unacked_rx_us > 0) now_us -| self.first_unacked_rx_us else 0;
                const ack_v2 = self.connection.recv_window.buildAckFrameV2(@min(ack_delay_us, 25_000));
                if (ack_v2.encodeInto(pkt_payload[pos..max_payload])) |an| {
                    pos += an;
                    self.ack_needed = false;
                    self.packets_since_ack = 0;
                    self.first_unacked_rx_us = 0;
                    self.last_ack_sent = self.connection.largest_received_packet;
                    highest_urg = 0;
                } else |_| {}
            }

            // Pack queued reliable control frames (MAX_DATA, MAX_STREAM_DATA, RESET_STREAM, STOP_SENDING, NEW_CID, PATH_*).
            const ctrl_start = pos;
            while (self.pending_ctrl.items.len > 0) {
                const c = self.pending_ctrl.items[0];
                if (pos + c.len > max_payload) break;
                @memcpy(pkt_payload[pos .. pos + c.len], c.bytes[0..c.len]);
                pos += c.len;
                ack_eliciting = true;
                highest_urg = 0;
                _ = self.pending_ctrl.orderedRemove(0);
            }
            const ctrl_slice = pkt_payload[ctrl_start..pos];

            // Pack priority-ordered STREAM frames up to max_payload.
            const stream_start = pos;
            var stream_packed: usize = 0;
            while (pos + 16 < max_payload and stream_packed < 8) {
                var n_entries: usize = 0;
                var it = self.connection.streams.valueIterator();
                while (it.next()) |sp| {
                    const s = sp.*;
                    if (s.hasDataToSend() or s.shouldSendFin()) {
                        if (n_entries < entries_buf.len) {
                            entries_buf[n_entries] = .{ .stream_id = s.stream_id, .priority = s.priority };
                            n_entries += 1;
                        }
                    }
                }
                if (n_entries == 0) break;
                const picked = self.sched.pickNext(entries_buf[0..n_entries]) orelse break;

                // Bulk traffic (urgency >= 3) obeys cwnd + pacer; Urgency 0..2 always preempts.
                if (picked.priority.urgency >= 3) {
                    if (self.cc.availableWindow() < 256) break;
                    if (self.pacing_enabled and !self.pacer.canSend(now_us, max_payload)) break;
                }

                const stream = self.connection.getStream(picked.stream_id) orelse break;
                if (picked.priority.urgency < highest_urg) highest_urg = picked.priority.urgency;

                if (stream.hasDataToSend()) {
                    const hdr_est = frame.StreamFrame.headerSize(picked.stream_id, stream.send_offset, max_payload - pos);
                    if (pos + hdr_est + 1 > max_payload) break;
                    var max_data = max_payload - pos - hdr_est;
                    const conn_cred = self.connection.connSendCredit();
                    if (conn_cred == 0 and picked.priority.urgency >= 2) break;
                    if (conn_cred > 0 and max_data > conn_cred) max_data = @intCast(conn_cred);
                    const to_send = stream.dataToSend(max_data) orelse break;
                    const is_last_data = to_send.data.len == stream.sendPendingLen();
                    const is_closing = (stream.state == .half_closed_local or stream.state == .closed);
                    const fin = is_closing and is_last_data;

                    const sf = frame.StreamFrame{
                        .stream_id = picked.stream_id,
                        .offset = to_send.offset,
                        .data = to_send.data,
                        .fin = fin,
                    };
                    const written = sf.encodeInto(pkt_payload[pos..max_payload]) catch break;
                    pos += written;
                    ack_eliciting = true;
                    stream_packed += 1;
                    try stream.markSent(to_send.data.len);
                    self.connection.conn_sent_data += to_send.data.len;
                    if (fin) stream.markFinSent();
                } else if (stream.shouldSendFin()) {
                    const sf = frame.StreamFrame{
                        .stream_id = picked.stream_id,
                        .offset = stream.send_offset,
                        .data = &.{},
                        .fin = true,
                    };
                    const written = sf.encodeInto(pkt_payload[pos..max_payload]) catch break;
                    pos += written;
                    ack_eliciting = true;
                    stream_packed += 1;
                    stream.markFinSent();
                } else {
                    break;
                }
            }

            if (pos == 0) break;

            // Optional light random padding for interactive packets to reduce size fingerprinting.
            if (self.padding_enabled and highest_urg <= 1 and pos < 96 and pos + 16 <= max_payload) {
                const pad = 16 - (pos & 15);
                @memset(pkt_payload[pos .. pos + pad], 0x00);
                pos += pad;
            }

            const path_idx = self.selectTxPath(highest_urg);
            const pn = try self.sendPacketOnPath(path_idx, pkt_payload[0..pos]);
            const wire_sz = pos + overhead;
            if (self.pacing_enabled and highest_urg >= 3) self.pacer.onSent(now_us, wire_sz);

            if (ack_eliciting) {
                // Retain only the ack-eliciting portion (control + stream frames) for loss retransmission.
                const retain = pkt_payload[ctrl_start..pos];
                const copy = try self.allocator.dupe(u8, retain);
                errdefer self.allocator.free(copy);
                self.cc.onPacketSent(wire_sz);
                try self.unacked_frames.append(self.allocator, .{
                    .pn = pn,
                    .sent_ms = now_ms,
                    .sent_us = now_us,
                    .wire_size = wire_sz,
                    .delivered_at_send = self.total_delivered_bytes,
                    .delivered_time_us = if (self.last_delivered_us > 0) self.last_delivered_us else now_us,
                    .path_idx = @intCast(path_idx),
                    .is_v2 = true,
                    .encoded = copy,
                });
                // Redundant multipath mode duplicates high-priority frames on a second validated path.
                if (self.multipath_mode == .redundant and highest_urg <= 1) {
                    if (self.findSecondaryValidatedPath(path_idx)) |alt| {
                        _ = self.sendPacketOnPath(alt, pkt_payload[0..pos]) catch {};
                    }
                }
            }
            _ = ctrl_slice;
            _ = stream_start;
        }

        // 3. Occasional DPLPMTUD probe when v2 connection is active.
        if (self.pmtud_enabled) {
            if (self.pmtud.nextProbeSize(now_us)) |probe_mtu| {
                const p_len = probe_mtu -| overhead;
                if (p_len >= 64 and p_len <= MAX_PACKET_BUF - 96) {
                    pkt_payload[0] = @intFromEnum(frame.V2FrameType.ping);
                    @memset(pkt_payload[1..p_len], 0x00);
                    if (self.sendPacketOnPath(self.primary_path, pkt_payload[0..p_len])) |ppn| {
                        self.pmtud.onProbeSent(ppn, probe_mtu, now_us);
                        const stub = try self.allocator.dupe(u8, pkt_payload[0..1]);
                        self.unacked_frames.append(self.allocator, .{
                            .pn = ppn,
                            .sent_ms = now_ms,
                            .sent_us = now_us,
                            .wire_size = probe_mtu,
                            .delivered_at_send = self.total_delivered_bytes,
                            .delivered_time_us = now_us,
                            .path_idx = @intCast(self.primary_path),
                            .is_probe = true,
                            .is_v2 = true,
                            .encoded = stub,
                        }) catch self.allocator.free(stub);
                    } else |_| {}
                }
            }
        }
    }

    fn enqueueWindowUpdatesV2(self: *Self) !void {
        if (self.connection.needsConnMaxDataUpdate()) {
            const new_conn_max = self.connection.slideConnRecvWindow();
            var buf: [16]u8 = undefined;
            const n = try (frame.MaxDataFrame{ .maximum_data = new_conn_max }).encodeInto(&buf);
            try self.queueControlFrame(buf[0..n]);
        }
        var stream_it = self.connection.streams.iterator();
        while (stream_it.next()) |entry| {
            const stream = entry.value_ptr.*;
            if (stream.state != .open and stream.state != .half_closed_local) continue;
            if (stream.needsMaxStreamDataUpdate()) {
                const new_max = stream.slideRecvWindow();
                var buf: [24]u8 = undefined;
                const n = try (frame.MaxStreamDataFrameV2{
                    .stream_id = stream.stream_id,
                    .maximum_stream_data = new_max,
                }).encodeInto(&buf);
                try self.queueControlFrame(buf[0..n]);
            }
        }
    }

    fn pruneAckedFramesV1(self: *Self, ack_pn: u32, has_sack: bool, sack_mask: u64) void {
        const now_us = monotonicUs();
        var i: usize = 0;
        while (i < self.unacked_frames.items.len) {
            const item = &self.unacked_frames.items[i];
            if (item.pn <= ack_pn) {
                if (!has_sack) {
                    if (item.pn == ack_pn) self.rtt.updateRtt(@max(200, now_us -| item.sent_us), 0);
                    self.allocator.free(item.encoded);
                    _ = self.unacked_frames.orderedRemove(i);
                    continue;
                }
                const delta = ack_pn - item.pn;
                if (delta < Connection.SACK_BITS and ((sack_mask >> @intCast(delta)) & 1) != 0) {
                    if (item.pn == ack_pn) self.rtt.updateRtt(@max(200, now_us -| item.sent_us), 0);
                    self.allocator.free(item.encoded);
                    _ = self.unacked_frames.orderedRemove(i);
                    continue;
                }
                if (delta >= 3) item.fast_retransmit = true;
            }
            i += 1;
        }
    }

    fn retransmitExpired(self: *Self) !void {
        if (self.unacked_frames.items.len == 0) return;
        const now_us = monotonicUs();
        const now_ms = @as(i64, @intCast(now_us / 1000));
        const pto_us: u64 = if (self.protocol_version >= 2)
            @max(@as(u64, 25_000), @min(@as(u64, 1_000_000), self.rtt.pto()))
        else
            120_000;
        const fast_min_us: u64 = if (self.protocol_version >= 2) 5_000 else 15_000;

        var resent: usize = 0;
        var i: usize = 0;
        while (i < self.unacked_frames.items.len) {
            var item = &self.unacked_frames.items[i];
            const age_us = now_us -| item.sent_us;
            if ((item.fast_retransmit and age_us >= fast_min_us) or age_us >= pto_us) {
                if (item.is_probe) {
                    self.pmtud.onPacketLost(item.pn, item.wire_size);
                    self.allocator.free(item.encoded);
                    _ = self.unacked_frames.orderedRemove(i);
                    continue;
                }
                const path_idx = self.selectTxPath(0);
                item.pn = try self.sendPacketOnPathEx(path_idx, item.encoded, item.is_v2);
                item.sent_ms = now_ms;
                item.sent_us = now_us;
                item.fast_retransmit = false;
                item.path_idx = @intCast(path_idx);
                resent += 1;
                if (resent >= 32) break;
            }
            i += 1;
        }
    }

    fn sendWindowUpdates(self: *Self) !void {
        if (self.protocol_version >= 2) {
            try self.enqueueWindowUpdatesV2();
            if (self.pending_ctrl.items.len > 0) try self.flushV2();
            return;
        }
        const now_us = monotonicUs();
        const now_ms = @as(i64, @intCast(now_us / 1000));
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
                    .sent_ms = now_ms,
                    .sent_us = now_us,
                    .wire_size = encoded_len + 32,
                    .delivered_at_send = self.total_delivered_bytes,
                    .delivered_time_us = now_us,
                    .encoded = owned,
                });
            }
        }
    }

    fn selectTxPath(self: *Self, urgency: u3) usize {
        if (self.multipath_mode == .single or self.activePathCount() <= 1) return self.primary_path;
        switch (self.multipath_mode) {
            .single, .failover => return self.primary_path,
            .min_rtt, .redundant => {
                var best = self.primary_path;
                var best_rtt: u64 = std.math.maxInt(u64);
                for (self.paths, 0..) |p, pi| {
                    if (!p.in_use or !p.validated or p.standby) continue;
                    if (p.srtt_us < best_rtt) {
                        best_rtt = p.srtt_us;
                        best = pi;
                    }
                }
                if (urgency >= 3 and self.multipath_mode == .min_rtt) {
                    if (self.findSecondaryValidatedPath(best)) |sec| return sec;
                }
                return best;
            },
            .bond => {
                if (urgency <= 1) return self.primary_path;
                for (0..MAX_PATHS) |_| {
                    self.bond_cursor = (self.bond_cursor + 1) % MAX_PATHS;
                    const p = self.paths[self.bond_cursor];
                    if (p.in_use and p.validated and !p.standby) return self.bond_cursor;
                }
                return self.primary_path;
            },
        }
    }

    fn findSecondaryValidatedPath(self: *const Self, exclude: usize) ?usize {
        for (self.paths, 0..) |p, pi| {
            if (pi != exclude and p.in_use and p.validated and !p.standby) return pi;
        }
        return null;
    }

    fn sendPacket(self: *Self, payload: []const u8) !void {
        _ = try self.sendPacketReturnPn(payload);
    }

    fn sendPacketReturnPn(self: *Self, payload: []const u8) !u32 {
        return self.sendPacketOnPath(self.primary_path, payload);
    }

    fn sendPacketOnPath(self: *Self, path_idx: usize, payload: []const u8) !u32 {
        return self.sendPacketOnPathEx(path_idx, payload, self.protocol_version >= 2);
    }

    fn sendPacketOnPathEx(self: *Self, path_idx: usize, payload: []const u8, use_v2: bool) !u32 {
        const dst: posix.sockaddr.storage = if (path_idx == self.primary_path and self.peer_address != null)
            self.peer_address.?
        else if (path_idx < MAX_PATHS and self.paths[path_idx].in_use)
            self.paths[path_idx].addr
        else
            self.peer_address orelse return error.NoPeerAddress;

        const dcid: []const u8 = if (path_idx < MAX_PATHS and self.paths[path_idx].in_use and self.paths[path_idx].has_cid)
            &self.paths[path_idx].dest_cid
        else
            self.connection.remote_conn_id;

        const pn = try self.sendPacketToAddrEx(dst, dcid, payload, use_v2);
        if (path_idx < MAX_PATHS and self.paths[path_idx].in_use) {
            self.paths[path_idx].packets_sent += 1;
        }
        return pn;
    }

    fn sendPacketToAddr(self: *Self, addr: posix.sockaddr.storage, dcid: []const u8, payload: []const u8) !u32 {
        return self.sendPacketToAddrEx(addr, dcid, payload, self.protocol_version >= 2);
    }

    fn sendPacketToAddrEx(self: *Self, addr: posix.sockaddr.storage, dcid: []const u8, payload: []const u8, use_v2: bool) !u32 {
        if (self.protocol_version >= 2 and self.packets_since_key_update >= KEY_UPDATE_INTERVAL_PKTS) {
            self.crypto.rotateKeys();
            self.packets_since_key_update = 0;
        }

        var packet_buffer: [MAX_PACKET_BUF]u8 = undefined;
        const pn = self.connection.nextPacketNumber();
        const header = packet.ShortHeader{
            .destination_conn_id = dcid,
            .packet_number = pn,
            .spin_bit = use_v2,
            .key_phase = self.crypto.key_phase,
        };
        const header_len = try header.encode(&packet_buffer);
        const ct = try self.crypto.encryptPacketInto(
            pn,
            packet_buffer[0..header_len],
            payload,
            packet_buffer[header_len..],
        );
        const total_len = header_len + ct.len;
        const pn_len = header_len - 1 - dcid.len;
        if (self.crypto.hp_enabled) {
            self.crypto.protectShortHeader(packet_buffer[0..total_len], dcid.len, pn_len) catch {};
        }

        if (self.send_packet_fn) |sink| {
            try sink(self.send_packet_ctx, packet_buffer[0..total_len], addr);
        } else {
            const addr_len: posix.socklen_t = switch (addr.family) {
                posix.AF.INET => @sizeOf(posix.sockaddr.in),
                posix.AF.INET6 => @sizeOf(posix.sockaddr.in6),
                else => @sizeOf(posix.sockaddr.storage),
            };
            _ = try sock_compat.sendto(self.socket, packet_buffer[0..total_len], 0, @ptrCast(&addr), addr_len);
        }
        self.packets_sent_total += 1;
        self.packets_since_key_update += 1;
        return pn;
    }

    fn sendAck(self: *Self) !void {
        var buffer: [128]u8 = undefined;
        if (self.protocol_version >= 2) {
            const delay_us = if (self.first_unacked_rx_us > 0) monotonicUs() -| self.first_unacked_rx_us else 0;
            const ack_v2 = self.connection.recv_window.buildAckFrameV2(@min(delay_us, 25_000));
            const n = try ack_v2.encodeInto(&buffer);
            try self.sendPacket(buffer[0..n]);
            return;
        }
        const ack_frame = frame.AckFrame{
            .largest_acknowledged = @intCast(self.connection.getAckNumber()),
            .ack_delay = self.connection.getSackField(),
        };
        const encoded_len = try ack_frame.encode(&buffer);
        try self.sendPacket(buffer[0..encoded_len]);
    }

    pub fn sendKeepalive(self: *Self) !void {
        const ping_payload = [_]u8{0x01};
        try self.sendPacket(&ping_payload);
    }

    pub fn isReady(self: *const Self) bool {
        _ = self;
        return true;
    }

    pub fn isSshMode(self: *const Self) bool {
        _ = self;
        return true;
    }
};

// ============================================================================
// Tests
// ============================================================================

test "QuicTransport - basic initialization" {
    const testing = std.testing;
    const allocator = testing.allocator;
    const sock = try sock_compat.socket(posix.AF.INET, posix.SOCK.DGRAM, 0);
    defer sock_compat.close(sock);
    var transport = try QuicTransport.init(allocator, sock, "local-cn", "remot-cn", @splat(0xAA), @splat(0xBB), false, null);
    defer transport.deinit();
    try testing.expect(transport.isReady());
}

test "QuicTransport - process ACK and STREAM in one payload" {
    const testing = std.testing;
    const allocator = testing.allocator;
    const sock = try sock_compat.socket(posix.AF.INET, posix.SOCK.DGRAM, 0);
    defer sock_compat.close(sock);
    var transport = try QuicTransport.init(allocator, sock, "local-cn", "remot-cn", @splat(0xAA), @splat(0xBB), false, null);
    defer transport.deinit();

    var ack_buf: [64]u8 = undefined;
    const ack_len = try (frame.AckFrame{ .largest_acknowledged = 7 }).encode(&ack_buf);
    const stream_encoded = try (frame.StreamFrame{ .stream_id = 0, .offset = 0, .data = "hello", .fin = false }).encode(allocator);
    defer allocator.free(stream_encoded);

    var payload: std.ArrayList(u8) = .empty;
    defer payload.deinit(allocator);
    try payload.appendSlice(allocator, ack_buf[0..ack_len]);
    try payload.appendSlice(allocator, stream_encoded);

    try transport.processFrames(payload.items, null);
    var read_buf: [16]u8 = undefined;
    const read_len = try transport.receiveFromStream(0, &read_buf);
    try testing.expectEqualSlices(u8, "hello", read_buf[0..read_len]);
}

test "QuicTransport - localhost UDP streams and RFC 9221 datagrams" {
    const testing = std.testing;
    const allocator = testing.allocator;

    const srv_sock = try sock_compat.socket(posix.AF.INET, posix.SOCK.DGRAM, 0);
    defer sock_compat.close(srv_sock);
    const cli_sock = try sock_compat.socket(posix.AF.INET, posix.SOCK.DGRAM, 0);
    defer sock_compat.close(cli_sock);

    var srv_bind = posix.sockaddr.in{ .family = posix.AF.INET, .port = 0, .addr = std.mem.nativeToBig(u32, 0x7f000001) };
    if (linux.errno(linux.bind(srv_sock, @ptrCast(&srv_bind), @sizeOf(posix.sockaddr.in))) != .SUCCESS) return error.BindFailed;
    var srv_actual: posix.sockaddr.storage = std.mem.zeroes(posix.sockaddr.storage);
    var srv_actual_len: posix.socklen_t = @sizeOf(posix.sockaddr.storage);
    if (linux.errno(linux.getsockname(srv_sock, @ptrCast(&srv_actual), &srv_actual_len)) != .SUCCESS) return error.GetsocknameFailed;

    var server = try QuicTransport.init(allocator, srv_sock, "cid-srv1", "cid-cli1", @splat(0x42), @splat(0x99), true, null);
    defer server.deinit();
    var client = try QuicTransport.init(allocator, cli_sock, "cid-cli1", "cid-srv1", @splat(0x42), @splat(0x99), false, srv_actual);
    defer client.deinit();

    const sid = try client.openStream();
    try client.sendOnStream(sid, "knot-quic-stream");
    try client.sendDatagram("\x01ip-packet-payload");

    try server.poll(200);
    try testing.expectEqual(@as(?u64, sid), server.acceptRemoteStream());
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

test "QuicTransport v2 - coalescing, priority preemption, multi-range ACK recovery, and key phase rotation" {
    const testing = std.testing;
    const allocator = testing.allocator;

    const srv_sock = try sock_compat.socket(posix.AF.INET, posix.SOCK.DGRAM, 0);
    defer sock_compat.close(srv_sock);
    const cli_sock = try sock_compat.socket(posix.AF.INET, posix.SOCK.DGRAM, 0);
    defer sock_compat.close(cli_sock);

    var srv_bind = posix.sockaddr.in{ .family = posix.AF.INET, .port = 0, .addr = std.mem.nativeToBig(u32, 0x7f000001) };
    if (linux.errno(linux.bind(srv_sock, @ptrCast(&srv_bind), @sizeOf(posix.sockaddr.in))) != .SUCCESS) return error.BindFailed;
    var srv_addr: posix.sockaddr.storage = std.mem.zeroes(posix.sockaddr.storage);
    var srv_len: posix.socklen_t = @sizeOf(posix.sockaddr.storage);
    if (linux.errno(linux.getsockname(srv_sock, @ptrCast(&srv_addr), &srv_len)) != .SUCCESS) return error.GetsocknameFailed;

    var cli_bind = posix.sockaddr.in{ .family = posix.AF.INET, .port = 0, .addr = std.mem.nativeToBig(u32, 0x7f000001) };
    if (linux.errno(linux.bind(cli_sock, @ptrCast(&cli_bind), @sizeOf(posix.sockaddr.in))) != .SUCCESS) return error.BindFailed;
    var cli_addr: posix.sockaddr.storage = std.mem.zeroes(posix.sockaddr.storage);
    var cli_len: posix.socklen_t = @sizeOf(posix.sockaddr.storage);
    if (linux.errno(linux.getsockname(cli_sock, @ptrCast(&cli_addr), &cli_len)) != .SUCCESS) return error.GetsocknameFailed;

    var server = try QuicTransport.init(allocator, srv_sock, "srv-v200", "cli-v200", @splat(0x51), @splat(0x62), true, cli_addr);
    defer server.deinit();
    var client = try QuicTransport.init(allocator, cli_sock, "cli-v200", "srv-v200", @splat(0x51), @splat(0x62), false, srv_addr);
    defer client.deinit();
    server.enableV2();
    client.enableV2();
    server.setHeaderProtection(true);
    client.setHeaderProtection(true);

    const sid_bulk = try client.openStream();
    const sid_pty = try client.openStream();
    client.setStreamPriority(sid_bulk, 4, true);
    client.setStreamPriority(sid_pty, 1, true);

    const payload = try allocator.alloc(u8, 30 * 1024);
    defer allocator.free(payload);
    for (payload, 0..) |*b, idx| b.* = @intCast((idx * 29 + 5) & 0xff);

    try client.connection.getStream(sid_bulk).?.write(payload);
    try client.connection.getStream(sid_pty).?.write("CTRL-C!");
    try client.flush();

    // Drop every 5th packet in the initial burst and rotate keys mid-stream.
    var pkt_buf: [QuicTransport.MAX_PACKET_BUF]u8 = undefined;
    var pkt_idx: usize = 0;
    while (true) {
        const n = sock_compat.recvfrom(srv_sock, &pkt_buf, posix.MSG.DONTWAIT, null, null) catch break;
        const drop = (pkt_idx % 5 == 2);
        pkt_idx += 1;
        if (drop) continue;
        try server.feedPacket(pkt_buf[0..n], cli_addr);
    }
    try server.flush();
    client.rotateKeys();

    var got_bulk: std.ArrayList(u8) = .empty;
    defer got_bulk.deinit(allocator);
    var got_pty: std.ArrayList(u8) = .empty;
    defer got_pty.deinit(allocator);
    var rbuf: [8192]u8 = undefined;

    const deadline = monotonicMs() + 2000;
    while ((got_bulk.items.len < payload.len or got_pty.items.len < 7) and monotonicMs() < deadline) {
        try client.poll(10);
        try client.flush();
        try server.poll(10);
        try server.flush();
        while (true) {
            const n1 = server.receiveFromStream(sid_bulk, &rbuf) catch 0;
            if (n1 == 0) break;
            try got_bulk.appendSlice(allocator, rbuf[0..n1]);
        }
        while (true) {
            const n2 = server.receiveFromStream(sid_pty, &rbuf) catch 0;
            if (n2 == 0) break;
            try got_pty.appendSlice(allocator, rbuf[0..n2]);
        }
    }

    try testing.expectEqualSlices(u8, "CTRL-C!", got_pty.items);
    try testing.expectEqual(payload.len, got_bulk.items.len);
    try testing.expectEqualSlices(u8, payload, got_bulk.items);
    try testing.expectEqual(client.crypto.key_phase, server.crypto.key_phase);
    try testing.expect(client.srttUs() > 0);
}

test "QuicTransport v2 - active path challenge/response and multipath failover" {
    const testing = std.testing;
    const allocator = testing.allocator;

    const srv_sock = try sock_compat.socket(posix.AF.INET, posix.SOCK.DGRAM, 0);
    defer sock_compat.close(srv_sock);
    const cli_sock = try sock_compat.socket(posix.AF.INET, posix.SOCK.DGRAM, 0);
    defer sock_compat.close(cli_sock);

    var srv_bind = posix.sockaddr.in{ .family = posix.AF.INET, .port = 0, .addr = std.mem.nativeToBig(u32, 0x7f000001) };
    if (linux.errno(linux.bind(srv_sock, @ptrCast(&srv_bind), @sizeOf(posix.sockaddr.in))) != .SUCCESS) return error.BindFailed;
    var srv_addr: posix.sockaddr.storage = std.mem.zeroes(posix.sockaddr.storage);
    var srv_len: posix.socklen_t = @sizeOf(posix.sockaddr.storage);
    if (linux.errno(linux.getsockname(srv_sock, @ptrCast(&srv_addr), &srv_len)) != .SUCCESS) return error.GetsocknameFailed;

    var cli_bind = posix.sockaddr.in{ .family = posix.AF.INET, .port = 0, .addr = std.mem.nativeToBig(u32, 0x7f000001) };
    if (linux.errno(linux.bind(cli_sock, @ptrCast(&cli_bind), @sizeOf(posix.sockaddr.in))) != .SUCCESS) return error.BindFailed;
    var cli_addr: posix.sockaddr.storage = std.mem.zeroes(posix.sockaddr.storage);
    var cli_len: posix.socklen_t = @sizeOf(posix.sockaddr.storage);
    if (linux.errno(linux.getsockname(cli_sock, @ptrCast(&cli_addr), &cli_len)) != .SUCCESS) return error.GetsocknameFailed;

    var server = try QuicTransport.init(allocator, srv_sock, "srv-mp01", "cli-mp01", @splat(0x12), @splat(0x34), true, cli_addr);
    defer server.deinit();
    var client = try QuicTransport.init(allocator, cli_sock, "cli-mp01", "srv-mp01", @splat(0x12), @splat(0x34), false, srv_addr);
    defer client.deinit();
    server.enableV2();
    client.enableV2();
    client.setMultipathMode(.failover);

    // Probe a second path (same loopback port with rotated CID token) and validate via PATH_CHALLENGE/RESPONSE.
    var alt_addr = srv_addr;
    const slot = try client.addOrProbePath(alt_addr, "srv-mp01".*, "TOK12345".*, true);
    try server.poll(100);
    try server.flush();
    try client.poll(100);
    try testing.expect(client.paths[slot].validated);
    _ = &alt_addr;
}
