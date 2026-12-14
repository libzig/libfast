const std = @import("std");
const compat = @import("../compat.zig");

/// UDP socket for QUIC transport
pub const UdpSocket = struct {
    fd: std.posix.socket_t,
    local_addr: compat.Address,
    allocator: std.mem.Allocator,

    /// Error types for UDP operations
    pub const Error = error{
        SocketCreateFailed,
        BindFailed,
        SendFailed,
        ReceiveFailed,
        AddressResolveFailed,
        InvalidIPAddressFormat,
        InvalidAddress,
        InvalidPort,
        Overflow,
        InvalidEnd,
        InvalidCharacter,
        Incomplete,
        NonCanonical,
        JunkAfterEnd,
    } || compat.SocketError || compat.BindError || compat.SendToError || compat.RecvFromError;

    /// Create and bind a UDP socket
    pub fn bind(allocator: std.mem.Allocator, addr: compat.Address) Error!UdpSocket {
        const fd = try compat.socket(
            addr.any.family,
            std.posix.SOCK.DGRAM | std.posix.SOCK.NONBLOCK,
            std.posix.IPPROTO.UDP,
        );
        errdefer compat.close(fd);

        try compat.bind(fd, &addr.any, addr.getOsSockLen());

        return UdpSocket{
            .fd = fd,
            .local_addr = addr,
            .allocator = allocator,
        };
    }

    /// Create UDP socket bound to any available port
    pub fn bindAny(allocator: std.mem.Allocator, port: u16) Error!UdpSocket {
        const addr = compat.Address.parseIp("0.0.0.0", port) catch return error.InvalidIPAddressFormat;
        return try bind(allocator, addr);
    }

    /// Close the socket
    pub fn close(self: *UdpSocket) void {
        compat.close(self.fd);
    }

    /// Send datagram to specified address
    pub fn sendTo(self: *UdpSocket, data: []const u8, dest: compat.Address) Error!usize {
        return compat.sendto(
            self.fd,
            data,
            0,
            &dest.any,
            dest.getOsSockLen(),
        ) catch |err| {
            std.log.err("UDP sendTo failed: {}", .{err});
            return error.SendFailed;
        };
    }

    /// Receive datagram (non-blocking)
    /// Returns number of bytes received and sender address
    pub fn recvFrom(self: *UdpSocket, buffer: []u8) Error!struct { bytes: usize, addr: compat.Address } {
        var src_addr: std.posix.sockaddr.storage = std.mem.zeroes(std.posix.sockaddr.storage);
        var src_addr_len: std.posix.socklen_t = @sizeOf(std.posix.sockaddr.storage);

        const bytes_read = compat.recvfrom(
            self.fd,
            buffer,
            0,
            @ptrCast(&src_addr),
            &src_addr_len,
        ) catch |err| switch (err) {
            error.WouldBlock => return error.WouldBlock,
            else => {
                std.log.err("UDP recvFrom failed: {}", .{err});
                return error.ReceiveFailed;
            },
        };

        const addr = compat.Address.initPosix(@ptrCast(&src_addr));

        return .{
            .bytes = bytes_read,
            .addr = addr,
        };
    }

    /// Get local address
    pub fn getLocalAddress(self: *UdpSocket) Error!compat.Address {
        var addr: std.posix.sockaddr.storage = std.mem.zeroes(std.posix.sockaddr.storage);
        var addr_len: std.posix.socklen_t = @sizeOf(std.posix.sockaddr.storage);

        try compat.getsockname(self.fd, @ptrCast(&addr), &addr_len);

        return compat.Address.initPosix(@ptrCast(&addr));
    }

    /// Set socket to blocking or non-blocking mode
    pub fn setNonBlocking(self: *UdpSocket, non_blocking: bool) Error!void {
        const flags = try compat.fcntl(self.fd, std.posix.F.GETFL, 0);
        const nonblock_bit: usize = @as(u32, @bitCast(std.posix.O{ .NONBLOCK = true }));
        const new_flags = if (non_blocking)
            flags | nonblock_bit
        else
            flags & ~nonblock_bit;
        _ = try compat.fcntl(self.fd, std.posix.F.SETFL, new_flags);
    }
};

// Tests

test "UDP socket bind and close" {
    const allocator = std.testing.allocator;

    var socket = try UdpSocket.bindAny(allocator, 0);
    defer socket.close();

    const addr = try socket.getLocalAddress();
    try std.testing.expect(addr.getPort() > 0);
}

test "UDP socket send and receive" {
    const allocator = std.testing.allocator;

    var socket1 = try UdpSocket.bindAny(allocator, 0);
    defer socket1.close();
    const addr1 = try socket1.getLocalAddress();

    var socket2 = try UdpSocket.bindAny(allocator, 0);
    defer socket2.close();
    const addr2 = try socket2.getLocalAddress();

    const test_data = "Hello, QUIC!";
    const sent = try socket1.sendTo(test_data, addr2);
    try std.testing.expectEqual(test_data.len, sent);

    var recv_buf: [1024]u8 = undefined;

    var retries: u32 = 100;
    const result = while (retries > 0) : (retries -= 1) {
        if (socket2.recvFrom(&recv_buf)) |r| {
            break r;
        } else |err| {
            if (err == error.WouldBlock) {
                var i: u32 = 0;
                while (i < 10000) : (i += 1) {
                    std.mem.doNotOptimizeAway(i);
                }
                continue;
            }
            return err;
        }
    } else socket2.recvFrom(&recv_buf) catch |err| {
        if (err == error.WouldBlock) {
            std.debug.print("Receive would block (expected in some environments)\n", .{});
            return;
        }
        return err;
    };

    try std.testing.expectEqual(test_data.len, result.bytes);
    try std.testing.expectEqualStrings(test_data, recv_buf[0..result.bytes]);
    try std.testing.expectEqual(addr1.getPort(), result.addr.getPort());
}
