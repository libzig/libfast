const std = @import("std");
const posix = std.posix;
const linux = std.os.linux;

pub fn io() std.Io {
    return std.Io.Threaded.global_single_threaded.io();
}

pub fn randomBytes(buf: []u8) void {
    io().random(buf);
}

pub fn nanoTimestamp() i128 {
    return @as(i128, std.Io.Clock.real.now(io()).toNanoseconds());
}

pub const Address = extern union {
    any: posix.sockaddr,
    in: posix.sockaddr.in,
    in6: posix.sockaddr.in6,

    pub fn parseIp(name: []const u8, port: u16) !Address {
        const ip = try std.Io.net.IpAddress.parse(name, port);
        return fromIpAddress(ip);
    }

    pub fn parseIp4(name: []const u8, port: u16) !Address {
        const ip = try std.Io.net.IpAddress.parseIp4(name, port);
        return fromIpAddress(ip);
    }

    pub fn parseIp6(name: []const u8, port: u16) !Address {
        const ip = try std.Io.net.IpAddress.parseIp6(name, port);
        return fromIpAddress(ip);
    }

    pub fn fromIpAddress(ip: std.Io.net.IpAddress) Address {
        var addr: Address = std.mem.zeroes(Address);
        switch (ip) {
            .ip4 => |v4| {
                addr.in = .{
                    .family = posix.AF.INET,
                    .port = std.mem.nativeToBig(u16, v4.port),
                    .addr = @bitCast(v4.bytes),
                };
            },
            .ip6 => |v6| {
                addr.in6 = .{
                    .family = posix.AF.INET6,
                    .port = std.mem.nativeToBig(u16, v6.port),
                    .flowinfo = v6.flow,
                    .addr = v6.bytes,
                    .scope_id = v6.interface.index,
                };
            },
        }
        return addr;
    }

    pub fn initPosix(sa: *align(4) const posix.sockaddr) Address {
        var addr: Address = std.mem.zeroes(Address);
        switch (sa.family) {
            posix.AF.INET => {
                const src: *const posix.sockaddr.in = @ptrCast(sa);
                addr.in = src.*;
            },
            posix.AF.INET6 => {
                const src: *const posix.sockaddr.in6 = @ptrCast(sa);
                addr.in6 = src.*;
            },
            else => {
                addr.any = sa.*;
            },
        }
        return addr;
    }

    pub fn getOsSockLen(self: Address) posix.socklen_t {
        return switch (self.any.family) {
            posix.AF.INET => @sizeOf(posix.sockaddr.in),
            posix.AF.INET6 => @sizeOf(posix.sockaddr.in6),
            else => @sizeOf(posix.sockaddr),
        };
    }

    pub fn getPort(self: Address) u16 {
        return switch (self.any.family) {
            posix.AF.INET => std.mem.bigToNative(u16, self.in.port),
            posix.AF.INET6 => std.mem.bigToNative(u16, self.in6.port),
            else => 0,
        };
    }

    pub fn eql(a: Address, b: Address) bool {
        if (a.any.family != b.any.family) return false;
        return switch (a.any.family) {
            posix.AF.INET => a.in.port == b.in.port and a.in.addr == b.in.addr,
            posix.AF.INET6 => a.in6.port == b.in6.port and
                std.mem.eql(u8, &a.in6.addr, &b.in6.addr) and
                a.in6.scope_id == b.in6.scope_id,
            else => false,
        };
    }
};

pub const SocketError = error{
    AccessDenied,
    AddressFamilyNotSupported,
    ProtocolFamilyNotAvailable,
    ProcessFdQuotaExceeded,
    SystemFdQuotaExceeded,
    SystemResources,
    ProtocolNotSupported,
    SocketTypeNotSupported,
    Unexpected,
};

pub const BindError = error{
    AccessDenied,
    AddressInUse,
    AddressNotAvailable,
    Unexpected,
};

pub const SendToError = error{
    AccessDenied,
    WouldBlock,
    MessageTooBig,
    NetworkUnreachable,
    NetworkDown,
    ConnectionRefused,
    ConnectionResetByPeer,
    BrokenPipe,
    Unexpected,
};

pub const RecvFromError = error{
    WouldBlock,
    ConnectionRefused,
    ConnectionResetByPeer,
    NetworkUnreachable,
    Unexpected,
};

pub fn socket(domain: u32, sock_type: u32, protocol: u32) SocketError!posix.socket_t {
    const rc = linux.socket(domain, sock_type, protocol);
    switch (linux.errno(rc)) {
        .SUCCESS => return @intCast(rc),
        .ACCES, .PERM => return error.AccessDenied,
        .AFNOSUPPORT => return error.AddressFamilyNotSupported,
        .MFILE => return error.ProcessFdQuotaExceeded,
        .NFILE => return error.SystemFdQuotaExceeded,
        .NOBUFS, .NOMEM => return error.SystemResources,
        .PROTONOSUPPORT => return error.ProtocolNotSupported,
        .PROTOTYPE => return error.SocketTypeNotSupported,
        else => return error.Unexpected,
    }
}

pub fn close(fd: posix.fd_t) void {
    _ = linux.close(fd);
}

pub fn bind(fd: posix.socket_t, addr: *const posix.sockaddr, len: posix.socklen_t) BindError!void {
    const rc = linux.bind(fd, addr, len);
    switch (linux.errno(rc)) {
        .SUCCESS => return,
        .ACCES, .PERM => return error.AccessDenied,
        .ADDRINUSE => return error.AddressInUse,
        .ADDRNOTAVAIL => return error.AddressNotAvailable,
        else => return error.Unexpected,
    }
}

pub fn setsockopt(fd: posix.socket_t, level: i32, optname: u32, opt: []const u8) error{Unexpected}!void {
    const rc = linux.setsockopt(fd, level, optname, opt.ptr, @intCast(opt.len));
    if (linux.errno(rc) != .SUCCESS) return error.Unexpected;
}

pub fn getsockname(fd: posix.socket_t, addr: *posix.sockaddr, len: *posix.socklen_t) error{Unexpected}!void {
    const rc = linux.getsockname(fd, addr, len);
    if (linux.errno(rc) != .SUCCESS) return error.Unexpected;
}

pub fn sendto(
    fd: posix.socket_t,
    buf: []const u8,
    flags: u32,
    dest_addr: ?*const posix.sockaddr,
    addrlen: posix.socklen_t,
) SendToError!usize {
    while (true) {
        const rc = linux.sendto(fd, buf.ptr, buf.len, flags, dest_addr, addrlen);
        switch (linux.errno(rc)) {
            .SUCCESS => return rc,
            .INTR => continue,
            .AGAIN => return error.WouldBlock,
            .ACCES, .PERM => return error.AccessDenied,
            .MSGSIZE => return error.MessageTooBig,
            .NETUNREACH, .HOSTUNREACH => return error.NetworkUnreachable,
            .NETDOWN => return error.NetworkDown,
            .CONNREFUSED => return error.ConnectionRefused,
            .CONNRESET => return error.ConnectionResetByPeer,
            .PIPE => return error.BrokenPipe,
            else => return error.Unexpected,
        }
    }
}

pub fn recvfrom(
    fd: posix.socket_t,
    buf: []u8,
    flags: u32,
    src_addr: ?*posix.sockaddr,
    addrlen: ?*posix.socklen_t,
) RecvFromError!usize {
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

pub fn fcntl(fd: posix.fd_t, cmd: i32, arg: usize) error{Unexpected}!usize {
    const rc = linux.fcntl(fd, cmd, arg);
    if (linux.errno(rc) != .SUCCESS) return error.Unexpected;
    return rc;
}
