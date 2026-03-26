const std = @import("std");
const libfast = @import("libfast");

/// Minimal SSH/QUIC echo client
///
/// Demonstrates:
/// - Connecting to a server in SSH mode
/// - Opening a bidirectional stream
/// - Writing data and reading the echo response
///
/// Usage: zig build run-ssh-client
/// (requires ssh_echo_server running)
pub fn main() !void {
    var gpa = std.heap.GeneralPurposeAllocator(.{}){};
    defer _ = gpa.deinit();
    const allocator = gpa.allocator();

    std.log.info("Connecting to SSH/QUIC echo server at 127.0.0.1:4433", .{});

    const config = libfast.QuicConfig.sshClient("127.0.0.1", "test-obfuscation-keyword");

    var conn = try libfast.QuicConnection.init(allocator, config);
    defer conn.deinit();

    conn.connect("127.0.0.1", 4433) catch |err| {
        std.log.err("Failed to connect: {}", .{err});
        return;
    };

    // Poll until connected
    var connected = false;
    for (0..100) |_| {
        conn.poll() catch break;
        while (conn.nextEvent()) |event| {
            if (event == .connected) connected = true;
        }
        if (connected) break;
    }

    if (!connected) {
        std.log.err("Handshake did not complete", .{});
        return;
    }

    std.log.info("Connected. Opening stream...", .{});

    const stream_id = conn.openStream(true) catch |err| {
        std.log.err("Failed to open stream: {}", .{err});
        return;
    };

    const message = "Hello from SSH/QUIC client!";
    _ = conn.streamWrite(stream_id, message, .finish) catch |err| {
        std.log.err("Failed to write: {}", .{err});
        return;
    };

    std.log.info("Sent: {s}", .{message});

    // Poll for response
    var buf: [4096]u8 = undefined;
    for (0..100) |_| {
        conn.poll() catch break;
        const n = conn.streamRead(stream_id, &buf) catch continue;
        if (n > 0) {
            std.log.info("Received echo: {s}", .{buf[0..n]});
            break;
        }
    }

    conn.close(0, "done") catch {};
    std.log.info("Client done", .{});
}
