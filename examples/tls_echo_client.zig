const std = @import("std");
const libfast = @import("libfast");

/// Minimal TLS/QUIC echo client
///
/// Demonstrates:
/// - Connecting to a server in TLS 1.3 mode
/// - Opening a stream and sending data
/// - Reading the echo response
///
/// Usage: zig build run-tls-client
/// (requires tls_echo_server running)
pub fn main() !void {
    var gpa = std.heap.GeneralPurposeAllocator(.{}){};
    defer _ = gpa.deinit();
    const allocator = gpa.allocator();

    std.log.info("Connecting to TLS/QUIC echo server at 127.0.0.1:4434", .{});

    const config = libfast.QuicConfig.tlsClient("localhost");

    var conn = try libfast.QuicConnection.init(allocator, config);
    defer conn.deinit();

    conn.connect("127.0.0.1", 4434) catch |err| {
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
        std.log.err("TLS handshake did not complete", .{});
        return;
    }

    std.log.info("Connected via TLS. Opening stream...", .{});

    const stream_id = conn.openStream(true) catch |err| {
        std.log.err("Failed to open stream: {}", .{err});
        return;
    };

    const message = "Hello from TLS/QUIC client!";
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
