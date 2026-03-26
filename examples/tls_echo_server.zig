const std = @import("std");
const libfast = @import("libfast");

/// Minimal TLS/QUIC echo server
///
/// Demonstrates:
/// - Creating a QUIC connection in TLS 1.3 mode
/// - Accepting on a bind address
/// - Event-driven stream handling
///
/// Usage: zig build run-tls-server
/// Then connect with: zig build run-tls-client
///
/// Note: requires certificate and private key for production use.
/// This example uses placeholder values.
pub fn main() !void {
    var gpa = std.heap.GeneralPurposeAllocator(.{}){};
    defer _ = gpa.deinit();
    const allocator = gpa.allocator();

    std.log.info("Starting TLS/QUIC echo server on 127.0.0.1:4434", .{});

    const config = libfast.QuicConfig.tlsServer("", "");

    var conn = try libfast.QuicConnection.init(allocator, config);
    defer conn.deinit();

    conn.accept("127.0.0.1", 4434) catch |err| {
        std.log.err("Failed to accept: {}", .{err});
        return;
    };

    std.log.info("Server listening, entering event loop...", .{});

    var running = true;
    while (running) {
        conn.poll() catch |err| {
            std.log.warn("Poll error: {}", .{err});
            break;
        };

        while (conn.nextEvent()) |event| {
            switch (event) {
                .stream_opened => |stream_id| {
                    std.log.info("Stream opened: {}", .{stream_id});
                },
                .stream_readable => |stream_id| {
                    handleStream(&conn, stream_id);
                },
                .connected => {
                    std.log.info("TLS connection established", .{});
                },
                .closing => {
                    std.log.info("Connection closing", .{});
                    running = false;
                },
                else => {},
            }
        }

        if (conn.getState() == .closed) break;
    }

    std.log.info("Server shutting down", .{});
}

fn handleStream(conn: *libfast.QuicConnection, stream_id: u64) void {
    var buf: [4096]u8 = undefined;

    const n = conn.streamRead(stream_id, &buf) catch |err| {
        if (err == libfast.QuicError.StreamClosed) return;
        std.log.warn("Stream read error: {}", .{err});
        return;
    };

    if (n == 0) return;

    _ = conn.streamWrite(stream_id, buf[0..n], .no_finish) catch |err| {
        std.log.warn("Stream write error: {}", .{err});
    };
}
