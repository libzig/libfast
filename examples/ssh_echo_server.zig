const std = @import("std");
const libfast = @import("libfast");

/// Minimal SSH/QUIC echo server
///
/// Demonstrates:
/// - Creating a QUIC connection in SSH mode
/// - Accepting on a bind address
/// - Polling for events (stream_opened, stream_readable)
/// - Reading and echoing data back
///
/// Usage: zig build run-ssh-server
/// Then connect with: zig build run-ssh-client
pub fn main() !void {
    var gpa = std.heap.GeneralPurposeAllocator(.{}){};
    defer _ = gpa.deinit();
    const allocator = gpa.allocator();

    std.log.info("Starting SSH/QUIC echo server on 127.0.0.1:4433", .{});

    const config = libfast.QuicConfig.sshServer("test-obfuscation-keyword");

    var conn = try libfast.QuicConnection.init(allocator, config);
    defer conn.deinit();

    conn.accept("127.0.0.1", 4433) catch |err| {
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
                    std.log.info("Connection established", .{});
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
