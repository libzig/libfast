const std = @import("std");
const libfast = @import("libfast");

const stream_mod = libfast.stream;
const StreamManager = stream_mod.StreamManager;

fn nowNs() u64 {
    const io = std.Io.Threaded.global_single_threaded.io();
    return @intCast(@max(0, std.Io.Clock.real.now(io).toNanoseconds()));
}

/// Benchmark: single-stream write throughput.
/// Measures how fast data can be written into a stream's send buffer.
fn benchStreamWrite(allocator: std.mem.Allocator, chunk_size: usize, total_bytes: usize) !u64 {
    var manager = StreamManager.init(allocator, false, total_bytes + chunk_size);
    defer manager.deinit();

    const stream_id = try manager.createStream(.client_bidi);
    const stream = manager.getStream(stream_id).?;

    const chunk = try allocator.alloc(u8, chunk_size);
    defer allocator.free(chunk);
    @memset(chunk, 0x42);

    const start = nowNs();

    var written: usize = 0;
    while (written < total_bytes) {
        const n = try stream.write(chunk);
        written += n;
    }

    return @max(1, nowNs() -| start);
}

/// Benchmark: stream receive with in-order data.
fn benchStreamRecvInOrder(allocator: std.mem.Allocator, chunk_size: usize, total_bytes: usize) !u64 {
    var manager = StreamManager.init(allocator, true, total_bytes + chunk_size);
    defer manager.deinit();

    const stream_id = try manager.createStream(.server_bidi);
    const stream = manager.getStream(stream_id).?;

    const chunk = try allocator.alloc(u8, chunk_size);
    defer allocator.free(chunk);
    @memset(chunk, 0x55);

    const start = nowNs();

    var offset: u64 = 0;
    while (offset < total_bytes) {
        const to_write = @min(chunk_size, total_bytes - @as(usize, @intCast(offset)));
        try stream.appendRecvData(chunk[0..to_write], offset, false);
        offset += to_write;
    }

    return @max(1, nowNs() -| start);
}

/// Benchmark: varint encode/decode throughput.
fn benchVarint(iterations: usize) !u64 {
    var buf: [8]u8 = undefined;
    const test_values = [_]u64{ 0, 63, 64, 16383, 16384, 1073741823, 1073741824, libfast.varint.MAX_VARINT };

    const start = nowNs();

    for (0..iterations) |_| {
        for (test_values) |val| {
            const len = try libfast.varint.encode(val, &buf);
            const result = try libfast.varint.decode(buf[0..len]);
            std.mem.doNotOptimizeAway(result.value);
        }
    }

    return @max(1, nowNs() -| start);
}

pub fn main() !void {
    var gpa = std.heap.GeneralPurposeAllocator(.{}){};
    defer _ = gpa.deinit();
    const allocator = gpa.allocator();

    const MB = 1024 * 1024;

    std.debug.print("\n=== libfast benchmarks ===\n\n", .{});

    // Stream write throughput
    for ([_]usize{ 64, 1024, 8192 }) |chunk| {
        const ns = try benchStreamWrite(allocator, chunk, 16 * MB);
        const mbps = @as(f64, @floatFromInt(16 * MB)) / (@as(f64, @floatFromInt(ns)) / 1_000_000_000.0) / @as(f64, @floatFromInt(MB));
        std.debug.print("stream write  chunk={d:>5}  16MB in {d:>6}ms  {d:.0} MB/s\n", .{
            chunk,
            ns / 1_000_000,
            mbps,
        });
    }

    std.debug.print("\n", .{});

    // Stream recv throughput
    for ([_]usize{ 64, 1024, 8192 }) |chunk| {
        const ns = try benchStreamRecvInOrder(allocator, chunk, 16 * MB);
        const mbps = @as(f64, @floatFromInt(16 * MB)) / (@as(f64, @floatFromInt(ns)) / 1_000_000_000.0) / @as(f64, @floatFromInt(MB));
        std.debug.print("stream recv   chunk={d:>5}  16MB in {d:>6}ms  {d:.0} MB/s\n", .{
            chunk,
            ns / 1_000_000,
            mbps,
        });
    }

    std.debug.print("\n", .{});

    // Varint codec throughput
    {
        const iterations: usize = 100_000;
        const ns = try benchVarint(iterations);
        const ops_per_sec = @as(f64, @floatFromInt(iterations * 8)) / (@as(f64, @floatFromInt(ns)) / 1_000_000_000.0);
        std.debug.print("varint codec  {d}K roundtrips in {d}ms  {d:.0}M ops/s\n", .{
            iterations * 8 / 1000,
            ns / 1_000_000,
            ops_per_sec / 1_000_000.0,
        });
    }

    std.debug.print("\n", .{});
}

test "benchmark functions complete without error" {
    const allocator = std.testing.allocator;

    const write_ns = try benchStreamWrite(allocator, 1024, 8192);
    try std.testing.expect(write_ns > 0);

    const recv_ns = try benchStreamRecvInOrder(allocator, 1024, 8192);
    try std.testing.expect(recv_ns > 0);

    const varint_ns = try benchVarint(100);
    try std.testing.expect(varint_ns > 0);
}
