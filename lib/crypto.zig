const std = @import("std");
const Allocator = std.mem.Allocator;

/// QUIC 1-RTT packet protection with zero-copy AEAD, key phase rotation, and header protection.
pub const PacketProtection = struct {
    client_key: [32]u8,
    client_iv: [12]u8,
    server_key: [32]u8,
    server_iv: [12]u8,
    prev_client_key: [32]u8 = @splat(0),
    prev_client_iv: [12]u8 = @splat(0),
    prev_server_key: [32]u8 = @splat(0),
    prev_server_iv: [12]u8 = @splat(0),
    has_prev_keys: bool = false,
    hp_client_key: [32]u8 = @splat(0),
    hp_server_key: [32]u8 = @splat(0),
    hp_enabled: bool = false,
    key_phase: bool = false,
    key_generation: u32 = 0,
    is_server: bool,

    const Self = @This();
    const Aes256Gcm = std.crypto.aead.aes_gcm.Aes256Gcm;
    const Aes256 = std.crypto.core.aes.Aes256;
    const Hkdf = std.crypto.kdf.hkdf.HkdfSha256;

    pub fn init(client_secret: [32]u8, server_secret: [32]u8, is_server: bool) Self {
        var client_iv: [12]u8 = undefined;
        var server_iv: [12]u8 = undefined;
        for (0..12) |i| {
            client_iv[i] = client_secret[i] ^ 0xAA;
            server_iv[i] = server_secret[i] ^ 0xBB;
        }
        var hp_c: [32]u8 = undefined;
        var hp_s: [32]u8 = undefined;
        Hkdf.expand(&hp_c, "knot quic hp c", client_secret);
        Hkdf.expand(&hp_s, "knot quic hp s", server_secret);
        return Self{
            .client_key = client_secret,
            .client_iv = client_iv,
            .server_key = server_secret,
            .server_iv = server_iv,
            .hp_client_key = hp_c,
            .hp_server_key = hp_s,
            .is_server = is_server,
        };
    }

    /// Ratchet 1-RTT traffic keys forward and flip `key_phase` (RFC 9001 §6).
    pub fn rotateKeys(self: *Self) void {
        self.prev_client_key = self.client_key;
        self.prev_client_iv = self.client_iv;
        self.prev_server_key = self.server_key;
        self.prev_server_iv = self.server_iv;
        self.has_prev_keys = true;

        var next_c: [32]u8 = undefined;
        var next_s: [32]u8 = undefined;
        Hkdf.expand(&next_c, "knot quic ku c", self.client_key);
        Hkdf.expand(&next_s, "knot quic ku s", self.server_key);
        self.client_key = next_c;
        self.server_key = next_s;
        for (0..12) |i| {
            self.client_iv[i] = self.client_key[i] ^ 0xAA;
            self.server_iv[i] = self.server_key[i] ^ 0xBB;
        }
        self.key_phase = !self.key_phase;
        self.key_generation += 1;
    }

    fn buildNonce(base_iv: [12]u8, packet_number: u32) [12]u8 {
        var nonce = base_iv;
        const pn_bytes = std.mem.asBytes(&packet_number);
        for (0..4) |i| nonce[8 + i] ^= pn_bytes[i];
        return nonce;
    }

    /// Zero-copy encrypt directly into `out_buf` (must be >= payload.len + 16).
    pub fn encryptPacketInto(
        self: *const Self,
        packet_number: u32,
        header: []const u8,
        payload: []const u8,
        out_buf: []u8,
    ) ![]u8 {
        const total = payload.len + 16;
        if (out_buf.len < total) return error.BufferTooSmall;
        const key = if (self.is_server) self.server_key else self.client_key;
        const base_iv = if (self.is_server) self.server_iv else self.client_iv;
        const nonce = buildNonce(base_iv, packet_number);
        const tag_ptr: *[16]u8 = @ptrCast(out_buf[payload.len..total]);
        Aes256Gcm.encrypt(out_buf[0..payload.len], tag_ptr, payload, header, nonce, key);
        return out_buf[0..total];
    }

    /// Zero-copy decrypt directly into `out_buf` (must be >= ciphertext_with_tag.len - 16).
    pub fn decryptPacketInto(
        self: *const Self,
        packet_number: u32,
        header: []const u8,
        ciphertext_with_tag: []const u8,
        out_buf: []u8,
    ) ![]u8 {
        if (ciphertext_with_tag.len < 16) return error.PacketTooSmall;
        const pt_len = ciphertext_with_tag.len - 16;
        if (out_buf.len < pt_len) return error.BufferTooSmall;
        const key = if (self.is_server) self.client_key else self.server_key;
        const base_iv = if (self.is_server) self.client_iv else self.server_iv;
        const nonce = buildNonce(base_iv, packet_number);
        const tag = ciphertext_with_tag[pt_len..][0..16];
        try Aes256Gcm.decrypt(out_buf[0..pt_len], ciphertext_with_tag[0..pt_len], tag.*, header, nonce, key);
        return out_buf[0..pt_len];
    }

    /// Phase-aware zero-copy decrypt supporting in-flight previous-phase packets and peer-initiated rotation.
    pub fn decryptPacketIntoPhase(
        self: *Self,
        packet_number: u32,
        pkt_phase: bool,
        header: []const u8,
        ciphertext_with_tag: []const u8,
        out_buf: []u8,
    ) ![]u8 {
        if (pkt_phase == self.key_phase) {
            return self.decryptPacketInto(packet_number, header, ciphertext_with_tag, out_buf);
        }
        if (ciphertext_with_tag.len < 16) return error.PacketTooSmall;
        const pt_len = ciphertext_with_tag.len - 16;
        if (out_buf.len < pt_len) return error.BufferTooSmall;
        const tag = ciphertext_with_tag[pt_len..][0..16];

        // Try previous phase first for delayed in-flight packets.
        if (self.has_prev_keys) {
            const pkey = if (self.is_server) self.prev_client_key else self.prev_server_key;
            const piv = if (self.is_server) self.prev_client_iv else self.prev_server_iv;
            const pnonce = buildNonce(piv, packet_number);
            if (Aes256Gcm.decrypt(out_buf[0..pt_len], ciphertext_with_tag[0..pt_len], tag.*, header, pnonce, pkey)) |_| {
                return out_buf[0..pt_len];
            } else |_| {}
        }

        // Try next phase for peer-initiated key update; commit rotation only if AEAD verifies.
        var next_c: [32]u8 = undefined;
        var next_s: [32]u8 = undefined;
        Hkdf.expand(&next_c, "knot quic ku c", self.client_key);
        Hkdf.expand(&next_s, "knot quic ku s", self.server_key);
        const nkey = if (self.is_server) next_c else next_s;
        var niv: [12]u8 = undefined;
        for (0..12) |i| niv[i] = nkey[i] ^ (if (self.is_server) @as(u8, 0xAA) else @as(u8, 0xBB));
        const nnonce = buildNonce(niv, packet_number);
        try Aes256Gcm.decrypt(out_buf[0..pt_len], ciphertext_with_tag[0..pt_len], tag.*, header, nnonce, nkey);
        self.rotateKeys();
        return out_buf[0..pt_len];
    }

    pub fn encryptPacket(
        self: *const Self,
        packet_number: u32,
        header: []const u8,
        payload: []const u8,
        allocator: Allocator,
    ) ![]u8 {
        const output = try allocator.alloc(u8, payload.len + 16);
        errdefer allocator.free(output);
        _ = try self.encryptPacketInto(packet_number, header, payload, output);
        return output;
    }

    pub fn decryptPacket(
        self: *const Self,
        packet_number: u32,
        header: []const u8,
        ciphertext_with_tag: []const u8,
        allocator: Allocator,
    ) ![]u8 {
        if (ciphertext_with_tag.len < 16) return error.PacketTooSmall;
        const plaintext = try allocator.alloc(u8, ciphertext_with_tag.len - 16);
        errdefer allocator.free(plaintext);
        _ = try self.decryptPacketInto(packet_number, header, ciphertext_with_tag, plaintext);
        return plaintext;
    }

    fn computeHpMask(hp_key: [32]u8, sample: [16]u8) [16]u8 {
        const ctx = Aes256.initEnc(hp_key);
        var mask: [16]u8 = undefined;
        ctx.encrypt(&mask, &sample);
        return mask;
    }

    /// Apply RFC 9001 §5.4 AES-256-ECB header protection in-place on a 1-RTT Short Header packet.
    pub fn protectShortHeader(self: *const Self, pkt: []u8, cid_len: usize, pn_len: usize) !void {
        if (!self.hp_enabled) return;
        const pn_off = 1 + cid_len;
        const sample_off = pn_off + 4;
        if (sample_off + 16 > pkt.len or pn_len == 0 or pn_len > 4) return error.PacketTooSmall;
        const hp_key = if (self.is_server) self.hp_server_key else self.hp_client_key;
        const mask = computeHpMask(hp_key, pkt[sample_off..][0..16].*);
        pkt[0] ^= mask[0] & 0x1F;
        for (0..pn_len) |i| pkt[pn_off + i] ^= mask[1 + i];
    }

    /// Remove RFC 9001 §5.4 header protection in-place and return unmasked packet number length.
    pub fn unprotectShortHeader(self: *const Self, pkt: []u8, cid_len: usize) !usize {
        const pn_off = 1 + cid_len;
        if (!self.hp_enabled) {
            if (pkt.len < 1) return error.PacketTooSmall;
            return (pkt[0] & 0x03) + 1;
        }
        const sample_off = pn_off + 4;
        if (sample_off + 16 > pkt.len) return error.PacketTooSmall;
        const hp_key = if (self.is_server) self.hp_client_key else self.hp_server_key;
        const mask = computeHpMask(hp_key, pkt[sample_off..][0..16].*);
        pkt[0] ^= mask[0] & 0x1F;
        const pn_len: usize = (pkt[0] & 0x03) + 1;
        for (0..pn_len) |i| pkt[pn_off + i] ^= mask[1 + i];
        return pn_len;
    }

    pub fn protectHeader(self: *const Self, header: []u8, sample: []const u8) !void {
        _ = self;
        if (header.len < 2 or sample.len < 16) return error.InvalidInput;
        const pn_offset = if (header.len >= 4) header.len - 4 else return;
        for (0..4) |i| {
            if (pn_offset + i < header.len) header[pn_offset + i] ^= sample[i];
        }
    }

    pub fn unprotectHeader(self: *const Self, header: []u8, sample: []const u8) !void {
        return self.protectHeader(header, sample);
    }
};

test "PacketProtection - encrypt and decrypt" {
    const testing = std.testing;
    const allocator = testing.allocator;
    const client_secret: [32]u8 = @splat(0xAA);
    const server_secret: [32]u8 = @splat(0xBB);
    const client_crypto = PacketProtection.init(client_secret, server_secret, false);
    const server_crypto = PacketProtection.init(client_secret, server_secret, true);

    const ct = try client_crypto.encryptPacket(42, "QUIC_HEADER", "Hello, QUIC!", allocator);
    defer allocator.free(ct);
    const pt = try server_crypto.decryptPacket(42, "QUIC_HEADER", ct, allocator);
    defer allocator.free(pt);
    try testing.expectEqualSlices(u8, "Hello, QUIC!", pt);
}

test "PacketProtection - key phase rotation and header protection" {
    const testing = std.testing;
    const client_secret: [32]u8 = @splat(0x31);
    const server_secret: [32]u8 = @splat(0x72);
    var cli = PacketProtection.init(client_secret, server_secret, false);
    var srv = PacketProtection.init(client_secret, server_secret, true);
    cli.hp_enabled = true;
    srv.hp_enabled = true;

    // Client rotates key phase; server decrypts and auto-rotates.
    cli.rotateKeys();
    var out_ct: [64]u8 = undefined;
    var out_pt: [64]u8 = undefined;
    const hdr = [_]u8{ 0x44, 1, 2, 3, 4, 5, 6, 7, 8, 9 }; // key_phase=1, pn_len=1, pn=9
    const ct = try cli.encryptPacketInto(9, &hdr, "rotated-payload-1234", &out_ct);
    const pt = try srv.decryptPacketIntoPhase(9, true, &hdr, ct, &out_pt);
    try testing.expectEqualSlices(u8, "rotated-payload-1234", pt);
    try testing.expectEqual(cli.key_phase, srv.key_phase);

    // Header protection round-trip.
    var pkt: [64]u8 = undefined;
    @memcpy(pkt[0..hdr.len], &hdr);
    @memcpy(pkt[hdr.len .. hdr.len + ct.len], ct);
    const pkt_slice = pkt[0 .. hdr.len + ct.len];
    try cli.protectShortHeader(pkt_slice, 8, 1);
    try testing.expect(pkt_slice[0] != hdr[0] or pkt_slice[9] != hdr[9]);
    const unmasked_len = try srv.unprotectShortHeader(pkt_slice, 8);
    try testing.expectEqual(@as(usize, 1), unmasked_len);
    try testing.expectEqualSlices(u8, &hdr, pkt_slice[0..hdr.len]);
}
