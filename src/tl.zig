const std = @import("std");
const assert = std.debug.assert;
// external deps
const tlb = @import("tlb");

pub const Error = error{
    BufferTooSmall,
    MessageTooLarge,
    InvalidTag,
    InvalidData,
};

// ------TL definitions--------------------------------------------------
// Public Key
pub const PublicKeyIDTL = "pub.ed25519 key:int256 = PublicKey;";
pub const PublicKeyTLTag = tlb.tlComputeTag(PublicKeyIDTL);
pub const PublicKeyTLSchema = [_]tlb.TlType{ .int, .int256 };
pub const PublicKeyEncodedSize = tlb.schemaSize(&PublicKeyTLSchema);

pub const PublicKey = struct {
    tag: i32 = @bitCast(PublicKeyTLTag),
    key: [32]u8,

    const Self = @This();

    pub fn encodeToBuf(self: Self, buf: []u8) !void {
        if (buf.len < PublicKeyEncodedSize) return Error.BufferTooSmall;
        try tlb.encodeSchemaToBuf(buf, &PublicKeyTLSchema, &.{
            .{ .int = @bitCast(PublicKeyTLTag) },
            .{ .int256 = self.key },
        });
    }

    pub fn decodeFromBuf(buf: []const u8) !Self {
        if (buf.len < PublicKeyEncodedSize) return Error.BufferTooSmall;
        if (std.mem.readInt(u32, buf[0..4], .little) != PublicKeyTLTag) return Error.InvalidTag;

        return .{ .key = buf[4..36].* };
    }
};

// Short ADNL ID
pub const ShortIDTL = "adnl.id.short id:int256 = adnl.id.Short;";
pub const ShortIDTLTag = tlb.tlComputeTag(ShortIDTL);
pub const ShortIDTLSchema = [_]tlb.TlType{ .int, .int256 };
pub const ShortIDEncodedSize = tlb.schemaSize(&ShortIDTLSchema);

pub const ShortID = struct {
    tag: i32 = @bitCast(ShortIDTLTag),
    id: [32]u8,

    const Self = @This();

    pub fn encodeToBuf(self: Self, buf: []u8) !void {
        if (buf.len < ShortIDEncodedSize) return Error.BufferTooSmall;
        try tlb.encodeSchemaToBuf(buf, &ShortIDTLSchema, &.{
            .{ .int = @bitCast(ShortIDTLTag) },
            .{ .int256 = self.id },
        });
    }

    pub fn decodeFromBuf(buf: []const u8) !Self {
        if (buf.len < ShortIDEncodedSize) return Error.BufferTooSmall;
        if (std.mem.readInt(u32, buf[0..4], .little) != ShortIDTLTag) return Error.InvalidTag;

        return .{ .id = buf[4..36].* };
    }
};

// ADNL Address UDP
pub const AddressUDPTL = "adnl.address.udp ip:int port:int = adnl.Address;";
pub const AddressUDPTLTag = tlb.tlComputeTag(AddressUDPTL);
pub const AddressUDPTLSchema = [_]tlb.TlType{ .int, .int, .int };
pub const AddressUDPEncodedSize = tlb.schemaSize(&AddressUDPTLSchema);

pub const AddressUDP = struct {
    tag: i32 = @bitCast(AddressUDPTLTag),
    ip: i32,
    port: i32,

    const Self = @This();

    pub fn encodeToBuf(self: Self, buf: []u8) !void {
        if (buf.len < AddressUDPEncodedSize) return Error.BufferTooSmall;
        try tlb.encodeSchemaToBuf(buf, &AddressUDPTLSchema, &.{
            .{ .int = @bitCast(AddressUDPTLTag) },
            .{ .int = self.ip },
            .{ .int = self.port },
        });
    }

    pub fn decodeFromBuf(buf: []const u8) !Self {
        if (buf.len < AddressUDPEncodedSize) return Error.BufferTooSmall;
        if (std.mem.readInt(u32, buf[0..4], .little) != AddressUDPTLTag) return Error.InvalidTag;

        return .{
            .ip = std.mem.readInt(i32, buf[4..8], .little),
            .port = std.mem.readInt(i32, buf[8..12], .little),
        };
    }
};

// ADNL Address UDP6
pub const AddressUDP6TL = "adnl.address.udp6 ip:int128 port:int = adnl.Address;";
pub const AddressUDP6TLTag = tlb.tlComputeTag(AddressUDP6TL);
pub const AddressUDP6TLSchema = [_]tlb.TlType{ .int, .int128, .int };
pub const AddressUDP6EncodedSize = tlb.schemaSize(&AddressUDP6TLSchema);

pub const AddressUDP6 = struct {
    tag: i32 = @bitCast(AddressUDP6TLTag),
    ip: [16]u8,
    port: i32,

    const Self = @This();

    pub fn encodeToBuf(self: Self, buf: []u8) !void {
        if (buf.len < AddressUDP6EncodedSize) return Error.BufferTooSmall;
        try tlb.encodeSchemaToBuf(buf, &AddressUDP6TLSchema, &.{
            .{ .int = @bitCast(AddressUDP6TLTag) },
            .{ .int128 = self.ip },
            .{ .int = self.port },
        });
    }

    pub fn decodeFromBuf(buf: []const u8) !Self {
        if (buf.len < AddressUDP6EncodedSize) return Error.BufferTooSmall;
        if (std.mem.readInt(u32, buf[0..4], .little) != AddressUDP6TLTag) return Error.InvalidTag;

        return .{
            .ip = buf[4..20].*,
            .port = std.mem.readInt(i32, buf[20..24], .little),
        };
    }
};

// ADNL Address Tunnel
pub const AddressTunnelTL = "adnl.address.tunnel to:int256 pubkey:PublicKey = adnl.Address;";
pub const AddressTunnelTLTag = tlb.tlComputeTag(AddressTunnelTL);
pub const AddressTunnelTLSchema = [_]tlb.TlType{ .int, .int256 } ++ PublicKeyTLSchema;
pub const AddressTunnelEncodedSize = tlb.schemaSize(&AddressTunnelTLSchema);

pub const AddressTunnel = struct {
    tag: i32 = @bitCast(AddressTunnelTLTag),
    to: [32]u8,
    publickey: PublicKey,

    const Self = @This();

    pub fn encodeToBuf(self: Self, buf: []u8) !void {
        if (buf.len < AddressTunnelEncodedSize) return Error.BufferTooSmall;
        try tlb.encodeSchemaToBuf(buf, &AddressTunnelTLSchema, &.{
            .{ .int = @bitCast(AddressTunnelTLTag) },
            .{ .int256 = self.to },
            .{ .int = self.publickey.tag },
            .{ .int256 = self.publickey.key },
        });
    }

    pub fn decodeFromBuf(buf: []const u8) !Self {
        if (buf.len < AddressTunnelEncodedSize) return Error.BufferTooSmall;
        if (std.mem.readInt(u32, buf[0..4], .little) != AddressTunnelTLTag) return Error.InvalidTag;
        if (std.mem.readInt(u32, buf[36..40], .little) != PublicKeyTLTag) return Error.InvalidTag;

        return .{
            .to = buf[4..36].*,
            .publickey = .{ .key = buf[40..72].* },
        };
    }
};

// ADNL Address Reverse
pub const AddressReverseTL = "adnl.address.reverse = adnl.Address;";
pub const AddressReverseTLTag = tlb.tlComputeTag(AddressReverseTL);
pub const AddressReverseTLSchema = [_]tlb.TlType{.int};
pub const AddressReverseEncodedSize = tlb.schemaSize(&AddressReverseTLSchema);

pub const AddressReverse = struct {
    tag: i32 = @bitCast(AddressReverseTLTag),

    const Self = @This();

    pub fn encodeToBuf(_: Self, buf: []u8) !void {
        if (buf.len < AddressReverseEncodedSize) return Error.BufferTooSmall;
        try tlb.encodeSchemaToBuf(buf, &AddressReverseTLSchema, &.{
            .{ .int = @bitCast(AddressReverseTLTag) },
        });
    }

    pub fn decodeFromBuf(buf: []const u8) !Self {
        if (buf.len < AddressReverseEncodedSize) return Error.BufferTooSmall;
        if (std.mem.readInt(u32, buf[0..4], .little) != AddressReverseTLTag) return Error.InvalidTag;

        return .{};
    }
};

// ADNL Address Quic
pub const AddressQuicTL = "adnl.address.quic ip:int port:int = adnl.Address;";
pub const AddressQuicTLTag = tlb.tlComputeTag(AddressQuicTL);
pub const AddressQuicTLSchema = [_]tlb.TlType{ .int, .int, .int };
pub const AddressQuicEncodedSize = tlb.schemaSize(&AddressQuicTLSchema);

pub const AddressQuic = struct {
    tag: i32 = @bitCast(AddressQuicTLTag),
    ip: i32,
    port: i32,

    const Self = @This();

    pub fn encodeToBuf(self: Self, buf: []u8) !void {
        if (buf.len < AddressQuicEncodedSize) return Error.BufferTooSmall;
        try tlb.encodeSchemaToBuf(buf, &AddressQuicTLSchema, &.{
            .{ .int = @bitCast(AddressQuicTLTag) },
            .{ .int = self.ip },
            .{ .int = self.port },
        });
    }

    pub fn decodeFromBuf(buf: []const u8) !Self {
        if (buf.len < AddressQuicEncodedSize) return Error.BufferTooSmall;
        if (std.mem.readInt(u32, buf[0..4], .little) != AddressQuicTLTag) return Error.InvalidTag;

        return .{
            .ip = std.mem.readInt(i32, buf[4..8], .little),
            .port = std.mem.readInt(i32, buf[8..12], .little),
        };
    }
};

pub const AddressEncodedSizeMax = @max(AddressUDPEncodedSize, AddressUDP6EncodedSize, AddressTunnelEncodedSize, AddressReverseEncodedSize, AddressQuicEncodedSize);
pub const AddressEncodedSizeMin = @min(AddressUDPEncodedSize, AddressUDP6EncodedSize, AddressTunnelEncodedSize, AddressReverseEncodedSize, AddressQuicEncodedSize);

pub const Address = union(enum) {
    udp: AddressUDP,
    udp6: AddressUDP6,
    tunnel: AddressTunnel,
    reverse: AddressReverse,
    quic: AddressQuic,

    const Self = @This();

    pub fn encodedSize(self: Self) usize {
        return switch (self) {
            .udp => AddressUDPEncodedSize,
            .udp6 => AddressUDP6EncodedSize,
            .tunnel => AddressTunnelEncodedSize,
            .reverse => AddressReverseEncodedSize,
            .quic => AddressQuicEncodedSize,
        };
    }

    pub fn encodeToBuf(self: Self, buf: []u8) !void {
        return switch (self) {
            inline else => |addr| addr.encodeToBuf(buf),
        };
    }

    pub fn decodeFromBuf(buf: []const u8) !Self {
        if (buf.len < 4) return Error.BufferTooSmall;

        return switch (std.mem.readInt(u32, buf[0..4], .little)) {
            AddressUDPTLTag => .{ .udp = try AddressUDP.decodeFromBuf(buf) },
            AddressUDP6TLTag => .{ .udp6 = try AddressUDP6.decodeFromBuf(buf) },
            AddressTunnelTLTag => .{ .tunnel = try AddressTunnel.decodeFromBuf(buf) },
            AddressReverseTLTag => .{ .reverse = try AddressReverse.decodeFromBuf(buf) },
            AddressQuicTLTag => .{ .quic = try AddressQuic.decodeFromBuf(buf) },
            else => error.InvalidTag,
        };
    }
};

pub const VectorTLTag = tlb.tlComputeTag("vector t:Type # [ t ] = Vector t;");

// ADNL ADDRESS LIST
pub const AddressListTL = "adnl.addressList addrs:(vector adnl.Address) version:int reinit_date:int priority:int expire_at:int = adnl.AddressList;";
pub const AddressListTLTag = tlb.tlComputeTag(AddressListTL);

pub const AddressList = struct {
    addrs: []Address,
    version: i32,
    reinit_date: i32,
    priority: i32,
    expire_at: i32,

    const Self = @This();

    pub fn encodedSize(self: Self) usize {
        var size: usize = 12; // address list tag + vector tag + count
        for (self.addrs) |addr| {
            switch (addr) {
                .udp => size += AddressUDPEncodedSize,
                .udp6 => size += AddressUDP6EncodedSize,
                .tunnel => size += AddressTunnelEncodedSize,
                .reverse => size += AddressReverseEncodedSize,
                .quic => size += AddressQuicEncodedSize,
            }
        }
        size += 16; // version + reinit_date + priority + expire_at
        return size;
    }

    // encodeToBuf encodes an AddressList into the following
    // binary format.
    // [addressList tag]   4 bytes LE
    //   [0x1cb5c415]        4 bytes LE  ← vector tag
    //   [count]             4 bytes LE
    //     [addr tag]        4 bytes LE  ← repeated per element
    //     [addr fields...]
    //   [version]           4 bytes LE
    //   [reinit_date]       4 bytes LE
    //   [priority]          4 bytes LE
    //   [expire_at]         4 bytes LE
    pub fn encodeToBuf(self: Self, buf: []u8) !void {
        if (self.encodedSize() > AddressListEncodedSizeMax) return Error.MessageTooLarge;
        if (buf.len < self.encodedSize()) return Error.BufferTooSmall;

        std.mem.writeInt(u32, buf[0..4], AddressListTLTag, .little);
        std.mem.writeInt(u32, buf[4..8], VectorTLTag, .little);
        std.mem.writeInt(u32, buf[8..12], @intCast(self.addrs.len), .little);

        // Encode addresses
        var pos: usize = 12;
        for (self.addrs) |addr| {
            const addr_encoded_size = addr.encodedSize();
            try addr.encodeToBuf(buf[pos .. pos + addr_encoded_size]);
            pos += addr_encoded_size;
        }

        std.mem.writeInt(i32, buf[pos..][0..4], self.version, .little);
        pos += 4;
        std.mem.writeInt(i32, buf[pos..][0..4], self.reinit_date, .little);
        pos += 4;
        std.mem.writeInt(i32, buf[pos..][0..4], self.priority, .little);
        pos += 4;
        std.mem.writeInt(i32, buf[pos..][0..4], self.expire_at, .little);
    }

    pub fn decodeFromBuf(allocator: std.mem.Allocator, buf: []const u8) !Self {
        if (buf.len < 12) return Error.BufferTooSmall;
        if (std.mem.readInt(u32, buf[0..4], .little) != AddressListTLTag) return Error.InvalidTag;
        if (std.mem.readInt(u32, buf[4..8], .little) != VectorTLTag) return Error.InvalidTag;

        const count = std.mem.readInt(u32, buf[8..12], .little);
        var pos: usize = 12;
        const addrs = try allocator.alloc(Address, count);
        errdefer allocator.free(addrs);
        for (addrs) |*addr| {
            addr.* = try Address.decodeFromBuf(buf[pos..]);
            pos += addr.encodedSize();
        }
        if (pos + 16 > buf.len) return Error.BufferTooSmall;
        return .{
            .addrs = addrs,
            .version = std.mem.readInt(i32, buf[pos..][0..4], .little),
            .reinit_date = std.mem.readInt(i32, buf[pos + 4 ..][0..4], .little),
            .priority = std.mem.readInt(i32, buf[pos + 8 ..][0..4], .little),
            .expire_at = std.mem.readInt(i32, buf[pos + 12 ..][0..4], .little),
        };
    }

    pub fn deinit(self: Self, allocator: std.mem.Allocator) void {
        allocator.free(self.addrs);
    }
};

// 128-byte hard limit from TON source (adnl-address-list.h:63)
pub const AddressListEncodedSizeMax = 128;
// AddresList tag, Vector Tag, Vector Size
pub const AddressListEncodedSizeMin = 4 + 4 + 4 + AddressEncodedSizeMin + 16;
pub const NodeRecordEncodedSizeMin = 4 + 32 + AddressListEncodedSizeMin;

pub const NodeRecordIDTL = "adnl.node id:PublicKey addr_list:adnl.addressList = adnl.Node;";
pub const NodeRecordTLTag = tlb.tlComputeTag(NodeRecordIDTL);

pub const NodeRecord = struct {
    tag: i32 = @bitCast(NodeRecordTLTag),
    id: PublicKey,
    list: AddressList,

    const Self = @This();

    pub fn encodedSize(self: Self) usize {
        return 4 + PublicKeyEncodedSize + self.list.encodedSize();
    }

    pub fn encodeToBuf(self: Self, buf: []u8) !void {
        if (buf.len < self.encodedSize()) return Error.BufferTooSmall;

        std.mem.writeInt(u32, buf[0..4], NodeRecordTLTag, .little);
        try self.id.encodeToBuf(buf[4 .. 4 + PublicKeyEncodedSize]);
        try self.list.encodeToBuf(buf[4 + PublicKeyEncodedSize ..]);
    }

    pub fn decodeFromBuf(allocator: std.mem.Allocator, buf: []const u8) !Self {
        if (buf.len < NodeRecordEncodedSizeMin) return Error.BufferTooSmall;
        if (std.mem.readInt(u32, buf[0..4], .little) != NodeRecordTLTag) return Error.InvalidTag;

        const id = try PublicKey.decodeFromBuf(buf[4..]);
        const list = try AddressList.decodeFromBuf(allocator, buf[4 + PublicKeyEncodedSize ..]);
        return .{ .id = id, .list = list };
    }

    pub fn deinit(self: Self, allocator: std.mem.Allocator) void {
        self.list.deinit(allocator);
    }
};

// ADNL Message CreateChannel
pub const CreateChannelMessageTL = "adnl.message.createChannel key:int256 date:int = adnl.Message;";
pub const CreateChannelMessageTLTag = tlb.tlComputeTag(CreateChannelMessageTL);
pub const CreateChannelMessageTLSchema = [_]tlb.TlType{ .int, .int256, .int };
pub const CreateChannelMessageEncodedSize = tlb.schemaSize(&CreateChannelMessageTLSchema);

pub const CreateChannelMessage = struct {
    tag: i32 = @bitCast(CreateChannelMessageTLTag),
    key: [32]u8,
    date: i32,

    const Self = @This();

    pub fn encodeToBuf(self: Self, buf: []u8) !void {
        if (buf.len < CreateChannelMessageEncodedSize) return Error.BufferTooSmall;
        try tlb.encodeSchemaToBuf(buf, &CreateChannelMessageTLSchema, &.{
            .{ .int = @bitCast(CreateChannelMessageTLTag) },
            .{ .int256 = self.key },
            .{ .int = self.date },
        });
    }

    pub fn decodeFromBuf(buf: []const u8) !Self {
        if (buf.len < CreateChannelMessageEncodedSize) return Error.BufferTooSmall;
        if (std.mem.readInt(u32, buf[0..4], .little) != CreateChannelMessageTLTag) return Error.InvalidTag;

        return .{
            .key = buf[4..36].*,
            .date = std.mem.readInt(i32, buf[36..40], .little),
        };
    }
};

// ADNL Message ConfirmChannel
pub const ConfirmChannelMessageTL = "adnl.message.confirmChannel key:int256 peer_key:int256 date:int = adnl.Message;";
pub const ConfirmChannelMessageTLTag = tlb.tlComputeTag(ConfirmChannelMessageTL);
pub const ConfirmChannelMessageTLSchema = [_]tlb.TlType{ .int, .int256, .int256, .int };
pub const ConfirmChannelMessageEncodedSize = tlb.schemaSize(&ConfirmChannelMessageTLSchema);

pub const ConfirmChannelMessage = struct {
    tag: i32 = @bitCast(ConfirmChannelMessageTLTag),
    key: [32]u8,
    peer_key: [32]u8,
    date: i32,

    const Self = @This();

    pub fn encodeToBuf(self: Self, buf: []u8) !void {
        if (buf.len < ConfirmChannelMessageEncodedSize) return Error.BufferTooSmall;
        try tlb.encodeSchemaToBuf(buf, &ConfirmChannelMessageTLSchema, &.{
            .{ .int = @bitCast(ConfirmChannelMessageTLTag) },
            .{ .int256 = self.key },
            .{ .int256 = self.peer_key },
            .{ .int = self.date },
        });
    }

    pub fn decodeFromBuf(buf: []const u8) !Self {
        if (buf.len < ConfirmChannelMessageEncodedSize) return Error.BufferTooSmall;
        if (std.mem.readInt(u32, buf[0..4], .little) != ConfirmChannelMessageTLTag) return Error.InvalidTag;

        return .{
            .key = buf[4..36].*,
            .peer_key = buf[36..68].*,
            .date = std.mem.readInt(i32, buf[68..72], .little),
        };
    }
};

// TL bytes encoded length: 1-byte len prefix + data + padding to 4-byte alignment
// (for data >= 254 bytes: 4-byte header instead of 1-byte)
pub fn tlBytesEncodedLen(n: usize) usize {
    if (n < 254) {
        const total = 1 + n;
        return total + (4 - total % 4) % 4;
    } else {
        const total = 4 + n;
        return total + (4 - total % 4) % 4;
    }
}

// Decodes a TL bytes field from buf at *pos, advances *pos past the field+padding.
// Returns a slice into buf (zero-copy borrow).
pub fn tlBytesDecodeFromBuf(buf: []u8, pos: *usize) ![]u8 {
    if (pos.* >= buf.len) return Error.BufferTooSmall;
    const first = buf[pos.*];
    if (first == 0xFF) return Error.InvalidData;
    if (first < 254) {
        const len: usize = first;
        const total = 1 + len;
        const padded = total + (4 - total % 4) % 4;
        if (pos.* + padded > buf.len) return Error.BufferTooSmall;
        const data = buf[pos.* + 1 .. pos.* + 1 + len];
        pos.* += padded;
        return data;
    } else { // 0xFE — 3-byte LE length follows
        if (pos.* + 4 > buf.len) return Error.BufferTooSmall;
        const len: usize = @as(usize, buf[pos.* + 1]) |
            (@as(usize, buf[pos.* + 2]) << 8) |
            (@as(usize, buf[pos.* + 3]) << 16);
        const total = 4 + len;
        const padded = total + (4 - total % 4) % 4;
        if (pos.* + padded > buf.len) return Error.BufferTooSmall;
        const data = buf[pos.* + 4 .. pos.* + 4 + len];
        pos.* += padded;
        return data;
    }
}

// ADNL Message Custom
pub const CustomMessageTL = "adnl.message.custom data:bytes = adnl.Message;";
pub const CustomMessageTLTag = tlb.tlComputeTag(CustomMessageTL);
pub const CustomMessageTLSchema = [_]tlb.TlType{ .int, .bytes };

pub const CustomMessage = struct {
    tag: i32 = @bitCast(CustomMessageTLTag),
    data: []u8,

    const Self = @This();

    pub fn encodedSize(self: Self) usize {
        return 4 + tlBytesEncodedLen(self.data.len);
    }

    pub fn encodeToBuf(self: Self, buf: []u8) !void {
        if (self.encodedSize() > 1024) return Error.MessageTooLarge;
        if (buf.len < self.encodedSize()) return Error.BufferTooSmall;
        try tlb.encodeSchemaToBuf(buf, &CustomMessageTLSchema, &.{
            .{ .int = @bitCast(CustomMessageTLTag) },
            .{ .bytes = self.data },
        });
    }

    pub fn decodeFromBuf(buf: []u8) !Self {
        if (buf.len < 4) return Error.BufferTooSmall;
        if (std.mem.readInt(u32, buf[0..4], .little) != CustomMessageTLTag) return Error.InvalidTag;

        var pos: usize = 4;
        return .{ .data = try tlBytesDecodeFromBuf(buf, &pos) };
    }
};

// ADNL Message nop
pub const NopMessageTL = "adnl.message.nop = adnl.Message;";
pub const NopMessageTLTag = tlb.tlComputeTag(NopMessageTL);
pub const NopMessageTLSchema = [_]tlb.TlType{.int};
pub const NopMessageEncodedSize = tlb.schemaSize(&NopMessageTLSchema);

pub const NopMessage = struct {
    tag: i32 = @bitCast(NopMessageTLTag),

    const Self = @This();

    pub fn encodeToBuf(_: Self, buf: []u8) !void {
        if (buf.len < NopMessageEncodedSize) return Error.BufferTooSmall;
        try tlb.encodeSchemaToBuf(buf, &NopMessageTLSchema, &.{
            .{ .int = @bitCast(NopMessageTLTag) },
        });
    }

    pub fn decodeFromBuf(buf: []const u8) !Self {
        if (buf.len < NopMessageEncodedSize) return Error.BufferTooSmall;
        if (std.mem.readInt(u32, buf[0..4], .little) != NopMessageTLTag) return Error.InvalidTag;

        return .{};
    }
};

// adnl.message.reinit date:int = adnl.Message;
// ADNL Message Reinit
pub const ReinitMessageTL = "adnl.message.reinit date:int = adnl.Message;";
pub const ReinitMessageTLTag = tlb.tlComputeTag(ReinitMessageTL);
pub const ReinitMessageTLSchema = [_]tlb.TlType{ .int, .int };
pub const ReinitMessageEncodedSize = tlb.schemaSize(&ReinitMessageTLSchema);

pub const ReinitMessage = struct {
    tag: i32 = @bitCast(ReinitMessageTLTag),
    date: i32,

    const Self = @This();

    pub fn encodeToBuf(self: Self, buf: []u8) !void {
        if (buf.len < ReinitMessageEncodedSize) return Error.BufferTooSmall;
        try tlb.encodeSchemaToBuf(buf, &ReinitMessageTLSchema, &.{
            .{ .int = @bitCast(ReinitMessageTLTag) },
            .{ .int = self.date },
        });
    }

    pub fn decodeFromBuf(buf: []const u8) !Self {
        if (buf.len < ReinitMessageEncodedSize) return Error.BufferTooSmall;
        if (std.mem.readInt(u32, buf[0..4], .little) != ReinitMessageTLTag) return Error.InvalidTag;

        return .{ .date = std.mem.readInt(i32, buf[4..8], .little) };
    }
};

// ADNL Message Query
pub const QueryMessageTL = "adnl.message.query query_id:int256 query:bytes = adnl.Message;";
pub const QueryMessageTLTag = tlb.tlComputeTag(QueryMessageTL);
pub const QueryMessageTLSchema = [_]tlb.TlType{ .int, .int256, .bytes };

pub const QueryMessage = struct {
    tag: i32 = @bitCast(QueryMessageTLTag),
    query_id: [32]u8,
    query: []u8,

    const Self = @This();

    pub fn encodedSize(self: Self) usize {
        return 4 + 32 + tlBytesEncodedLen(self.query.len);
    }

    pub fn encodeToBuf(self: Self, buf: []u8) !void {
        if (self.encodedSize() > 1024) return Error.MessageTooLarge;
        if (buf.len < self.encodedSize()) return Error.BufferTooSmall;
        try tlb.encodeSchemaToBuf(buf, &QueryMessageTLSchema, &.{
            .{ .int = @bitCast(QueryMessageTLTag) },
            .{ .int256 = self.query_id },
            .{ .bytes = self.query },
        });
    }

    pub fn decodeFromBuf(buf: []u8) !Self {
        if (buf.len < 4 + 32) return Error.BufferTooSmall;
        if (std.mem.readInt(u32, buf[0..4], .little) != QueryMessageTLTag) return Error.InvalidTag;

        const query_id = buf[4..36].*;
        var pos: usize = 36;
        return .{ .query_id = query_id, .query = try tlBytesDecodeFromBuf(buf, &pos) };
    }
};

// adnl.message.answer query_id:int256 answer:bytes = adnl.Message;
// ADNL Message Answer
pub const AnswerMessageTL = "adnl.message.answer query_id:int256 answer:bytes = adnl.Message;";
pub const AnswerMessageTLTag = tlb.tlComputeTag(AnswerMessageTL);
pub const AnswerMessageTLSchema = [_]tlb.TlType{ .int, .int256, .bytes };

pub const AnswerMessage = struct {
    tag: i32 = @bitCast(AnswerMessageTLTag),
    query_id: [32]u8,
    answer: []u8,

    const Self = @This();

    pub fn encodedSize(self: Self) usize {
        return 4 + 32 + tlBytesEncodedLen(self.answer.len);
    }

    pub fn encodeToBuf(self: Self, buf: []u8) !void {
        if (self.encodedSize() > 8192) return Error.MessageTooLarge;
        if (buf.len < self.encodedSize()) return Error.BufferTooSmall;
        try tlb.encodeSchemaToBuf(buf, &AnswerMessageTLSchema, &.{
            .{ .int = @bitCast(AnswerMessageTLTag) },
            .{ .int256 = self.query_id },
            .{ .bytes = self.answer },
        });
    }

    pub fn decodeFromBuf(buf: []u8) !Self {
        if (buf.len < 4 + 32) return Error.BufferTooSmall;
        if (std.mem.readInt(u32, buf[0..4], .little) != AnswerMessageTLTag) return Error.InvalidTag;

        const query_id = buf[4..36].*;
        var pos: usize = 36;
        return .{ .query_id = query_id, .answer = try tlBytesDecodeFromBuf(buf, &pos) };
    }
};

// adnl.message.part hash:int256 total_size:int offset:int data:bytes = adnl.Message;
// ADNL Message Part
pub const PartMessageTL = "adnl.message.part hash:int256 total_size:int offset:int data:bytes = adnl.Message;";
pub const PartMessageTLTag = tlb.tlComputeTag(PartMessageTL);
pub const PartMessageTLSchema = [_]tlb.TlType{ .int, .int256, .int, .int, .bytes };

pub const PartMessage = struct {
    tag: i32 = @bitCast(PartMessageTLTag),
    hash: [32]u8,
    total_size: i32,
    offset: i32,
    data: []u8,

    const Self = @This();

    pub fn encodedSize(self: Self) usize {
        return 4 + 32 + 4 + 4 + tlBytesEncodedLen(self.data.len);
    }

    pub fn encodeToBuf(self: Self, buf: []u8) !void {
        if (self.total_size > 8192) return Error.MessageTooLarge;
        if (self.encodedSize() > 1024) return Error.MessageTooLarge;
        if (buf.len < self.encodedSize()) return Error.BufferTooSmall;

        try tlb.encodeSchemaToBuf(buf, &PartMessageTLSchema, &.{
            .{ .int = @bitCast(PartMessageTLTag) },
            .{ .int256 = self.hash },
            .{ .int = self.total_size },
            .{ .int = self.offset },
            .{ .bytes = self.data },
        });
    }

    pub fn decodeFromBuf(buf: []u8) !Self {
        if (buf.len < 4 + 32 + 4 + 4) return Error.BufferTooSmall;
        if (std.mem.readInt(u32, buf[0..4], .little) != PartMessageTLTag) return Error.InvalidTag;

        const hash = buf[4..36].*;
        const total_size = std.mem.readInt(i32, buf[36..40], .little);
        const offset = std.mem.readInt(i32, buf[40..44], .little);
        var pos: usize = 44;

        return .{
            .hash = hash,
            .total_size = total_size,
            .offset = offset,
            .data = try tlBytesDecodeFromBuf(buf, &pos),
        };
    }
};

pub const MessageMaxEncodedSize = 1024; // single packet (application MTU)
pub const MessageHugeMaxEncodedSize = 8192; // fragmented (adnl.message.part total_size)

pub const Message = union(enum) {
    create_channel: CreateChannelMessage,
    confirm_channel: ConfirmChannelMessage,
    custom: CustomMessage,
    nop: NopMessage,
    reinit: ReinitMessage,
    query: QueryMessage,
    answer: AnswerMessage,
    part: PartMessage,

    const Self = @This();

    pub fn encodedSize(self: Self) usize {
        return switch (self) {
            .create_channel => CreateChannelMessageEncodedSize,
            .confirm_channel => ConfirmChannelMessageEncodedSize,
            .custom => |m| m.encodedSize(),
            .nop => NopMessageEncodedSize,
            .reinit => ReinitMessageEncodedSize,
            .query => |m| m.encodedSize(),
            .answer => |m| m.encodedSize(),
            .part => |m| m.encodedSize(),
        };
    }

    pub fn encodeToBuf(self: Self, buf: []u8) !void {
        return switch (self) {
            inline else => |msg| msg.encodeToBuf(buf),
        };
    }

    pub fn decodeFromBuf(buf: []u8) !Self {
        if (buf.len < 4) return Error.BufferTooSmall;

        return switch (std.mem.readInt(u32, buf[0..4], .little)) {
            CreateChannelMessageTLTag => .{ .create_channel = try CreateChannelMessage.decodeFromBuf(buf) },
            ConfirmChannelMessageTLTag => .{ .confirm_channel = try ConfirmChannelMessage.decodeFromBuf(buf) },
            CustomMessageTLTag => .{ .custom = try CustomMessage.decodeFromBuf(buf) },
            NopMessageTLTag => .{ .nop = try NopMessage.decodeFromBuf(buf) },
            ReinitMessageTLTag => .{ .reinit = try ReinitMessage.decodeFromBuf(buf) },
            QueryMessageTLTag => .{ .query = try QueryMessage.decodeFromBuf(buf) },
            AnswerMessageTLTag => .{ .answer = try AnswerMessage.decodeFromBuf(buf) },
            PartMessageTLTag => .{ .part = try PartMessage.decodeFromBuf(buf) },
            else => error.InvalidTag,
        };
    }
};

pub const PacketContentsTL =
    \\adnl.packetContents
    \\  rand1:bytes
    \\  flags:#
    \\  from:flags.0?PublicKey
    \\  from_short:flags.1?adnl.id.short
    \\  message:flags.2?adnl.Message
    \\  messages:flags.3?(vector adnl.Message)
    \\  address:flags.4?adnl.addressList
    \\  priority_address:flags.5?adnl.addressList
    \\  seqno:flags.6?long
    \\  confirm_seqno:flags.7?long
    \\  recv_addr_list_version:flags.8?int
    \\  recv_priority_addr_list_version:flags.9?int
    \\  reinit_date:flags.10?int
    \\  dst_reinit_date:flags.10?int
    \\  signature:flags.11?bytes
    \\  rand2:bytes
    \\    = adnl.PacketContents;
;
pub const PacketContentsTLTag = blk: {
    @setEvalBranchQuota(10_000);
    break :blk tlb.tlComputeTag(PacketContentsTL);
};

pub const PacketContent = struct {
    tag: i32 = @bitCast(PacketContentsTLTag),
    rand1: []u8,
    flags: u32,
    from: ?PublicKey,
    from_short: ?ShortID,
    message: ?Message,
    messages: ?[]Message,
    address: ?AddressList,
    priority_address: ?AddressList,
    seqno: ?i64,
    confirm_seqno: ?i64,
    recv_addr_list_version: ?i32,
    recv_priority_addr_list_version: ?i32,
    reinit_date: ?i32,
    dst_reinit_date: ?i32,
    signature: ?[]u8,
    rand2: []u8,

    const Self = @This();

    pub fn buildFlags(self: Self) u32 {
        var flags: u32 = 0;
        if (self.from != null) flags |= 1 << 0;
        if (self.from_short != null) flags |= 1 << 1;
        if (self.message != null) flags |= 1 << 2;
        if (self.messages != null) flags |= 1 << 3;
        if (self.address != null) flags |= 1 << 4;
        if (self.priority_address != null) flags |= 1 << 5;
        if (self.seqno != null) flags |= 1 << 6;
        if (self.confirm_seqno != null) flags |= 1 << 7;
        if (self.recv_addr_list_version != null) flags |= 1 << 8;
        if (self.recv_priority_addr_list_version != null) flags |= 1 << 9;
        if (self.reinit_date != null or
            self.dst_reinit_date != null) flags |= 1 << 10;
        if (self.signature != null) flags |= 1 << 11;
        return flags;
    }

    pub fn encodedSize(self: Self) usize {
        var size: usize = 4 + tlBytesEncodedLen(self.rand1.len) + 4; // rand1 + flags u32

        if (self.from != null) size += PublicKeyEncodedSize;
        if (self.from_short != null) size += ShortIDEncodedSize;
        if (self.message) |msg| size += msg.encodedSize();

        if (self.messages) |msgs| {
            size += 4 + 4; // VectorTLTag + count
            for (msgs) |msg| size += msg.encodedSize();
        }

        if (self.address) |addr| size += addr.encodedSize();
        if (self.priority_address) |addr| size += addr.encodedSize();
        if (self.seqno != null) size += 8;
        if (self.confirm_seqno != null) size += 8;
        if (self.recv_addr_list_version != null) size += 4;
        if (self.recv_priority_addr_list_version != null) size += 4;
        if (self.reinit_date != null) size += 4;
        if (self.dst_reinit_date != null) size += 4;
        if (self.signature) |sig| size += tlBytesEncodedLen(sig.len);

        size += tlBytesEncodedLen(self.rand2.len);
        return size;
    }

    pub fn encodeToBuf(self: Self, buf: []u8) !void {
        if ((self.reinit_date == null) != (self.dst_reinit_date == null)) return Error.InvalidData;
        if (buf.len < self.encodedSize()) return Error.BufferTooSmall;
        var pos: usize = 0;

        std.mem.writeInt(u32, buf[pos..][0..4], PacketContentsTLTag, .little);
        pos += 4;
        try tlb.encodeToBuf(buf, &pos, .bytes, .{ .bytes = self.rand1 });

        std.mem.writeInt(u32, buf[pos..][0..4], self.flags, .little);
        pos += 4;

        if (self.from) |from| {
            try from.encodeToBuf(buf[pos .. pos + PublicKeyEncodedSize]);
            pos += PublicKeyEncodedSize;
        }
        if (self.from_short) |from_short| {
            try from_short.encodeToBuf(buf[pos .. pos + ShortIDEncodedSize]);
            pos += ShortIDEncodedSize;
        }
        if (self.message) |msg| {
            const sz = msg.encodedSize();
            try msg.encodeToBuf(buf[pos .. pos + sz]);
            pos += sz;
        }
        if (self.messages) |msgs| {
            std.mem.writeInt(u32, buf[pos..][0..4], VectorTLTag, .little);
            pos += 4;
            std.mem.writeInt(u32, buf[pos..][0..4], @intCast(msgs.len), .little);
            pos += 4;
            for (msgs) |msg| {
                const sz = msg.encodedSize();
                try msg.encodeToBuf(buf[pos .. pos + sz]);
                pos += sz;
            }
        }
        if (self.address) |addr| {
            const sz = addr.encodedSize();
            try addr.encodeToBuf(buf[pos .. pos + sz]);
            pos += sz;
        }
        if (self.priority_address) |addr| {
            const sz = addr.encodedSize();
            try addr.encodeToBuf(buf[pos .. pos + sz]);
            pos += sz;
        }
        if (self.seqno) |seqno| {
            std.mem.writeInt(i64, buf[pos..][0..8], seqno, .little);
            pos += 8;
        }
        if (self.confirm_seqno) |confirm_seqno| {
            std.mem.writeInt(i64, buf[pos..][0..8], confirm_seqno, .little);
            pos += 8;
        }
        if (self.recv_addr_list_version) |v| {
            std.mem.writeInt(i32, buf[pos..][0..4], v, .little);
            pos += 4;
        }
        if (self.recv_priority_addr_list_version) |v| {
            std.mem.writeInt(i32, buf[pos..][0..4], v, .little);
            pos += 4;
        }
        if (self.reinit_date) |v| {
            std.mem.writeInt(i32, buf[pos..][0..4], v, .little);
            pos += 4;
        }
        if (self.dst_reinit_date) |v| {
            std.mem.writeInt(i32, buf[pos..][0..4], v, .little);
            pos += 4;
        }
        if (self.signature) |sig| {
            try tlb.encodeToBuf(buf, &pos, .bytes, .{ .bytes = sig });
        }

        try tlb.encodeToBuf(buf, &pos, .bytes, .{ .bytes = self.rand2 });
    }

    pub fn decodeFromBuf(allocator: std.mem.Allocator, buf: []u8) !Self {
        var pos: usize = 0;

        if (pos + 4 > buf.len) return Error.BufferTooSmall;
        if (std.mem.readInt(u32, buf[pos..][0..4], .little) != PacketContentsTLTag) return Error.InvalidTag;
        pos += 4;

        const rand1 = try tlBytesDecodeFromBuf(buf, &pos);

        if (pos + 4 > buf.len) return Error.BufferTooSmall;
        const flags = std.mem.readInt(u32, buf[pos..][0..4], .little);
        pos += 4;

        var from: ?PublicKey = null;
        if (flags & (1 << 0) != 0) {
            if (pos + PublicKeyEncodedSize > buf.len) return Error.BufferTooSmall;
            from = try PublicKey.decodeFromBuf(buf[pos..]);
            pos += PublicKeyEncodedSize;
        }

        var from_short: ?ShortID = null;
        if (flags & (1 << 1) != 0) {
            if (pos + ShortIDEncodedSize > buf.len) return Error.BufferTooSmall;
            from_short = try ShortID.decodeFromBuf(buf[pos..]);
            pos += ShortIDEncodedSize;
        }

        var message: ?Message = null;
        if (flags & (1 << 2) != 0) {
            const msg = try Message.decodeFromBuf(buf[pos..]);
            pos += msg.encodedSize();
            message = msg;
        }

        var messages: ?[]Message = null;
        errdefer if (messages) |msgs| allocator.free(msgs);
        if (flags & (1 << 3) != 0) {
            if (pos + 8 > buf.len) return Error.BufferTooSmall;
            if (std.mem.readInt(u32, buf[pos..][0..4], .little) != VectorTLTag) return Error.InvalidTag;
            pos += 4;
            const count = std.mem.readInt(u32, buf[pos..][0..4], .little);
            pos += 4;
            const msgs = try allocator.alloc(Message, count);
            messages = msgs;
            for (msgs) |*msg| {
                msg.* = try Message.decodeFromBuf(buf[pos..]);
                pos += msg.encodedSize();
            }
        }

        var address: ?AddressList = null;
        errdefer if (address) |addr| addr.deinit(allocator);
        if (flags & (1 << 4) != 0) {
            const addr = try AddressList.decodeFromBuf(allocator, buf[pos..]);
            pos += addr.encodedSize();
            address = addr;
        }

        var priority_address: ?AddressList = null;
        errdefer if (priority_address) |addr| addr.deinit(allocator);
        if (flags & (1 << 5) != 0) {
            const addr = try AddressList.decodeFromBuf(allocator, buf[pos..]);
            pos += addr.encodedSize();
            priority_address = addr;
        }

        var seqno: ?i64 = null;
        if (flags & (1 << 6) != 0) {
            if (pos + 8 > buf.len) return Error.BufferTooSmall;
            seqno = std.mem.readInt(i64, buf[pos..][0..8], .little);
            pos += 8;
        }

        var confirm_seqno: ?i64 = null;
        if (flags & (1 << 7) != 0) {
            if (pos + 8 > buf.len) return Error.BufferTooSmall;
            confirm_seqno = std.mem.readInt(i64, buf[pos..][0..8], .little);
            pos += 8;
        }

        var recv_addr_list_version: ?i32 = null;
        if (flags & (1 << 8) != 0) {
            if (pos + 4 > buf.len) return Error.BufferTooSmall;
            recv_addr_list_version = std.mem.readInt(i32, buf[pos..][0..4], .little);
            pos += 4;
        }

        var recv_priority_addr_list_version: ?i32 = null;
        if (flags & (1 << 9) != 0) {
            if (pos + 4 > buf.len) return Error.BufferTooSmall;
            recv_priority_addr_list_version = std.mem.readInt(i32, buf[pos..][0..4], .little);
            pos += 4;
        }

        var reinit_date: ?i32 = null;
        var dst_reinit_date: ?i32 = null;
        if (flags & (1 << 10) != 0) {
            if (pos + 8 > buf.len) return Error.BufferTooSmall;
            reinit_date = std.mem.readInt(i32, buf[pos..][0..4], .little);
            pos += 4;
            dst_reinit_date = std.mem.readInt(i32, buf[pos..][0..4], .little);
            pos += 4;
        }

        var signature: ?[]u8 = null;
        if (flags & (1 << 11) != 0) {
            signature = try tlBytesDecodeFromBuf(buf, &pos);
        }

        const rand2 = try tlBytesDecodeFromBuf(buf, &pos);

        return .{
            .rand1 = rand1,
            .flags = flags,
            .from = from,
            .from_short = from_short,
            .message = message,
            .messages = messages,
            .address = address,
            .priority_address = priority_address,
            .seqno = seqno,
            .confirm_seqno = confirm_seqno,
            .recv_addr_list_version = recv_addr_list_version,
            .recv_priority_addr_list_version = recv_priority_addr_list_version,
            .reinit_date = reinit_date,
            .dst_reinit_date = dst_reinit_date,
            .signature = signature,
            .rand2 = rand2,
        };
    }

    pub fn deinit(self: Self, allocator: std.mem.Allocator) void {
        if (self.messages) |msgs| allocator.free(msgs);
        if (self.address) |addr| addr.deinit(allocator);
        if (self.priority_address) |addr| addr.deinit(allocator);
    }
};

const testing = std.testing;

test "VectorTLTag" {
    try testing.expectEqual(@as(u32, 0x1cb5c415), VectorTLTag);
}

test "AddressUDPTLTag" {
    try testing.expectEqual(@as(u32, 0x670da6e7), AddressUDPTLTag);
}

test "AddressUDP encodedSize" {
    try testing.expectEqual(@as(usize, 12), AddressUDPEncodedSize);
}

test "AddressUDP encodeToBuf" {
    const udp = AddressUDP{ .ip = 16909060, .port = 8080 };
    var buf: [AddressUDPEncodedSize]u8 = undefined;
    try udp.encodeToBuf(&buf);
    try testing.expectEqualSlices(u8, &[_]u8{
        0xe7, 0xa6, 0x0d, 0x67, // tag
        0x04, 0x03, 0x02, 0x01, // ip 1.2.3.4
        0x90, 0x1f, 0x00, 0x00, // port 8080
    }, &buf);
}

test "AddressQuic encodeToBuf" {
    const quic = AddressQuic{ .ip = 840490418, .port = 8081 };
    var buf: [AddressQuicEncodedSize]u8 = undefined;
    try quic.encodeToBuf(&buf);
    try testing.expectEqualSlices(u8, &[_]u8{
        0x53, 0x72, 0x01, 0x78, // tag
        0xb2, 0xdd, 0x18, 0x32, // ip
        0x91, 0x1f, 0x00, 0x00, // port 8081
    }, &buf);
}

test "AddressList encodedSize with one UDP address" {
    var addrs = [_]Address{.{ .udp = AddressUDP{ .ip = 0, .port = 0 } }};
    const list = AddressList{
        .addrs = &addrs,
        .version = 0,
        .reinit_date = 0,
        .priority = 0,
        .expire_at = 0,
    };
    // 12 (list tag + vector tag + count) + 12 (UDP) + 16 (version/reinit/priority/expire)
    try testing.expectEqual(@as(usize, 40), list.encodedSize());
}

test "AddressList encodeToBuf" {
    const udp = AddressUDP{ .ip = 16909060, .port = 8080 };
    var addrs = [_]Address{.{ .udp = udp }};
    const list = AddressList{
        .addrs = &addrs,
        .version = 0,
        .reinit_date = 0,
        .priority = 1,
        .expire_at = 0,
    };
    const size = list.encodedSize();
    var buf: [AddressListEncodedSizeMax]u8 = undefined;
    try list.encodeToBuf(buf[0..size]);
    try testing.expectEqualSlices(u8, &[_]u8{
        0xd6, 0xbe, 0x4e, 0xd6, // AddressListTLTag
        0x15, 0xc4, 0xb5, 0x1c, // VectorTLTag
        0x01, 0x00, 0x00, 0x00, // count = 1
        0xe7, 0xa6, 0x0d, 0x67, 0x04, 0x03, 0x02, 0x01, 0x90, 0x1f, 0x00, 0x00, // UDP
        0x00, 0x00, 0x00, 0x00, // version = 0
        0x00, 0x00, 0x00, 0x00, // reinit_date = 0
        0x01, 0x00, 0x00, 0x00, // priority = 1
        0x00, 0x00, 0x00, 0x00, // expire_at = 0
    }, buf[0..size]);
}

test "NodeRecord encodedSize" {
    const udp = AddressUDP{ .ip = 16909060, .port = 8080 };
    var addrs = [_]Address{.{ .udp = udp }};
    const list = AddressList{
        .addrs = &addrs,
        .version = 0,
        .reinit_date = 0,
        .priority = 0,
        .expire_at = 0,
    };
    const record = NodeRecord{
        .id = PublicKey{ .key = [_]u8{0} ** 32 },
        .list = list,
    };
    // 4 (NodeRecord tag) + 36 (PublicKey: tag + key) + 40 (AddressList: 12 hdr + 12 UDP + 16 fields)
    try testing.expectEqual(@as(usize, 80), record.encodedSize());
}

test "NodeRecord encodeToBuf" {
    const key = [_]u8{0xab} ** 32;
    const udp = AddressUDP{ .ip = 16909060, .port = 8080 };
    var addrs = [_]Address{.{ .udp = udp }};
    const list = AddressList{
        .addrs = &addrs,
        .version = 0,
        .reinit_date = 0,
        .priority = 1,
        .expire_at = 0,
    };
    const record = NodeRecord{
        .id = PublicKey{ .key = key },
        .list = list,
    };
    const size = record.encodedSize();
    var buf: [200]u8 = undefined;
    try record.encodeToBuf(buf[0..size]);
    // NodeRecordTLTag (4 bytes LE)
    try testing.expectEqualSlices(u8, std.mem.asBytes(&std.mem.nativeToLittle(u32, NodeRecordTLTag)), buf[0..4]);
    // PublicKey: tag (4 bytes LE) + key (32 bytes)
    try testing.expectEqualSlices(u8, std.mem.asBytes(&std.mem.nativeToLittle(u32, PublicKeyTLTag)), buf[4..8]);
    try testing.expectEqualSlices(u8, &key, buf[8..40]);
    // AddressList starts at offset 40
    try testing.expectEqualSlices(u8, &[_]u8{
        0xd6, 0xbe, 0x4e, 0xd6, // AddressListTLTag
        0x15, 0xc4, 0xb5, 0x1c, // VectorTLTag
        0x01, 0x00, 0x00, 0x00, // count = 1
        0xe7, 0xa6, 0x0d, 0x67, 0x04, 0x03, 0x02, 0x01, 0x90, 0x1f, 0x00, 0x00, // UDP
        0x00, 0x00, 0x00, 0x00, // version = 0
        0x00, 0x00, 0x00, 0x00, // reinit_date = 0
        0x01, 0x00, 0x00, 0x00, // priority = 1
        0x00, 0x00, 0x00, 0x00, // expire_at = 0
    }, buf[40..size]);
}

test "NopMessage encodedSize" {
    // schema {.int} = 4 bytes (tag only)
    try testing.expectEqual(@as(usize, 4), NopMessageEncodedSize);
}

test "NopMessage encodeToBuf" {
    const msg = NopMessage{};
    var buf: [NopMessageEncodedSize]u8 = undefined;
    try msg.encodeToBuf(&buf);
    try testing.expectEqualSlices(u8, std.mem.asBytes(&std.mem.nativeToLittle(u32, NopMessageTLTag)), buf[0..4]);
}

test "ReinitMessage encodedSize" {
    // schema {.int, .int} = 4 + 4 = 8 bytes
    try testing.expectEqual(@as(usize, 8), ReinitMessageEncodedSize);
}

test "ReinitMessage encodeToBuf" {
    const msg = ReinitMessage{ .date = 42 };
    var buf: [ReinitMessageEncodedSize]u8 = undefined;
    try msg.encodeToBuf(&buf);
    try testing.expectEqualSlices(u8, std.mem.asBytes(&std.mem.nativeToLittle(u32, ReinitMessageTLTag)), buf[0..4]);
    try testing.expectEqualSlices(u8, &[_]u8{ 42, 0, 0, 0 }, buf[4..8]);
}

test "CreateChannelMessage encodedSize" {
    // schema {.int, .int256, .int} = 4 + 32 + 4 = 40 bytes
    try testing.expectEqual(@as(usize, 40), CreateChannelMessageEncodedSize);
}

test "CreateChannelMessage encodeToBuf" {
    const key = [_]u8{0x01} ** 32;
    const msg = CreateChannelMessage{ .key = key, .date = 1000 };
    var buf: [CreateChannelMessageEncodedSize]u8 = undefined;
    try msg.encodeToBuf(&buf);
    try testing.expectEqualSlices(u8, std.mem.asBytes(&std.mem.nativeToLittle(u32, CreateChannelMessageTLTag)), buf[0..4]);
    try testing.expectEqualSlices(u8, &key, buf[4..36]);
    // 1000 = 0x3E8 little-endian
    try testing.expectEqualSlices(u8, &[_]u8{ 0xe8, 0x03, 0x00, 0x00 }, buf[36..40]);
}

test "ConfirmChannelMessage encodedSize" {
    // schema {.int, .int256, .int256, .int} = 4 + 32 + 32 + 4 = 72 bytes
    try testing.expectEqual(@as(usize, 72), ConfirmChannelMessageEncodedSize);
}

test "ConfirmChannelMessage encodeToBuf" {
    const key = [_]u8{0x11} ** 32;
    const peer_key = [_]u8{0x22} ** 32;
    const msg = ConfirmChannelMessage{ .key = key, .peer_key = peer_key, .date = 0 };
    var buf: [ConfirmChannelMessageEncodedSize]u8 = undefined;
    try msg.encodeToBuf(&buf);
    try testing.expectEqualSlices(u8, std.mem.asBytes(&std.mem.nativeToLittle(u32, ConfirmChannelMessageTLTag)), buf[0..4]);
    try testing.expectEqualSlices(u8, &key, buf[4..36]);
    try testing.expectEqualSlices(u8, &peer_key, buf[36..68]);
    try testing.expectEqualSlices(u8, &[_]u8{ 0, 0, 0, 0 }, buf[68..72]);
}

// bytes-based messages — correct TL sizes:
//   TL `bytes` empty = 1 byte len(0) + 3 padding = 4 bytes minimum

test "CustomMessage encodedSize empty data" {
    // tag(4) + TL-bytes(empty)(4) = 8
    var data = [_]u8{};
    const msg = CustomMessage{ .data = &data };
    try testing.expectEqual(@as(usize, 8), msg.encodedSize());
}

test "CustomMessage encodedSize 3 bytes data" {
    // tag(4) + TL-bytes(3)(4) = 8  (1-byte len + 3 data = 4, no padding)
    var data = [_]u8{ 0x01, 0x02, 0x03 };
    const msg = CustomMessage{ .data = &data };
    try testing.expectEqual(@as(usize, 8), msg.encodedSize());
}

test "CustomMessage encodeToBuf" {
    var data = [_]u8{};
    const msg = CustomMessage{ .data = &data };
    const size = msg.encodedSize();
    var buf: [8]u8 = undefined;
    try msg.encodeToBuf(buf[0..size]);
    try testing.expectEqualSlices(u8, std.mem.asBytes(&std.mem.nativeToLittle(u32, CustomMessageTLTag)), buf[0..4]);
    // TL bytes(empty): 0x00 length + 3 padding bytes
    try testing.expectEqualSlices(u8, &[_]u8{ 0x00, 0x00, 0x00, 0x00 }, buf[4..8]);
}

test "QueryMessage encodedSize empty query" {
    // tag(4) + query_id(32) + TL-bytes(empty)(4) = 40
    const query_id = [_]u8{0} ** 32;
    var query = [_]u8{};
    const msg = QueryMessage{ .query_id = query_id, .query = &query };
    try testing.expectEqual(@as(usize, 40), msg.encodedSize());
}

test "QueryMessage encodeToBuf" {
    const query_id = [_]u8{0xaa} ** 32;
    var query = [_]u8{};
    const msg = QueryMessage{ .query_id = query_id, .query = &query };
    const size = msg.encodedSize();
    var buf: [40]u8 = undefined;
    try msg.encodeToBuf(buf[0..size]);
    try testing.expectEqualSlices(u8, std.mem.asBytes(&std.mem.nativeToLittle(u32, QueryMessageTLTag)), buf[0..4]);
    try testing.expectEqualSlices(u8, &query_id, buf[4..36]);
    try testing.expectEqualSlices(u8, &[_]u8{ 0x00, 0x00, 0x00, 0x00 }, buf[36..40]);
}

test "AnswerMessage encodedSize empty answer" {
    // tag(4) + query_id(32) + TL-bytes(empty)(4) = 40
    const query_id = [_]u8{0} ** 32;
    var answer = [_]u8{};
    const msg = AnswerMessage{ .query_id = query_id, .answer = &answer };
    try testing.expectEqual(@as(usize, 40), msg.encodedSize());
}

test "AnswerMessage encodeToBuf" {
    const query_id = [_]u8{0xbb} ** 32;
    var answer = [_]u8{};
    const msg = AnswerMessage{ .query_id = query_id, .answer = &answer };
    const size = msg.encodedSize();
    var buf: [40]u8 = undefined;
    try msg.encodeToBuf(buf[0..size]);
    try testing.expectEqualSlices(u8, std.mem.asBytes(&std.mem.nativeToLittle(u32, AnswerMessageTLTag)), buf[0..4]);
    try testing.expectEqualSlices(u8, &query_id, buf[4..36]);
    try testing.expectEqualSlices(u8, &[_]u8{ 0x00, 0x00, 0x00, 0x00 }, buf[36..40]);
}

test "PartMessage encodedSize empty data" {
    // tag(4) + hash(32) + total_size(4) + offset(4) + TL-bytes(empty)(4) = 48
    const hash = [_]u8{0} ** 32;
    var data = [_]u8{};
    const msg = PartMessage{ .hash = hash, .total_size = 0, .offset = 0, .data = &data };
    try testing.expectEqual(@as(usize, 48), msg.encodedSize());
}

test "PartMessage encodeToBuf" {
    const hash = [_]u8{0xcc} ** 32;
    var data = [_]u8{};
    const msg = PartMessage{ .hash = hash, .total_size = 100, .offset = 0, .data = &data };
    const size = msg.encodedSize();
    var buf: [48]u8 = undefined;
    try msg.encodeToBuf(buf[0..size]);
    try testing.expectEqualSlices(u8, std.mem.asBytes(&std.mem.nativeToLittle(u32, PartMessageTLTag)), buf[0..4]);
    try testing.expectEqualSlices(u8, &hash, buf[4..36]);
    try testing.expectEqualSlices(u8, &[_]u8{ 100, 0, 0, 0 }, buf[36..40]);
    try testing.expectEqualSlices(u8, &[_]u8{ 0, 0, 0, 0 }, buf[40..44]);
    try testing.expectEqualSlices(u8, &[_]u8{ 0x00, 0x00, 0x00, 0x00 }, buf[44..48]);
}

test "PartMessage encodedSize at MTU boundary" {
    // data.len=976 (>=254 so 4-byte header): tlBytesEncodedLen(976) = 4+976+0pad = 980; 44+980 = 1024
    const hash = [_]u8{0} ** 32;
    var data = [_]u8{0xab} ** 976;
    const msg = PartMessage{ .hash = hash, .total_size = 8192, .offset = 0, .data = &data };
    try testing.expectEqual(@as(usize, 1024), msg.encodedSize());
}

test "PartMessage encodeToBuf at MTU boundary with max total_size" {
    // exercises assert(self.encodedSize() <= 1024) and assert(self.total_size <= 8192) at their limits
    const hash = [_]u8{0xdd} ** 32;
    var data = [_]u8{0xab} ** 976;
    const msg = PartMessage{ .hash = hash, .total_size = 8192, .offset = 0, .data = &data };
    var buf: [1024]u8 = undefined;
    try msg.encodeToBuf(&buf);
    try testing.expectEqualSlices(u8, std.mem.asBytes(&std.mem.nativeToLittle(u32, PartMessageTLTag)), buf[0..4]);
    try testing.expectEqualSlices(u8, &hash, buf[4..36]);
    try testing.expectEqualSlices(u8, &[_]u8{ 0x00, 0x20, 0x00, 0x00 }, buf[36..40]); // total_size=8192 LE
    try testing.expectEqualSlices(u8, &[_]u8{ 0, 0, 0, 0 }, buf[40..44]); // offset=0
    // TL bytes long form (n>=254): 0xFE + 3-byte LE length (976=0x3D0)
    try testing.expectEqualSlices(u8, &[_]u8{ 0xFE, 0xD0, 0x03, 0x00 }, buf[44..48]);
    try testing.expectEqualSlices(u8, &data, buf[48..1024]); // 976 bytes, no padding
}

test "Message encodedSize nop" {
    const msg = Message{ .nop = NopMessage{} };
    try testing.expectEqual(NopMessageEncodedSize, msg.encodedSize());
}

test "Message encodedSize create_channel" {
    const msg = Message{ .create_channel = CreateChannelMessage{ .key = [_]u8{0} ** 32, .date = 0 } };
    try testing.expectEqual(CreateChannelMessageEncodedSize, msg.encodedSize());
}

test "Message encodeToBuf nop via union" {
    const msg = Message{ .nop = NopMessage{} };
    var buf: [NopMessageEncodedSize]u8 = undefined;
    try msg.encodeToBuf(&buf);
    try testing.expectEqualSlices(u8, std.mem.asBytes(&std.mem.nativeToLittle(u32, NopMessageTLTag)), buf[0..4]);
}

test "Message encodeToBuf create_channel via union" {
    const key = [_]u8{0x55} ** 32;
    const msg = Message{ .create_channel = CreateChannelMessage{ .key = key, .date = 7 } };
    var buf: [CreateChannelMessageEncodedSize]u8 = undefined;
    try msg.encodeToBuf(&buf);
    try testing.expectEqualSlices(u8, std.mem.asBytes(&std.mem.nativeToLittle(u32, CreateChannelMessageTLTag)), buf[0..4]);
    try testing.expectEqualSlices(u8, &key, buf[4..36]);
    try testing.expectEqualSlices(u8, &[_]u8{ 7, 0, 0, 0 }, buf[36..40]);
}

test "PacketContent buildFlags no optionals" {
    var rand1 = [_]u8{0} ** 7;
    var rand2 = [_]u8{0} ** 7;
    const pkt = PacketContent{
        .rand1 = &rand1,
        .flags = 0,
        .from = null,
        .from_short = null,
        .message = null,
        .messages = null,
        .address = null,
        .priority_address = null,
        .seqno = null,
        .confirm_seqno = null,
        .recv_addr_list_version = null,
        .recv_priority_addr_list_version = null,
        .reinit_date = null,
        .dst_reinit_date = null,
        .signature = null,
        .rand2 = &rand2,
    };
    try testing.expectEqual(@as(u32, 0), pkt.buildFlags());
}

test "PacketContent buildFlags from only" {
    var rand1 = [_]u8{0} ** 7;
    var rand2 = [_]u8{0} ** 7;
    const pkt = PacketContent{
        .rand1 = &rand1,
        .flags = 0,
        .from = PublicKey{ .key = [_]u8{0} ** 32 },
        .from_short = null,
        .message = null,
        .messages = null,
        .address = null,
        .priority_address = null,
        .seqno = null,
        .confirm_seqno = null,
        .recv_addr_list_version = null,
        .recv_priority_addr_list_version = null,
        .reinit_date = null,
        .dst_reinit_date = null,
        .signature = null,
        .rand2 = &rand2,
    };
    try testing.expectEqual(@as(u32, 1 << 0), pkt.buildFlags());
}

test "PacketContent buildFlags seqno and confirm_seqno" {
    var rand1 = [_]u8{0} ** 7;
    var rand2 = [_]u8{0} ** 7;
    const pkt = PacketContent{
        .rand1 = &rand1,
        .flags = 0,
        .from = null,
        .from_short = null,
        .message = null,
        .messages = null,
        .address = null,
        .priority_address = null,
        .seqno = 1,
        .confirm_seqno = 0,
        .recv_addr_list_version = null,
        .recv_priority_addr_list_version = null,
        .reinit_date = null,
        .dst_reinit_date = null,
        .signature = null,
        .rand2 = &rand2,
    };
    try testing.expectEqual(@as(u32, (1 << 6) | (1 << 7)), pkt.buildFlags());
}

test "PacketContent buildFlags reinit pair" {
    var rand1 = [_]u8{0} ** 7;
    var rand2 = [_]u8{0} ** 7;
    const pkt = PacketContent{
        .rand1 = &rand1,
        .flags = 0,
        .from = null,
        .from_short = null,
        .message = null,
        .messages = null,
        .address = null,
        .priority_address = null,
        .seqno = null,
        .confirm_seqno = null,
        .recv_addr_list_version = null,
        .recv_priority_addr_list_version = null,
        .reinit_date = 1000,
        .dst_reinit_date = 999,
        .signature = null,
        .rand2 = &rand2,
    };
    try testing.expectEqual(@as(u32, 1 << 10), pkt.buildFlags());
}

test "PacketContent encodedSize minimal" {
    // tag(4) + rand1(8) + flags(4) + rand2(8) = 24
    // tlBytesEncodedLen(7) = 1+7+0pad = 8
    var rand1 = [_]u8{0} ** 7;
    var rand2 = [_]u8{0} ** 7;
    const pkt = PacketContent{
        .rand1 = &rand1,
        .flags = 0,
        .from = null,
        .from_short = null,
        .message = null,
        .messages = null,
        .address = null,
        .priority_address = null,
        .seqno = null,
        .confirm_seqno = null,
        .recv_addr_list_version = null,
        .recv_priority_addr_list_version = null,
        .reinit_date = null,
        .dst_reinit_date = null,
        .signature = null,
        .rand2 = &rand2,
    };
    try testing.expectEqual(@as(usize, 24), pkt.encodedSize());
}

test "PacketContent encodedSize with seqno and confirm_seqno" {
    var rand1 = [_]u8{0} ** 7;
    var rand2 = [_]u8{0} ** 7;
    const pkt = PacketContent{
        .rand1 = &rand1,
        .flags = 0,
        .from = null,
        .from_short = null,
        .message = null,
        .messages = null,
        .address = null,
        .priority_address = null,
        .seqno = 1,
        .confirm_seqno = 0,
        .recv_addr_list_version = null,
        .recv_priority_addr_list_version = null,
        .reinit_date = null,
        .dst_reinit_date = null,
        .signature = null,
        .rand2 = &rand2,
    };
    // 24 (minimal) + 8 (seqno) + 8 (confirm_seqno) = 40
    try testing.expectEqual(@as(usize, 40), pkt.encodedSize());
}

test "PacketContent encodeToBuf minimal" {
    var rand1 = [_]u8{0x01} ** 7;
    var rand2 = [_]u8{0x02} ** 7;
    var pkt = PacketContent{
        .rand1 = &rand1,
        .flags = 0,
        .from = null,
        .from_short = null,
        .message = null,
        .messages = null,
        .address = null,
        .priority_address = null,
        .seqno = null,
        .confirm_seqno = null,
        .recv_addr_list_version = null,
        .recv_priority_addr_list_version = null,
        .reinit_date = null,
        .dst_reinit_date = null,
        .signature = null,
        .rand2 = &rand2,
    };
    pkt.flags = pkt.buildFlags();
    var buf: [24]u8 = undefined;
    try pkt.encodeToBuf(&buf);
    try testing.expectEqualSlices(u8, std.mem.asBytes(&std.mem.nativeToLittle(u32, PacketContentsTLTag)), buf[0..4]);
    try testing.expectEqualSlices(u8, &[_]u8{
        0x07, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, // rand1
        0x00, 0x00, 0x00, 0x00, // flags = 0
        0x07, 0x02, 0x02, 0x02, 0x02, 0x02, 0x02, 0x02, // rand2
    }, buf[4..]);
}

test "PacketContent encodeToBuf with seqno and confirm_seqno" {
    var rand1 = [_]u8{0xAA} ** 7;
    var rand2 = [_]u8{0xBB} ** 7;
    var pkt = PacketContent{
        .rand1 = &rand1,
        .flags = 0,
        .from = null,
        .from_short = null,
        .message = null,
        .messages = null,
        .address = null,
        .priority_address = null,
        .seqno = 1,
        .confirm_seqno = 0,
        .recv_addr_list_version = null,
        .recv_priority_addr_list_version = null,
        .reinit_date = null,
        .dst_reinit_date = null,
        .signature = null,
        .rand2 = &rand2,
    };
    pkt.flags = pkt.buildFlags();
    var buf: [40]u8 = undefined;
    try pkt.encodeToBuf(&buf);
    try testing.expectEqualSlices(u8, std.mem.asBytes(&std.mem.nativeToLittle(u32, PacketContentsTLTag)), buf[0..4]);
    // rand1
    try testing.expectEqualSlices(u8, &([_]u8{0x07} ++ [_]u8{0xAA} ** 7), buf[4..12]);
    // flags = (1<<6)|(1<<7) = 0xC0
    try testing.expectEqualSlices(u8, &[_]u8{ 0xC0, 0x00, 0x00, 0x00 }, buf[12..16]);
    // seqno = 1
    try testing.expectEqualSlices(u8, &[_]u8{ 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00 }, buf[16..24]);
    // confirm_seqno = 0
    try testing.expectEqualSlices(u8, &[_]u8{ 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00 }, buf[24..32]);
    // rand2
    try testing.expectEqualSlices(u8, &([_]u8{0x07} ++ [_]u8{0xBB} ** 7), buf[32..40]);
}

test "PacketContent encodeToBuf with from" {
    var rand1 = [_]u8{0x11} ** 7;
    var rand2 = [_]u8{0x22} ** 7;
    const pk_key = [_]u8{0xAB} ** 32;
    var pkt = PacketContent{
        .rand1 = &rand1,
        .flags = 0,
        .from = PublicKey{ .key = pk_key },
        .from_short = null,
        .message = null,
        .messages = null,
        .address = null,
        .priority_address = null,
        .seqno = null,
        .confirm_seqno = null,
        .recv_addr_list_version = null,
        .recv_priority_addr_list_version = null,
        .reinit_date = null,
        .dst_reinit_date = null,
        .signature = null,
        .rand2 = &rand2,
    };
    pkt.flags = pkt.buildFlags();
    var buf: [60]u8 = undefined;
    try pkt.encodeToBuf(&buf);
    try testing.expectEqualSlices(u8, std.mem.asBytes(&std.mem.nativeToLittle(u32, PacketContentsTLTag)), buf[0..4]);
    try testing.expectEqualSlices(u8, &([_]u8{0x07} ++ [_]u8{0x11} ** 7), buf[4..12]);
    try testing.expectEqualSlices(u8, &[_]u8{ 0x01, 0x00, 0x00, 0x00 }, buf[12..16]); // flags = 1
    try testing.expectEqualSlices(u8, std.mem.asBytes(&std.mem.nativeToLittle(u32, PublicKeyTLTag)), buf[16..20]);
    try testing.expectEqualSlices(u8, &pk_key, buf[20..52]);
    try testing.expectEqualSlices(u8, &([_]u8{0x07} ++ [_]u8{0x22} ** 7), buf[52..60]);
}

test "PacketContent encodeToBuf with reinit_date and dst_reinit_date" {
    var rand1 = [_]u8{0x33} ** 7;
    var rand2 = [_]u8{0x44} ** 7;
    var pkt = PacketContent{
        .rand1 = &rand1,
        .flags = 0,
        .from = null,
        .from_short = null,
        .message = null,
        .messages = null,
        .address = null,
        .priority_address = null,
        .seqno = null,
        .confirm_seqno = null,
        .recv_addr_list_version = null,
        .recv_priority_addr_list_version = null,
        .reinit_date = 1000,
        .dst_reinit_date = 999,
        .signature = null,
        .rand2 = &rand2,
    };
    pkt.flags = pkt.buildFlags();
    var buf: [32]u8 = undefined;
    try pkt.encodeToBuf(&buf);
    try testing.expectEqualSlices(u8, std.mem.asBytes(&std.mem.nativeToLittle(u32, PacketContentsTLTag)), buf[0..4]);
    try testing.expectEqualSlices(u8, &([_]u8{0x07} ++ [_]u8{0x33} ** 7), buf[4..12]);
    try testing.expectEqualSlices(u8, &[_]u8{ 0x00, 0x04, 0x00, 0x00 }, buf[12..16]); // flags = 0x400
    try testing.expectEqualSlices(u8, &[_]u8{ 0xE8, 0x03, 0x00, 0x00 }, buf[16..20]); // reinit_date = 1000
    try testing.expectEqualSlices(u8, &[_]u8{ 0xE7, 0x03, 0x00, 0x00 }, buf[20..24]); // dst_reinit_date = 999
    try testing.expectEqualSlices(u8, &([_]u8{0x07} ++ [_]u8{0x44} ** 7), buf[24..32]);
}

test "PacketContent encodeToBuf with nop message" {
    var rand1 = [_]u8{0x55} ** 7;
    var rand2 = [_]u8{0x66} ** 7;
    var pkt = PacketContent{
        .rand1 = &rand1,
        .flags = 0,
        .from = null,
        .from_short = null,
        .message = Message{ .nop = NopMessage{} },
        .messages = null,
        .address = null,
        .priority_address = null,
        .seqno = null,
        .confirm_seqno = null,
        .recv_addr_list_version = null,
        .recv_priority_addr_list_version = null,
        .reinit_date = null,
        .dst_reinit_date = null,
        .signature = null,
        .rand2 = &rand2,
    };
    pkt.flags = pkt.buildFlags();
    var buf: [28]u8 = undefined;
    try pkt.encodeToBuf(&buf);
    try testing.expectEqualSlices(u8, std.mem.asBytes(&std.mem.nativeToLittle(u32, PacketContentsTLTag)), buf[0..4]);
    try testing.expectEqualSlices(u8, &([_]u8{0x07} ++ [_]u8{0x55} ** 7), buf[4..12]);
    try testing.expectEqualSlices(u8, &[_]u8{ 0x04, 0x00, 0x00, 0x00 }, buf[12..16]); // flags = bit 2
    try testing.expectEqualSlices(u8, std.mem.asBytes(&std.mem.nativeToLittle(u32, NopMessageTLTag)), buf[16..20]);
    try testing.expectEqualSlices(u8, &([_]u8{0x07} ++ [_]u8{0x66} ** 7), buf[20..28]);
}

// ── decodeFromBuf tests ──────────────────────────────────────────────────────

test "tlBytesDecodeFromBuf short form" {
    // 1-byte header: length=3, then 3 data bytes, no padding (1+3=4)
    var buf = [_]u8{ 0x03, 0xAA, 0xBB, 0xCC };
    var pos: usize = 0;
    const data = try tlBytesDecodeFromBuf(&buf, &pos);
    try testing.expectEqual(@as(usize, 4), pos);
    try testing.expectEqualSlices(u8, &[_]u8{ 0xAA, 0xBB, 0xCC }, data);
}

test "tlBytesDecodeFromBuf long form" {
    // 4-byte header: 0xFE + 24-bit LE length=976 (0x3D0), no padding (4+976=980, divisible by 4)
    var buf: [980]u8 = undefined;
    buf[0] = 0xFE;
    buf[1] = 0xD0;
    buf[2] = 0x03;
    buf[3] = 0x00;
    @memset(buf[4..980], 0xAB);
    var pos: usize = 0;
    const data = try tlBytesDecodeFromBuf(&buf, &pos);
    try testing.expectEqual(@as(usize, 980), pos);
    try testing.expectEqual(@as(usize, 976), data.len);
    try testing.expectEqualSlices(u8, buf[4..980], data);
}

test "PublicKey decodeFromBuf round-trip" {
    const key = [_]u8{0xAB} ** 32;
    const pk = PublicKey{ .key = key };
    var buf: [PublicKeyEncodedSize]u8 = undefined;
    try pk.encodeToBuf(&buf);
    const decoded = try PublicKey.decodeFromBuf(&buf);
    try testing.expectEqualSlices(u8, &key, &decoded.key);
}

test "PublicKey decodeFromBuf invalid tag" {
    var buf = [_]u8{0xFF} ** PublicKeyEncodedSize;
    try testing.expectError(error.InvalidTag, PublicKey.decodeFromBuf(&buf));
}

test "ShortID decodeFromBuf round-trip" {
    const id = [_]u8{0x11} ** 32;
    const s = ShortID{ .id = id };
    var buf: [ShortIDEncodedSize]u8 = undefined;
    try s.encodeToBuf(&buf);
    const decoded = try ShortID.decodeFromBuf(&buf);
    try testing.expectEqualSlices(u8, &id, &decoded.id);
}

test "AddressUDP decodeFromBuf round-trip" {
    const udp = AddressUDP{ .ip = 16909060, .port = 8080 };
    var buf: [AddressUDPEncodedSize]u8 = undefined;
    try udp.encodeToBuf(&buf);
    const decoded = try AddressUDP.decodeFromBuf(&buf);
    try testing.expectEqual(udp.ip, decoded.ip);
    try testing.expectEqual(udp.port, decoded.port);
}

test "AddressUDP6 decodeFromBuf round-trip" {
    const ip6 = [_]u8{0x20} ** 16;
    const udp6 = AddressUDP6{ .ip = ip6, .port = 443 };
    var buf: [AddressUDP6EncodedSize]u8 = undefined;
    try udp6.encodeToBuf(&buf);
    const decoded = try AddressUDP6.decodeFromBuf(&buf);
    try testing.expectEqualSlices(u8, &ip6, &decoded.ip);
    try testing.expectEqual(udp6.port, decoded.port);
}

test "AddressTunnel decodeFromBuf round-trip" {
    const to = [_]u8{0xCC} ** 32;
    const pk_key = [_]u8{0xDD} ** 32;
    const tunnel = AddressTunnel{ .to = to, .publickey = .{ .key = pk_key } };
    var buf: [AddressTunnelEncodedSize]u8 = undefined;
    try tunnel.encodeToBuf(&buf);
    const decoded = try AddressTunnel.decodeFromBuf(&buf);
    try testing.expectEqualSlices(u8, &to, &decoded.to);
    try testing.expectEqualSlices(u8, &pk_key, &decoded.publickey.key);
}

test "AddressReverse decodeFromBuf round-trip" {
    const rev = AddressReverse{};
    var buf: [AddressReverseEncodedSize]u8 = undefined;
    try rev.encodeToBuf(&buf);
    _ = try AddressReverse.decodeFromBuf(&buf);
}

test "AddressQuic decodeFromBuf round-trip" {
    const quic = AddressQuic{ .ip = 840490418, .port = 8081 };
    var buf: [AddressQuicEncodedSize]u8 = undefined;
    try quic.encodeToBuf(&buf);
    const decoded = try AddressQuic.decodeFromBuf(&buf);
    try testing.expectEqual(quic.ip, decoded.ip);
    try testing.expectEqual(quic.port, decoded.port);
}

test "Address decodeFromBuf udp" {
    const udp = AddressUDP{ .ip = 16909060, .port = 8080 };
    var buf: [AddressUDPEncodedSize]u8 = undefined;
    try udp.encodeToBuf(&buf);
    const addr = try Address.decodeFromBuf(&buf);
    try testing.expectEqual(udp.ip, addr.udp.ip);
    try testing.expectEqual(udp.port, addr.udp.port);
}

test "Address decodeFromBuf quic" {
    const quic = AddressQuic{ .ip = 1, .port = 9090 };
    var buf: [AddressQuicEncodedSize]u8 = undefined;
    try quic.encodeToBuf(&buf);
    const addr = try Address.decodeFromBuf(&buf);
    try testing.expect(addr == .quic);
    try testing.expectEqual(quic.port, addr.quic.port);
}

test "Address decodeFromBuf invalid tag" {
    var buf = [_]u8{0xFF} ** 12;
    try testing.expectError(error.InvalidTag, Address.decodeFromBuf(&buf));
}

test "AddressList decodeFromBuf round-trip" {
    const udp = AddressUDP{ .ip = 16909060, .port = 8080 };
    var addrs = [_]Address{.{ .udp = udp }};
    const list = AddressList{
        .addrs = &addrs,
        .version = 42,
        .reinit_date = 100,
        .priority = 1,
        .expire_at = 200,
    };
    const size = list.encodedSize();
    var buf: [AddressListEncodedSizeMax]u8 = undefined;
    try list.encodeToBuf(buf[0..size]);
    const decoded = try AddressList.decodeFromBuf(testing.allocator, buf[0..size]);
    defer decoded.deinit(testing.allocator);
    try testing.expectEqual(@as(usize, 1), decoded.addrs.len);
    try testing.expectEqual(udp.ip, decoded.addrs[0].udp.ip);
    try testing.expectEqual(udp.port, decoded.addrs[0].udp.port);
    try testing.expectEqual(list.version, decoded.version);
    try testing.expectEqual(list.reinit_date, decoded.reinit_date);
    try testing.expectEqual(list.priority, decoded.priority);
    try testing.expectEqual(list.expire_at, decoded.expire_at);
}

test "NodeRecord decodeFromBuf round-trip" {
    const key = [_]u8{0x55} ** 32;
    const udp = AddressUDP{ .ip = 16909060, .port = 8080 };
    var addrs = [_]Address{.{ .udp = udp }};
    const list = AddressList{ .addrs = &addrs, .version = 1, .reinit_date = 2, .priority = 0, .expire_at = 3 };
    const record = NodeRecord{ .id = PublicKey{ .key = key }, .list = list };
    const size = record.encodedSize();
    var buf: [200]u8 = undefined;
    try record.encodeToBuf(buf[0..size]);
    const decoded = try NodeRecord.decodeFromBuf(testing.allocator, buf[0..size]);
    defer decoded.deinit(testing.allocator);
    try testing.expectEqualSlices(u8, &key, &decoded.id.key);
    try testing.expectEqual(@as(usize, 1), decoded.list.addrs.len);
    try testing.expectEqual(list.version, decoded.list.version);
    try testing.expectEqual(list.expire_at, decoded.list.expire_at);
}

test "NopMessage decodeFromBuf round-trip" {
    var buf: [NopMessageEncodedSize]u8 = undefined;
    try (NopMessage{}).encodeToBuf(&buf);
    _ = try NopMessage.decodeFromBuf(&buf);
}

test "NopMessage decodeFromBuf invalid tag" {
    var buf = [_]u8{0xFF} ** NopMessageEncodedSize;
    try testing.expectError(error.InvalidTag, NopMessage.decodeFromBuf(&buf));
}

test "ReinitMessage decodeFromBuf round-trip" {
    const msg = ReinitMessage{ .date = 12345 };
    var buf: [ReinitMessageEncodedSize]u8 = undefined;
    try msg.encodeToBuf(&buf);
    const decoded = try ReinitMessage.decodeFromBuf(&buf);
    try testing.expectEqual(msg.date, decoded.date);
}

test "CreateChannelMessage decodeFromBuf round-trip" {
    const key = [_]u8{0x77} ** 32;
    const msg = CreateChannelMessage{ .key = key, .date = 999 };
    var buf: [CreateChannelMessageEncodedSize]u8 = undefined;
    try msg.encodeToBuf(&buf);
    const decoded = try CreateChannelMessage.decodeFromBuf(&buf);
    try testing.expectEqualSlices(u8, &key, &decoded.key);
    try testing.expectEqual(msg.date, decoded.date);
}

test "ConfirmChannelMessage decodeFromBuf round-trip" {
    const key = [_]u8{0x88} ** 32;
    const peer_key = [_]u8{0x99} ** 32;
    const msg = ConfirmChannelMessage{ .key = key, .peer_key = peer_key, .date = 777 };
    var buf: [ConfirmChannelMessageEncodedSize]u8 = undefined;
    try msg.encodeToBuf(&buf);
    const decoded = try ConfirmChannelMessage.decodeFromBuf(&buf);
    try testing.expectEqualSlices(u8, &key, &decoded.key);
    try testing.expectEqualSlices(u8, &peer_key, &decoded.peer_key);
    try testing.expectEqual(msg.date, decoded.date);
}

test "CustomMessage decodeFromBuf empty data" {
    var data = [_]u8{};
    const msg = CustomMessage{ .data = &data };
    var buf: [8]u8 = undefined;
    try msg.encodeToBuf(buf[0..msg.encodedSize()]);
    const decoded = try CustomMessage.decodeFromBuf(buf[0..msg.encodedSize()]);
    try testing.expectEqual(@as(usize, 0), decoded.data.len);
}

test "CustomMessage decodeFromBuf with data" {
    var data = [_]u8{ 0x01, 0x02, 0x03 };
    const msg = CustomMessage{ .data = &data };
    var buf: [8]u8 = undefined;
    try msg.encodeToBuf(buf[0..msg.encodedSize()]);
    const decoded = try CustomMessage.decodeFromBuf(buf[0..msg.encodedSize()]);
    try testing.expectEqualSlices(u8, &data, decoded.data);
}

test "QueryMessage decodeFromBuf round-trip" {
    const query_id = [_]u8{0xAA} ** 32;
    var query = [_]u8{ 0xDE, 0xAD };
    const msg = QueryMessage{ .query_id = query_id, .query = &query };
    var buf: [40]u8 = undefined;
    try msg.encodeToBuf(buf[0..msg.encodedSize()]);
    const decoded = try QueryMessage.decodeFromBuf(buf[0..msg.encodedSize()]);
    try testing.expectEqualSlices(u8, &query_id, &decoded.query_id);
    try testing.expectEqualSlices(u8, &query, decoded.query);
}

test "AnswerMessage decodeFromBuf round-trip" {
    const query_id = [_]u8{0xBB} ** 32;
    var answer = [_]u8{ 0xCA, 0xFE };
    const msg = AnswerMessage{ .query_id = query_id, .answer = &answer };
    var buf: [40]u8 = undefined;
    try msg.encodeToBuf(buf[0..msg.encodedSize()]);
    const decoded = try AnswerMessage.decodeFromBuf(buf[0..msg.encodedSize()]);
    try testing.expectEqualSlices(u8, &query_id, &decoded.query_id);
    try testing.expectEqualSlices(u8, &answer, decoded.answer);
}

test "PartMessage decodeFromBuf round-trip" {
    const hash = [_]u8{0xCC} ** 32;
    var data = [_]u8{ 0x01, 0x02 };
    const msg = PartMessage{ .hash = hash, .total_size = 500, .offset = 12, .data = &data };
    var buf: [48]u8 = undefined;
    try msg.encodeToBuf(buf[0..msg.encodedSize()]);
    const decoded = try PartMessage.decodeFromBuf(buf[0..msg.encodedSize()]);
    try testing.expectEqualSlices(u8, &hash, &decoded.hash);
    try testing.expectEqual(msg.total_size, decoded.total_size);
    try testing.expectEqual(msg.offset, decoded.offset);
    try testing.expectEqualSlices(u8, &data, decoded.data);
}

test "PartMessage decodeFromBuf at MTU boundary (long-form bytes header)" {
    // data.len=976 triggers 4-byte TL header (0xFE + 3-byte LE length)
    const hash = [_]u8{0xDD} ** 32;
    var data = [_]u8{0xAB} ** 976;
    const msg = PartMessage{ .hash = hash, .total_size = 8192, .offset = 0, .data = &data };
    var buf: [1024]u8 = undefined;
    try msg.encodeToBuf(&buf);
    const decoded = try PartMessage.decodeFromBuf(&buf);
    try testing.expectEqualSlices(u8, &hash, &decoded.hash);
    try testing.expectEqual(@as(i32, 8192), decoded.total_size);
    try testing.expectEqual(@as(usize, 976), decoded.data.len);
    try testing.expectEqualSlices(u8, &data, decoded.data);
}

test "Message decodeFromBuf nop" {
    var buf: [NopMessageEncodedSize]u8 = undefined;
    try (Message{ .nop = NopMessage{} }).encodeToBuf(&buf);
    const decoded = try Message.decodeFromBuf(&buf);
    try testing.expect(decoded == .nop);
}

test "Message decodeFromBuf create_channel" {
    const key = [_]u8{0xEE} ** 32;
    const msg = Message{ .create_channel = CreateChannelMessage{ .key = key, .date = 1 } };
    var buf: [CreateChannelMessageEncodedSize]u8 = undefined;
    try msg.encodeToBuf(&buf);
    const decoded = try Message.decodeFromBuf(&buf);
    try testing.expectEqualSlices(u8, &key, &decoded.create_channel.key);
    try testing.expectEqual(@as(i32, 1), decoded.create_channel.date);
}

test "Message decodeFromBuf custom with data" {
    var data = [_]u8{ 0xBE, 0xEF };
    var custom = CustomMessage{ .data = &data };
    var buf: [8]u8 = undefined;
    try custom.encodeToBuf(buf[0..custom.encodedSize()]);
    const decoded = try Message.decodeFromBuf(buf[0..custom.encodedSize()]);
    try testing.expect(decoded == .custom);
    try testing.expectEqualSlices(u8, &data, decoded.custom.data);
}

test "Message decodeFromBuf invalid tag" {
    var buf = [_]u8{0xFF} ** 4;
    try testing.expectError(error.InvalidTag, Message.decodeFromBuf(&buf));
}

test "PacketContent decodeFromBuf minimal round-trip" {
    var rand1 = [_]u8{0x01} ** 7;
    var rand2 = [_]u8{0x02} ** 7;
    var pkt = PacketContent{
        .rand1 = &rand1,
        .flags = 0,
        .from = null,
        .from_short = null,
        .message = null,
        .messages = null,
        .address = null,
        .priority_address = null,
        .seqno = null,
        .confirm_seqno = null,
        .recv_addr_list_version = null,
        .recv_priority_addr_list_version = null,
        .reinit_date = null,
        .dst_reinit_date = null,
        .signature = null,
        .rand2 = &rand2,
    };
    pkt.flags = pkt.buildFlags();
    var buf: [24]u8 = undefined;
    try pkt.encodeToBuf(&buf);
    const decoded = try PacketContent.decodeFromBuf(testing.allocator, &buf);
    defer decoded.deinit(testing.allocator);
    try testing.expectEqualSlices(u8, &rand1, decoded.rand1);
    try testing.expectEqual(@as(u32, 0), decoded.flags);
    try testing.expect(decoded.from == null);
    try testing.expect(decoded.message == null);
    try testing.expectEqualSlices(u8, &rand2, decoded.rand2);
}

test "PacketContent decodeFromBuf with seqno and confirm_seqno" {
    var rand1 = [_]u8{0xAA} ** 7;
    var rand2 = [_]u8{0xBB} ** 7;
    var pkt = PacketContent{
        .rand1 = &rand1,
        .flags = 0,
        .from = null,
        .from_short = null,
        .message = null,
        .messages = null,
        .address = null,
        .priority_address = null,
        .seqno = 42,
        .confirm_seqno = 7,
        .recv_addr_list_version = null,
        .recv_priority_addr_list_version = null,
        .reinit_date = null,
        .dst_reinit_date = null,
        .signature = null,
        .rand2 = &rand2,
    };
    pkt.flags = pkt.buildFlags();
    var buf: [40]u8 = undefined;
    try pkt.encodeToBuf(&buf);
    const decoded = try PacketContent.decodeFromBuf(testing.allocator, &buf);
    defer decoded.deinit(testing.allocator);
    try testing.expectEqual(@as(?i64, 42), decoded.seqno);
    try testing.expectEqual(@as(?i64, 7), decoded.confirm_seqno);
    try testing.expect(decoded.recv_addr_list_version == null);
}

test "PacketContent decodeFromBuf with from" {
    var rand1 = [_]u8{0x11} ** 7;
    var rand2 = [_]u8{0x22} ** 7;
    const pk_key = [_]u8{0xAB} ** 32;
    var pkt = PacketContent{
        .rand1 = &rand1,
        .flags = 0,
        .from = PublicKey{ .key = pk_key },
        .from_short = null,
        .message = null,
        .messages = null,
        .address = null,
        .priority_address = null,
        .seqno = null,
        .confirm_seqno = null,
        .recv_addr_list_version = null,
        .recv_priority_addr_list_version = null,
        .reinit_date = null,
        .dst_reinit_date = null,
        .signature = null,
        .rand2 = &rand2,
    };
    pkt.flags = pkt.buildFlags();
    var buf: [60]u8 = undefined;
    try pkt.encodeToBuf(&buf);
    const decoded = try PacketContent.decodeFromBuf(testing.allocator, &buf);
    defer decoded.deinit(testing.allocator);
    try testing.expect(decoded.from != null);
    try testing.expectEqualSlices(u8, &pk_key, &decoded.from.?.key);
}

test "PacketContent decodeFromBuf with reinit pair" {
    var rand1 = [_]u8{0x33} ** 7;
    var rand2 = [_]u8{0x44} ** 7;
    var pkt = PacketContent{
        .rand1 = &rand1,
        .flags = 0,
        .from = null,
        .from_short = null,
        .message = null,
        .messages = null,
        .address = null,
        .priority_address = null,
        .seqno = null,
        .confirm_seqno = null,
        .recv_addr_list_version = null,
        .recv_priority_addr_list_version = null,
        .reinit_date = 1000,
        .dst_reinit_date = 999,
        .signature = null,
        .rand2 = &rand2,
    };
    pkt.flags = pkt.buildFlags();
    var buf: [32]u8 = undefined;
    try pkt.encodeToBuf(&buf);
    const decoded = try PacketContent.decodeFromBuf(testing.allocator, &buf);
    defer decoded.deinit(testing.allocator);
    try testing.expectEqual(@as(?i32, 1000), decoded.reinit_date);
    try testing.expectEqual(@as(?i32, 999), decoded.dst_reinit_date);
}

test "PacketContent decodeFromBuf with nop message" {
    var rand1 = [_]u8{0x55} ** 7;
    var rand2 = [_]u8{0x66} ** 7;
    var pkt = PacketContent{
        .rand1 = &rand1,
        .flags = 0,
        .from = null,
        .from_short = null,
        .message = Message{ .nop = NopMessage{} },
        .messages = null,
        .address = null,
        .priority_address = null,
        .seqno = null,
        .confirm_seqno = null,
        .recv_addr_list_version = null,
        .recv_priority_addr_list_version = null,
        .reinit_date = null,
        .dst_reinit_date = null,
        .signature = null,
        .rand2 = &rand2,
    };
    pkt.flags = pkt.buildFlags();
    var buf: [28]u8 = undefined;
    try pkt.encodeToBuf(&buf);
    const decoded = try PacketContent.decodeFromBuf(testing.allocator, &buf);
    defer decoded.deinit(testing.allocator);
    try testing.expect(decoded.message != null);
    try testing.expect(decoded.message.? == .nop);
}

// ── encodeToBuf error path tests ─────────────────────────────────────────────

test "PublicKey encodeToBuf BufferTooSmall" {
    var buf: [PublicKeyEncodedSize - 1]u8 = undefined;
    try testing.expectError(Error.BufferTooSmall, (PublicKey{ .key = [_]u8{0} ** 32 }).encodeToBuf(&buf));
}

test "AddressUDP encodeToBuf BufferTooSmall" {
    var buf: [AddressUDPEncodedSize - 1]u8 = undefined;
    try testing.expectError(Error.BufferTooSmall, (AddressUDP{ .ip = 0, .port = 0 }).encodeToBuf(&buf));
}

test "NopMessage encodeToBuf BufferTooSmall" {
    var buf: [NopMessageEncodedSize - 1]u8 = undefined;
    try testing.expectError(Error.BufferTooSmall, (NopMessage{}).encodeToBuf(&buf));
}

test "AddressList encodeToBuf BufferTooSmall" {
    const udp = AddressUDP{ .ip = 0, .port = 0 };
    var addrs = [_]Address{.{ .udp = udp }};
    const list = AddressList{ .addrs = &addrs, .version = 0, .reinit_date = 0, .priority = 0, .expire_at = 0 };
    // list.encodedSize() = 40; pass a 10-byte buf
    var buf: [10]u8 = undefined;
    try testing.expectError(Error.BufferTooSmall, list.encodeToBuf(&buf));
}

test "AddressList encodeToBuf MessageTooLarge" {
    // 9 UDP addresses: encodedSize = 12 + 9*12 + 16 = 136 > AddressListEncodedSizeMax (128)
    const udp = AddressUDP{ .ip = 0, .port = 0 };
    var addrs = [_]Address{.{ .udp = udp }} ** 9;
    const list = AddressList{ .addrs = &addrs, .version = 0, .reinit_date = 0, .priority = 0, .expire_at = 0 };
    var buf: [200]u8 = undefined;
    try testing.expectError(Error.MessageTooLarge, list.encodeToBuf(&buf));
}

test "CustomMessage encodeToBuf MessageTooLarge" {
    // data.len=1024: encodedSize = 4 + (4+1024) = 1032 > 1024
    var data = [_]u8{0} ** 1024;
    const msg = CustomMessage{ .data = &data };
    var buf: [2048]u8 = undefined;
    try testing.expectError(Error.MessageTooLarge, msg.encodeToBuf(&buf));
}

test "CustomMessage encodeToBuf BufferTooSmall" {
    var data = [_]u8{ 0x01, 0x02 };
    const msg = CustomMessage{ .data = &data }; // encodedSize = 8
    var buf: [7]u8 = undefined;
    try testing.expectError(Error.BufferTooSmall, msg.encodeToBuf(&buf));
}

test "QueryMessage encodeToBuf MessageTooLarge" {
    // query.len=985: encodedSize = 36 + (4+985+3) = 36+992 = 1028 > 1024
    var query = [_]u8{0} ** 985;
    const msg = QueryMessage{ .query_id = [_]u8{0} ** 32, .query = &query };
    var buf: [2048]u8 = undefined;
    try testing.expectError(Error.MessageTooLarge, msg.encodeToBuf(&buf));
}

test "AnswerMessage encodeToBuf MessageTooLarge" {
    // answer.len=8153: encodedSize = 36 + (4+8153+3) = 36+8160 = 8196 > 8192
    var answer = [_]u8{0} ** 8153;
    const msg = AnswerMessage{ .query_id = [_]u8{0} ** 32, .answer = &answer };
    var buf: [10000]u8 = undefined;
    try testing.expectError(Error.MessageTooLarge, msg.encodeToBuf(&buf));
}

test "PartMessage encodeToBuf total_size too large" {
    var data = [_]u8{};
    const msg = PartMessage{ .hash = [_]u8{0} ** 32, .total_size = 8193, .offset = 0, .data = &data };
    var buf: [1024]u8 = undefined;
    try testing.expectError(Error.MessageTooLarge, msg.encodeToBuf(&buf));
}

test "PartMessage encodeToBuf encodedSize exceeds MTU" {
    // data.len=977: encodedSize = 44 + (4+977+3) = 44+984 = 1028 > 1024
    var data = [_]u8{0} ** 977;
    const msg = PartMessage{ .hash = [_]u8{0} ** 32, .total_size = 8192, .offset = 0, .data = &data };
    var buf: [2048]u8 = undefined;
    try testing.expectError(Error.MessageTooLarge, msg.encodeToBuf(&buf));
}

test "PartMessage encodeToBuf BufferTooSmall" {
    var data = [_]u8{};
    const msg = PartMessage{ .hash = [_]u8{0} ** 32, .total_size = 100, .offset = 0, .data = &data };
    // encodedSize = 48
    var buf: [47]u8 = undefined;
    try testing.expectError(Error.BufferTooSmall, msg.encodeToBuf(&buf));
}

test "PacketContent encodeToBuf InvalidData reinit_date without dst_reinit_date" {
    var rand1 = [_]u8{0} ** 7;
    var rand2 = [_]u8{0} ** 7;
    var pkt = PacketContent{
        .rand1 = &rand1,
        .flags = 0,
        .from = null,
        .from_short = null,
        .message = null,
        .messages = null,
        .address = null,
        .priority_address = null,
        .seqno = null,
        .confirm_seqno = null,
        .recv_addr_list_version = null,
        .recv_priority_addr_list_version = null,
        .reinit_date = 1000,
        .dst_reinit_date = null,
        .signature = null,
        .rand2 = &rand2,
    };
    pkt.flags = pkt.buildFlags();
    var buf: [100]u8 = undefined;
    try testing.expectError(Error.InvalidData, pkt.encodeToBuf(&buf));
}

test "PacketContent encodeToBuf BufferTooSmall" {
    var rand1 = [_]u8{0} ** 7;
    var rand2 = [_]u8{0} ** 7;
    var pkt = PacketContent{
        .rand1 = &rand1,
        .flags = 0,
        .from = null,
        .from_short = null,
        .message = null,
        .messages = null,
        .address = null,
        .priority_address = null,
        .seqno = null,
        .confirm_seqno = null,
        .recv_addr_list_version = null,
        .recv_priority_addr_list_version = null,
        .reinit_date = null,
        .dst_reinit_date = null,
        .signature = null,
        .rand2 = &rand2,
    };
    pkt.flags = pkt.buildFlags();
    // encodedSize = 20
    var buf: [10]u8 = undefined;
    try testing.expectError(Error.BufferTooSmall, pkt.encodeToBuf(&buf));
}
