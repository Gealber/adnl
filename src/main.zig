const std = @import("std");
const Io = std.Io;
const log = std.log.scoped(.main);

const adnl = @import("adnl");

pub fn main(init: std.process.Init) !void {
    const node = try adnl.Node.init(init.io);
    const public_key_str = std.fmt.bytesToHex(&node.keypair.public_key.toBytes(), .lower);
    const short_id_str = std.fmt.bytesToHex(&node.short_id, .lower);
    log.info("node initialized", .{});
    log.info("public_key: {s} node_id: {s}", .{ public_key_str, short_id_str });

    const udp = adnl.tlbSchemas.AddressUDP{
        .ip = 16909060, // 1.2.3.4 ip
        .port = 8080,
    };

    const quic = adnl.tlbSchemas.AddressQuic{
        .ip = 840490418, //  ip
        .port = 8081,
    };

    const ts: i64 = Io.Timestamp.now(init.io, .real).toSeconds();

    var addrs = [_]adnl.tlbSchemas.Address{
        .{ .udp = udp },
        .{ .quic = quic },
    };
    var list = adnl.tlbSchemas.AddressList{
        .addrs = &addrs,

        .version = @intCast(ts),
        .reinit_date = @intCast(ts),
        .priority = 1,
        .expire_at = @intCast(ts),
    };
    const size = list.encodedSize();

    var buf: [adnl.tlbSchemas.AddressListEncodedSizeMax]u8 = undefined;
    try list.encodeToBuf(buf[0..size]);

    const data_hex = std.fmt.bytesToHex(buf, .lower);
    log.info("address list encoded: {s} with timestamp: {d} and priority: 1", .{ data_hex[0 .. size * 2], ts });
}
