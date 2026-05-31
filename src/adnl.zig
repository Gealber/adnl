const std = @import("std");
const log = std.log.scoped(.adnl);
const Io = std.Io;
const Allocator = std.mem.Allocator;
const Ed25519 = std.crypto.sign.Ed25519;
const Sha256 = std.crypto.hash.sha2.Sha256;

pub const tlbSchemas = @import("tl.zig");

// external deps
const tlb = @import("tlb");

const NodeIDFilename = "node.id";

pub const Node = struct {
    keypair: Ed25519.KeyPair,
    short_id: [32]u8,

    const Self = @This();

    pub fn init(io: Io) !Self {
        // read/generate key pair as node id.
        const keypair = try genKeypair(io, NodeIDFilename);
        const short_id = try computeShortID(keypair);
        return .{ .keypair = keypair, .short_id = short_id };
    }

    pub fn start() void {}

    pub fn shutdown() void {}

    // computes the node short id
    fn computeShortID(keypair: Ed25519.KeyPair) ![32]u8 {
        // encode public key with as TL object
        var pk_buf_tl: [tlbSchemas.PublicKeyEncodedSize]u8 = undefined;
        const pk = tlbSchemas.PublicKey{ .key = keypair.public_key.toBytes() };
        try pk.encodeToBuf(&pk_buf_tl);

        // use the hash of the serialized PublicKey TL object
        var short_id: [32]u8 = undefined;
        Sha256.hash(&pk_buf_tl, &short_id, .{});

        return short_id;
    }

    // genKeypair read/write a ED25519 key pair from/to a file.
    fn genKeypair(io: Io, filename: []const u8) !Ed25519.KeyPair {
        // check if node id exists
        var genkey: bool = true;
        const cwd = Io.Dir.cwd();
        const id_file = cwd.createFile(io, filename, .{ .exclusive = true }) catch |err| switch (err) {
            error.PathAlreadyExists => blk: {
                genkey = false;
                break :blk try cwd.openFile(io, filename, .{ .mode = .read_only });
            },
            else => return err,
        };
        defer id_file.close(io);

        if (genkey) {
            const keypair = Ed25519.KeyPair.generate(io);
            var file_writer = id_file.writer(io, &.{});
            const writer = &file_writer.interface;
            _ = try writer.write(keypair.secret_key.toBytes()[0..Ed25519.SecretKey.encoded_length]);

            return keypair;
        } else {
            var file_reader = id_file.reader(io, &.{});
            const reader = &file_reader.interface;

            var buf: [Ed25519.SecretKey.encoded_length]u8 = undefined;
            try reader.readSliceAll(&buf);
            const secret_key = try Ed25519.SecretKey.fromBytes(buf);
            const keypair = try Ed25519.KeyPair.fromSecretKey(secret_key);

            return keypair;
        }
    }
};
