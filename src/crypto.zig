//! ChaCha20-Poly1305 加密/解密核心。
//!
//! 密文格式（README 规定）：
//!   magic(4) | version(1) | salt(16) | nonce(12) | ciphertext+tag
//!
//! 其中 tag 是 16 字节，附在密文末尾。magic+version 作为 AEAD associated data，
//! 防止头部被替换。

const std = @import("std");
const Io = std.Io;
const ChaCha20Poly1305 = std.crypto.aead.chacha_poly.ChaCha20Poly1305;
const kdf = @import("kdf.zig");

pub const MAGIC: [4]u8 = .{ 'Z', 'E', 'N', '1' };
pub const VERSION: u8 = 1;

/// 头部固定长度：magic(4) + version(1) + salt(16) + nonce(12) = 33
pub const HEADER_LEN: usize = MAGIC.len + 1 + kdf.SALT_LEN + ChaCha20Poly1305.nonce_length;

pub const Error = error{
    InvalidMagic,
    UnsupportedVersion,
    Truncated,
    AuthenticationFailed,
    OutOfMemory,
} || kdf.Error;

/// 加密：返回完整密文（header + ciphertext + tag），调用方负责释放。
pub fn encrypt(
    io: Io,
    allocator: std.mem.Allocator,
    plaintext: []const u8,
    password: []const u8,
    iterations: u32,
) Error![]u8 {
    // 1. 生成随机 salt 和 nonce（0.16.0：CSPRNG 走 Io.random）
    var salt: [kdf.SALT_LEN]u8 = undefined;
    var nonce: [ChaCha20Poly1305.nonce_length]u8 = undefined;
    io.random(&salt);
    io.random(&nonce);

    // 2. 派生密钥
    var key: [kdf.KEY_LEN]u8 = undefined;
    defer std.crypto.secureZero(u8, &key);
    try kdf.deriveKey(&key, password, salt, iterations);

    // 3. AEAD 加密。ad = magic ++ version，绑定头部到密文。
    var ad: [MAGIC.len + 1]u8 = undefined;
    @memcpy(ad[0..MAGIC.len], &MAGIC);
    ad[MAGIC.len] = VERSION;

    const ct_len = plaintext.len;
    const out = try allocator.alloc(u8, HEADER_LEN + ct_len + ChaCha20Poly1305.tag_length);
    errdefer allocator.free(out);

    const ct = out[HEADER_LEN .. HEADER_LEN + ct_len];
    var tag: [ChaCha20Poly1305.tag_length]u8 = undefined;
    ChaCha20Poly1305.encrypt(ct, &tag, plaintext, &ad, nonce, key);

    // 4. 拼接：magic | version | salt | nonce | ct | tag
    @memcpy(out[0..MAGIC.len], &MAGIC);
    out[MAGIC.len] = VERSION;
    @memcpy(out[MAGIC.len + 1 ..][0..kdf.SALT_LEN], &salt);
    @memcpy(out[MAGIC.len + 1 + kdf.SALT_LEN ..][0..ChaCha20Poly1305.nonce_length], &nonce);
    // ct 已就位
    @memcpy(out[HEADER_LEN + ct_len ..][0..ChaCha20Poly1305.tag_length], &tag);

    return out;
}

/// 解密：返回明文（新分配，调用方负责释放）。
/// 错误密码或密文被篡改 → `error.AuthenticationFailed`。
pub fn decrypt(
    io: Io,
    allocator: std.mem.Allocator,
    ciphertext: []const u8,
    password: []const u8,
    iterations: u32,
) Error![]u8 {
    _ = io; // 当前实现不使用 io（解密无随机数需求）；保留参数以与 encrypt 对称，且未来 Argon2 需要。
    if (ciphertext.len < HEADER_LEN + ChaCha20Poly1305.tag_length) return error.Truncated;

    // 1. 校验 magic
    if (!std.mem.eql(u8, ciphertext[0..MAGIC.len], &MAGIC)) return error.InvalidMagic;

    // 2. 校验 version
    const version = ciphertext[MAGIC.len];
    if (version != VERSION) return error.UnsupportedVersion;

    // 3. 取 salt / nonce / ct / tag
    const salt: [kdf.SALT_LEN]u8 = ciphertext[MAGIC.len + 1 ..][0..kdf.SALT_LEN].*;
    const nonce: [ChaCha20Poly1305.nonce_length]u8 = ciphertext[MAGIC.len + 1 + kdf.SALT_LEN ..][0..ChaCha20Poly1305.nonce_length].*;
    const ct_len = ciphertext.len - HEADER_LEN - ChaCha20Poly1305.tag_length;
    const ct = ciphertext[HEADER_LEN .. HEADER_LEN + ct_len];
    const tag: [ChaCha20Poly1305.tag_length]u8 = ciphertext[HEADER_LEN + ct_len ..][0..ChaCha20Poly1305.tag_length].*;

    // 4. 派生密钥
    var key: [kdf.KEY_LEN]u8 = undefined;
    defer std.crypto.secureZero(u8, &key);
    try kdf.deriveKey(&key, password, salt, iterations);

    // 5. AEAD 解密（内部常量时间比较 tag）
    var ad: [MAGIC.len + 1]u8 = undefined;
    @memcpy(ad[0..MAGIC.len], &MAGIC);
    ad[MAGIC.len] = VERSION;

    const pt = try allocator.alloc(u8, ct_len);
    errdefer allocator.free(pt);
    // 注意：decrypt 失败时 pt 内容未定义；我们直接 return error，不读 pt。
    try ChaCha20Poly1305.decrypt(pt, ct, tag, &ad, nonce, key);

    return pt;
}

// ----------------------------------------------------------------------------
// 测试
// ----------------------------------------------------------------------------

const testing = std.testing;

fn testIo() Io {
    return testing.io;
}

test "往返：encrypt → decrypt 还原明文" {
    const io = testIo();
    const plaintext = "the quick brown fox jumps over the lazy dog";
    const password = "correct horse battery staple";

    const ct = try encrypt(io, testing.allocator, plaintext, password, 1000);
    defer testing.allocator.free(ct);
    const pt = try decrypt(io, testing.allocator, ct, password, 1000);
    defer testing.allocator.free(pt);

    try testing.expectEqualStrings(plaintext, pt);
}

test "错误密码 → AuthenticationFailed（不崩溃）" {
    const io = testIo();
    const plaintext = "secret";
    const ct = try encrypt(io, testing.allocator, plaintext, "right password", 1000);
    defer testing.allocator.free(ct);

    try testing.expectError(
        error.AuthenticationFailed,
        decrypt(io, testing.allocator, ct, "wrong password", 1000),
    );
}

test "错误 magic → InvalidMagic" {
    const io = testIo();
    const ct = try encrypt(io, testing.allocator, "x", "p", 1000);
    defer testing.allocator.free(ct);

    var corrupted = try testing.allocator.dupe(u8, ct);
    defer testing.allocator.free(corrupted);
    corrupted[0] = 'X'; // 篡改 magic 首字节

    try testing.expectError(error.InvalidMagic, decrypt(io, testing.allocator, corrupted, "p", 1000));
}

test "错误 version → UnsupportedVersion" {
    const io = testIo();
    const ct = try encrypt(io, testing.allocator, "x", "p", 1000);
    defer testing.allocator.free(ct);

    var corrupted = try testing.allocator.dupe(u8, ct);
    defer testing.allocator.free(corrupted);
    corrupted[MAGIC.len] = 99; // 篡改 version

    try testing.expectError(error.UnsupportedVersion, decrypt(io, testing.allocator, corrupted, "p", 1000));
}

test "截断 → Truncated" {
    const io = testIo();
    // 构造一个长度恰好 = HEADER_LEN + tag_length - 1 的垃圾输入
    const too_short = try testing.allocator.alloc(u8, HEADER_LEN + ChaCha20Poly1305.tag_length - 1);
    defer testing.allocator.free(too_short);
    @memset(too_short, 0);

    try testing.expectError(error.Truncated, decrypt(io, testing.allocator, too_short, "p", 1000));
}

test "密文篡改 1 字节 → AuthenticationFailed" {
    const io = testIo();
    const ct = try encrypt(io, testing.allocator, "some plaintext", "p", 1000);
    defer testing.allocator.free(ct);

    var corrupted = try testing.allocator.dupe(u8, ct);
    defer testing.allocator.free(corrupted);
    // 翻转密文区第一字节（HEADER_LEN 处）
    corrupted[HEADER_LEN] ^= 0xFF;

    try testing.expectError(error.AuthenticationFailed, decrypt(io, testing.allocator, corrupted, "p", 1000));
}

test "tag 篡改 → AuthenticationFailed" {
    const io = testIo();
    const ct = try encrypt(io, testing.allocator, "some plaintext", "p", 1000);
    defer testing.allocator.free(ct);

    var corrupted = try testing.allocator.dupe(u8, ct);
    defer testing.allocator.free(corrupted);
    // 翻转 tag 末字节
    corrupted[corrupted.len - 1] ^= 0xFF;

    try testing.expectError(error.AuthenticationFailed, decrypt(io, testing.allocator, corrupted, "p", 1000));
}

test "空明文往返" {
    const io = testIo();
    const ct = try encrypt(io, testing.allocator, "", "p", 1000);
    defer testing.allocator.free(ct);
    // 空明文 → 密文长度 = HEADER_LEN + 0 + tag_length
    try testing.expectEqual(@as(usize, HEADER_LEN + ChaCha20Poly1305.tag_length), ct.len);

    const pt = try decrypt(io, testing.allocator, ct, "p", 1000);
    defer testing.allocator.free(pt);
    try testing.expectEqual(@as(usize, 0), pt.len);
}

test "大输入往返（64KB）" {
    const io = testIo();
    const plaintext = try testing.allocator.alloc(u8, 64 * 1024);
    defer testing.allocator.free(plaintext);
    for (plaintext, 0..) |*b, i| b.* = @truncate(i);

    const ct = try encrypt(io, testing.allocator, plaintext, "p", 1000);
    defer testing.allocator.free(ct);
    const pt = try decrypt(io, testing.allocator, ct, "p", 1000);
    defer testing.allocator.free(pt);

    try testing.expectEqualSlices(u8, plaintext, pt);
}

test "不同次 encrypt 产生不同密文（随机 salt+nonce）" {
    const io = testIo();
    const ct1 = try encrypt(io, testing.allocator, "same", "p", 1000);
    defer testing.allocator.free(ct1);
    const ct2 = try encrypt(io, testing.allocator, "same", "p", 1000);
    defer testing.allocator.free(ct2);

    // 长度相同但内容应不同（极大概率）
    try testing.expectEqual(ct1.len, ct2.len);
    try testing.expect(!std.mem.eql(u8, ct1, ct2));
}

test "header 作为 associated data：篡改 version 但 magic 不变会被发现" {
    // 注：version 字段在 decrypt 中已显式校验，但即便绕过显式校验，
    // AEAD 的 ad 绑定也会让篡改后的密文无法通过 tag 校验。
    // 这里通过显式校验路径验证。
    const io = testIo();
    const ct = try encrypt(io, testing.allocator, "x", "p", 1000);
    defer testing.allocator.free(ct);

    var corrupted = try testing.allocator.dupe(u8, ct);
    defer testing.allocator.free(corrupted);
    corrupted[MAGIC.len] = 2; // 假设的未来版本号

    try testing.expectError(error.UnsupportedVersion, decrypt(io, testing.allocator, corrupted, "p", 1000));
}
