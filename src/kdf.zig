//! PBKDF2-SHA256 密码派生。
//!
//! 纯计算，无 allocator、无 Io。调用方负责 `std.crypto.secureZero` 派生出的密钥缓冲。

const std = @import("std");
const pbkdf2 = std.crypto.pwhash.pbkdf2;
const HmacSha256 = std.crypto.auth.hmac.sha2.HmacSha256;

pub const SALT_LEN: usize = 16;
pub const KEY_LEN: usize = 32;

/// 默认迭代次数。README 写 100_000，但 2026 年 OWASP 建议 PBKDF2-SHA256 ≥ 200k。
/// 后续 config 可覆盖。
pub const DEFAULT_ITERATIONS: u32 = 200_000;

pub const Error = std.crypto.errors.WeakParametersError || std.crypto.errors.OutputTooLongError;

/// 用密码 + salt 派生 32 字节密钥。
///
/// `dk` 必须是 32 字节。`iterations` 必须 > 0，否则返回 `error.WeakParameters`。
pub fn deriveKey(
    dk: *[KEY_LEN]u8,
    password: []const u8,
    salt: [SALT_LEN]u8,
    iterations: u32,
) Error!void {
    try pbkdf2(dk, password, &salt, iterations, HmacSha256);
}

// ----------------------------------------------------------------------------
// 测试
// ----------------------------------------------------------------------------

test "deriveKey 确定性：相同输入 → 相同输出" {
    const password = "hunter2";
    const salt: [SALT_LEN]u8 = .{ 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16 };
    var dk1: [KEY_LEN]u8 = undefined;
    var dk2: [KEY_LEN]u8 = undefined;
    defer std.crypto.secureZero(u8, &dk1);
    defer std.crypto.secureZero(u8, &dk2);

    try deriveKey(&dk1, password, salt, 1000);
    try deriveKey(&dk2, password, salt, 1000);
    try std.testing.expectEqualSlices(u8, &dk1, &dk2);
}

test "deriveKey 不同 salt → 不同输出" {
    const password = "hunter2";
    const salt1: [SALT_LEN]u8 = .{ 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16 };
    const salt2: [SALT_LEN]u8 = .{ 16, 15, 14, 13, 12, 11, 10, 9, 8, 7, 6, 5, 4, 3, 2, 1 };
    var dk1: [KEY_LEN]u8 = undefined;
    var dk2: [KEY_LEN]u8 = undefined;
    defer std.crypto.secureZero(u8, &dk1);
    defer std.crypto.secureZero(u8, &dk2);

    try deriveKey(&dk1, password, salt1, 1000);
    try deriveKey(&dk2, password, salt2, 1000);
    try std.testing.expect(!std.mem.eql(u8, &dk1, &dk2));
}

test "deriveKey 不同 password → 不同输出" {
    const salt: [SALT_LEN]u8 = .{ 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16 };
    var dk1: [KEY_LEN]u8 = undefined;
    var dk2: [KEY_LEN]u8 = undefined;
    defer std.crypto.secureZero(u8, &dk1);
    defer std.crypto.secureZero(u8, &dk2);

    try deriveKey(&dk1, "password1", salt, 1000);
    try deriveKey(&dk2, "password2", salt, 1000);
    try std.testing.expect(!std.mem.eql(u8, &dk1, &dk2));
}

test "deriveKey iterations < 1 → WeakParameters" {
    var dk: [KEY_LEN]u8 = undefined;
    const salt: [SALT_LEN]u8 = .{0} ** SALT_LEN;
    try std.testing.expectError(error.WeakParameters, deriveKey(&dk, "x", salt, 0));
}

test "deriveKey 输出长度 = KEY_LEN (32)" {
    var dk: [KEY_LEN]u8 = undefined;
    defer std.crypto.secureZero(u8, &dk);
    const salt: [SALT_LEN]u8 = .{0} ** SALT_LEN;
    try deriveKey(&dk, "test", salt, 1);
    // 全零 salt + 弱密码 + 1 轮 不应产生全零输出
    const all_zero = blk: {
        for (dk) |b| if (b != 0) break :blk false;
        break :blk true;
    };
    try std.testing.expect(!all_zero);
}
