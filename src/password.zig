//! 无回显密码输入（TTY 专用）。
//!
//! 仅支持交互式终端。非 TTY 环境（管道、CI）返回 `error.NotATty`。
//! 后续 Pro 版可加 `ZEN_PASSWORD` 环境变量或 `--password-file` 回退。

const std = @import("std");
const Io = std.Io;
const builtin = @import("builtin");

pub const Error = error{
    NotATty,
    EndOfStream,
    StreamTooLong,
} || Io.Cancelable || Io.Writer.Error || Io.Reader.DelimiterError || std.posix.TermiosGetError || std.posix.TermiosSetError || std.mem.Allocator.Error;

/// 从 stdin 读取一行密码（无回显），返回新分配的 []u8。
///
/// 调用方负责释放，并应使用 `std.crypto.secureZero` 清除内容后释放。
/// `prompt` 写到 stderr（避免污染 stdout）。
pub fn readPassword(
    io: Io,
    allocator: std.mem.Allocator,
    prompt: []const u8,
) Error![]u8 {
    const stdin_file = Io.File.stdin();

    // 1. 必须先判断 TTY：tcgetattr 在某些非 TTY fd 上会 panic（unexpectedErrno），
    //    所以不能裸调用。
    const is_tty = try stdin_file.isTty(io);
    if (!is_tty) return error.NotATty;

    const fd = stdin_file.handle;

    // 2. 保存原 termios，关闭 ECHO，开启 ECHONL（仍回显换行）
    const original = try std.posix.tcgetattr(fd);
    var noecho = original;
    noecho.lflag.ECHO = false;
    noecho.lflag.ECHOE = false;
    noecho.lflag.ECHOK = false;
    noecho.lflag.ECHONL = true;
    // 保持 ICANON=true：行缓冲，用户按 Enter 结束输入
    try std.posix.tcsetattr(fd, .FLUSH, noecho);
    defer std.posix.tcsetattr(fd, .NOW, original) catch {};

    // 3. 写 prompt 到 stderr
    var stderr_buf: [128]u8 = undefined;
    var stderr_fw: Io.File.Writer = .init(.stderr(), io, &stderr_buf);
    const stderr_w = &stderr_fw.interface;
    try stderr_w.writeAll(prompt);
    try stderr_w.flush();

    // 4. 从 stdin 读到换行
    var stdin_buf: [256]u8 = undefined;
    var stdin_fr: Io.File.Reader = .init(stdin_file, io, &stdin_buf);
    const reader = &stdin_fr.interface;
    // takeDelimiterExclusive 返回 reader 内部 buffer 的 slice，不含 '\n'。
    // EOF（无任何输入直接关闭）→ EndOfStream；超过 buffer → StreamTooLong。
    const pw = try reader.takeDelimiterExclusive('\n');

    // 5. 复制到 allocator 拥有的缓冲，清除内部 buffer（安全考虑）
    const owned = try allocator.dupe(u8, pw);
    @memset(stdin_buf[0..], 0);
    return owned;
}

// ----------------------------------------------------------------------------
// 测试
// ----------------------------------------------------------------------------

test "非 TTY 环境 → NotATty" {
    // 测试运行时 stdin 不是 TTY
    const io = std.testing.io;
    try std.testing.expectError(
        error.NotATty,
        readPassword(io, std.testing.allocator, "prompt: "),
    );
}

// 真实 TTY 交互路径无法在自动化测试中验证，需手动测：
//   echo -n "mypassword" | zig build run -- …  → NotATty
//   在真实终端运行 → 正常无回显输入
