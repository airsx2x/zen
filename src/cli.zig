//! zen CLI 命令分发与实现。
//!
//! 5 个核心命令：init / encrypt / decrypt / use / run

const std = @import("std");
const Io = std.Io;
const crypto = @import("crypto.zig");
const env = @import("env.zig");
const config = @import("config.zig");
const password = @import("password.zig");

pub const Error = error{
    MissingCommand,
    InvalidCommand,
    MissingArgument,
    MissingSeparator,
    PasswordMismatch,
    FileNotFound,
    AlreadyInitialized,
    UnknownEnvironment,
} || crypto.Error || env.ParseError || config.ParseError || password.Error;

const CONFIG_PATH = ".zen/config.toml";
const ZEN_DIR = ".zen";

/// CLI 入口。
pub fn run(init: std.process.Init) anyerror!void {
    const io = init.io;
    const args = try init.minimal.args.toSlice(init.arena.allocator());

    if (args.len < 2) {
        printUsage(io);
        std.process.exit(1);
    }

    const cmd = args[1];
    if (std.mem.eql(u8, cmd, "init")) {
        return cmdInit(io, init.gpa);
    } else if (std.mem.eql(u8, cmd, "encrypt")) {
        if (args.len < 3) return error.MissingArgument;
        return cmdEncrypt(io, init.gpa, args[2]);
    } else if (std.mem.eql(u8, cmd, "decrypt")) {
        if (args.len < 3) return error.MissingArgument;
        return cmdDecrypt(io, init.gpa, args[2]);
    } else if (std.mem.eql(u8, cmd, "use")) {
        if (args.len < 3) return error.MissingArgument;
        return cmdUse(io, init.gpa, args[2]);
    } else if (std.mem.eql(u8, cmd, "run")) {
        return cmdRun(init, args);
    } else {
        printErr(io, "unknown command: {s}\n", .{cmd});
        printUsage(io);
        std.process.exit(1);
    }
}

fn cmdInit(io: Io, allocator: std.mem.Allocator) anyerror!void {
    const cwd = Io.Dir.cwd();

    // 检查是否已初始化
    cwd.access(io, CONFIG_PATH, .{}) catch |err| switch (err) {
        error.FileNotFound => {},
        else => return error.FileNotFound,
    };
    if (cwd.access(io, CONFIG_PATH, .{})) |_| {
        printErr(io, "zen already initialized ({s} exists)\n", .{CONFIG_PATH});
        std.process.exit(1);
    } else |_| {}

    // 创建 .zen/ 目录
    try cwd.createDirPath(io, ZEN_DIR);

    // 生成默认配置
    var cfg = try config.Config.default(allocator);
    defer cfg.deinit(allocator);

    var buf: [512]u8 = undefined;
    var fw: Io.Writer = .fixed(&buf);
    try config.serialize(&fw, cfg);
    const content = buf[0..fw.end];

    // 用 exclusive 避免覆盖
    cwd.writeFile(io, .{
        .sub_path = CONFIG_PATH,
        .data = content,
        .flags = .{ .exclusive = true },
    }) catch |err| switch (err) {
        error.PathAlreadyExists => {
            printErr(io, "zen already initialized\n", .{});
            std.process.exit(1);
        },
        else => return error.FileNotFound,
    };

    printOut(io, "initialized zen ({s})\n", .{CONFIG_PATH});
    printOut(io, "edit {s} to add environments, then run 'zen encrypt .env'\n", .{CONFIG_PATH});
}

fn cmdEncrypt(io: Io, allocator: std.mem.Allocator, file_path: []const u8) anyerror!void {
    const cwd = Io.Dir.cwd();

    // 读 config 获取 iterations
    var cfg = try loadConfig(io, allocator);
    defer cfg.deinit(allocator);

    // 读明文 .env
    const plaintext = cwd.readFileAlloc(io, file_path, allocator, .unlimited) catch |err| switch (err) {
        error.FileNotFound => {
            printErr(io, "file not found: {s}\n", .{file_path});
            std.process.exit(1);
        },
        else => return error.FileNotFound,
    };
    defer allocator.free(plaintext);

    // 提示密码 + 确认
    const pw = try promptPasswordConfirmed(io, allocator);
    defer {
        std.crypto.secureZero(u8, pw);
        allocator.free(pw);
    }

    // 加密
    const ciphertext = try crypto.encrypt(io, allocator, plaintext, pw, cfg.kdf_params_iterations);
    defer allocator.free(ciphertext);

    // 推断环境名并写 .env.<env>.enc
    const env_name = envNameFromPath(file_path);
    const out_path = try std.fmt.allocPrint(allocator, ".env.{s}.enc", .{env_name});
    defer allocator.free(out_path);

    try cwd.writeFile(io, .{
        .sub_path = out_path,
        .data = ciphertext,
    });

    printOut(io, "encrypted {s} → {s}\n", .{ file_path, out_path });
}

fn cmdDecrypt(io: Io, allocator: std.mem.Allocator, file_path: []const u8) anyerror!void {
    const cwd = Io.Dir.cwd();

    var cfg = try loadConfig(io, allocator);
    defer cfg.deinit(allocator);

    const ciphertext = cwd.readFileAlloc(io, file_path, allocator, .unlimited) catch |err| switch (err) {
        error.FileNotFound => {
            printErr(io, "file not found: {s}\n", .{file_path});
            std.process.exit(1);
        },
        else => return error.FileNotFound,
    };
    defer allocator.free(ciphertext);

    const pw = try promptPassword(io, allocator, "Password: ");
    defer {
        std.crypto.secureZero(u8, pw);
        allocator.free(pw);
    }

    const plaintext = crypto.decrypt(io, allocator, ciphertext, pw, cfg.kdf_params_iterations) catch |err| switch (err) {
        error.AuthenticationFailed => {
            printErr(io, "wrong password or corrupted file\n", .{});
            std.process.exit(1);
        },
        else => return err,
    };
    defer allocator.free(plaintext);

    // 写 stdout
    var stdout_buf: [4096]u8 = undefined;
    var stdout_fw: Io.File.Writer = .init(.stdout(), io, &stdout_buf);
    const w = &stdout_fw.interface;
    try w.writeAll(plaintext);
    try w.flush();
}

fn cmdUse(io: Io, allocator: std.mem.Allocator, env_name: []const u8) anyerror!void {
    var cfg = try loadConfig(io, allocator);
    defer cfg.deinit(allocator);

    // 校验 env ∈ environments
    var found = false;
    for (cfg.environments) |e| {
        if (std.mem.eql(u8, e, env_name)) {
            found = true;
            break;
        }
    }
    if (!found) {
        printErr(io, "unknown environment: {s}\n", .{env_name});
        printErr(io, "available: ", .{});
        for (cfg.environments, 0..) |e, i| {
            if (i > 0) printErr(io, ", ", .{});
            printErr(io, "{s}", .{e});
        }
        printErr(io, "\n", .{});
        std.process.exit(1);
    }

    // 释放旧的 current，复制新的
    allocator.free(cfg.current);
    cfg.current = try allocator.dupe(u8, env_name);

    try saveConfig(io, allocator, cfg);
    printOut(io, "switched to {s}\n", .{env_name});
}

fn cmdRun(init: std.process.Init, args: []const [:0]const u8) anyerror!void {
    const io = init.io;
    const allocator = init.gpa;
    const cwd = Io.Dir.cwd();

    // 找 "--" 分隔符
    var sep_idx: usize = 2;
    while (sep_idx < args.len) : (sep_idx += 1) {
        if (std.mem.eql(u8, args[sep_idx], "--")) break;
    }
    if (sep_idx >= args.len) return error.MissingSeparator;

    const child_argv = args[sep_idx + 1 ..];
    if (child_argv.len == 0) return error.MissingArgument;

    // 读 config 获取 current 环境
    var cfg = try loadConfig(io, allocator);
    defer cfg.deinit(allocator);

    // 读 .env.<current>.enc
    const enc_path = try std.fmt.allocPrint(allocator, ".env.{s}.enc", .{cfg.current});
    defer allocator.free(enc_path);

    const ciphertext = cwd.readFileAlloc(io, enc_path, allocator, .unlimited) catch |err| switch (err) {
        error.FileNotFound => {
            printErr(io, "encrypted env not found: {s}\n", .{enc_path});
            printErr(io, "run 'zen encrypt .env.{s}' first\n", .{cfg.current});
            std.process.exit(1);
        },
        else => return error.FileNotFound,
    };
    defer allocator.free(ciphertext);

    const pw = try promptPassword(io, allocator, "Password: ");
    defer {
        std.crypto.secureZero(u8, pw);
        allocator.free(pw);
    }

    const plaintext = crypto.decrypt(io, allocator, ciphertext, pw, cfg.kdf_params_iterations) catch |err| switch (err) {
        error.AuthenticationFailed => {
            printErr(io, "wrong password or corrupted file\n", .{});
            std.process.exit(1);
        },
        else => return err,
    };
    defer allocator.free(plaintext);

    // 解析 .env
    var env_file = try env.parse(allocator, plaintext);
    defer env_file.deinit();

    // 克隆父进程 env map，注入解密后的变量
    var env_map = try init.environ_map.clone(allocator);
    defer env_map.deinit();
    for (env_file.entries) |entry| {
        try env_map.put(entry.key, entry.value);
    }

    // spawn 子进程
    var child = std.process.spawn(io, .{
        .argv = child_argv,
        .environ_map = &env_map,
        .stdin = .inherit,
        .stdout = .inherit,
        .stderr = .inherit,
    }) catch |err| {
        printErr(io, "failed to spawn {s}: {s}\n", .{ child_argv[0], @errorName(err) });
        std.process.exit(1);
    };

    const term = try child.wait(io);
    switch (term) {
        .exited => |code| std.process.exit(code),
        .signal => |sig| std.process.exit(128 + @as(u8, @intCast(@intFromEnum(sig)))),
        .stopped, .unknown => std.process.exit(1),
    }
}

// ----------------------------------------------------------------------------
// 辅助函数
// ----------------------------------------------------------------------------

fn loadConfig(io: Io, allocator: std.mem.Allocator) anyerror!config.Config {
    const cwd = Io.Dir.cwd();
    const content = cwd.readFileAlloc(io, CONFIG_PATH, allocator, .unlimited) catch |err| switch (err) {
        error.FileNotFound => {
            printErr(io, "zen not initialized: {s} not found\n", .{CONFIG_PATH});
            printErr(io, "run 'zen init' first\n", .{});
            std.process.exit(1);
        },
        else => return error.FileNotFound,
    };
    defer allocator.free(content);

    return config.parse(allocator, content) catch |err| {
        printErr(io, "invalid config {s}: {s}\n", .{ CONFIG_PATH, @errorName(err) });
        std.process.exit(1);
    };
}

fn saveConfig(io: Io, allocator: std.mem.Allocator, cfg: config.Config) anyerror!void {
    var buf: [1024]u8 = undefined;
    var fw: Io.Writer = .fixed(&buf);
    try config.serialize(&fw, cfg);
    const content = buf[0..fw.end];

    const cwd = Io.Dir.cwd();
    cwd.writeFile(io, .{
        .sub_path = CONFIG_PATH,
        .data = content,
    }) catch return error.FileNotFound;
    _ = allocator; // 目前未直接使用，保留以匹配接口
}

fn promptPassword(io: Io, allocator: std.mem.Allocator, prompt: []const u8) anyerror![]u8 {
    return password.readPassword(io, allocator, prompt) catch |err| switch (err) {
        error.NotATty => {
            printErr(io, "interactive terminal required for password input\n", .{});
            std.process.exit(1);
        },
        else => return err,
    };
}

fn promptPasswordConfirmed(io: Io, allocator: std.mem.Allocator) anyerror![]u8 {
    const pw1 = try promptPassword(io, allocator, "Password: ");
    errdefer {
        std.crypto.secureZero(u8, pw1);
        allocator.free(pw1);
    }
    const pw2 = try promptPassword(io, allocator, "Confirm: ");
    defer {
        std.crypto.secureZero(u8, pw2);
        allocator.free(pw2);
    }
    if (!std.mem.eql(u8, pw1, pw2)) {
        std.crypto.secureZero(u8, pw1);
        allocator.free(pw1);
        printErr(io, "passwords do not match\n", .{});
        std.process.exit(1);
    }
    return pw1;
}

/// 从文件路径推断环境名：
///   .env → dev
///   .env.staging → staging
///   .env.dev.enc → dev
///   .env.production.enc → production
fn envNameFromPath(path: []const u8) []const u8 {
    if (std.mem.startsWith(u8, path, ".env.")) {
        const rest = path[".env.".len..];
        if (std.mem.endsWith(u8, rest, ".enc")) {
            return rest[0 .. rest.len - 4];
        }
        return rest;
    }
    return "dev"; // .env → dev
}

fn printErr(io: Io, comptime fmt: []const u8, args: anytype) void {
    var buf: [512]u8 = undefined;
    var fw: Io.File.Writer = .init(.stderr(), io, &buf);
    fw.interface.print(fmt, args) catch return;
    fw.interface.flush() catch return;
}

fn printOut(io: Io, comptime fmt: []const u8, args: anytype) void {
    var buf: [512]u8 = undefined;
    var fw: Io.File.Writer = .init(.stdout(), io, &buf);
    fw.interface.print(fmt, args) catch return;
    fw.interface.flush() catch return;
}

fn printUsage(io: Io) void {
    printErr(io,
        \\zen - encrypted .env manager
        \\
        \\usage:
        \\  zen init                    create .zen/config.toml
        \\  zen encrypt <file>          encrypt .env to .env.<env>.enc
        \\  zen decrypt <file>          decrypt to stdout
        \\  zen use <env>               switch current environment
        \\  zen run -- <cmd...>         inject decrypted env vars and run command
        \\
    , .{});
}

// ----------------------------------------------------------------------------
// 测试
// ----------------------------------------------------------------------------

const testing = std.testing;

test "envNameFromPath: .env → dev" {
    try testing.expectEqualStrings("dev", envNameFromPath(".env"));
}

test "envNameFromPath: .env.staging → staging" {
    try testing.expectEqualStrings("staging", envNameFromPath(".env.staging"));
}

test "envNameFromPath: .env.dev.enc → dev" {
    try testing.expectEqualStrings("dev", envNameFromPath(".env.dev.enc"));
}

test "envNameFromPath: .env.production.enc → production" {
    try testing.expectEqualStrings("production", envNameFromPath(".env.production.enc"));
}
