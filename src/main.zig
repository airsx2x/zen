//! zen CLI 入口。

const std = @import("std");
const cli = @import("cli.zig");

pub fn main(init: std.process.Init) !void {
    cli.run(init) catch |err| {
        // cli.run 内部已对用户可见错误打印并 exit；
        // 这里捕获未被处理的内部错误
        std.process.fatal("zen failed: {s}", .{@errorName(err)});
    };
}
