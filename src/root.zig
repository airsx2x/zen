//! zen —— 加密 .env 管理器（库模块根）。
//!
//! 重新导出各子模块，供 `@import("zen")` 的消费者访问。

pub const kdf = @import("kdf.zig");
pub const crypto = @import("crypto.zig");
pub const password = @import("password.zig");
pub const env = @import("env.zig");
pub const config = @import("config.zig");
pub const cli = @import("cli.zig");

test {
    // 引用所有子模块以纳入测试覆盖
    _ = kdf;
    _ = crypto;
    _ = password;
    _ = env;
    _ = config;
    _ = cli;
}
