const std = @import("std");

// Options are named after the C macros: `zig build -DHYDRO_NO_PQ` works like `cc -DHYDRO_NO_PQ`.
const switches = [_][2][]const u8{
    .{ "HYDRO_NO_PQ", "Only the symmetric functions, for small microcontrollers" },
    .{ "HYDRO_NO_UOV_EXPANDED", "Leave out expanded signing keys" },
    .{ "HYDRO_STRICT_C99", "Plain C99, with only the four freestanding headers" },
    .{ "HYDRO_PLATFORM_EXTENSIONS", "Use the entropy source and SIMD of the platform without a C library" },
    .{ "HYDRO_NO_PLATFORM_TRNG", "The application injects the entropy" },
    .{ "HYDRO_CUSTOM_RANDOM", "The application provides hydro_random_custom_fill()" },
    .{ "HYDRO_CUSTOM_RANDOM_LOCK", "The application provides hydro_random_custom_lock() and _unlock()" },
    .{ "HYDRO_CUSTOM_ABORT", "The application provides hydro_custom_abort()" },
    .{ "HYDRO_CUSTOM_MEMORY", "The application provides hydro_custom_memcpy(), _memmove() and _memset()" },
    .{ "HYDRO_DEBUG_MISUSE", "The application provides hydro_debug_misuse()" },
};

const warnings = [_][]const u8{ "-std=c99", "-Wall", "-Wextra", "-pedantic", "-Werror" };

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});
    const tagbytes = b.fmt("{d}", .{b.option(u8, "HYDRO_TAGBYTES", "The length of every tag: 32 (the default), 24, 16 or 8") orelse 32});

    const wasm = target.result.cpu.arch.isWasm();
    const libc = !wasm and target.result.os.tag != .freestanding;

    const lib = b.addLibrary(.{
        .name = "hydrogen",
        .linkage = .static,
        .root_module = b.createModule(.{
            .target = target,
            .optimize = optimize,
            .link_libc = libc,
            .unwind_tables = if (libc) null else .none, // or ARM firmware would need an unwinder
        }),
    });
    lib.root_module.addCSourceFile(.{
        .file = b.path("hydrogen.c"),
        .flags = if (wasm) &.{ "-std=c99", "-fhosted" } else &.{"-std=c99"},
    });
    if (wasm) lib.root_module.addSystemIncludePath(b.path("tests/wasm/minilibc/include")); // headers only: the application links a C library

    // The installed header defines the options, so programs see the same sizes and functions as the library.
    lib.root_module.addCMacro("HYDRO_TAGBYTES", tagbytes);
    var config = b.fmt("#define HYDRO_TAGBYTES {s}\n", .{tagbytes});
    for (switches) |s| {
        const name, const description = s;
        if (b.option(bool, name, description) orelse false) {
            lib.root_module.addCMacro(name, "1");
            config = b.fmt("{s}#define {s} 1\n", .{ config, name });
        }
    }
    const header = b.addWriteFiles().add("hydrogen.h", b.fmt("#ifndef HYDROGEN_H\n{s}#endif\n\n{s}", .{ config, @embedFile("hydrogen.h") }));
    lib.installHeader(header, "hydrogen.h");
    b.installArtifact(lib);

    const examples_step = b.step("examples", "Build the example programs");
    if (!libc or target.result.os.tag == .windows) {
        const fail = b.addFail("The examples need a POSIX system");
        examples_step.dependOn(&fail.step);
        return;
    }

    for ([_][]const u8{ "pair", "quic_key_update" }) |name| {
        const exe = b.addExecutable(.{
            .name = name,
            .root_module = b.createModule(.{ .target = target, .optimize = optimize, .link_libc = true }),
        });
        exe.root_module.addCSourceFile(.{ .file = b.path(b.fmt("examples/{s}.c", .{name})), .flags = &warnings });
        exe.root_module.linkLibrary(lib);
        examples_step.dependOn(&b.addInstallArtifact(exe, .{}).step);
    }
}
