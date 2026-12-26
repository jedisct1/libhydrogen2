const std = @import("std");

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
    const config = b.fmt("#define HYDRO_TAGBYTES {s}\n", .{tagbytes});
    const header = b.addWriteFiles().add("hydrogen.h", b.fmt("#ifndef HYDROGEN_H\n{s}#endif\n\n{s}", .{ config, @embedFile("hydrogen.h") }));
    lib.installHeader(header, "hydrogen.h");
    b.installArtifact(lib);
}
